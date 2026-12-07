package podterminal

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"k8s.io/client-go/tools/remotecommand"
)

// CRI can leave a PTY shell running after its transport disappears. Register the
// shell PID before showing the prompt. The nonce remains a complete, separate
// line in the Linux cmdline of both the bootstrap and its exec'd shell.
const launchShell = `[ -r "/proc/$$/cmdline" ] || exit 1
printf 'WOLFEE-TTY %s\n' "$$" || exit 1
IFS= read -r decision && [ -z "$decision" ] || exit 1
exec "$0" -i -s -- "$1"`

// Signal only this session's process. Never trust a browser-supplied PID or
// signal a process group. Check the original container again before every exec.
const stopShell = `case "$1" in ''|*[!0-9]*) exit 2;; esac
[ "$1" -gt 1 ] || exit 2
[ -d "/proc/$1" ] || exit 0
exec 3< "/proc/$1/cmdline" || { [ ! -d "/proc/$1" ] && exit 0; exit 1; }
while IFS= read -r line <&3; do
  [ "$line" = "$2" ] || continue
  kill "-$3" "$1" || { [ ! -d "/proc/$1" ] && exit 0; exit 1; }
  [ "$3" = KILL ] || exit 0
  for attempt in 1 2 3 4 5; do
    [ -d "/proc/$1" ] || exit 0
    IFS= read -r stat < "/proc/$1/stat" || { [ ! -d "/proc/$1" ] && exit 0; exit 1; }
    case "${stat##*) }" in Z\ *|X\ *) exit 0;; esac
    sleep 0.1 || exit 1
  done
  exit 1
done
# No verified marker. Never signal this PID or claim its termination.
[ ! -d "/proc/$1" ]`

type registeredOutput struct {
	dst    io.Writer
	ready  func() bool
	prefix []byte
	pid    atomic.Int64
}

func (p *registeredOutput) Write(b []byte) (int, error) {
	if p.pid.Load() != 0 {
		return p.dst.Write(b)
	}
	end := bytes.IndexByte(b, '\n')
	if end < 0 {
		if len(p.prefix)+len(b) > 64 {
			return 0, errors.New("invalid shell handshake")
		}
		p.prefix = append(p.prefix, b...)
		return len(b), nil
	}
	if len(p.prefix)+end > 64 {
		return 0, errors.New("invalid shell handshake")
	}
	line := strings.TrimSuffix(string(append(p.prefix, b[:end]...)), "\r")
	value, ok := strings.CutPrefix(line, "WOLFEE-TTY ")
	n, err := strconv.ParseUint(value, 10, 31)
	if !ok || err != nil || n < 2 {
		return 0, errors.New("invalid shell identity")
	}
	p.pid.Store(int64(n))
	if !p.ready() {
		return 0, errors.New("terminal disconnected during setup")
	}
	if len(b) > end+1 {
		if _, err = p.dst.Write(b[end+1:]); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// Kubernetes has no UID precondition on pods/exec. The bootstrap waits for
// a server-owned acknowledgment after the upgraded stream has been verified.
type handshakeInput struct {
	ctx              context.Context
	decision         <-chan bool
	input            io.Reader
	started, allowed bool
	prefix           *strings.Reader
}

func (g *handshakeInput) Read(p []byte) (int, error) {
	if !g.started {
		select {
		case <-g.ctx.Done():
			return 0, io.EOF
		case g.allowed = <-g.decision:
		}
		g.started = true
		line := "stop\n"
		if g.allowed {
			line = "\n"
		}
		g.prefix = strings.NewReader(line)
	}
	if g.prefix.Len() > 0 {
		return g.prefix.Read(p)
	}
	if !g.allowed {
		return 0, io.EOF
	}
	return g.input.Read(p)
}

// Noninteractive Bash in POSIX mode skips BASH_ENV. Leave interactive startup
// alone so that the operator gets the image's normal shell configuration.
func fixedCommand(shell, script string, args ...string) []string {
	cmd := []string{shell}
	if shell == "/bin/bash" {
		cmd = append(cmd, "--posix")
	}
	return append(append(cmd, "-c", script), args...)
}

func runShell(ctx context.Context, k runner, t target, shell string, opts remotecommand.StreamOptions, ready func() bool) error {
	marker := "wolfee-tty-" + rand.Text()

	// On a very early client disconnect, allow the header to arrive briefly.
	// Never keep a remote stream alive past this bounded shutdown window.
	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	decision := make(chan bool, 1)
	var approved atomic.Bool
	startup := time.AfterFunc(6*time.Second, cancel)
	defer startup.Stop()
	out := &registeredOutput{dst: opts.Stdout, ready: func() bool {
		check, finish := context.WithTimeout(ctx, 3*time.Second)
		err := k.verify(check, t)
		finish()
		allow := err == nil && ctx.Err() == nil && run.Err() == nil && ready()
		approved.Store(allow)
		decision <- allow
		if allow {
			startup.Stop()
		}
		return true
	}}
	opts.Stdout = out
	opts.Stdin = &handshakeInput{ctx: run, decision: decision, input: opts.Stdin}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		deadline := time.Now().Add(time.Second)
		for out.pid.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
	})
	err := k.exec(run, t, fixedCommand(shell, launchShell, shell, "\n"+marker+"\n"), opts)
	if !stop() {
		<-stopped
	}
	n := out.pid.Load()
	if n == 0 {
		return errors.Join(err, errors.New("shell registration failed"))
	}
	if !approved.Load() {
		err = errors.Join(err, errors.New("terminal startup rejected"))
	}
	pid := strconv.FormatInt(n, 10)
	// A transport failure can also leave a shell behind even if the browser is
	// still connected. Cleanup uses the same restricted identity and a fresh deadline.
	cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	t.cleanup = true
	for _, signal := range []string{"HUP", "KILL"} {
		if signal == "KILL" {
			time.Sleep(150 * time.Millisecond)
		}
		if ce := k.exec(cleanup, t, fixedCommand(shell, stopShell, "cleanup", pid, marker, signal), remotecommand.StreamOptions{Stdout: io.Discard, Stderr: io.Discard}); ce != nil {
			if signal == "HUP" && cleanup.Err() == nil {
				continue
			}
			slog.Warn("pod_terminal_cleanup_unconfirmed", "namespace", t.ns, "pod", t.pod, "uid", t.uid, "container", t.container)
			return errors.Join(err, errors.New("shell cleanup could not be confirmed"))
		}
	}
	return err
}
