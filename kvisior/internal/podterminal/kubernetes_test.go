package podterminal

import (
	"bytes"
	"context"
	"io"
	"os"
	"regexp"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
)

// Opt in with an operator-provided kubeconfig restricted to a disposable namespace.
// The workload must have /bin/sh and Linux procfs. No pods or roles are created here.
func TestKubernetesLifecycle(t *testing.T) {
	file := os.Getenv("WOLFEE_TERMINAL_TEST_KUBECONFIG")
	if file == "" {
		t.Skip("requires disposable test pod")
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", file)
	if err != nil {
		t.Fatal(err)
	}
	client, err := v1.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	k := kubeRunner{cfg, client}
	ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
	defer done()
	tgt := target{ns: os.Getenv("WOLFEE_TERMINAL_TEST_NAMESPACE"), pod: "tty-check", container: "shell"}
	p, err := k.pod(ctx, tgt)
	if err != nil {
		t.Fatal(err)
	}
	tgt.uid = string(p.UID)
	for _, c := range p.Status.ContainerStatuses {
		if c.Name == tgt.container {
			tgt.id = c.ContainerID
		}
	}
	if !tgt.matches(p) {
		t.Fatal("no running test container")
	}
	if err := k.exec(ctx, tgt, []string{"/bin/sh", "-c", ":"}, remotecommand.StreamOptions{Stdout: io.Discard}); err != nil {
		t.Fatal(err)
	}
	stream, cancel := context.WithCancel(ctx)
	defer cancel()
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	output, stdout := io.Pipe()
	defer output.Close()
	defer stdout.Close()
	returned := make(chan error, 1)
	go func() {
		err := runShell(stream, k, tgt, "/bin/sh", remotecommand.StreamOptions{Stdin: input, Stdout: stdout, Tty: true}, func() bool { return true })
		_ = stdout.Close()
		returned <- err
	}()
	go func() { _, _ = io.WriteString(writer, "printf '%s%s %s\\n' terminal- ready \"$$\"\n") }()
	seen := make(chan string, 1)
	marker := regexp.MustCompile(`terminal-ready ([0-9]+)[\r\n]`)
	go func() {
		buf := make([]byte, 1024)
		var rolling string
		for {
			n, e := output.Read(buf)
			rolling += string(buf[:n])
			if match := marker.FindStringSubmatch(rolling); match != nil {
				seen <- match[1]
				_, _ = io.Copy(io.Discard, output)
				return
			}
			if len(rolling) > 2048 {
				rolling = rolling[len(rolling)-2048:]
			}
			if e != nil {
				return
			}
		}
	}()
	var pid string
	select {
	case pid = <-seen:
	case <-ctx.Done():
		t.Fatal("shell did not return expected output")
	}
	cancel()
	_ = writer.Close()
	select {
	case <-returned:
	case <-time.After(8 * time.Second):
		t.Fatal("exec did not detach")
	}
	// Verify that the shell process itself went away inside the disposable container.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = k.exec(ctx, tgt, []string{"/bin/sh", "-c", `test ! -d "/proc/$1"`, "check", pid}, remotecommand.StreamOptions{Stdout: io.Discard})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("shell remained after disconnect", err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	// A new short-lived exec still works after disconnecting the interactive stream.
	var check bytes.Buffer
	err = k.exec(ctx, tgt, []string{"/bin/sh", "-c", "printf ready"}, remotecommand.StreamOptions{Stdout: &check})
	if err != nil || check.String() != "ready" {
		t.Fatalf("new exec: %q, %v", check.String(), err)
	}
}
