package podterminal

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/remotecommand"
)

type testRunner struct {
	available string
	mu        sync.Mutex
	commands  []string
	closed    chan struct{}
}

func (f *testRunner) pod(context.Context, target) (*v1.Pod, error) {
	return &v1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "uid"}, Status: v1.PodStatus{Phase: v1.PodRunning, ContainerStatuses: []v1.ContainerStatus{{Name: "api", ContainerID: "containerd://abc", State: v1.ContainerState{Running: &v1.ContainerStateRunning{}}}}}}, nil
}
func (f *testRunner) verify(ctx context.Context, t target) error {
	p, _ := f.pod(ctx, t)
	if !t.matches(p) {
		return io.ErrUnexpectedEOF
	}
	return nil
}
func (f *testRunner) exec(ctx context.Context, _ target, cmd []string, opts remotecommand.StreamOptions) error {
	f.mu.Lock()
	f.commands = append(f.commands, strings.Join(cmd, " "))
	f.mu.Unlock()
	if cmd[0] != f.available {
		return io.ErrUnexpectedEOF
	}
	if !opts.Tty {
		return nil
	}
	if _, err := io.WriteString(opts.Stdout, "WOLFEE-TTY 123\r\n"); err != nil {
		return err
	}
	defer close(f.closed)
	var ack [1]byte
	if _, err := io.ReadFull(opts.Stdin, ack[:]); err != nil || ack[0] != '\n' {
		return io.ErrUnexpectedEOF
	}
	b := make([]byte, 128)
	n, err := opts.Stdin.Read(b)
	if err != nil {
		return err
	}
	if _, err = opts.Stdout.Write(b[:n]); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}
func TestSessionDisconnect(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "window", true: "revoked"}[revoke], func(t *testing.T) { checkSessionDisconnect(t, revoke) })
	}
}
func checkSessionDisconnect(t *testing.T, revoke bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &testRunner{available: "/bin/sh", closed: make(chan struct{})}
	s := &Service{grants: map[string][]string{"operator": {"team"}}, runner: func(string) (runner, error) { return f, nil }, active: map[string]int{}}
	finished := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		s.Open(w, r.WithContext(ctx), "operator", false)
	}))
	defer server.Close()
	dial := websocket.Dialer{Subprotocols: []string{protocol}}
	ws, resp, err := dial.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"?ns=team&pod=demo&uid=uid&container=api&containerId=containerd%3A%2F%2Fabc", http.Header{"Origin": []string{"https" + strings.TrimPrefix(server.URL, "http")}})
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_ = ws.SetReadDeadline(time.Now().Add(4 * time.Second))
	var msg map[string]string
	if err := ws.ReadJSON(&msg); err != nil || msg["message"] != "/bin/sh" {
		t.Fatalf("shell %v %v", msg, err)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, []byte("example")); err != nil {
		t.Fatal(err)
	}
	typ, data, err := ws.ReadMessage()
	if err != nil || typ != websocket.BinaryMessage || string(data) != "example" {
		t.Fatalf("stream %s %v", data, err)
	}
	if revoke {
		cancel()
		if _, _, err := ws.ReadMessage(); err == nil {
			t.Fatal("revoked session kept streaming")
		}
	} else {
		_ = ws.Close()
	}
	select {
	case <-f.closed:
	case <-time.After(4 * time.Second):
		t.Fatal("exec remained attached")
	}
	select {
	case <-finished:
		for slot := range 2 {
			if !s.acquire("operator") {
				t.Fatalf("session slot %d unavailable after disconnect", slot+1)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup not finished")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.commands) != 5 || f.commands[0] != "/bin/bash --posix -c :" || f.commands[1] != "/bin/sh -c :" || !strings.HasSuffix(f.commands[3], " HUP") || !strings.HasSuffix(f.commands[4], " KILL") {
		t.Fatal(f.commands)
	}
}
func TestTargetIdentityAndGrants(t *testing.T) {
	f := &testRunner{}
	p, _ := f.pod(context.Background(), target{})
	v := target{ns: "team", pod: "demo", uid: "uid", container: "api", id: "containerd://abc"}
	if !v.matches(p) {
		t.Fatal("live target rejected")
	}
	p.DeletionTimestamp = &metav1.Time{}
	if v.matches(p) {
		t.Fatal("terminating pod accepted for a new shell")
	}
	cleanup := v
	cleanup.cleanup = true
	if !cleanup.matches(p) {
		t.Fatal("cleanup denied during termination")
	}
	p.DeletionTimestamp = nil
	p.Status.ContainerStatuses[0].ContainerID = "containerd://new"
	if v.matches(p) {
		t.Fatal("replaced container accepted")
	}
	p.Status.ContainerStatuses[0].ContainerID = v.id
	p.UID = "replaced"
	if v.matches(p) {
		t.Fatal("replaced pod accepted")
	}
	s := &Service{grants: map[string][]string{"operator": {"team"}}, active: map[string]int{}}
	if s.Allowed("operator", "other") || s.Allowed("other", "team") || !s.Allowed("operator", "team") {
		t.Fatal("incorrect grant")
	}
	for slot := range 2 {
		if !s.acquire("operator") {
			t.Fatalf("could not acquire permitted slot %d", slot+1)
		}
	}
	if s.acquire("operator") {
		t.Fatal("acquired a third session for the same operator")
	}
	s.release("operator")
	if !s.acquire("operator") {
		t.Fatal("slot not released")
	}
}

type replacedRunner struct {
	testRunner
	received string
}

func (r *replacedRunner) verify(context.Context, target) error { return io.ErrUnexpectedEOF }
func (r *replacedRunner) exec(_ context.Context, _ target, _ []string, o remotecommand.StreamOptions) error {
	if !o.Tty {
		return nil
	}
	if _, err := io.WriteString(o.Stdout, "WOLFEE-TTY 123\n"); err != nil {
		return err
	}
	b, err := io.ReadAll(o.Stdin)
	r.received = string(b)
	return err
}

func TestReplacementAfterUpgradeRefusesUserInput(t *testing.T) {
	r := &replacedRunner{}
	var output bytes.Buffer
	ready := false
	err := runShell(context.Background(), r, target{}, "/bin/sh", remotecommand.StreamOptions{Tty: true, Stdout: &output, Stdin: strings.NewReader("private input")}, func() bool { ready = true; return true })
	if err == nil || ready || r.received != "stop\n" {
		t.Fatalf("err=%v ready=%t input=%q", err, ready, r.received)
	}
}

func TestDrainWaitsForShellCleanup(t *testing.T) {
	s := &Service{active: map[string]int{}}
	if !s.acquire("alice") {
		t.Fatal("session was not acquired")
	}
	ctx, done := context.WithCancel(context.Background())
	done()
	if s.Drain(ctx) == nil {
		t.Fatal("returned before cleanup")
	}
	if s.acquire("late") {
		t.Fatal("session admitted during shutdown")
	}
	s.release("alice")
	wait, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Drain(wait); err != nil {
		t.Fatal(err)
	}
}

type hupFailureRunner struct {
	testRunner
	fallback bool
}

func (r *hupFailureRunner) exec(_ context.Context, t target, cmd []string, o remotecommand.StreamOptions) error {
	if o.Tty {
		if _, err := io.WriteString(o.Stdout, "WOLFEE-TTY 123\n"); err != nil {
			return err
		}
		var b [1]byte
		_, err := io.ReadFull(o.Stdin, b[:])
		return err
	}
	if !t.cleanup {
		return io.ErrUnexpectedEOF
	}
	if cmd[len(cmd)-1] == "HUP" {
		return io.ErrUnexpectedEOF
	}
	r.fallback = cmd[len(cmd)-1] == "KILL"
	return nil
}
func TestCleanupRetriesTransientHUP(t *testing.T) {
	r := &hupFailureRunner{}
	tgt := target{uid: "uid", container: "api", id: "containerd://abc"}
	err := runShell(context.Background(), r, tgt, "/bin/sh", remotecommand.StreamOptions{Tty: true, Stdin: strings.NewReader(""), Stdout: io.Discard}, func() bool { return true })
	if err != nil || !r.fallback {
		t.Fatalf("fallback=%t err=%v", r.fallback, err)
	}
}
