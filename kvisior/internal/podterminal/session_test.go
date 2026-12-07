package podterminal

import (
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

func (testRunner *testRunner) pod(context.Context, target) (*v1.Pod, error) {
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
	defer close(f.closed)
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
	f := &testRunner{available: "/bin/sh", closed: make(chan struct{})}
	s := &Service{grants: map[string][]string{"operator": {"team"}}, runner: func(string) (runner, error) { return f, nil }, active: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.Open(w, r, "operator") }))
	defer server.Close()
	dial := websocket.Dialer{Subprotocols: []string{protocol}}
	ws, resp, err := dial.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"?ns=team&pod=demo&uid=uid&container=api&containerId=containerd%3A%2F%2Fabc", nil)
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
	_ = ws.Close()
	select {
	case <-f.closed:
	case <-time.After(4 * time.Second):
		t.Fatal("exec remained attached")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Join(f.commands, ",") != "/bin/bash -c :,/bin/sh -c :,/bin/sh -i" {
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
	if !s.acquire("operator") || !s.acquire("operator") || s.acquire("operator") {
		t.Fatal("per-user limit")
	}
	s.release("operator")
	if !s.acquire("operator") {
		t.Fatal("slot not released")
	}
}
