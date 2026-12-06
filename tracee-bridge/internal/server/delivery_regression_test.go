package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/wolfee-watcher/tracee-bridge/internal/k8s"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

func TestPodIdentityIsScopedToSourceNode(t *testing.T) {
	var saved []*mapper.UIEvent
	s := &Server{podCache: &k8s.PodCache{}, ingestSlots: make(chan struct{}, 1), publish: func(_ context.Context, b []*mapper.UIEvent) error { saved = append(saved, b...); return nil }}
	post := func(node, extra string) *mapper.UIEvent {
		t.Helper()
		body := `{"eventName":"execve","hostProcessId":4711` + extra + "}"
		r := httptest.NewRequest("POST", "/tracee/event?node="+node, strings.NewReader(body))
		w := httptest.NewRecorder()
		s.handleTracee(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return saved[len(saved)-1]
	}
	post("node-a", `,"podUID":"uid-a","podNamespace":"ns-a","podName":"pod-a"`)
	for _, node := range []string{"node-b", ""} {
		if ev := post(node, ""); ev.PodUID != "" || ev.Pod != "" || ev.Namespace != "" {
			t.Fatalf("node %q inherited pod %+v", node, ev)
		}
	}
	post("node-b", `,"podUID":"uid-b","podNamespace":"ns-b","podName":"pod-b"`)
	if post("node-b", "").PodUID != "uid-b" || post("node-a", "").PodUID != "uid-a" {
		t.Fatal("same-node associations were overwritten")
	}
}

func TestIngestBodyFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		body io.Reader
		code int
	}{
		{"read interrupted", io.MultiReader(strings.NewReader(`[{`), iotest.ErrReader(io.ErrUnexpectedEOF)), http.StatusServiceUnavailable},
		{"complete invalid JSON", strings.NewReader(`[{`), http.StatusBadRequest},
		{"body exceeds limit", strings.NewReader(strings.Repeat("x", (16<<20)+1)), http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{ingestSlots: make(chan struct{}, 1)}
			w := httptest.NewRecorder()
			s.handleTracee(w, httptest.NewRequest("POST", "/tracee/event", tc.body))
			if w.Code != tc.code {
				t.Fatalf("status %d, want %d", w.Code, tc.code)
			}
		})
	}
}

func TestRunFailsWhenIngestPortIsOccupied(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := &Server{addr: ln.Addr().String(), ctx: context.Background()}
	if err := s.Run(); err == nil || !strings.Contains(err.Error(), "ingest listener") {
		t.Fatalf("unexpected start result: %v", err)
	}
}
