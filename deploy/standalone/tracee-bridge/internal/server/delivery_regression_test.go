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
)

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
			s := &Server{}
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
