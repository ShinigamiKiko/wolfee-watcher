package push

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// With no store configured these endpoints must still acknowledge legacy shippers.
func TestLegacyArchivePushSkipsStorage(t *testing.T) {
	h := &Handler{}
	for _, tc := range []struct {
		handle http.HandlerFunc
		body   string
	}{
		{h.HandleLogs, `{"ns":"default","pod":"p","container":"c","entries":[{"log":"stdout","delivery_id":"old"}]}`},
		{h.HandleForensicEvents, `{"ns":"default","pod":"p","entries":[{"op":"write","path":"/tmp/test"}]}`},
	} {
		w := httptest.NewRecorder()
		tc.handle(w, httptest.NewRequest("POST", "/", strings.NewReader(tc.body)))
		if w.Code != http.StatusNoContent {
			t.Fatalf("legacy archive returned %d: %s", w.Code, w.Body.String())
		}
	}
}
