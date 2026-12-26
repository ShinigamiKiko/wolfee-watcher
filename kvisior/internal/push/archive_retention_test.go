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
	} {
		w := httptest.NewRecorder()
		tc.handle(w, httptest.NewRequest("POST", "/", strings.NewReader(tc.body)))
		if w.Code != http.StatusNoContent {
			t.Fatalf("legacy archive returned %d: %s", w.Code, w.Body.String())
		}
	}
}

func TestForensicDeliveryRequiresStore(t *testing.T) {
	body := `{"ns":"default","pod":"p","entries":[{"op":"added","path":"/tmp/test","snapped_at":"2026-01-02T03:04:05Z"}]}`
	for _, path := range []string{"/internal/push/forensic", "/internal/push/forensic-v2"} {
		w := httptest.NewRecorder()
		(&Handler{}).HandleForensicEvents(w, httptest.NewRequest("POST", path, strings.NewReader(body)))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without a store: %d", path, w.Code)
		}
	}
}

func TestLogFilePushAcknowledgesWithoutStorage(t *testing.T) {
	body := `{"node":"node","source":"` + strings.Repeat("a", 64) + `","ns":"ns","pod":"p","container":"c","start":500,"end":600,"entries":[{"log":"stderr"}]}`
	w := httptest.NewRecorder()
	(&Handler{}).HandleLogFile(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"offset":600}` {
		t.Fatalf("file acknowledgement: %d %s", w.Code, w.Body.String())
	}
}
