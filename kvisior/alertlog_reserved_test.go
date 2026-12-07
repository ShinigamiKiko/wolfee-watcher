package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenericAlertRejectsReservedIdentity(t *testing.T) {
	for _, body := range []string{`{"source":"block-policy"}`, `{"alerts":[{"source":"ordinary"},{"source":"block-policy"}]}`, `{"source":"other","fingerprint":"block-policy:x"}`} {
		w := httptest.NewRecorder()
		handleAlertLog(nil, w, httptest.NewRequest("POST", "/internal/alert-log", strings.NewReader(body)))
		if w.Code != 403 {
			t.Fatalf("status %d", w.Code)
		}
	}
}
