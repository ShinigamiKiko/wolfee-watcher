package push

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func TestScanBadMemberBeforeStorage(t *testing.T) {
	h := New(nil, nil, nil, nil)
	for _, tc := range []struct {
		fn     http.HandlerFunc
		data   string
		status int
	}{
		{h.HandleScan, `{"image":"demo","workloads":[{"pod":"p","observedAt":"not-a-time"}]}`, 400},
		{h.HandleScan, `{"image":"demo","workloads":[null]}`, 400},
		{h.HandleScan, `{"image":"demo"}`, 503},
		{h.HandleHistories, `{"histories":[{"image":"good"},null,{"image":"ok"}]}`, 400},
		{h.HandleHistories, `{"histories":[{"image":"good"}]}`, 503},
		{h.HandleHistories, `{"histories":[{"image":"good"}]}{}`, 400},
	} {
		w := httptest.NewRecorder()
		tc.fn(w, httptest.NewRequest("POST", "/", strings.NewReader(tc.data)))
		if w.Code != tc.status {
			t.Fatalf("status %d for %s", w.Code, tc.data)
		}
	}
}

func TestScanRejectsDataErrorsOnly(t *testing.T) {
	h := New(nil, nil, nil, &store.Store{})
	for code, status := range map[string]int{"22P05": 400, "22021": 400, "40001": 500, "42P01": 500, "53100": 500} {
		w := httptest.NewRecorder()
		ok := h.syncWrite(w, httptest.NewRequest("POST", "/", nil), "image scan", func(context.Context) error { return fmt.Errorf("save: %w", &pgconn.PgError{Code: code}) })
		if ok || w.Code != status {
			t.Fatalf("sqlstate %s => %d", code, w.Code)
		}
	}
}
