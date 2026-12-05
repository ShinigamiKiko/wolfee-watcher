package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
)

const webhookHit = `{"apiVersion":"audit.k8s.io/v1","kind":"EventList","items":[
{"auditID":"request-1","stage":"ResponseComplete","verb":"create","objectRef":{"resource":"pods","name":"blocked"},"responseStatus":{"code":403},"annotations":{"rule/block-policy-alert":"true","rule/block-hit-0":"{\"mode\":\"Deny\",\"message\":\"hostPID\"}"}},
{"auditID":"ordinary","stage":"ResponseComplete","verb":"create","objectRef":{"resource":"pods"}}]}`

func TestWebhookSwitch(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1000, 0)
	ctx := context.Background()
	var attempts int
	edgeDown := true
	open := func() *reserve {
		s, err := openReserve(dir, func(_ context.Context, records []logtail.Record) error {
			attempts++
			if len(records) != 1 || records[0].Event.AuditID != "request-1" || len(records[0].PolicyHits) != 1 {
				t.Fatalf("unexpected delivery: %+v", records)
			}
			if edgeDown {
				return errors.New("edge offline")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return now }
		return s
	}
	s := open()
	post := func() {
		w := httptest.NewRecorder()
		auditReceiver(s.accept).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/audit", strings.NewReader(webhookHit)))
		if w.Code != 200 {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body)
		}
	}
	tick := func() {
		now = now.Add(checkInterval)
		if err := s.advance(ctx); err != nil {
			t.Fatal(err)
		}
	}
	post()
	tick()
	post()
	tick()
	if attempts != 0 {
		t.Fatal("sent before third check")
	}
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	defer s.db.Close()
	now = now.Add(checkInterval)
	if err := s.advance(ctx); err == nil {
		t.Fatal("expected edge failure")
	}
	if attempts != 1 {
		t.Fatal("third check after restart did not try reserve")
	}
	edgeDown = false
	tick()
	post()
	tick()
	if attempts != 2 {
		t.Fatalf("failed retry or duplicate delivery: %d attempts", attempts)
	}
}

func TestFileConfirmationWins(t *testing.T) {
	for _, fileFirst := range []bool{false, true} {
		var sent int
		s, err := openReserve(t.TempDir(), func(context.Context, []logtail.Record) error { sent++; return nil })
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		s.now = func() time.Time { return now }
		ctx := context.Background()
		var hits []logtail.Record
		w := httptest.NewRecorder()
		auditReceiver(func(records []logtail.Record) error { hits = records; return nil }).ServeHTTP(w, httptest.NewRequest("POST", "/audit", strings.NewReader(webhookHit)))
		if len(hits) != 1 {
			t.Fatalf("unexpected hits: %v", hits)
		}
		if !fileFirst {
			if err := s.accept(hits); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				now = now.Add(checkInterval)
				if err := s.advance(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := s.primary(ctx, hits); err != nil {
			t.Fatal(err)
		}
		if err := s.accept(hits); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			now = now.Add(checkInterval)
			if err := s.advance(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if sent != 1 {
			t.Fatalf("file first %v: sent %d times", fileFirst, sent)
		}
		s.db.Close()
	}
}

func TestReceiverAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		body   string
		status int
	}{
		{webhookHit, 503}, {webhookHit + "{}", 400}, {strings.Replace(webhookHit, "request-1", "", 1), 400}, {`{"kind":"AdmissionReview"}`, 400},
	} {
		w := httptest.NewRecorder()
		auditReceiver(func([]logtail.Record) error { return errors.New("storage unavailable") }).ServeHTTP(w, httptest.NewRequest("POST", "/audit", strings.NewReader(tc.body)))
		if w.Code != tc.status {
			t.Fatalf("expected %d, got %d", tc.status, w.Code)
		}
	}
}
