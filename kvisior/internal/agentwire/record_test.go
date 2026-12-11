package agentwire

import (
	"bytes"
	"testing"
)

func TestAgentScope(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	rec := Record(key, "west", "agent", "/internal/push/scan", []byte(`{"image":"a"}`))
	if !Verified(key, "west", rec) || Verified(key, "east", rec) {
		t.Fatal("wrong cluster binding")
	}
	priv := Record(key, "west", "agent", AuditLogPath, nil)
	if Verified(key, "west", priv) || VerifiedAudit(nil, "west", priv) || !VerifiedAudit(key, "west", priv) {
		t.Fatal("audit-only route or key scope invalid")
	}
	rec.Key = []byte("/internal/push/audit-run")
	if Verified(key, "west", rec) {
		t.Fatal("accepted altered route")
	}
	rec.Key = []byte("/internal/push/scan")
	rec.Value[0]++
	if Verified(key, "west", rec) {
		t.Fatal("accepted altered payload")
	}
	if ValidRead("/internal/push/audit-log") || ValidWrite("POST", "/internal/push/audit-log") {
		t.Fatal("accepted privileged route")
	}
}
func TestSplitAudit(t *testing.T) {
	body := append([]byte(`{"events":[`), bytes.Repeat([]byte("{}, "), 513)...)
	body = append(bytes.TrimSuffix(body, []byte(", ")), ']', '}')
	batches, err := Payloads("/internal/push/audit", body)
	if err != nil || len(batches) != 2 {
		t.Fatalf("batches=%d err=%v", len(batches), err)
	}
	for _, part := range batches {
		if err := Validate("/internal/push/audit", part); err != nil {
			t.Fatal(err)
		}
	}
}
