package agentwire

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/twmb/franz-go/pkg/kgo"
	"net/http"
	"strings"
)

const MaxBody = 64 << 20
const BatchBytes = MaxBody + 16384

// These messages are produced after the in-cluster agent has authenticated.
func ValidWrite(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	switch path {
	case "/internal/alert-log", "/internal/push/honeypot", "/internal/push/honeypot-registry", "/internal/push/sensor", "/internal/push/scan", "/internal/push/audit-run", "/internal/push/audit", "/internal/push/scanner-state", "/internal/push/histories":
		return true
	}
	return false
}

const AuditPolicyInputPath = "/internal/push/audit-policy-input"

func ValidControl(method, path string) bool {
	// Serialize the final FS Diff with Unwatch. The watcher keeps its
	// pending batch until the hub acknowledges this request.
	if method == http.MethodPost && (path == AuditPolicyInputPath || path == "/internal/push/forensic" || path == "/internal/push/forensic-v2") {
		return true
	}
	return (method == "GET" && ValidRead(path)) || (path == "/internal/push/forensic-watch" && (method == "POST" || method == "DELETE"))
}
func ValidRead(path string) bool {
	switch path {
	case "/internal/pull/honeypot-registry", "/internal/pull/forensic-watches", "/internal/pull/forensic", "/internal/pull/alert-rules", "/internal/pull/scanner-state", "/internal/pull/integration":
		return true
	}
	return false
}
func Validate(path string, body []byte) error {
	var meta struct {
		Image, Tool, RunID, Key string
		Data                    json.RawMessage
		Events, Histories       []json.RawMessage
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return err
	}
	switch path {
	case "/internal/push/scan":
		if meta.Image == "" {
			return fmt.Errorf("missing image")
		}
	case "/internal/push/audit-run":
		if meta.Tool != "bench" && meta.Tool != "hunter" {
			return fmt.Errorf("unknown audit tool")
		}
	case "/internal/push/audit":
		if len(body) > 4<<20 || meta.Events == nil || len(meta.Events) > 512 {
			return fmt.Errorf("invalid audit batch")
		}
	case "/internal/push/scanner-state":
		if meta.Key == "" || len(meta.Data) == 0 {
			return fmt.Errorf("missing state key")
		}
	case "/internal/push/histories":
		if meta.Histories == nil {
			return fmt.Errorf("missing histories")
		}
	}
	return nil
}

// Audit senders can combine many admission batches. Keep each receiver call
// within its row and byte limits before acknowledging the original request.
func Payloads(path string, body []byte) ([][]byte, error) {
	if path != "/internal/push/audit" {
		return [][]byte{body}, Validate(path, body)
	}
	var batch struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(body, &batch); err != nil || batch.Events == nil {
		return nil, fmt.Errorf("invalid audit events")
	}
	if len(body) <= 4<<20 && len(batch.Events) <= 512 {
		return [][]byte{body}, nil
	}
	var parts [][]byte
	for len(batch.Events) > 0 {
		count, size := 0, 16
		for count < len(batch.Events) && count < 512 && size+len(batch.Events[count])+1 <= 4<<20 {
			size += len(batch.Events[count]) + 1
			count++
		}
		if count == 0 {
			return nil, fmt.Errorf("audit event exceeds receiver limit")
		}
		data, err := json.Marshal(struct {
			Events []json.RawMessage `json:"events"`
		}{batch.Events[:count]})
		if err != nil {
			return nil, err
		}
		parts = append(parts, data)
		batch.Events = batch.Events[count:]
	}
	return parts, nil
}

func signature(key []byte, cluster, topic, path string, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("wolfee-agent-v1\x00" + cluster + "\x00" + topic + "\x00" + path + "\x00"))
	mac.Write(body)
	return mac.Sum(nil)
}
func Record(key []byte, cluster, topic, path string, body []byte) *kgo.Record {
	return &kgo.Record{Topic: topic, Key: []byte(path), Value: body, Headers: []kgo.RecordHeader{{Key: "signature", Value: signature(key, cluster, topic, path, body)}}}
}
func Verified(key []byte, cluster string, r *kgo.Record) bool {
	path := string(r.Key)
	return ValidWrite("POST", path) && signed(key, cluster, r)
}

const AuditLogPath = "/internal/push/audit-log"

// The reader edge signs records only after a pod-bound TokenReview.
func VerifiedAudit(key []byte, cluster string, r *kgo.Record) bool {
	return string(r.Key) == AuditLogPath && signed(key, cluster, r)
}

func signed(key []byte, cluster string, r *kgo.Record) bool {
	path := string(r.Key)
	return len(key) >= 32 && !strings.ContainsRune(path, 0) && len(r.Headers) == 1 && r.Headers[0].Key == "signature" && hmac.Equal(r.Headers[0].Value, signature(key, cluster, r.Topic, path, r.Value))
}
