package logtail

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func TestInvalidCheckpointReplaysAvailableFiles(t *testing.T) {
	for _, rotated := range []bool{false, true} {
		t.Run(fmt.Sprint("rotated=", rotated), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			if err := os.WriteFile(filepath.Join(dir, checkpointName), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			want := "live"
			if rotated {
				appendLine(t, path+".1", record("older"))
				want = "older,live"
			}
			appendLine(t, path, record("live"))
			c := &collector{}
			tail := New(path, dir, DefaultFilter(), c.sink)
			if err := tail.open(true); err != nil {
				t.Fatal(err)
			}
			defer func() { tail.file.Close() }()
			if err := step(t, tail); err != nil {
				t.Fatal(err)
			}
			if c.names() != want {
				t.Fatalf("delivered %q, want %q", c.names(), want)
			}
			tail.saveCheckpoint(true)
			again := New(path, dir, DefaultFilter(), c.sink)
			if err := again.open(true); err != nil {
				t.Fatal(err)
			}
			defer again.file.Close()
			if err := step(t, again); err != nil {
				t.Fatal(err)
			}
			if c.names() != want {
				t.Fatalf("replayed after acknowledgement: %q", c.names())
			}
		})
	}
}

func TestUnreadableCheckpointIsRetried(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, record("available"))
	if err := os.Mkdir(filepath.Join(dir, checkpointName), 0700); err != nil {
		t.Fatal(err)
	}
	tail := New(path, dir, DefaultFilter(), nil)
	if err := tail.open(true); err == nil {
		t.Fatal("reader skipped unread events on checkpoint read error")
	}
}

func TestLargeRecordDeliversPolicyHitAndResumes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	const id = "large-audit-id"
	payload := strings.Repeat(`escaped"\{}`, maxLineBytes/4)
	hit := `[{"policy":"deny-test","binding":"ns-test","expressionIndex":0,"validationActions":["Deny"],"message":"policy reason"}]`
	// Put the policy annotations after the object body, across many read buffers.
	raw, err := json.Marshal(struct {
		Kind        string            `json:"kind"`
		Version     string            `json:"apiVersion"`
		Stage       string            `json:"stage"`
		Verb        string            `json:"verb"`
		ID          string            `json:"auditID"`
		Object      map[string]string `json:"objectRef"`
		Request     any               `json:"requestObject"`
		Response    any               `json:"responseObject"`
		Annotations map[string]string `json:"annotations"`
	}{"Event", "audit.k8s.io/v1", "ResponseComplete", "delete", id, map[string]string{"resource": "pods", "name": "example", "namespace": "qa"},
		map[string]any{"dryRun": []string{"All"}, "data": payload},
		map[string]any{"metadata": map[string]string{"uid": "object-uid", "annotations": payload}},
		map[string]string{"unrelated": payload, "validation.policy.admission.k8s.io/validation_failure": hit, "deny-test/block-policy-alert": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	var delivered []Record
	tail := New(path, dir, DefaultFilter(), func(_ context.Context, b []Record) error { delivered = append(delivered, b...); return nil })
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer tail.file.Close()
	appendLine(t, path, string(raw))
	if err := step(t, tail); err != nil {
		t.Fatal(err)
	}
	if len(delivered) != 0 || tail.acked.Offset != 0 {
		t.Fatal("advanced past partial large record")
	}
	appendLine(t, path, "\n")
	if ok, msg := Probe(context.Background(), path); !ok {
		t.Fatal(msg)
	}
	appendLine(t, path, record("following"))
	if err := step(t, tail); err != nil {
		t.Fatal(err)
	}
	if len(delivered) != 2 || tail.Status().Rejected != 0 {
		t.Fatalf("delivered=%d rejected=%d", len(delivered), tail.Status().Rejected)
	}
	r := delivered[0]
	if r.Event.AuditID != id || !r.Event.DryRun || r.Event.Resource != "pods" || len(r.PolicyHits) != 1 || r.PolicyHits[0].Binding != "ns-test" || !r.PolicyHits[0].Alert || delivered[1].Event.Name != "following" {
		t.Fatalf("unexpected records: %+v", delivered)
	}
}

func TestInvalidLargeRecordIsVisible(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, "")
	c := &collector{}
	tail := New(path, dir, DefaultFilter(), c.sink)
	if err := tail.open(true); err != nil {
		t.Fatal(err)
	}
	defer tail.file.Close()
	appendLine(t, path, `{"requestObject":{"data":"`+strings.Repeat("x", maxLineBytes)+`"} BAD}`+"\n"+record("next"))
	if err := step(t, tail); err != nil {
		t.Fatal(err)
	}
	if tail.Status().Rejected != 1 || c.names() != "next" {
		t.Fatalf("rejected=%d, delivered=%q", tail.Status().Rejected, c.names())
	}
}

func TestLargeOptionalMetadataKeepsPolicyHit(t *testing.T) {
	raw := line("create", "alice", "pods", "qa", "example", "", 403,
		`"p/block-policy-alert":"true","p/block-hit-0":"{\"message\":\"denied\",\"mode\":\"Deny\"}"`)
	raw = strings.Replace(raw, "kubectl/v1.30.4", strings.Repeat("x", maxLineBytes+1), 1)
	projected, err := projectAuditLine(io.NewSectionReader(strings.NewReader(raw), 0, int64(len(raw))))
	if err != nil {
		t.Fatal(err)
	}
	r, ok := DefaultFilter().Parse(projected)
	if !ok || r.Event.AuditID == "" || r.Event.Name != "example" || r.Event.Allowed ||
		len(r.PolicyHits) != 1 || r.PolicyHits[0].Policy != "p" || !r.PolicyHits[0].Alert {
		t.Fatalf("lost event or policy attribution: %+v", r)
	}
}

func TestProbeResultRetriedAfter503(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	appendLine(t, path, record("sample"))
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var attempts atomic.Int32
	var detailMu sync.Mutex
	var detail string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ProbeDone, ProbeDetail string
			ProbeOK                bool
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if body.ProbeDone == "" {
			fmt.Fprint(w, `{"probe":"p1"}`)
			return
		}
		if body.ProbeDone != "p1" || !body.ProbeOK {
			t.Errorf("unexpected probe: %+v", body)
		}
		detailMu.Lock()
		defer detailMu.Unlock()
		if attempts.Add(1) == 1 {
			detail = body.ProbeDetail
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		if body.ProbeDetail != detail {
			t.Error("changed result on retry")
		}
		fmt.Fprint(w, "{}")
		cancel()
	}))
	defer s.Close()
	kv := webhook.NewLogForwarder(s.URL, "", s.Client().Transport)
	defer kv.Close()
	New(path, dir, DefaultFilter(), nil).ReportStatus(ctx, "node", kv)
	if attempts.Load() != 2 {
		t.Fatalf("result submitted %d times", attempts.Load())
	}
}
