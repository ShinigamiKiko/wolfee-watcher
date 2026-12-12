package auditlog

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func writeAudit(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func openReader(t *testing.T, path, state string, f Forwarder) *Reader {
	t.Helper()
	r := &Reader{Path: path, StateDir: state, Forwarder: f}
	if err := r.load(); err != nil {
		t.Fatal(err)
	}
	return r
}

func pollReader(t *testing.T, r *Reader) {
	t.Helper()
	if err := r.poll(); err != nil {
		t.Fatal(err)
	}
}

func checkIDs(t *testing.T, f *fakeForwarder, want ...string) {
	t.Helper()
	if len(f.events) != len(want) {
		t.Fatalf("got %d events, wanted %v", len(f.events), want)
	}
	for i, id := range want {
		var event webhook.AuditEvent
		if err := json.Unmarshal(f.events[i], &event); err != nil || event.ID != "auditlog:"+id {
			t.Fatalf("event %d: id %q wanted %q, err=%v", i, event.ID, id, err)
		}
	}
}

func TestRejectedLineOnlySkippedAfterPrefixACK(t *testing.T) {
	path, state := filepath.Join(t.TempDir(), "audit.log"), t.TempDir()
	good, bad := sample("a", "get"), "{invalid-json:private-marker}\n"
	writeAudit(t, path, good+bad+sample("b", "list"))
	f := &fakeForwarder{fail: true}
	r := openReader(t, path, state, f)
	if err := r.poll(); err == nil || r.state.Offset != 0 || r.state.LastIssue != nil {
		t.Fatalf("advanced across unacknowledged prefix: %+v %v", r.state, err)
	}
	f.fail = false
	pollReader(t, openReader(t, path, state, f))
	r = openReader(t, path, state, f)
	pollReader(t, r)
	checkIDs(t, f, "a", "b")
	issue := r.state.LastIssue
	if issue == nil || issue.Offset != int64(len(good)) || issue.Length != int64(len(bad)) || issue.Reason != "invalid audit record" || issue.Count != 1 {
		t.Fatalf("missing rejection detail: %+v", issue)
	}
	b, err := os.ReadFile(filepath.Join(state, "audit-cursor.json"))
	if err != nil || strings.Contains(string(b), "private-marker") {
		t.Fatalf("unexpected checkpoint: %v", err)
	}
}

func TestCopyTruncateReopensMatchingBackupAcrossRestart(t *testing.T) {
	for _, ext := range []string{".1", ".1.gz"} {
		t.Run(ext, func(t *testing.T) {
			path, state := filepath.Join(t.TempDir(), "audit.log"), t.TempDir()
			a, b, c := sample("a", "get"), sample("b", "list"), sample("c", "get")
			writeAudit(t, path, a)
			f := &fakeForwarder{}
			pollReader(t, openReader(t, path, state, f))
			if strings.HasSuffix(ext, ".gz") {
				out, err := os.Create(path + ext)
				if err != nil {
					t.Fatal(err)
				}
				gz := gzip.NewWriter(out)
				if _, err := gz.Write([]byte(a + b)); err != nil {
					t.Fatal(err)
				}
				if err := gz.Close(); err != nil {
					t.Fatal(err)
				}
				if err := out.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				writeAudit(t, path+ext, a+b)
			}
			writeAudit(t, path, c)
			f.fail = true
			if err := openReader(t, path, state, f).poll(); err == nil {
				t.Fatal("lost backup failure")
			}
			checkIDs(t, f, "a")
			f.fail = false
			for i := 0; i < 3; i++ {
				pollReader(t, openReader(t, path, state, f))
			}
			checkIDs(t, f, "a", "b", "c")
			if issue := openReader(t, path, state, f).state.LastIssue; issue != nil {
				t.Fatalf("unexpected gap %+v", issue)
			}
		})
	}
}

func TestFirstPendingLineSurvivesCopyTruncate(t *testing.T) {
	path, state := filepath.Join(t.TempDir(), "audit.log"), t.TempDir()
	f := &fakeForwarder{fail: true}
	a, b := sample("a", "get"), sample("b", "get")
	writeAudit(t, path, a)
	r := openReader(t, path, state, f)
	if err := r.poll(); err == nil || r.state.Offset != 0 {
		t.Fatal("acknowledged first record on failure")
	}
	writeAudit(t, path+".1", a)
	writeAudit(t, path, b)
	f.fail = false
	for i := 0; i < 3; i++ {
		pollReader(t, openReader(t, path, state, f))
	}
	checkIDs(t, f, "a", "b")
}

func TestOversizedMetadataRecordedWithoutBlockingNextLine(t *testing.T) {
	path, state := filepath.Join(t.TempDir(), "audit.log"), t.TempDir()
	f := &fakeForwarder{}
	big := strings.Replace(sample("huge", "patch"), "alice", strings.Repeat("x", 2<<20), 1)
	writeAudit(t, path, big+sample("next", "list"))
	r := openReader(t, path, state, f)
	pollReader(t, r)
	checkIDs(t, f, "next")
	if issue := r.state.LastIssue; issue == nil || issue.Length != int64(len(big)) || issue.Reason != "oversized audit metadata" {
		t.Fatalf("missing size rejection: %+v", issue)
	}
}

func TestMissingGenerationRecoversFromOldestRetained(t *testing.T) {
	path, state := filepath.Join(t.TempDir(), "audit.log"), t.TempDir()
	f := &fakeForwarder{}
	writeAudit(t, path, sample("a", "get"))
	pollReader(t, openReader(t, path, state, f))
	if err := os.Rename(path, filepath.Join(t.TempDir(), "expired")); err != nil {
		t.Fatal(err)
	}
	writeAudit(t, path+".2", sample("b", "get"))
	writeAudit(t, path+".1", sample("c", "get"))
	writeAudit(t, path+".unrelated", "unrelated\n")
	writeAudit(t, path, sample("d", "get"))
	for i := 0; i < 4; i++ {
		pollReader(t, openReader(t, path, state, f))
	}
	checkIDs(t, f, "a", "b", "c", "d")
	issue := openReader(t, path, state, f).state.LastIssue
	if issue == nil || issue.Count != 1 || issue.Reason != "saved generation missing" {
		t.Fatalf("missing gap: %+v", issue)
	}
}

func TestAuditStageIdentityAndOutcome(t *testing.T) {
	for _, stage := range []string{"ResponseStarted", "ResponseComplete"} {
		line := strings.Replace(sample("op", "create"), "ResponseComplete", stage, 1)
		line = strings.Replace(line, `"resource":"pods"`, `"resource":"pods","subresource":"exec"`, 1)
		line = strings.Replace(line, `"code":200`, `"code":101`, 1)
		line = strings.Replace(line, `{`, `{"requestReceivedTimestamp":"2026-11-29T23:59:59Z","annotations":{"other/event-id":"ignore","k8sevents.wolfee-watcher.io/event-id":"admission"} ,`, 1)
		ev := decodeTest(t, line)
		if ev.AuditID != "op" || ev.ID != "auditlog:op" || ev.EventUID != "admission" || ev.Timestamp.Format(time.RFC3339) != "2026-11-29T23:59:59Z" || ev.CompletedAt == nil || ev.Stage != stage || ev.Allowed == nil || !*ev.Allowed || !ev.OutcomeKnown {
			t.Fatalf("wrong stage: %+v", ev)
		}
	}
}
func decodeTest(t *testing.T, s string) webhook.AuditEvent {
	t.Helper()
	raw, ok, err := decode([]byte(s))
	if err != nil || !ok {
		t.Fatalf("decode: %v %v", ok, err)
	}
	var e webhook.AuditEvent
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	return e
}
func TestAuditUpdateAndUnknownOutcome(t *testing.T) {
	line := strings.Replace(sample("op", "patch"), `,"responseStatus":{"code":200}`, `,"requestURI":"/pod?dryRun=All","annotations":{"policyeval.wolfee-watcher.io/event-id":"admission"}`, 1)
	e := decodeTest(t, line)
	if e.Kind != "update" || !e.DryRun || e.Allowed != nil || e.OutcomeKnown || e.EventUID != "admission" {
		t.Fatalf("wrong patch: %+v", e)
	}
	line = strings.Replace(sample("op", "deletecollection"), `"code":200`, `"code":403`, 1)
	line = strings.Replace(line, `{`, `{"annotations":{"other/event-id":"other"},"requestObject":{"dryRun":["All"]},`, 1)
	e = decodeTest(t, line)
	if e.Kind != "delete" || !e.DryRun || e.Allowed == nil || *e.Allowed || !e.OutcomeKnown || e.EventUID != "" {
		t.Fatalf("wrong deletion: %+v", e)
	}
}
