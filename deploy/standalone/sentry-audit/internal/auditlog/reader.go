// Package auditlog reads kube-apiserver audit records without exposing request bodies.
package auditlog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

type Forwarder interface{ Forward([]json.RawMessage) error }
type Reader struct {
	Path, StateDir string
	Forwarder      Forwarder
	StartAtEnd     bool
	state          cursor
	sealed         cursor
	sealedMtime    time.Time
	sealedSince    time.Time
}

func identity(fi os.FileInfo) (uint64, uint64, error) {
	s, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("audit file identity unavailable")
	}
	return uint64(s.Dev), s.Ino, nil
}

func (r *Reader) load() error {
	if r.Path == "" || r.StateDir == "" || r.Forwarder == nil {
		return errors.New("audit path, state directory and durable forwarder required")
	}
	if err := os.MkdirAll(r.StateDir, 0700); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(r.StateDir, "audit-cursor.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var state cursor
	if err := json.Unmarshal(b, &state); err != nil {
		return fmt.Errorf("invalid audit cursor: %w", err)
	}
	if state.Offset < 0 || state.Start < 0 || state.Start > state.Offset || state.PendingLength < 0 || (state.PendingLength > 0 && (state.Offset != 0 || state.Digest == "")) {
		return errors.New("invalid audit cursor offset")
	}
	r.state = state
	return nil
}

func (r *Reader) save(next cursor) error {
	if next.LastIssue == nil {
		next.LastIssue = r.state.LastIssue
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(r.StateDir, ".audit-cursor-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(r.StateDir, "audit-cursor.json")); err != nil {
		return err
	}
	d, err := os.Open(r.StateDir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return err
	}
	r.state = next
	return nil
}

// An acknowledged prefix and the rejected position must survive a restart.
// Commit reason and next position atomically, before reading beyond the gap.
func (r *Reader) recoverAt(next cursor, length int64, reason string) error {
	prev := r.state
	issue := &readerIssue{Count: 1, Device: prev.Device, Inode: prev.Inode, Offset: prev.Offset, Length: length, Reason: reason}
	if prev.LastIssue != nil {
		issue.Count += prev.LastIssue.Count
	}
	next.LastIssue = issue
	if err := r.save(next); err != nil {
		return err
	}
	log.Printf("audit_log_recovery reason=%q inode=%d offset=%d bytes=%d count=%d resume_inode=%d resume_offset=%d",
		reason, prev.Inode, prev.Offset, length, issue.Count, next.Inode, next.Offset)
	return nil
}

// Kubernetes uses timestamped backups. Also support numbered logrotate files.
func rotationOrder(base, name string) (string, int64) {
	name = strings.TrimSuffix(name, ".gz")
	if suffix, ok := strings.CutPrefix(name, base+"."); ok {
		if n, err := strconv.ParseInt(suffix, 10, 64); err == nil && n > 0 {
			return "number", -n
		}
	}
	ext := filepath.Ext(base)
	stamp, ok := strings.CutPrefix(name, strings.TrimSuffix(base, ext)+"-")
	if ok && strings.HasSuffix(stamp, ext) {
		t, err := time.Parse("2006-01-02T15-04-05.000", strings.TrimSuffix(stamp, ext))
		if err == nil {
			return "time", t.UnixMilli()
		}
	}
	return "", 0
}

func (r *Reader) poll() error {
	active, err := os.Stat(r.Path)
	if err != nil {
		return err
	}
	dev, ino, err := identity(active)
	if err != nil {
		return err
	}
	if r.state.Inode == 0 {
		offset := int64(0)
		if r.StartAtEnd {
			offset, err = lastCompleteOffset(r.Path, active.Size())
			if err != nil {
				return err
			}
		}
		if err = r.save(cursor{Device: dev, Inode: ino, Offset: offset}); err != nil {
			return err
		}
		log.Printf("audit_log_reader_started path=%s initial_offset=%d", r.Path, offset)
	}
	current := generation{path: r.Path, id: cursor{Device: dev, Inode: ino}}
	g := current
	var successor generation
	matched := false
	if sameGeneration(current.id, r.state) {
		matched, err = r.matches(current)
		if err != nil {
			return err
		}
	}
	if !matched {
		g, successor, err = r.rotation(active, current)
		if err != nil {
			return err
		}
	}
	f, err := g.open()
	if err != nil {
		return err
	}
	defer f.Close()
	next := r.state
	if next.Offset > 0 && next.Digest == "" {
		next.Digest, err = next.fileDigest(f.data)
		if err != nil {
			return err
		}
		if err = r.save(next); err != nil {
			return err
		}
	}
	br := bufio.NewReaderSize(io.NewSectionReader(f.data, next.Offset, (1<<63-1)-next.Offset), 64<<10)
	var partialBytes int64
	var batch []json.RawMessage
	bytes := 0
	flush := func() error {
		if len(batch) > 0 {
			if err := r.Forwarder.Forward(batch); err != nil {
				return err
			}
		}
		if next == r.state {
			return nil
		}
		if err := r.save(next); err != nil {
			return err
		}
		batch = nil
		bytes = 0
		return nil
	}
	for {
		line, count, digest, readErr := readLine(br, f.data, next.Offset)
		// Only a complete, newline-delimited record has a digest. A parser EOF
		// inside a complete oversized record is not an unfinished active line.
		if digest == "" {
			if err := flush(); err != nil {
				return err
			}
			if readErr == io.EOF {
				partialBytes = count
				break
			}
			if successor.path != "" && damagedArchive(f, readErr) {
				return r.recoverAt(successor.id, count, "damaged compressed audit backup")
			}
			return fmt.Errorf("audit record at offset %d: %w", next.Offset, readErr)
		}
		if next.Offset == 0 && next.PendingLength == 0 {
			next.PendingLength, next.Digest = count, digest
			if err := r.save(next); err != nil {
				return err
			}
		}
		ev, include, parseErr := decodeRecord(line, readErr)
		if parseErr != nil {
			if err := flush(); err != nil {
				return err
			}
			if isReadError(parseErr) {
				return parseErr
			}
			next.PendingLength = 0
			next.Start, next.Offset, next.Digest = next.Offset, next.Offset+count, digest
			if err := r.recoverAt(next, count, rejectionReason(parseErr)); err != nil {
				return err
			}
			next = r.state
			continue
		}
		if include {
			batch = append(batch, ev)
			bytes += len(ev)
		}
		next.PendingLength = 0
		next.Start, next.Offset, next.Digest = next.Offset, next.Offset+count, digest
		if len(batch) >= 100 || bytes >= 512<<10 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if successor.path == "" {
		return nil
	}
	end, err := f.Stat()
	if err != nil {
		return err
	}
	if end.Size() != f.info.Size() || !end.ModTime().Equal(f.info.ModTime()) {
		return errors.New("rotated audit file changed while reading")
	}
	if partialBytes > 0 {
		probe := cursor{Device: g.id.Device, Inode: g.id.Inode, Offset: end.Size()}
		if probe != r.sealed || !end.ModTime().Equal(r.sealedMtime) {
			r.sealed, r.sealedMtime, r.sealedSince = probe, end.ModTime(), time.Now()
			return nil
		}
		if time.Since(r.sealedSince) < 10*time.Second {
			return nil
		}
		line, projectErr := projectAuditLine(io.NewSectionReader(f.data, next.Offset, partialBytes))
		ev, include, err := decodeRecord(line, projectErr)
		if err != nil {
			if isReadError(err) {
				return err
			}
			return r.recoverAt(successor.id, partialBytes, "invalid sealed tail")
		}
		if include {
			if err := r.Forwarder.Forward([]json.RawMessage{ev}); err != nil {
				return err
			}
		}
	}
	log.Printf("audit_log_rotation_drained previous=%s", filepath.Base(g.path))
	if g.scheme == "number" && g.order < -1 && (successor.scheme != "number" || successor.order != g.order+1) {
		return r.recoverAt(successor.id, 0, "missing numbered audit backup")
	}
	return r.save(successor.id)
}

func decodeRecord(line []byte, projectionErr error) (json.RawMessage, bool, error) {
	if projectionErr != nil {
		return nil, false, projectionErr
	}
	return decode(line)
}

func isReadError(err error) bool {
	var pathErr *os.PathError
	return errors.As(err, &pathErr) || errors.Is(err, io.ErrUnexpectedEOF)
}

func rejectionReason(err error) string {
	switch {
	case errors.Is(err, errMetadataLimit):
		return "oversized audit metadata"
	case errors.Is(err, errMissingIdentity):
		return "missing auditID or verb"
	case errors.Is(err, errMissingTimestamp):
		return "missing audit timestamp"
	}
	// Decoder errors may contain input values. Never persist or print them.
	return "invalid audit record"
}

var errMissingIdentity = errors.New("missing auditID or verb")
var errMissingTimestamp = errors.New("missing audit timestamp")

func lastCompleteOffset(path string, size int64) (int64, error) {
	if size == 0 {
		return 0, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, min(size, 64<<10))
	for size > 0 {
		start := max(0, size-int64(len(buf)))
		buf = buf[:size-start]
		if _, err := f.ReadAt(buf, start); err != nil {
			return 0, err
		}
		for i := len(buf) - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				return start + int64(i) + 1, nil
			}
		}
		size = start
	}
	return 0, nil
}

// Bound both in-memory input and metadata sent to the hub. A single oversized
// event must not keep an otherwise valid batch above the receiver's limit.
const inlineLimit = 1 << 20

func readLine(r *bufio.Reader, f io.ReaderAt, offset int64) ([]byte, int64, string, error) {
	var line []byte
	var previous [sampleBytes]byte
	var n int64
	for {
		part, err := r.ReadSlice('\n')
		n += int64(len(part))
		if n <= inlineLimit {
			line = append(line, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			copy(previous[:], part[len(part)-sampleBytes:])
			continue
		}
		if err != nil {
			return nil, n, "", err
		}
		size := int(min(n, int64(sampleBytes)))
		var tail []byte
		if len(part) >= size {
			tail = part[len(part)-size:]
		} else {
			tail = append(previous[sampleBytes-size+len(part):], part...)
		}
		digest := fingerprint(line[:size], tail)
		if n > inlineLimit {
			line, err = projectAuditLine(io.NewSectionReader(f, offset, n))
		}
		return line, n, digest, err
	}
}

func (r *Reader) Run(ctx context.Context) error {
	if err := r.load(); err != nil {
		return err
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := r.poll(); err != nil && ctx.Err() == nil {
			log.Printf("audit_log_reader_error: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

type record struct {
	AuditID         string            `json:"auditID"`
	Stage           string            `json:"stage"`
	Verb            string            `json:"verb"`
	RequestURI      string            `json:"requestURI"`
	RequestObject   json.RawMessage   `json:"requestObject"`
	Annotations     map[string]string `json:"annotations"`
	RequestReceived time.Time         `json:"requestReceivedTimestamp"`
	StageTimestamp  time.Time         `json:"stageTimestamp"`
	User            struct {
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	} `json:"user"`
	SourceIPs []string `json:"sourceIPs"`
	UserAgent string   `json:"userAgent"`
	ObjectRef *struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	ResponseStatus *struct {
		Code int32 `json:"code"`
	} `json:"responseStatus"`
}

func decode(line []byte) (json.RawMessage, bool, error) {
	var a record
	if err := json.Unmarshal(line, &a); err != nil {
		return nil, false, err
	}
	if a.AuditID == "" || a.Verb == "" {
		return nil, false, errMissingIdentity
	}
	if a.Stage != "ResponseComplete" && a.Stage != "ResponseStarted" && a.Stage != "Panic" {
		return nil, false, nil
	}
	if a.ObjectRef == nil {
		return nil, false, nil
	}
	kind := webhook.EventKind(a.Verb)
	switch a.Verb {
	case "patch":
		kind = webhook.EventKindUpdate
	case "deletecollection":
		kind = webhook.EventKindDelete
	}
	annotation := policyAnnotation
	switch a.ObjectRef.Subresource {
	case "exec":
		kind = webhook.EventKindExec
		annotation = connectAnnotation
	case "attach":
		kind = webhook.EventKindAttach
		annotation = connectAnnotation
	case "portforward":
		kind = webhook.EventKindPortForward
		annotation = connectAnnotation
	case "proxy":
		kind = webhook.EventKindProxy
		annotation = connectAnnotation
	}
	ts := a.RequestReceived
	if ts.IsZero() {
		ts = a.StageTimestamp
	}
	if ts.IsZero() {
		return nil, false, errMissingTimestamp
	}
	// Report stages independently, but identify the operation consistently so
	// the hub can merge the final outcome with an earlier admission or start.
	ev := webhook.AuditEvent{
		ID: "auditlog:" + a.AuditID, AuditID: a.AuditID, EventUID: a.Annotations[annotation],
		Timestamp: ts, User: a.User.Username, Groups: a.User.Groups, SourceIPs: a.SourceIPs,
		UserAgent: a.UserAgent, Source: "audit-log", Kind: kind, Resource: a.ObjectRef.Resource,
		Namespace: a.ObjectRef.Namespace, Name: a.ObjectRef.Name, Stage: a.Stage,
	}
	if !a.StageTimestamp.IsZero() {
		ev.CompletedAt = &a.StageTimestamp
	}
	if _, q, ok := strings.Cut(a.RequestURI, "?"); ok {
		query, _ := url.ParseQuery(q)
		ev.DryRun = len(query["dryRun"]) > 0
	}
	if kind == webhook.EventKindDelete && !ev.DryRun && len(a.RequestObject) > 0 {
		var options struct {
			DryRun []string `json:"dryRun"`
		}
		ev.DryRun = json.Unmarshal(a.RequestObject, &options) == nil && len(options.DryRun) > 0
	}
	if a.ResponseStatus != nil {
		ev.StatusCode = a.ResponseStatus.Code
		if ev.StatusCode == 101 || ev.StatusCode >= 200 {
			allowed := ev.StatusCode < 400
			ev.Allowed = &allowed
			ev.OutcomeKnown = true
		}
	}
	data, err := json.Marshal(ev)
	return data, true, err
}

// Keep in sync with helm/templates/sentry-registration.yaml. Annotations from
// unrelated webhooks must never provide an admission identity for this source.
const (
	policyAnnotation  = "policyeval.wolfee-watcher.io/" + webhook.EventIDAnnotation
	connectAnnotation = "k8sevents.wolfee-watcher.io/" + webhook.EventIDAnnotation
)
