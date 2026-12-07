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
	if err := json.Unmarshal(b, &r.state); err != nil {
		return fmt.Errorf("invalid audit cursor: %w", err)
	}
	if r.state.Offset < 0 || r.state.Start < 0 || r.state.Start > r.state.Offset {
		return errors.New("invalid audit cursor offset")
	}
	return nil
}

func (r *Reader) save(next cursor) error {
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

// Return the saved file and its immediate successor from one directory snapshot.
func (r *Reader) rotation(active os.FileInfo) (string, cursor, error) {
	dir, base := filepath.Dir(r.Path), filepath.Base(r.Path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", cursor{}, err
	}
	type backup struct {
		path, scheme string
		order        int64
		id           cursor
	}
	var files []backup
	var previous backup
	for _, e := range entries {
		name := e.Name()
		if name == base || e.IsDir() {
			continue
		}
		raw := strings.TrimSuffix(name, ".gz")
		// Include unrecognized backup names so mixed rotation schemes stop
		// the reader instead of silently omitting a generation.
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		if !strings.HasPrefix(raw, base+".") && !strings.HasPrefix(raw, base+"-") && !strings.HasPrefix(raw, stem+"-") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return "", cursor{}, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		dev, ino, err := identity(info)
		if err != nil {
			return "", cursor{}, err
		}
		scheme, order := rotationOrder(base, name)
		b := backup{filepath.Join(dir, name), scheme, order, cursor{Device: dev, Inode: ino}}
		files = append(files, b)
		if dev == r.state.Device && ino == r.state.Inode {
			previous = b
		}
	}
	if previous.path == "" {
		return "", cursor{}, errors.New("audit log rotation gap: saved inode is missing")
	}
	latest, err := os.Stat(r.Path)
	if err != nil || !os.SameFile(active, latest) {
		return "", cursor{}, errors.New("audit log changed during rotation scan; retrying")
	}
	var next *backup
	for i := range files {
		b := &files[i]
		if b.path == previous.path {
			continue
		}
		if previous.scheme == "" || b.scheme != previous.scheme || b.order == previous.order {
			return "", cursor{}, errors.New("ambiguous audit backup order; manual recovery required")
		}
		if b.order > previous.order && (next == nil || b.order < next.order) {
			next = b
		}
	}
	if previous.scheme == "number" && previous.order < -1 && (next == nil || next.order != previous.order+1) {
		return "", cursor{}, errors.New("missing numbered audit backup; manual recovery required")
	}
	if next != nil {
		if strings.HasSuffix(next.path, ".gz") {
			return "", cursor{}, errors.New("next audit backup is compressed; decompress for recovery")
		}
		return previous.path, next.id, nil
	}
	dev, ino, err := identity(active)
	return previous.path, cursor{Device: dev, Inode: ino}, err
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
	path := r.Path
	var successor cursor
	if r.state.Device != dev || r.state.Inode != ino {
		path, successor, err = r.rotation(active)
		if err != nil {
			return err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	openDev, openIno, err := identity(fi)
	if err != nil {
		return err
	}
	if openDev != r.state.Device || openIno != r.state.Inode {
		return errors.New("audit log rotated while opening; retrying")
	}
	next := r.state
	if next.Offset > 0 {
		digest, digestErr := next.fileDigest(f)
		if digestErr != nil && !errors.Is(digestErr, io.EOF) {
			return digestErr
		}
		if digestErr != nil || fi.Size() < next.Offset || (next.Digest != "" && next.Digest != digest) {
			log.Printf("audit_log_rewritten inode=%d previous_offset=%d", next.Inode, next.Offset)
			next = cursor{Device: openDev, Inode: openIno}
		} else {
			next.Digest = digest
		}
		if next != r.state {
			if err := r.save(next); err != nil {
				return err
			}
		}
	}
	if _, err = f.Seek(r.state.Offset, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(f, 64<<10)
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
		line, count, digest, err := readLine(br, f, next.Offset)
		if err == io.EOF {
			partialBytes = count
			if len(batch) > 0 || next != r.state {
				if err := flush(); err != nil {
					return err
				}
			}
			break
		}
		if err != nil {
			return errors.Join(flush(), fmt.Errorf("audit record at offset %d: %w", next.Offset, err))
		}
		ev, include, err := decode(line)
		if err != nil {
			return errors.Join(flush(), fmt.Errorf("invalid audit record at offset %d: %w", next.Offset, err))
		}
		if include {
			batch = append(batch, ev)
			bytes += len(ev)
		}
		next.Start, next.Offset, next.Digest = next.Offset, next.Offset+count, digest
		if len(batch) >= 100 || bytes >= 512<<10 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if path != r.Path {
		log.Printf("audit_log_rotation_drained previous=%s", filepath.Base(path))
		end, err := f.Stat()
		if err != nil {
			return err
		}
		if end.Size() != next.Offset+partialBytes {
			return errors.New("rotated audit file grew while reading")
		}
		if partialBytes > 0 {
			probe := cursor{Device: openDev, Inode: openIno, Offset: end.Size()}
			if probe != r.sealed || !end.ModTime().Equal(r.sealedMtime) {
				r.sealed, r.sealedMtime, r.sealedSince = probe, end.ModTime(), time.Now()
				return nil
			}
			if time.Since(r.sealedSince) < 10*time.Second {
				return nil
			}
			line, err := projectAuditLine(io.NewSectionReader(f, next.Offset, partialBytes))
			if err == nil {
				ev, include, err := decode(line)
				if err != nil {
					return err
				}
				if include {
					if err := r.Forwarder.Forward([]json.RawMessage{ev}); err != nil {
						return err
					}
				}
			} else {
				var pathErr *os.PathError
				if errors.As(err, &pathErr) {
					return err
				}
				log.Printf("audit_partial_tail_rejected inode=%d offset=%d bytes=%d error=%v", openIno, next.Offset, partialBytes, err)
			}
		}
		return r.save(successor)
	}
	return nil
}

func lastCompleteOffset(path string, size int64) (int64, error) {
	if size == 0 {
		return 0, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	start := size - (8 << 20)
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil {
		return 0, err
	}
	for i := len(buf) - 1; i >= 0; i-- {
		if buf[i] == '\n' {
			return start + int64(i) + 1, nil
		}
	}
	return 0, errors.New("no complete audit record within 8 MiB")
}

// Read at most 8 MiB into memory; project only metadata from larger records.
func readLine(r *bufio.Reader, f *os.File, offset int64) ([]byte, int64, string, error) {
	var line []byte
	var previous [sampleBytes]byte
	var n int64
	for {
		part, err := r.ReadSlice('\n')
		n += int64(len(part))
		if n <= 8<<20 {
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
		if n > 8<<20 {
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
	AuditID         string    `json:"auditID"`
	Stage           string    `json:"stage"`
	Verb            string    `json:"verb"`
	RequestReceived time.Time `json:"requestReceivedTimestamp"`
	StageTimestamp  time.Time `json:"stageTimestamp"`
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
		return nil, false, errors.New("missing auditID or verb")
	}
	if a.Stage != "ResponseComplete" && a.Stage != "ResponseStarted" && a.Stage != "Panic" {
		return nil, false, nil
	}
	if a.ObjectRef == nil {
		return nil, false, nil
	}
	kind := webhook.EventKind(a.Verb)
	switch a.ObjectRef.Subresource {
	case "exec":
		kind = webhook.EventKindExec
	case "attach":
		kind = webhook.EventKindAttach
	case "portforward":
		kind = webhook.EventKindPortForward
	case "proxy":
		kind = webhook.EventKindProxy
	}
	ts := a.StageTimestamp
	if ts.IsZero() {
		ts = a.RequestReceived
	}
	if ts.IsZero() {
		return nil, false, errors.New("missing audit timestamp")
	}
	ev := webhook.AuditEvent{ID: "auditlog:" + a.AuditID + ":" + a.Stage, Timestamp: ts, User: a.User.Username, Groups: a.User.Groups, SourceIPs: a.SourceIPs, UserAgent: a.UserAgent, Source: "audit-log", Kind: kind, Resource: a.ObjectRef.Resource, Namespace: a.ObjectRef.Namespace, Name: a.ObjectRef.Name, Stage: a.Stage}
	if a.ResponseStatus != nil {
		ev.StatusCode = a.ResponseStatus.Code
		ev.OutcomeKnown = true
		ev.Allowed = ev.StatusCode >= 200 && ev.StatusCode < 400
	}
	data, err := json.Marshal(ev)
	return data, true, err
}
