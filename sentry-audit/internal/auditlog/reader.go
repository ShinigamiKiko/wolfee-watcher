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
	"strings"
	"syscall"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

type Forwarder interface{ Forward([]json.RawMessage) error }
type cursor struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}
type Reader struct {
	Path, StateDir string
	Forwarder      Forwarder
	StartAtEnd     bool
	state          cursor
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
	if r.state.Offset < 0 {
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

// findPrevious locates the previously open inode after rename-based rotation.
func (r *Reader) findPrevious() (string, error) {
	entries, err := os.ReadDir(filepath.Dir(r.Path))
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".gz") || !strings.HasPrefix(e.Name(), "audit") {
			continue
		}
		p := filepath.Join(filepath.Dir(r.Path), e.Name())
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		dev, ino, err := identity(fi)
		if err == nil && dev == r.state.Device && ino == r.state.Inode {
			return p, nil
		}
	}
	return "", os.ErrNotExist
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
	if r.state.Device != dev || r.state.Inode != ino {
		path, err = r.findPrevious()
		if err != nil {
			return fmt.Errorf("audit log rotation gap: previous inode no longer available; manual recovery required: %w", err)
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
	if fi.Size() < r.state.Offset {
		return fmt.Errorf("audit log truncated before cursor: offset=%d size=%d", r.state.Offset, fi.Size())
	}
	if _, err = f.Seek(r.state.Offset, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(f, 64<<10)
	pos := r.state.Offset
	var batch []json.RawMessage
	bytes := 0
	flush := func() error {
		if len(batch) > 0 {
			if err := r.Forwarder.Forward(batch); err != nil {
				return err
			}
		}
		next := r.state
		next.Offset = pos
		if err := r.save(next); err != nil {
			return err
		}
		batch = nil
		bytes = 0
		return nil
	}
	for {
		line, err := readLine(br, 8<<20)
		if err == io.EOF {
			if len(batch) > 0 || pos != r.state.Offset {
				if err := flush(); err != nil {
					return err
				}
			}
			break
		}
		if err != nil {
			return fmt.Errorf("audit record at offset %d: %w", pos, err)
		}
		ev, include, err := decode(line)
		if err != nil {
			return fmt.Errorf("invalid audit record at offset %d: %w", pos, err)
		}
		if include {
			batch = append(batch, ev)
			bytes += len(ev)
		}
		pos += int64(len(line))
		if len(batch) >= 100 || bytes >= 512<<10 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if path != r.Path {
		log.Printf("audit_log_rotation_drained previous=%s", filepath.Base(path))
		return r.save(cursor{Device: dev, Inode: ino})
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

func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return nil, errors.New("record exceeds 8 MiB; manual recovery required")
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		return line, nil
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
