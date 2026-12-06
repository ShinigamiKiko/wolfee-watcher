package logtail

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var defaultPollInterval = 5 * time.Second

const (
	maxLineBytes   = 1 << 20
	maxBatch       = 200
	checkpointName = "audit-tail.json"
	saveEvery      = 5 * time.Second
	maxBackoff     = 30 * time.Second
	probeInterval  = 2 * time.Second
)

var ErrRejected = errors.New("logtail: batch rejected by receiver")

type Sink func(context.Context, []Record) error

const (
	StateStarting = "starting"
	StateReading  = "reading"
	StateNoFile   = "no-file"
	StateFailing  = "delivery-failing"
)

type Stats struct {
	Lines        atomic.Int64
	Sent         atomic.Int64
	Skipped      atomic.Int64
	Rejected     atomic.Int64
	LastAt       atomic.Int64
	LastSentAt   atomic.Int64
	LastRecordTs atomic.Int64
}

type Status struct {
	Path         string     `json:"path"`
	State        string     `json:"state"`
	Error        string     `json:"error,omitempty"`
	LastRecordAt *time.Time `json:"lastRecordAt,omitempty"`
	Lines        int64      `json:"lines"`
	Sent         int64      `json:"sent"`
	Rejected     int64      `json:"rejected"`
	BacklogBytes int64      `json:"backlogBytes"`
	BacklogFiles int        `json:"backlogFiles"`
	LagSeconds   int64      `json:"lagSeconds"`
	Headroom     *int       `json:"headroom,omitempty"`
}

type backlog struct {
	bytes    int64
	files    int
	rotated  bool
	headroom int
}

type checkpoint struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
	Mtime  int64  `json:"mtime,omitempty"`
}

type logFile struct {
	path  string
	inode uint64
	mtime time.Time
	size  int64
}

type Tailer struct {
	path     string
	stateDir string
	filter   Filter
	sink     Sink
	Stats    Stats
	Probe    func(context.Context) error

	PollInterval time.Duration

	file       *os.File
	reader     *bufio.Reader
	line       []byte
	inode      uint64
	offset     int64
	committed  int64
	pending    []Record
	pendingEnd int64
	saved      time.Time
	written    checkpoint
	state      atomic.Value
	backlog    atomic.Value
	riskWarned time.Time
}

type tailState struct {
	name string
	err  string
}

func New(path, stateDir string, filter Filter, sink Sink) *Tailer {
	t := &Tailer{path: path, stateDir: stateDir, filter: filter, sink: sink, PollInterval: defaultPollInterval}
	t.setState(StateStarting, nil)
	return t
}

func (t *Tailer) setState(name string, err error) {
	s := tailState{name: name}
	if err != nil {
		s.err = err.Error()
	}
	t.state.Store(s)
}

func (t *Tailer) Status() Status {
	s, _ := t.state.Load().(tailState)
	out := Status{
		Path: t.path, State: s.name, Error: s.err,
		Lines: t.Stats.Lines.Load(), Sent: t.Stats.Sent.Load(), Rejected: t.Stats.Rejected.Load(),
	}
	// A descriptor can remain readable after its path has disappeared.
	if out.State == StateReading {
		info, err := os.Stat(t.path)
		if err != nil {
			out.State, out.Error = StateNoFile, err.Error()
		} else if !info.Mode().IsRegular() {
			out.State, out.Error = StateNoFile, "audit path is not a regular file"
		}
	}
	if ns := t.Stats.LastSentAt.Load(); ns > 0 {
		at := time.Unix(0, ns).UTC()
		out.LastRecordAt = &at
	}
	if b, ok := t.backlog.Load().(backlog); ok {
		out.BacklogBytes, out.BacklogFiles = b.bytes, b.files
		if b.rotated {
			headroom := b.headroom
			out.Headroom = &headroom
		}
		if ns := t.Stats.LastRecordTs.Load(); b.bytes > 0 && ns > 0 {
			out.LagSeconds = max(int64(time.Since(time.Unix(0, ns)).Seconds()), 0)
		}
	}
	return out
}

func (t *Tailer) measure() {
	if t.file == nil {
		t.backlog.Store(backlog{})
		return
	}
	cur, err := t.file.Stat()
	if err != nil {
		return
	}
	b := backlog{bytes: max(cur.Size()-t.committed, 0)}
	if b.bytes > 0 {
		b.files = 1
	}
	live, liveErr := os.Stat(t.path)
	if liveErr != nil || inodeOf(live) != t.inode {
		b.rotated = true
		files, err := t.retained()
		if err != nil {
			return
		}
		for _, f := range files {
			if f.inode != t.inode && f.mtime.After(cur.ModTime()) {
				b.bytes += f.size
				b.files++
			} else {
				b.headroom++
			}
		}
		if liveErr == nil {
			b.bytes += live.Size()
			b.files++
		}
	}
	t.backlog.Store(b)
	if b.rotated && b.headroom <= 1 && time.Since(t.riskWarned) > time.Minute {
		t.riskWarned = time.Now()
		slog.Warn("audit_log_backlog_at_risk",
			"component", "sentry-audit/logtail",
			"backlog_bytes", b.bytes, "backlog_files", b.files, "headroom", b.headroom)
	}
}

func inodeOf(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

var errInvalidCheckpoint = errors.New("invalid audit checkpoint")

func (t *Tailer) loadCheckpoint() (checkpoint, error) {
	if t.stateDir == "" {
		return checkpoint{}, os.ErrNotExist
	}
	raw, err := os.ReadFile(filepath.Join(t.stateDir, checkpointName))
	if err != nil {
		return checkpoint{}, err
	}
	var cp checkpoint
	if json.Unmarshal(raw, &cp) != nil || cp.Inode == 0 || cp.Offset < 0 {
		return checkpoint{}, errInvalidCheckpoint
	}
	return cp, nil
}

func (t *Tailer) saveCheckpoint(force bool) {
	if t.stateDir == "" || t.file == nil || (!force && time.Since(t.saved) < saveEvery) {
		return
	}
	if !t.saved.IsZero() && t.written.Inode == t.inode && t.written.Offset == t.committed {
		return
	}
	cp := checkpoint{Inode: t.inode, Offset: t.committed}
	if info, err := t.file.Stat(); err == nil {
		cp.Mtime = info.ModTime().UnixNano()
	}
	raw, _ := json.Marshal(cp)
	tmp := filepath.Join(t.stateDir, checkpointName+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.Write(raw)
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(t.stateDir, checkpointName))
	}
	if err == nil {
		if dir, openErr := os.Open(t.stateDir); openErr == nil {
			err = dir.Sync()
			dir.Close()
		} else {
			err = openErr
		}
	}
	if err != nil {
		slog.Warn("audit_checkpoint_failed", "component", "sentry-audit/logtail", "error", err)
		return
	}
	t.saved, t.written = time.Now(), cp
}

func (t *Tailer) retained() ([]logFile, error) {
	dir, base := filepath.Dir(t.path), filepath.Base(t.path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []logFile
	for _, entry := range entries {
		name := entry.Name()
		raw := strings.TrimSuffix(name, ".gz")
		if !(strings.HasPrefix(raw, stem+"-") && filepath.Ext(raw) == ext) && !strings.HasPrefix(raw, base+".") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() {
			files = append(files, logFile{path: filepath.Join(dir, name), inode: inodeOf(info), mtime: info.ModTime(), size: info.Size()})
		}
	}
	return files, nil
}

func backupNumber(base, path string) (int64, bool) {
	name := strings.TrimSuffix(filepath.Base(path), ".gz")
	suffix, ok := strings.CutPrefix(name, base+".")
	n, err := strconv.ParseInt(suffix, 10, 64)
	return n, ok && err == nil && n > 0
}

// Sort Kubernetes timestamped backups by rotation time. For numbered backups
// both counting directions exist; require consistent evidence of their order.
func orderBackups(files []logFile, base string) error {
	if len(files) < 2 {
		return nil
	}
	if _, numbered := backupNumber(base, files[0].path); numbered {
		numbers := make(map[string]int64, len(files))
		for _, f := range files {
			n, ok := backupNumber(base, f.path)
			if !ok {
				return errors.New("mixed audit backup naming schemes")
			}
			numbers[f.path] = n
		}
		sort.Slice(files, func(i, j int) bool { return numbers[files[i].path] < numbers[files[j].path] })
		direction := 0
		for i := 1; i < len(files); i++ {
			if numbers[files[i].path] == numbers[files[i-1].path] {
				return errors.New("duplicate numbered audit backup")
			}
			sign := files[i].mtime.Compare(files[i-1].mtime)
			if sign != 0 {
				if direction != 0 && direction != sign {
					return errors.New("inconsistent numbered audit backup times")
				}
				direction = sign
			}
		}
		if direction == 0 {
			return errors.New("numbered audit backups have ambiguous rotation order")
		}
		if direction < 0 {
			for i, j := 0, len(files)-1; i < j; i, j = i+1, j-1 {
				files[i], files[j] = files[j], files[i]
			}
		}
		return nil
	}
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	for _, f := range files {
		raw := strings.TrimSuffix(filepath.Base(f.path), ".gz")
		stamp := strings.TrimSuffix(strings.TrimPrefix(raw, prefix), ext)
		if _, err := time.Parse("2006-01-02T15-04-05.000", stamp); err != nil {
			return fmt.Errorf("ambiguous audit backup name %q", raw)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	for i := 1; i < len(files); i++ {
		if strings.TrimSuffix(files[i].path, ".gz") == strings.TrimSuffix(files[i-1].path, ".gz") {
			return errors.New("duplicate timestamped audit backup")
		}
	}
	return nil
}

func (t *Tailer) nextFile(first bool) (logFile, int64, error) {
	info, err := os.Stat(t.path)
	if err != nil {
		return logFile{}, 0, err
	}
	live := logFile{path: t.path, inode: inodeOf(info), size: info.Size()}
	cp := checkpoint{Inode: t.inode, Offset: t.committed}
	if first {
		cp, err = t.loadCheckpoint()
		switch {
		case errors.Is(err, os.ErrNotExist):
			return live, live.size, nil
		case errors.Is(err, errInvalidCheckpoint):
			// A damaged cursor must replay from the oldest available file.
			// A zero inode falls through to the ordered backup inventory below.
			slog.Warn("audit_checkpoint_invalid_replaying", "path", t.path)
		case err != nil:
			return logFile{}, 0, fmt.Errorf("read audit checkpoint: %w", err)
		}
	}
	if live.inode == cp.Inode {
		if cp.Offset <= live.size {
			return live, cp.Offset, nil
		}
		return live, 0, nil // copytruncate
	}
	files, err := t.retained()
	if err != nil {
		return logFile{}, 0, err
	}
	base := filepath.Base(t.path)
	if err := orderBackups(files, base); err != nil {
		return logFile{}, 0, err
	}
	if cp.Inode == 0 {
		if len(files) == 0 {
			return live, 0, nil
		}
		if strings.HasSuffix(files[0].path, ".gz") {
			return logFile{}, 0, fmt.Errorf("decompress oldest audit backup %s to replay", files[0].path)
		}
		return files[0], 0, nil
	}
	for i, f := range files {
		if f.inode != cp.Inode {
			continue
		}
		if strings.HasSuffix(f.path, ".gz") || f.size < cp.Offset {
			return logFile{}, 0, errors.New("checkpointed audit backup is compressed or truncated")
		}
		if first {
			return f, cp.Offset, nil
		}
		if t.offset != f.size {
			return logFile{}, 0, errors.New("rotated audit file still has unread or partial data")
		}
		n, numbered := backupNumber(base, f.path)
		if i+1 < len(files) {
			next := files[i+1]
			if m, ok := backupNumber(base, next.path); numbered && ok && m != n+1 && m != n-1 {
				return logFile{}, 0, errors.New("missing intermediate numbered audit backup")
			}
			if strings.HasSuffix(next.path, ".gz") {
				return logFile{}, 0, fmt.Errorf("decompress next audit backup %s to resume", next.path)
			}
			return next, 0, nil
		}
		if numbered && n > 1 {
			if i == 0 {
				return logFile{}, 0, errors.New("missing adjacent numbered audit backup")
			}
			prev, _ := backupNumber(base, files[i-1].path)
			if prev > n {
				return logFile{}, 0, errors.New("missing newest numbered audit backup")
			}
		}
		return live, 0, nil
	}
	return logFile{}, 0, errors.New("checkpointed audit file missing; restore the backup or reconcile the checkpoint")
}

func (t *Tailer) open(first bool) error {
	next, offset, err := t.nextFile(first)
	if err != nil {
		return err
	}
	f, err := os.Open(next.path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if inodeOf(info) != next.inode || offset > info.Size() {
		f.Close()
		return errors.New("audit file changed while opening; retrying")
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	if t.file != nil {
		t.file.Close()
	}
	t.file, t.reader, t.inode, t.offset, t.committed = f, bufio.NewReaderSize(f, 256<<10), next.inode, offset, offset
	t.pending, t.pendingEnd = nil, 0
	t.saveCheckpoint(true)
	slog.Info("audit_log_opened", "component", "sentry-audit/logtail", "path", next.path, "inode", next.inode, "offset", offset)
	return nil
}

func (t *Tailer) readLine() ([]byte, bool, error) {
	t.line = t.line[:0]
	var consumed int64
	for {
		chunk, err := t.reader.ReadSlice('\n')
		consumed += int64(len(chunk))
		if consumed <= maxLineBytes {
			t.line = append(t.line, chunk...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if _, seekErr := t.file.Seek(t.offset, io.SeekStart); seekErr == nil {
			t.reader.Reset(t.file)
		}
		if !errors.Is(err, io.EOF) {
			return nil, false, err
		}
		return nil, false, nil
	}
	line := t.line
	if consumed > maxLineBytes {
		var err error
		line, err = projectAuditLine(io.NewSectionReader(t.file, t.offset, consumed))
		if err != nil {
			var readErr *os.PathError
			if errors.As(err, &readErr) {
				if _, seekErr := t.file.Seek(t.offset, io.SeekStart); seekErr != nil {
					return nil, false, seekErr
				}
				t.reader.Reset(t.file)
				return nil, false, err
			}
			t.Stats.Rejected.Add(1)
			slog.Error("audit_record_rejected", "component", "sentry-audit/logtail",
				"inode", t.inode, "offset", t.offset, "bytes", consumed, "error", err)
		}
	}
	t.offset += int64(consumed)
	t.Stats.Lines.Add(1)
	return line, true, nil
}

func (t *Tailer) send(ctx context.Context, batch []Record) error {
	err := t.sink(ctx, batch)
	if err == nil {
		t.Stats.Sent.Add(int64(len(batch)))
		t.Stats.LastSentAt.Store(time.Now().UnixNano())
		if ts := batch[len(batch)-1].Event.Timestamp; !ts.IsZero() {
			t.Stats.LastRecordTs.Store(ts.UnixNano())
		}
		return nil
	}
	if !errors.Is(err, ErrRejected) {
		return err
	}
	if len(batch) == 1 {
		t.Stats.Rejected.Add(1)
		slog.Error("audit_record_rejected",
			"component", "sentry-audit/logtail",
			"audit_id", batch[0].Event.AuditID, "error", err)
		return nil
	}
	mid := len(batch) / 2
	if err := t.send(ctx, batch[:mid]); err != nil {
		return err
	}
	return t.send(ctx, batch[mid:])
}

func (t *Tailer) drain(ctx context.Context) error {
	if len(t.pending) > 0 {
		if err := t.send(ctx, t.pending); err != nil {
			return err
		}
		t.committed = t.pendingEnd
		t.pending, t.pendingEnd = nil, 0
		t.saveCheckpoint(false)
	}
	batch := make([]Record, 0, maxBatch)
	flush := func() error {
		if len(batch) != 0 {
			if err := t.send(ctx, batch); err != nil {
				t.pending, t.pendingEnd = batch, t.offset
				return err
			}
			batch = make([]Record, 0, maxBatch)
		}
		t.committed = t.offset
		t.saveCheckpoint(false)
		return nil
	}
	for {
		if ctx.Err() != nil {
			return flush()
		}
		start := t.offset
		line, ok, readErr := t.readLine()
		if readErr != nil {
			// Earlier records in this batch must still be sent before retrying.
			return errors.Join(flush(), readErr)
		}
		if !ok {
			break
		}
		rec, keep := t.filter.Parse(line)
		if !keep {
			t.Stats.Skipped.Add(1)
			if len(batch) == 0 {
				t.committed = t.offset
			}
			continue
		}
		batch = append(batch, rec)
		if len(batch) == maxBatch || t.offset-start > maxLineBytes {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	t.Stats.LastAt.Store(time.Now().Unix())
	return nil
}

func (t *Tailer) rotated() bool {
	info, err := os.Stat(t.path)
	if err != nil {
		return false
	}
	return inodeOf(info) != t.inode || info.Size() < t.offset
}

func (t *Tailer) Run(ctx context.Context) {
	defer func() {
		t.saveCheckpoint(true)
		if t.file != nil {
			t.file.Close()
		}
	}()
	poll := t.PollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	first, warned := true, false
	var backoff time.Duration
	var retryAt, probedAt time.Time
	for {
		if t.file == nil {
			if err := t.open(first); err != nil {
				t.setState(StateNoFile, err)
				if !warned {
					slog.Warn("audit_log_unavailable",
						"component", "sentry-audit/logtail",
						"path", t.path, "error", err,
						"hint", "start kube-apiserver with --audit-log-path and --audit-policy-file")
					warned = true
				}
			} else {
				first, warned = false, false
			}
		}
		if t.file != nil && t.Probe != nil && time.Now().Before(retryAt) && time.Since(probedAt) >= probeInterval {
			probedAt = time.Now()
			probeCtx, cancel := context.WithTimeout(ctx, probeInterval)
			if t.Probe(probeCtx) == nil {
				retryAt = time.Time{}
			}
			cancel()
		}
		if t.file != nil && !time.Now().Before(retryAt) {
			err := t.drain(ctx)
			for err == nil && t.rotated() {
				if err = t.drain(ctx); err != nil {
					break
				}
				if err = t.open(false); err != nil {
					break
				}
				err = t.drain(ctx)
			}
			if err == nil {
				backoff = 0
				t.setState(StateReading, nil)
			} else if ctx.Err() == nil {
				t.setState(StateFailing, err)
				backoff = min(max(2*backoff, poll), maxBackoff)
				retryAt = time.Now().Add(backoff)
				slog.Warn("audit_delivery_failed",
					"component", "sentry-audit/logtail",
					"error", err, "retry_in", backoff.String())
			}
			t.saveCheckpoint(false)
		}
		t.measure()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
