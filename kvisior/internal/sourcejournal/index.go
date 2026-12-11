package sourcejournal

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Each block stores offsets and time bounds for at most 256 records. The
// index contains no event payloads and is discarded when the reader stops.
const blockRows = 256

type block struct {
	start, end, minTS, maxTS int64
	count                    int
}
type indexedFile struct {
	file
	blocks  []block
	scanned int64
	skipped int
}
type segment struct {
	file          *indexedFile
	block         block
	before, count int
}
type jump struct {
	Name   string `json:"name"`
	Before int    `json:"before"`
}
type window struct {
	segments []segment
	archives []jump
	count    int
	since    int64
}
type snapshot struct {
	id      string
	at      time.Time
	files   []*indexedFile
	windows map[string]*window
	skipped int
	oldest  time.Time
}
type pageIndex struct {
	mu          sync.Mutex
	history     []*snapshot
	partial     *snapshot
	busy        bool
	ready       time.Time
	failed      error
	retry       time.Time
	done, total int
	dir, node   string
}

func (idx *pageIndex) numbered(w http.ResponseWriter, r *http.Request, period string) {
	q := r.URL.Query()
	number, err := strconv.Atoi(q.Get("page"))
	size, e := strconv.Atoi(q.Get("size"))
	if err != nil || e != nil || number < 1 || (size != 50 && size != 100 && size != 150) {
		http.Error(w, "invalid page or size", 400)
		return
	}
	snap, done, total, err := idx.get(q.Get("snapshot"))
	if err != nil {
		status := 503
		if errors.Is(err, errCursorExpired) {
			status = 409
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if snap == nil || (done < total && (q.Get("adjacent") != "1" || number > snap.windows[period].count/size)) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusAccepted)
		var current []event
		if number == 1 && q.Get("preview") == "1" {
			fs, _ := files(idx.dir)
			if len(fs) > 0 && fs[0].name == "audit.log" {
				f := fs[0]
				since := time.Time{}
				switch period {
				case "24h":
					since = time.Now().Add(-24 * time.Hour)
				case "7d":
					since = time.Now().Add(-7 * 24 * time.Hour)
				}
				if !f.modified.Before(since) {
					if h, err := open(idx.dir, f); err == nil {
						var first page
						_, readErr := plain(r.Context(), h, f.size, since, &first)
						_ = h.Close()
						if readErr == nil {
							current = first.Events[:min(size, len(first.Events))]
						}
					}
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"filesReady": done, "fileCount": total, "events": current, "node": idx.node, "page": number})
		return
	}
	v := snap.windows[period]
	if q.Get("recover") == "1" {
		number = min(number, max(1, (v.count+size-1)/size))
	}
	if number > max(1, (v.count+size-1)/size) {
		http.Error(w, "page outside snapshot", 400)
		return
	}
	limit := size
	if q.Get("adjacent") == "1" {
		limit += size
	}
	events, err := idx.read(r.Context(), v, (number-1)*size, limit)
	if err != nil {
		status := 503
		if errors.Is(err, errCursorExpired) {
			status = 409
		}
		http.Error(w, "journal file changed or unavailable; refresh", status)
		return
	}
	result := map[string]any{"snapshot": snap.id, "page": number, "total": v.count, "archives": v.archives, "events": events[:min(len(events), size)], "node": idx.node, "oldest": snap.oldest, "skipped": snap.skipped}
	if done < total {
		result["counting"] = true
		result["filesReady"] = done
		result["fileCount"] = total
	}
	if len(events) > size && (done == total || len(events) == size*2) {
		result["nextEvents"] = events[size:]
	}
	_ = json.NewEncoder(w).Encode(result)
}

func (idx *pageIndex) get(id string) (*snapshot, int, int, error) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	var latest *snapshot
	if len(idx.history) > 0 {
		latest = idx.history[0]
	}
	if id != "" {
		if idx.partial != nil && idx.partial.id == id {
			return idx.partial, idx.done, idx.total, nil
		}
		for _, s := range idx.history {
			if s.id == id {
				return s, 0, 0, nil
			}
		}
		return nil, 0, 0, errCursorExpired
	}
	if latest != nil && time.Since(idx.ready) < 30*time.Second {
		return latest, 0, 0, nil
	}
	if idx.failed != nil && time.Now().Before(idx.retry) {
		return nil, 0, 0, idx.failed
	}
	if !idx.busy {
		idx.busy = true
		idx.done = 0
		idx.total = 0
		go func() {
			s, err := idx.build(latest)
			idx.mu.Lock()
			defer idx.mu.Unlock()
			idx.busy = false
			idx.partial = nil
			idx.failed = err
			if err != nil {
				idx.retry = time.Now().Add(2 * time.Second)
				return
			}
			idx.ready = time.Now()
			idx.history = append([]*snapshot{s}, idx.history[:min(len(idx.history), 7)]...)
		}()
	}
	return idx.partial, idx.done, idx.total, nil
}

// Re-resolve the inode if kube-apiserver renamed the active file after the snapshot.
func openRetained(dir string, f file) (*os.File, error) {
	h, err := open(dir, f)
	if !errors.Is(err, errCursorExpired) {
		return h, err
	}
	fs, e := files(dir)
	if e != nil {
		return nil, e
	}
	for _, candidate := range fs {
		if candidate.id == f.id && candidate.size >= f.size {
			return open(dir, candidate)
		}
	}
	return nil, errCursorExpired
}
func walk(dir string, f file, start, end int64, fn func([]byte, int64, int64) error) error {
	h, err := openRetained(dir, f)
	if err != nil {
		return err
	}
	defer h.Close()
	info, err := h.Stat()
	if err != nil {
		return err
	}
	if info.Size() < f.size {
		return errCursorExpired
	}
	var rd io.Reader
	if strings.HasSuffix(f.name, ".gz") {
		gz, err := gzip.NewReader(io.NewSectionReader(h, 0, f.size))
		if err != nil {
			return err
		}
		defer gz.Close()
		if _, err = io.CopyN(io.Discard, gz, start); err != nil {
			return err
		}
		rd = gz
	} else {
		rd = io.NewSectionReader(h, start, f.size-start)
	}
	if end >= 0 {
		rd = io.LimitReader(rd, end-start)
	}
	br := bufio.NewReaderSize(rd, 64<<10)
	for pos := start; ; {
		line, n, err := forwardLine(br)
		if err != nil && err != io.EOF {
			return err
		}
		// A writer may have only partially written the last line when we took its size.
		partial := err == io.EOF && f.name == "audit.log" && (len(line) == 0 || line[len(line)-1] != '\n')
		if n > 0 && !partial {
			if e := fn(line, pos, pos+n); e != nil {
				return e
			}
		}
		pos += n
		if err == io.EOF {
			return nil
		}
	}
}
func timestamp(line []byte) int64 {
	var e event
	if json.Unmarshal(line, &e) != nil || e.timestamp().IsZero() {
		return 0
	}
	return e.timestamp().UnixNano()
}
func indexFile(dir string, f file, old *indexedFile) (*indexedFile, error) {
	item := &indexedFile{file: f}
	if old != nil && old.size == f.size && f.modified.Equal(old.modified) {
		item.blocks = old.blocks
		item.scanned = old.scanned
		item.skipped = old.skipped
		return item, nil
	}
	if old != nil && old.size <= f.size && !strings.HasSuffix(f.name, ".gz") && (old.name == "audit.log" || f.name == "audit.log") {
		item.blocks = append([]block(nil), old.blocks...)
		item.scanned = old.scanned
		item.skipped = old.skipped
	}
	err := walk(dir, f, item.scanned, -1, func(line []byte, begin, end int64) error {
		item.scanned = end
		ts := timestamp(line)
		if ts == 0 {
			item.skipped++
			return nil
		}
		if len(item.blocks) == 0 || item.blocks[len(item.blocks)-1].count == blockRows {
			item.blocks = append(item.blocks, block{start: begin, minTS: ts, maxTS: ts})
		}
		b := &item.blocks[len(item.blocks)-1]
		b.end = end
		b.count++
		b.minTS = min(b.minTS, ts)
		b.maxTS = max(b.maxTS, ts)
		return nil
	})
	return item, err
}

func (idx *pageIndex) build(old *snapshot) (*snapshot, error) {
	fs, err := files(idx.dir)
	if err != nil {
		return nil, err
	}
	s := &snapshot{at: time.Now(), windows: map[string]*window{}}
	s.id = strconv.FormatInt(s.at.UnixNano(), 36)
	prev := map[uint64]*indexedFile{}
	if old != nil {
		for _, f := range old.files {
			prev[f.id] = f
		}
	}
	idx.mu.Lock()
	idx.total = len(fs)
	idx.mu.Unlock()
	// Establish file order before publishing the first navigable page. This
	// keeps positions stable while older archives are still being counted.
	starts := make(map[uint64]time.Time, len(fs))
	for _, f := range fs {
		t, err := firstTime(idx.dir, f)
		if err != nil && !errors.Is(err, errCursorExpired) {
			return nil, err
		}
		if t.IsZero() {
			t = f.modified
		}
		starts[f.id] = t
	}
	sort.SliceStable(fs, func(i, j int) bool { return starts[fs[i].id].After(starts[fs[j].id]) })
	for period, duration := range map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "all": 0} {
		v := &window{}
		if duration != 0 {
			v.since = s.at.Add(-duration).UnixNano()
		}
		s.windows[period] = v
	}
	for _, file := range fs {
		f, err := indexFile(idx.dir, file, prev[file.id])
		if err != nil {
			return nil, fmt.Errorf("could not index %s: %w", file.name, err)
		}
		s.files = append(s.files, f)
		s.skipped += f.skipped
		for _, b := range f.blocks {
			t := time.Unix(0, b.minTS).UTC()
			if s.oldest.IsZero() || t.Before(s.oldest) {
				s.oldest = t
			}
		}
		for _, v := range s.windows {
			before := v.count
			for j := len(f.blocks) - 1; j >= 0; j-- {
				b := f.blocks[j]
				if b.maxTS < v.since {
					continue
				}
				n := b.count
				if b.minTS < v.since {
					n = 0
					err := walk(idx.dir, f.file, b.start, b.end, func(line []byte, _, _ int64) error {
						if timestamp(line) >= v.since {
							n++
						}
						return nil
					})
					if err != nil {
						return nil, err
					}
				}
				if n > 0 {
					v.segments = append(v.segments, segment{f, b, v.count, n})
					v.count += n
				}
			}
			if v.count > before {
				v.archives = append(v.archives, jump{f.name, before})
			}
		}
		// Existing segments and archive entries are immutable. Copy the slice
		// headers and counts so readers never observe the builder appending to them.
		view := *s
		view.windows = make(map[string]*window, len(s.windows))
		for k, v := range s.windows {
			copyWindow := *v
			view.windows[k] = &copyWindow
		}
		idx.mu.Lock()
		idx.done++
		idx.partial = &view
		idx.mu.Unlock()
	}
	return s, nil
}

func (idx *pageIndex) read(ctx context.Context, v *window, offset, size int) ([]event, error) {
	out := make([]event, 0, size)
	i := sort.Search(len(v.segments), func(i int) bool { x := v.segments[i]; return x.before+x.count > offset })
	for ; i < len(v.segments) && len(out) < size; i++ {
		seg := v.segments[i]
		rows := make([]event, 0, seg.count)
		err := walk(idx.dir, seg.file.file, seg.block.start, seg.block.end, func(line []byte, _, _ int64) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var e event
			if json.Unmarshal(line, &e) == nil && !e.timestamp().IsZero() && e.timestamp().UnixNano() >= v.since {
				rows = append(rows, e)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(rows) != seg.count {
			return nil, errCursorExpired
		}
		for j := len(rows) - 1 - max(0, offset-seg.before); j >= 0 && len(out) < size; j-- {
			out = append(out, rows[j])
		}
	}
	return out, nil
}
