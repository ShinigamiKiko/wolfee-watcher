// Package sourcejournal pages kube-apiserver audit files without indexing or storing their contents.
package sourcejournal

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const pageSize = 100
const maxLine = 16 << 20

var rotation = regexp.MustCompile("^audit-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}([.][0-9]+)?[.]log([.]gz)?$")
var errCursorExpired = errors.New("audit file rotated out; refresh the journal")

type cursor struct {
	File   uint64
	Offset int64
	Since  int64
	Period string
}

func (c cursor) encode() string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

type event struct {
	ID       string    `json:"auditID"`
	Stage    string    `json:"stage"`
	Verb     string    `json:"verb"`
	Time     time.Time `json:"stageTimestamp"`
	Received time.Time `json:"requestReceivedTimestamp"`
	User     struct {
		Username string `json:"username"`
	} `json:"user"`
	Object struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	Status struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	IPs []string `json:"sourceIPs"`
}

func (e event) timestamp() time.Time {
	if !e.Time.IsZero() {
		return e.Time
	}
	return e.Received
}

type archive struct {
	Name   string `json:"name"`
	Cursor string `json:"cursor"`
}

type page struct {
	Archives []archive `json:"archives"`
	Events   []event   `json:"events"`
	Next     string    `json:"next,omitempty"`
	Oldest   time.Time `json:"oldest,omitempty"`
	Skipped  int       `json:"skipped,omitempty"`
	Node     string    `json:"node"`
}
type file struct {
	name     string
	id       uint64
	size     int64
	modified time.Time
}

var legacyDir = regexp.MustCompile("^legacy-logrotate-[a-zA-Z0-9_-]+$")
var logrotateName = regexp.MustCompile(`^audit[.]log(-[0-9]{8}|[.][0-9]+)([.]gz)?$`)

func files(dir string) ([]file, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var out []file
	dirs := []string{"."}
	for len(dirs) > 0 {
		prefix := dirs[0]
		dirs = dirs[1:]
		entries, err := fs.ReadDir(root.FS(), prefix)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := e.Name()
			if prefix == "." && e.IsDir() && legacyDir.MatchString(name) {
				dirs = append(dirs, name)
				continue
			}
			primary := prefix == "." && (name == "audit.log" || rotation.MatchString(name))
			if !primary && !logrotateName.MatchString(name) {
				continue
			}
			i, err := e.Info()
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !i.Mode().IsRegular() || i.Size() == 0 {
				continue
			}
			out = append(out, file{filepath.Join(prefix, name), i.Sys().(*syscall.Stat_t).Ino, i.Size(), i.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].name == "audit.log" || out[j].name == "audit.log" {
			return out[i].name == "audit.log" && out[j].name != "audit.log"
		}
		if out[i].modified.Equal(out[j].modified) {
			return out[i].name > out[j].name
		}
		return out[i].modified.After(out[j].modified)
	})
	return out, nil
}
func open(dir string, f file) (*os.File, error) {
	// The directory is a read-only mount. Do not follow symbolic links on rotation.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	h, err := root.OpenFile(f.name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errCursorExpired
	}
	if err != nil {
		return nil, err
	}
	i, err := h.Stat()
	if err != nil || !i.Mode().IsRegular() || i.Sys().(*syscall.Stat_t).Ino != f.id {
		_ = h.Close()
		return nil, errCursorExpired
	}
	return h, nil
}

// forwardLine consumes one physical record; an oversized record never grows memory beyond maxLine.
func forwardLine(r *bufio.Reader) ([]byte, int64, error) {
	var line []byte
	var n int64
	for {
		part, err := r.ReadSlice('\n')
		if n == 0 && err != bufio.ErrBufferFull {
			return part, int64(len(part)), err
		}
		n += int64(len(part))
		if n <= maxLine {
			line = append(line, part...)
		} else {
			line = nil
		}
		if err != bufio.ErrBufferFull {
			return line, n, err
		}
	}
}
func firstTime(dir string, f file) (time.Time, error) {
	h, err := open(dir, f)
	if err != nil {
		return time.Time{}, err
	}
	defer h.Close()
	var rd io.Reader = h
	if strings.HasSuffix(f.name, ".gz") {
		gz, e := gzip.NewReader(h)
		if e != nil {
			return time.Time{}, e
		}
		defer gz.Close()
		rd = gz
	}
	line, _, e := forwardLine(bufio.NewReader(rd))
	if e != nil && e != io.EOF {
		return time.Time{}, e
	}
	var v event
	if json.Unmarshal(line, &v) != nil {
		return time.Time{}, nil
	}
	return v.timestamp(), nil
}

// Read backwards in blocks so opening today's view does not scan today's entire file.
func plain(ctx context.Context, h *os.File, end int64, since time.Time, p *page) (int64, error) {
	const chunk = 64 << 10
	var buf [chunk]byte
	right := end
	for end > 0 {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		start := max(int64(0), end-chunk)
		block := buf[:end-start]
		if _, err := h.ReadAt(block, start); err != nil {
			return 0, err
		}
		for i := len(block) - 1; i >= 0; i-- {
			if block[i] != '\n' {
				continue
			}
			left := start + int64(i) + 1
			if right > left {
				if err := readEvent(h, left, right, since, p); err != nil {
					return 0, err
				}
				if len(p.Events) == pageSize {
					return left, nil
				}
			}
			right = left - 1
		}
		end = start
	}
	if right > 0 {
		if err := readEvent(h, 0, right, since, p); err != nil {
			return 0, err
		}
	}
	return 0, nil
}
func readEvent(h *os.File, left, right int64, since time.Time, p *page) error {
	if right-left > maxLine {
		p.Skipped++
		return nil
	}
	var e event
	err := json.NewDecoder(io.NewSectionReader(h, left, right-left)).Decode(&e)
	if err != nil || e.timestamp().IsZero() {
		p.Skipped++
		return nil
	}
	if !e.timestamp().Before(since) {
		p.Events = append(p.Events, e)
	}
	return nil
}

// Gzip is sequential. Retain at most one page of decoded metadata while scanning a rotated archive.
func compressed(ctx context.Context, h *os.File, end int64, since time.Time, p *page) (int64, error) {
	gz, err := gzip.NewReader(h)
	if err != nil {
		return 0, err
	}
	defer gz.Close()
	r := bufio.NewReaderSize(gz, 64<<10)
	var pos int64
	var ring [pageSize]event
	var offsets [pageSize]int64
	count := 0
	for end < 0 || pos < end {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		line, n, err := forwardLine(r)
		if err != nil && err != io.EOF {
			return 0, err
		}
		if n > 0 {
			var e event
			if json.Unmarshal(line, &e) != nil || e.timestamp().IsZero() {
				p.Skipped++
			} else if !e.timestamp().Before(since) {
				ring[count%pageSize] = e
				offsets[count%pageSize] = pos
				count++
			}
		}
		pos += n
		if err == io.EOF {
			break
		}
	}
	for i := count - 1; i >= max(0, count-pageSize); i-- {
		p.Events = append(p.Events, ring[i%pageSize])
	}
	if count > pageSize {
		return offsets[count%pageSize], nil
	}
	return 0, nil
}
func Handler(dir, node string) http.Handler {
	idx := &pageIndex{dir: dir, node: node}
	slots := make(chan struct{}, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			http.Error(w, "GET required", http.StatusMethodNotAllowed)
			return
		}
		period := r.URL.Query().Get("range")
		now := time.Now()
		var since time.Time
		switch period {
		case "24h":
			since = now.Add(-24 * time.Hour)
		case "7d":
			since = now.Add(-7 * 24 * time.Hour)
		case "all":
		default:
			http.Error(w, "invalid range", http.StatusBadRequest)
			return
		}
		c := cursor{Period: period, Offset: -1}
		if !since.IsZero() {
			c.Since = since.Unix()
		}
		if arg := r.URL.Query().Get("cursor"); arg != "" {
			b, err := base64.RawURLEncoding.DecodeString(arg)
			if len(arg) > 256 || err != nil || json.Unmarshal(b, &c) != nil || c.Period != period || c.File == 0 || c.Offset < -1 || c.Since < 0 {
				http.Error(w, "invalid cursor", http.StatusBadRequest)
				return
			}
			if c.Since != 0 {
				since = time.Unix(c.Since, 0)
			}
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "journal busy", http.StatusTooManyRequests)
			return
		}
		if r.URL.Query().Has("page") {
			idx.numbered(w, r, period)
			return
		}
		p, err := readPage(r.Context(), dir, node, c, since)
		if errors.Is(err, errCursorExpired) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, "source audit log unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	})
}
func readPage(ctx context.Context, dir, node string, c cursor, since time.Time) (page, error) {
	p := page{Events: []event{}, Node: node}
	fs, err := files(dir)
	if err != nil {
		return p, err
	}
	if len(fs) == 0 {
		if c.File != 0 {
			return p, errCursorExpired
		}
		return p, os.ErrNotExist
	}
	p.Oldest, err = firstTime(dir, fs[len(fs)-1])
	if err != nil {
		return p, err
	}
	keep := fs[:0]
	for _, f := range fs {
		if f.name == "audit.log" || !f.modified.Before(since) {
			keep = append(keep, f)
		}
	}
	fs = keep
	for _, f := range fs {
		start := c
		start.File = f.id
		start.Offset = -1
		p.Archives = append(p.Archives, archive{filepath.Base(f.name), start.encode()})
	}
	idx := 0
	if c.File != 0 {
		for idx < len(fs) && fs[idx].id != c.File {
			idx++
		}
		if idx == len(fs) {
			return p, errCursorExpired
		}
	}
	for ; idx < len(fs); idx++ {
		f := fs[idx]
		h, err := open(dir, f)
		if err != nil {
			return p, err
		}
		var off int64
		if strings.HasSuffix(f.name, ".gz") {
			off, err = compressed(ctx, h, c.Offset, since, &p)
		} else {
			end := c.Offset
			if end < 0 {
				end = f.size
			}
			if end > f.size {
				_ = h.Close()
				return p, errCursorExpired
			}
			off, err = plain(ctx, h, end, since, &p)
		}
		_ = h.Close()
		if err != nil {
			return p, err
		}
		if off > 0 {
			c.File = f.id
			c.Offset = off
			p.Next = c.encode()
			return p, nil
		}
		c.Offset = -1
		if len(p.Events) > 0 {
			if idx+1 < len(fs) {
				c.File = fs[idx+1].id
				p.Next = c.encode()
			}
			return p, nil
		}
	}
	return p, nil
}
