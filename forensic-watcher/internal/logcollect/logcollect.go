package logcollect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
)

const (
	pollInterval = 30 * time.Second

	maxLinesPerBatch = 5_000

	maxChunkBytes = 8 << 20

	maxLineBytes    = 16 * 1024
	maxReadPerPoll  = 32 << 20
	pushTimeout     = 15 * time.Second
	pollConcurrency = 4
)

type fileState struct {
	offset int64
	source string
}

type Collector struct {
	root    string
	node    string
	central *fswatch.CentralClient
	exclude map[string]bool

	mu sync.Mutex

	files map[string]*fileState
}

func New(root, node string, central *fswatch.CentralClient, excludeNamespaces []string) *Collector {
	if central == nil {
		return nil
	}
	ex := make(map[string]bool, len(excludeNamespaces))
	for _, ns := range excludeNamespaces {
		if ns = strings.TrimSpace(ns); ns != "" {
			ex[ns] = true
		}
	}
	return &Collector{
		root:    root,
		node:    node,
		central: central,
		exclude: ex,

		files: make(map[string]*fileState),
	}
}

func (c *Collector) Run(ctx context.Context) {
	slog.Info("collector_started", "component", "forensic-watcher/logcollect", "node", c.node, "root", c.root, "interval", pollInterval, "excluded_ns", len(c.exclude))
	c.poll(ctx)
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.poll(ctx)
		}
	}
}

type container struct {
	ns, pod, name, dir string
}

func (c *Collector) poll(ctx context.Context) {
	containers, complete := c.discover()
	if complete {
		seen := make(map[string]bool, len(containers))
		for _, ct := range containers {
			seen[ct.dir] = true
		}
		c.mu.Lock()
		for path := range c.files {
			if !seen[filepath.Dir(path)] {
				delete(c.files, path)
			}
		}
		c.mu.Unlock()
	}

	sem := make(chan struct{}, pollConcurrency)
	var wg sync.WaitGroup
	for _, ct := range containers {
		wg.Add(1)
		sem <- struct{}{}
		go func(ct container) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := c.collectContainer(ctx, ct); err != nil && ctx.Err() == nil {
				slog.Warn("log_ship_failed", "component", "forensic-watcher/logcollect", "ns", ct.ns, "pod", ct.pod, "container", ct.name, "error", err)
			}
		}(ct)
	}
	wg.Wait()
}

func (c *Collector) discover() ([]container, bool) {
	podDirs, err := os.ReadDir(c.root)
	if err != nil {
		slog.Error("log_root_read_failed", "component", "forensic-watcher/logcollect", "root", c.root, "error", err)
		return nil, false
	}
	complete := true
	var out []container
	for _, pd := range podDirs {
		if !pd.IsDir() {
			continue
		}
		parts := strings.SplitN(pd.Name(), "_", 3)
		if len(parts) != 3 {
			continue
		}
		ns, pod := parts[0], parts[1]
		if c.exclude[ns] {
			continue
		}
		cDirs, err := os.ReadDir(filepath.Join(c.root, pd.Name()))
		if err != nil {
			complete = false
			continue
		}
		for _, cd := range cDirs {
			if !cd.IsDir() {
				continue
			}
			out = append(out, container{
				ns: ns, pod: pod, name: cd.Name(),
				dir: filepath.Join(c.root, pd.Name(), cd.Name()),
			})
		}
	}
	return out, complete
}

func (c *Collector) collectContainer(ctx context.Context, ct container) error {
	files, err := logFiles(ct.dir)
	if err != nil {
		return err
	}
	live := make(map[string]bool, len(files))
	var result error
	for _, path := range files {
		live[path] = true
		if err := c.collectFile(ctx, ct, path); err != nil {
			result = errors.Join(result, err)
			if ctx.Err() != nil {
				return result
			}
		}
	}
	c.mu.Lock()
	for path := range c.files {
		if filepath.Dir(path) == ct.dir && !live[path] {
			delete(c.files, path)
		}
	}
	c.mu.Unlock()
	return result
}

// The pod directory includes its UID. The inode stays stable across a rename,
// and the first record distinguishes reused inodes and rewritten files.
func sourceID(node, dir string, f *os.File, info os.FileInfo) (string, error) {
	st := info.Sys().(*syscall.Stat_t)
	var prefix [512]byte
	n, err := f.ReadAt(prefix[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	first := prefix[:n]
	if i := bytes.IndexByte(first, '\n'); i >= 0 {
		first = first[:i+1]
	} else if n < len(prefix) {
		return "", nil
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%d:%d\x00", node, filepath.Base(filepath.Dir(dir)), filepath.Base(dir), st.Dev, st.Ino)
	h.Write(first)
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (c *Collector) collectFile(ctx context.Context, ct container, path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil
	}
	source, err := sourceID(c.node, ct.dir, f, info)
	if err != nil || source == "" {
		return err
	}
	c.mu.Lock()
	st := c.files[path]
	c.mu.Unlock()
	if st == nil || st.source != source {
		offset, err := c.central.LogFileOffset(ctx, c.node, source)
		if err != nil {
			return err
		}
		st = &fileState{offset: offset, source: source}
		c.mu.Lock()
		c.files[path] = st
		c.mu.Unlock()
	}
	start := st.offset
	b := fswatch.LogFileBatch{Node: c.node, NS: ct.ns, Pod: ct.pod, Container: ct.name, Source: source, Start: start, End: start}
	if info.Size() < start {
		previous := start
		b.ResetFrom = &previous
		start = 0
		b.Start = 0
		b.End = 0
	}
	if info.Size() == start {
		return nil
	}
	if _, err = f.Seek(start, io.SeekStart); err != nil {
		return err
	}
	// A fixed upper bound prevents a concurrent append from changing this poll's batch.
	reader := bufio.NewReader(io.LimitReader(f, info.Size()-start))
	chunkBytes := 0
	flush := func() error {
		if b.End == b.Start {
			return nil
		}
		pushCtx, cancel := context.WithTimeout(ctx, pushTimeout)
		defer cancel()
		offset, err := c.central.PushLogFile(pushCtx, b)
		if err != nil {
			return err
		}
		st.offset = offset
		if offset != b.End {
			return fmt.Errorf("log checkpoint resynchronized to %d", offset)
		}
		b.Start, b.ResetFrom, b.Entries = offset, nil, nil
		chunkBytes = 0
		return nil
	}
	pos := start
	for pos-start < maxReadPerPoll && pos < info.Size() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, n, err := readLine(reader)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if entry, ok := parseLine(line); ok {
			encoded, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			size := len(encoded) + 1
			if len(b.Entries) >= maxLinesPerBatch || chunkBytes+size > maxChunkBytes {
				if err := flush(); err != nil {
					return err
				}
			}
			b.Entries = append(b.Entries, entry)
			chunkBytes += size
		}
		pos += n
		b.End = pos
	}
	return flush()
}

// Preserve complete source positions even when a single CRI record must be truncated.
func readLine(r *bufio.Reader) ([]byte, int64, error) {
	var line []byte
	var size int64
	for {
		part, err := r.ReadSlice('\n')
		size += int64(len(part))
		if room := maxLineBytes + 128 - len(line); room > 0 {
			line = append(line, part[:min(room, len(part))]...)
		}
		if err != bufio.ErrBufferFull {
			return line, size, err
		}
	}
}

func parseLine(line []byte) (fswatch.LogEntry, bool) {
	parts := bytes.SplitN(line, []byte(" "), 4)
	if len(parts) != 4 {
		return fswatch.LogEntry{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, string(parts[0]))
	msg := bytes.TrimSpace(parts[3])
	if err != nil || len(msg) == 0 {
		return fswatch.LogEntry{}, false
	}
	return fswatch.LogEntry{Ts: ts, Log: string(msg[:min(len(msg), maxLineBytes)])}, true
}

func logFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.Contains(name, ".log") || strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".tmp") {
			continue
		}
		out = append(out, filepath.Join(dir, name))
	}
	sort.Strings(out)
	return out, nil
}
