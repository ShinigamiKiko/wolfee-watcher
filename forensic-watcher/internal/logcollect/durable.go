package logcollect

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
)

type durableFile struct {
	Generation    string `json:"generation"`
	Offset        int64  `json:"offset"`
	Fragmenting   bool   `json:"fragmenting,omitempty"`
	FragmentStart int64  `json:"fragment_start,omitempty"`
}

type durableCollector struct {
	collector *Collector
	dir       string
	files     map[string]durableFile
}

func (c *Collector) runDurable(ctx context.Context, dir string) error {
	d := &durableCollector{collector: c, dir: dir, files: map[string]durableFile{}}
	if err := d.load(); err != nil {
		return err
	}
	log.Printf("[logcollect] durable collection enabled on node=%s", c.node)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		for _, ct := range c.discover() {
			if err := d.collect(ctx, ct); err != nil && ctx.Err() == nil {
				log.Printf("[logcollect] durable %s/%s/%s: %v", ct.ns, ct.pod, ct.name, err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (d *durableCollector) load() error {
	if err := os.MkdirAll(d.dir, 0700); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(d.dir, "log-offsets.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &d.files); err != nil {
		return fmt.Errorf("invalid log offsets: %w", err)
	}
	if d.files == nil {
		return fmt.Errorf("invalid null log offsets")
	}
	return nil
}

func (d *durableCollector) save() error {
	b, err := json.Marshal(d.files)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(d.dir, ".logs-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(name, filepath.Join(d.dir, "log-offsets.json")); err != nil {
		return err
	}
	dir, err := os.Open(d.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func randomGeneration() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (d *durableCollector) collect(ctx context.Context, ct container) error {
	paths, err := filepath.Glob(filepath.Join(ct.dir, "*.log*"))
	if err != nil {
		return err
	}
	var firstErr error
	for _, path := range paths {
		if strings.HasSuffix(path, ".tmp") {
			continue
		}
		if err := d.collectFile(ctx, ct, path); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", path, err)
		}
	}
	return firstErr
}

func (d *durableCollector) collectFile(ctx context.Context, ct container, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	identity, err := fileIdentity(info)
	if err != nil {
		return err
	}
	key := ct.dir + "/" + identity
	state, exists := d.files[key]
	compressed := strings.HasSuffix(path, ".gz")
	if !exists || (!compressed && info.Size() < state.Offset) {
		previous := state
		generation, err := randomGeneration()
		if err != nil {
			return err
		}
		state = durableFile{Generation: generation}
		d.files[key] = state
		if err := d.save(); err != nil {
			if exists {
				d.files[key] = previous
			} else {
				delete(d.files, key)
			}
			return err
		}
	}
	var reader io.Reader = f
	if compressed {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		if _, err := io.CopyN(io.Discard, zr, state.Offset); err != nil {
			zr.Close()
			if err != io.EOF {
				return err
			}
			// A reused inode or a replaced compressed file can be shorter than
			// the saved offset. Replay as a new generation instead of skipping
			// potentially different data. This can duplicate prior log lines.
			generation, err := randomGeneration()
			if err != nil {
				return err
			}
			previous := state
			state = durableFile{Generation: generation}
			d.files[key] = state
			if err := d.save(); err != nil {
				d.files[key] = previous
				return err
			}
			log.Printf("[logcollect] compressed log shorter than saved offset; replaying as new generation path=%s previous_offset=%d", path, previous.Offset)
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			zr, err = gzip.NewReader(f)
			if err != nil {
				return err
			}
		}
		defer zr.Close()
		reader = zr
	} else if _, err := f.Seek(state.Offset, io.SeekStart); err != nil {
		return err
	}
	br := bufio.NewReaderSize(reader, 64*1024)
	for {
		batch, next, eof, err := d.readBatch(br, ct, state)
		if err != nil {
			return err
		}
		if len(batch) > 0 {
			pushCtx, cancel := context.WithTimeout(ctx, pushTimeout)
			err = d.collector.central.PushLogEntries(pushCtx, d.collector.node, ct.ns, ct.pod, ct.name, batch)
			cancel()
			if err != nil {
				return err
			}
			previous := state
			state = next
			d.files[key] = state
			if err := d.save(); err != nil {
				d.files[key] = previous
				return err
			}
		}
		if eof {
			return nil
		}
	}
}

// readBatch never advances past a partial or invalid record.
func (d *durableCollector) readBatch(br *bufio.Reader, ct container, state durableFile) ([]fswatch.LogEntry, durableFile, bool, error) {
	var out []fswatch.LogEntry
	pos := state.Offset
	size := 0
	for len(out) < 500 && size < 1<<20 {
		var line []byte
		for {
			part, err := br.ReadSlice('\n')
			line = append(line, part...)
			if len(line) >= 4<<20 && err == bufio.ErrBufferFull {
				if len(out) > 0 {
					state.Offset = pos
					return out, state, true, nil
				}
				if !state.Fragmenting {
					state.Fragmenting = true
					state.FragmentStart = pos
				}
				id := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", d.collector.node, ct.dir, state.Generation, state.FragmentStart)))
				fragmentID := hex.EncodeToString(id[:])
				partID := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", fragmentID, pos-state.FragmentStart)))
				entry := fswatch.LogEntry{Ts: time.Now().UTC(), Log: "[long CRI record fragment]", RawBase64: base64.StdEncoding.EncodeToString(line), DeliveryID: hex.EncodeToString(partID[:]), FragmentID: fragmentID, FragmentOffset: pos - state.FragmentStart}
				state.Offset = pos + int64(len(line))
				return []fswatch.LogEntry{entry}, state, false, nil
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			if err == io.EOF {
				state.Offset = pos
				return out, state, true, nil
			}
			if err != nil {
				return nil, state, false, err
			}
			break
		}
		if state.Fragmenting {
			id := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", d.collector.node, ct.dir, state.Generation, state.FragmentStart)))
			fragmentID := hex.EncodeToString(id[:])
			partID := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", fragmentID, pos-state.FragmentStart)))
			entry := fswatch.LogEntry{Ts: time.Now().UTC(), Log: "[long CRI record final fragment]", RawBase64: base64.StdEncoding.EncodeToString(line), DeliveryID: hex.EncodeToString(partID[:]), FragmentID: fragmentID, FragmentOffset: pos - state.FragmentStart, FragmentFinal: true}
			state.Offset = pos + int64(len(line))
			state.Fragmenting = false
			state.FragmentStart = 0
			return []fswatch.LogEntry{entry}, state, false, nil
		}
		parts := strings.SplitN(strings.TrimSuffix(string(line), "\n"), " ", 4)
		entry := fswatch.LogEntry{RawBase64: base64.StdEncoding.EncodeToString(line)}
		if len(parts) != 4 {
			entry.ParseError = "invalid CRI record"
			entry.Ts = time.Now().UTC()
		} else {
			ts, err := time.Parse(time.RFC3339Nano, parts[0])
			if err != nil {
				entry.ParseError = "invalid CRI timestamp"
				entry.Ts = time.Now().UTC()
			} else {
				entry.Ts = ts
			}
			entry.Stream, entry.Flag, entry.Log = parts[1], parts[2], strings.ReplaceAll(parts[3], "\x00", "\uFFFD")
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", d.collector.node, ct.dir, state.Generation, pos)))
		entry.DeliveryID = hex.EncodeToString(sum[:])
		out = append(out, entry)
		pos += int64(len(line))
		size += len(line)
	}
	state.Offset = pos
	return out, state, false, nil
}
