// tracee-relay reads Tracee's JSON output independently of network delivery.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wolfee-watcher/pkg/alerts"
)

const (
	batchEvents = 1024
	batchBytes  = 1 << 20
	flushPeriod = 150 * time.Millisecond
)

// Scan whole JSON lines; Tracee's diagnostics go to stderr. Never skip a
// complete line just because the bridge is down or the disk is briefly full.
func capture(r io.Reader, persist func([]json.RawMessage) error) error {
	return captureWithQuarantine(context.Background(), r, persist, nil)
}

func captureWithQuarantine(ctx context.Context, r io.Reader, persist func([]json.RawMessage) error, quarantine func([]byte, string) error) error {
	return captureJournaled(ctx, r, persist, quarantine, nil)
}
func captureJournaled(ctx context.Context, r io.Reader, persist func([]json.RawMessage) error, quarantine func([]byte, string) error, journal *captureJournal) error {
	lines := make(chan []byte)
	done := make(chan struct{})
	defer close(done)
	readError := make(chan error, 1)
	go func() {
		defer close(lines)
		reader := bufio.NewReaderSize(r, 64<<10)
		for {
			line, err := reader.ReadBytes('\n')
			if line = bytes.TrimSpace(line); len(line) > 0 {
				select {
				case lines <- line:
				case <-done:
					return
				}
			}
			if err != nil {
				readError <- err
				return
			}
		}
	}()
	tick := time.NewTicker(flushPeriod)
	defer tick.Stop()
	var batch []json.RawMessage
	size := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := retryStorage(ctx, "persist Tracee batch", func() error { return persist(batch) }); err != nil {
			return err
		}
		if err := retryStorage(ctx, "reset Tracee capture journal", journal.reset); err != nil {
			return err
		}
		batch = batch[:0]
		size = 0
		return nil
	}
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				if err := flush(); err != nil {
					return err
				}
				err := <-readError
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			if !json.Valid(line) || line[0] != '{' || len(line) > (16<<20)-2 {
				reason := "invalid_json"
				if len(line) > (16<<20)-2 {
					reason = "bridge_http_413"
				}
				if err := flush(); err != nil {
					return err
				}
				if quarantine == nil {
					return fmt.Errorf("incomplete or invalid Tracee JSON record (%d bytes)", len(line))
				}
				if err := retryStorage(ctx, "quarantine invalid Tracee record", func() error { return quarantine(line, reason) }); err != nil {
					return err
				}
				log.Printf("tracee_record_quarantined reason=%s bytes=%d", reason, len(line))
				continue
			}
			if size+len(line) > batchBytes {
				if err := flush(); err != nil {
					return err
				}
			}
			if err := retryStorage(ctx, "journal Tracee record", func() error { return journal.appendLine(line) }); err != nil {
				return err
			}
			batch = append(batch, json.RawMessage(line))
			size += len(line)
			if len(batch) >= batchEvents || size >= batchBytes {
				if err := flush(); err != nil {
					return err
				}
			}
		case <-tick.C:
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

// Even on shutdown, attempt the write once so Tracee stdout can drain to disk.
func retryStorage(ctx context.Context, operation string, write func() error) error {
	for {
		err := write()
		if err == nil {
			return nil
		}
		log.Printf("%s failed: %v", operation, err)
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s failed during shutdown: %w", operation, err)
		case <-time.After(time.Second):
		}
	}
}

// Keep a separate allowance for unsendable input. Replaying a failed batch
// must not create another copy of a record already quarantined.
var quarantineMu sync.Mutex

const quarantineBudget = 64 << 20

func quarantineRecord(base string, raw []byte, reason string) error {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	dir := filepath.Join(base, "tracee-quarantine")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%x.raw", reason, sha256.Sum256(raw))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	used := int64(0)
	for _, entry := range entries {
		if entry.Name() == name {
			return syncQuarantine(dir)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		used += max(4096, (info.Size()+4095)&^4095)
	}
	if used+max(4096, (int64(len(raw))+4095)&^4095) > quarantineBudget {
		return errors.New("tracee quarantine capacity reached")
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncQuarantine(dir)
}
func syncQuarantine(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func deliverBatch(ctx context.Context, client *http.Client, endpoint string, batch []json.RawMessage, quarantine func([]byte, string) error) bool {
	data, err := json.Marshal(batch)
	if err != nil {
		return false
	}
	status, err := sendRelayBatch(ctx, client, endpoint, data, len(data) >= 4096)
	if err != nil {
		return false
	}
	if len(data) >= 4096 && (status == http.StatusBadRequest || status == http.StatusUnsupportedMediaType) {
		// During a rolling upgrade the old bridge only understands identity encoding.
		status, err = sendRelayBatch(ctx, client, endpoint, data, false)
		if err != nil {
			return false
		}
	}
	if status == http.StatusOK {
		return true
	}
	if status != http.StatusBadRequest && status != http.StatusRequestEntityTooLarge {
		return false
	}
	if len(batch) > 1 {
		for _, record := range batch {
			if !deliverBatch(ctx, client, endpoint, []json.RawMessage{record}, quarantine) {
				return false
			}
		}
		return true
	}
	reason := fmt.Sprintf("bridge_http_%d", status)
	if err := quarantine(data, reason); err != nil {
		log.Printf("tracee_quarantine_write_failed reason=%s error=%v", reason, err)
		return false
	}
	log.Printf("tracee_batch_quarantined reason=%s events=%d bytes=%d", reason, len(batch), len(data))
	return true
}

func newDeliveryClient() *http.Client {
	return &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func run() error {
	if os.Getenv("DELIVERY_SPOOL_DIR") == "" {
		return errors.New("DELIVERY_SPOOL_DIR is required")
	}
	endpoint, err := url.ParseRequestURI(os.Getenv("TRACEE_BRIDGE_URL"))
	if err != nil || endpoint.Host == "" {
		return errors.New("TRACEE_BRIDGE_URL must be an absolute HTTP URL")
	}
	query := endpoint.Query()
	query.Set("node", os.Getenv("NODE_NAME"))
	endpoint.RawQuery = query.Encode()
	client := newDeliveryClient()
	// Count events, not files or HTTP attempts. Settled may include batches
	// recovered from the previous process; count a split batch only once.
	var spooled, settled atomic.Uint64
	quarantine := func(raw []byte, reason string) error {
		return quarantineRecord(os.Getenv("DELIVERY_SPOOL_DIR"), raw, reason)
	}
	queue := alerts.NewPushQueue("tracee-source", 1, 1, 1, time.Second, 2*time.Second,
		func(ctx context.Context, batches [][]json.RawMessage) bool {
			if !deliverBatch(ctx, client, endpoint.String(), batches[0], quarantine) {
				return false
			}
			settled.Add(uint64(len(batches[0])))
			return true
		})
	defer queue.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				stats := queue.Stats()
				files, err := filepath.Glob(filepath.Join(os.Getenv("DELIVERY_SPOOL_DIR"), "tracee-quarantine", "*.raw"))
				log.Printf("tracee_delivery_backlog records=%d bytes=%d oldest_seconds=%.0f quarantine_records=%d stats_error=%q used_bytes=%d capacity_bytes=%d full=%t spooled=%d settled=%d", stats.Records, stats.Bytes, stats.OldestAgeSeconds, len(files)+stats.Quarantined, stats.Error, stats.UsedBytes, stats.CapacityBytes, stats.Full, spooled.Load(), settled.Load())
				if err != nil {
					log.Printf("tracee_quarantine_scan_error: %v", err)
				}
			}
		}
	}()
	persist := func(batch []json.RawMessage) error {
		if err := queue.Push(batch); err != nil {
			return err
		}
		spooled.Add(uint64(len(batch)))
		return nil
	}
	journal, err := openCaptureJournal(ctx, os.Getenv("DELIVERY_SPOOL_DIR"), persist, quarantine)
	if err != nil {
		return err
	}
	defer journal.file.Close()
	cmd := exec.CommandContext(ctx, "/tracee/tracee", os.Args[1:]...)
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := captureJournaled(ctx, stdout, persist, quarantine, journal); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	return cmd.Wait()
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func sendRelayBatch(ctx context.Context, client *http.Client, endpoint string, data []byte, compress bool) (int, error) {
	body := data
	if compress {
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		if _, err := z.Write(data); err != nil {
			return 0, err
		}
		if err := z.Close(); err != nil {
			return 0, err
		}
		body = b.Bytes()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if compress {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK && err == nil {
		for _, id := range resp.Header.Values("X-Tracee-Sample") {
			if len(id) != 64 || !strings.HasPrefix(id, "000") {
				continue
			}
			if _, decodeErr := hex.DecodeString(id); decodeErr == nil {
				log.Printf("tracee_delivery_sample stage=accepted event_id=%s", id)
			}
		}
	}
	return resp.StatusCode, err
}
