// tracee-relay reads Tracee's JSON output independently of network delivery.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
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
			if !json.Valid(line) || line[0] != '{' {
				if err := flush(); err != nil {
					return err
				}
				if quarantine == nil {
					return fmt.Errorf("incomplete or invalid Tracee JSON record (%d bytes)", len(line))
				}
				if err := retryStorage(ctx, "quarantine invalid Tracee record", func() error { return quarantine(line, "invalid_json") }); err != nil {
					return err
				}
				log.Printf("tracee_record_quarantined reason=invalid_json bytes=%d", len(line))
				continue
			}
			if size+len(line) > batchBytes {
				if err := flush(); err != nil {
					return err
				}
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

func quarantineRecord(base string, raw []byte, reason string) error {
	dir := filepath.Join(base, "tracee-quarantine")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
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
	name := fmt.Sprintf("%020d-%s-%s.raw", time.Now().UnixNano(), reason, rand.Text())
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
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

func newSourceQueue(dir string, client *http.Client, endpoint string) (*alerts.DiskSpool, error) {
	spoolDir := filepath.Join(dir, "tracee-source")
	return alerts.NewDiskSpool(spoolDir, 4<<30, func(ctx context.Context, batches []json.RawMessage) error {
		for _, raw := range batches {
			var batch []json.RawMessage
			if err := json.Unmarshal(raw, &batch); err != nil {
				return err
			}
			if !deliverBatch(ctx, client, endpoint, batch, func(raw []byte, reason string) error {
				return quarantineRecord(dir, raw, reason)
			}) {
				return errors.New("bridge did not acknowledge the batch")
			}
		}
		return nil
	})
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
	queue, err := newSourceQueue(os.Getenv("DELIVERY_SPOOL_DIR"), client, endpoint.String())
	if err != nil {
		return err
	}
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
				stats := queue.Status()
				files, err := filepath.Glob(filepath.Join(os.Getenv("DELIVERY_SPOOL_DIR"), "tracee-quarantine", "*.raw"))
				log.Printf("tracee_delivery_backlog segments=%d bytes=%d quarantine_records=%d last_error=%q", stats.Pending, stats.Bytes, len(files)+stats.DeadFiles, stats.LastError)
				if err != nil {
					log.Printf("tracee_quarantine_scan_error: %v", err)
				}
			}
		}
	}()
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
	// Give the final stdout records a bounded opportunity to reach durable storage after SIGTERM.
	writeCtx, cancelWrites := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelWrites()
	stopDrain := context.AfterFunc(ctx, func() { time.AfterFunc(5*time.Second, cancelWrites) })
	defer stopDrain()
	if err := captureWithQuarantine(ctx, stdout, func(batch []json.RawMessage) error {
		raw, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		if len(raw) > 16<<20 {
			return quarantineRecord(os.Getenv("DELIVERY_SPOOL_DIR"), raw, "oversized_batch")
		}
		return queue.EnqueueBatch(writeCtx, raw)
	}, func(raw []byte, reason string) error {
		return quarantineRecord(os.Getenv("DELIVERY_SPOOL_DIR"), raw, reason)
	}); err != nil {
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
	return resp.StatusCode, err
}
