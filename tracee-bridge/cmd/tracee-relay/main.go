// tracee-relay reads Tracee's JSON output independently of network delivery.
package main

import (
	"bufio"
	"bytes"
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
	batchEvents = 256
	batchBytes  = 1 << 20
	flushPeriod = 150 * time.Millisecond
)

// Scan whole JSON lines; Tracee's diagnostics go to stderr. Never skip a
// complete line just because the bridge is down or the disk is briefly full.
func capture(r io.Reader, persist func([]json.RawMessage) error) error {
	return captureWithQuarantine(r, persist, nil)
}

func captureWithQuarantine(r io.Reader, persist func([]json.RawMessage) error, quarantine func([]byte, string) error) error {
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
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for {
			if err := persist(batch); err == nil {
				break
			} else {
				log.Printf("cannot persist Tracee batch (%d events), retrying: %v", len(batch), err)
			}
			time.Sleep(time.Second)
		}
		batch = batch[:0]
		size = 0
	}
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				flush()
				err := <-readError
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			if !json.Valid(line) || line[0] != '{' {
				flush()
				if quarantine == nil {
					return fmt.Errorf("incomplete or invalid Tracee JSON record (%d bytes)", len(line))
				}
				for {
					if err := quarantine(line, "invalid_json"); err == nil {
						break
					} else {
						log.Printf("cannot quarantine invalid Tracee record: %v", err)
					}
					time.Sleep(time.Second)
				}
				log.Printf("tracee_record_quarantined reason=invalid_json bytes=%d", len(line))
				continue
			}
			if size+len(line) > batchBytes {
				flush()
			}
			batch = append(batch, json.RawMessage(line))
			size += len(line)
			if len(batch) >= batchEvents || size >= batchBytes {
				flush()
			}
		case <-tick.C:
			flush()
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if readErr != nil {
		return false
	}
	if resp.StatusCode == http.StatusOK {
		return true
	}
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusRequestEntityTooLarge {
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
	reason := fmt.Sprintf("bridge_http_%d", resp.StatusCode)
	if err := quarantine(data, reason); err != nil {
		log.Printf("tracee_quarantine_write_failed reason=%s error=%v", reason, err)
		return false
	}
	log.Printf("tracee_batch_quarantined reason=%s events=%d bytes=%d", reason, len(batch), len(data))
	return true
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
	client := &http.Client{Timeout: 15 * time.Second}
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
	if err := captureWithQuarantine(stdout, func(batch []json.RawMessage) error {
		raw, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		if len(raw) > 16<<20 {
			return quarantineRecord(os.Getenv("DELIVERY_SPOOL_DIR"), raw, "oversized_batch")
		}
		return queue.EnqueueBatch(context.Background(), raw)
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
