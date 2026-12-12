package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/wolfee-watcher/pkg/alerts"
)

// Each stdout line reaches the file before it joins the current batch. A
// process crash leaves a replayable prefix; sync periodically to reduce the
// unsynced interval on node failure. The durable spool takes over at flush.
type captureJournal struct {
	file     *os.File
	offset   int64
	lastSync time.Time
}

func openCaptureJournal(ctx context.Context, base string, persist func([]json.RawMessage) error, quarantine func([]byte, string) error) (*captureJournal, error) {
	f, err := os.OpenFile(filepath.Join(base, "tracee-current.jsonl"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	j := &captureJournal{file: f}
	if err = alerts.LockCaptureFile(f); err == nil {
		err = captureWithQuarantine(ctx, f, persist, quarantine)
	}
	if err == nil {
		err = j.reset()
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("recover capture journal: %w", err)
	}
	return j, nil
}

func (j *captureJournal) appendLine(raw []byte) error {
	if j == nil {
		return nil
	}
	line := append(raw, '\n')
	n, err := j.file.WriteAt(line, j.offset)
	if err != nil {
		return err
	}
	if n != len(line) {
		return io.ErrShortWrite
	}
	if time.Since(j.lastSync) >= 25*time.Millisecond {
		if err = j.file.Sync(); err != nil {
			return err
		}
		j.lastSync = time.Now()
	}
	j.offset += int64(n)
	return nil
}

func (j *captureJournal) reset() error {
	if j == nil {
		return nil
	}
	if err := j.file.Truncate(0); err != nil {
		return err
	}
	j.offset = 0
	return nil
}
