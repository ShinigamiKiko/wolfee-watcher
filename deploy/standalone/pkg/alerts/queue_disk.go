package alerts

import (
	"encoding/json"
	"log"
	"os"
	"time"
)

func (q *PushQueue[T]) diskLoop() {
	var owner *os.File
	var pending []string
	defer func() {
		if owner != nil {
			owner.Close()
		}
	}()
	for {
		if q.stopCtx.Err() != nil {
			return
		}
		if owner == nil {
			owner, _ = q.spool.claim()
			if owner == nil {
				if !q.diskWait(time.Second) {
					return
				}
				continue
			}
		}
		if len(pending) == 0 {
			files, err := q.spool.files()
			if err != nil {
				q.LogErrOnce("read spool: %v", err)
				if !q.diskWait(time.Second) {
					return
				}
				continue
			}
			pending = files
		}
		if len(pending) == 0 {
			q.mu.Lock()
			closed := q.closed
			q.mu.Unlock()
			if closed {
				return
			}
			if !q.diskWait(time.Second) {
				return
			}
			continue
		}
		files := pending
		if len(files) > q.maxBatch {
			files = files[:q.maxBatch]
		}
		batch := make([]T, 0, len(files))
		var batchBytes int64
		for i, path := range files {
			if info, err := os.Stat(path); err == nil && len(batch) > 0 && batchBytes+info.Size() > 8<<20 {
				files = files[:i]
				break
			}
			raw, readErr := os.ReadFile(path)
			batchBytes += int64(len(raw))
			var item T
			if readErr != nil {
				q.LogErrOnce("spool record %s: %v", path, readErr)
				batch = nil
				break
			}
			if err := json.Unmarshal(raw, &item); err != nil {
				// First acknowledge any healthy prefix. On the next pass the
				// malformed file will be at the head of the queue.
				files = files[:i]
				if i == 0 {
					target := path + "." + NewDeliveryID() + ".quarantine"
					if err := os.Rename(path, target); err != nil {
						q.LogErrOnce("cannot quarantine %s: %v", path, err)
						break
					}
					log.Printf("spool_record_quarantined file=%s reason=%v", target, err)
					for syncErr := syncDir(q.spool.dir); syncErr != nil; syncErr = syncDir(q.spool.dir) {
						q.LogErrOnce("sync quarantine: %v", syncErr)
						if !q.diskWait(time.Second) {
							return
						}
					}
					pending = pending[1:]
				}
				break
			}
			batch = append(batch, item)
		}
		if len(batch) == 0 {
			if !q.diskWait(time.Second) {
				return
			}
			continue
		}
		backoff := q.backoff
		if backoff <= 0 {
			backoff = time.Second
		}
		for !q.deliver(q.stopCtx, batch) {
			q.LogErrOnce("delivery failed; retained %d records on disk", len(batch))
			// New records must not bypass the failed destination's backoff.
			select {
			case <-q.stopCtx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
		for _, path := range files {
			if err := os.Remove(path); err != nil {
				q.LogErrOnce("remove acknowledged record: %v", err)
			}
		}
		if err := syncDir(q.spool.dir); err != nil {
			q.LogErrOnce("sync acknowledgement: %v", err)
		}
		pending = pending[len(files):]
	}
}

func (q *PushQueue[T]) diskWait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-q.stopCtx.Done():
		return false
	case <-q.wake:
		return true
	case <-t.C:
		return true
	}
}
