package watcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	alertspkg "github.com/wolfee-watcher/pkg/alerts"
)

const (
	fwdQueueCap     = 1024
	fwdMaxBatch     = 64
	fwdAttempts     = 4
	fwdBackoff      = 2 * time.Second
	fwdDrainBudg    = 10 * time.Second
	fwdMaxBodyBytes = 16 << 20
)

type kvisiorForwarder struct {
	pushURL string
	secret  string
	client  *http.Client

	deliveryLog alertspkg.DeliveryLogger
	q           *alertspkg.PushQueue[json.RawMessage]
}

func newKvisiorForwarder(pushURL, secret string) *kvisiorForwarder {
	if pushURL == "" {
		return nil
	}
	f := &kvisiorForwarder{
		pushURL: pushURL + "/internal/push/honeypot",
		secret:  secret,
		client:  &http.Client{Timeout: 5 * time.Second},
	}
	f.q = alertspkg.NewPushQueue("honey-fwd", fwdQueueCap, fwdMaxBatch,
		fwdAttempts, fwdBackoff, fwdDrainBudg, f.deliverBatch)
	return f
}

func (f *kvisiorForwarder) forward(payload []byte) error {
	if f == nil {
		return fmt.Errorf("honeypot forwarding is not configured")
	}
	if len(payload)+len(`{"events":[]}`)+1 > fwdMaxBodyBytes {
		return fmt.Errorf("honeypot event exceeds Kvisior request limit")
	}
	return f.q.Push(json.RawMessage(payload))
}

func (f *kvisiorForwarder) close() {
	if f == nil {
		return
	}
	f.q.Close()
}

func (f *kvisiorForwarder) deliverBatch(ctx context.Context, batch []json.RawMessage) bool {
	encoded := make([][]byte, len(batch))
	for i, event := range batch {
		body, err := json.Marshal(event)
		if err != nil {
			f.deliveryLog.LogErrOnce("marshal event failed: %v", err)
			return false
		}
		encoded[i] = body
	}
	for start := 0; start < len(batch); {
		end, size := start, len(`{"events":[]}`)
		for end < len(batch) && end-start < fwdMaxBatch {
			nextSize := size + len(encoded[end])
			if end > start {
				nextSize++
			}
			if nextSize > fwdMaxBodyBytes {
				break
			}
			size = nextSize
			end++
		}
		if end == start {
			f.deliveryLog.LogErrOnce("event exceeds Kvisior request limit")
			return false
		}
		if !f.deliverChunk(ctx, batch[start:end]) {
			return false
		}
		start = end
	}
	return true
}

func (f *kvisiorForwarder) deliverChunk(ctx context.Context, batch []json.RawMessage) bool {
	body, err := json.Marshal(map[string]interface{}{"events": batch})
	if err != nil {
		f.deliveryLog.LogErrOnce("marshal failed, dropping %d event(s): %v", len(batch), err)
		return false
	}
	if len(body) > fwdMaxBodyBytes {
		f.deliveryLog.LogErrOnce("encoded request exceeds Kvisior limit: %d bytes", len(body))
		return false
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, f.pushURL, bytes.NewReader(body))
	if err != nil {
		f.deliveryLog.LogErrOnce("build request failed, dropping %d event(s): %v", len(batch), err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if f.secret != "" {
		req.Header.Set("X-Internal-Push-Secret", f.secret)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.deliveryLog.LogErrOnce("push failed: %v", err)
		return false
	}

	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		f.deliveryLog.LogErrOnce("kvisior responded %d", resp.StatusCode)

		return false
	}
	return true
}
