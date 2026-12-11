package webhook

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
	fwdQueueCap  = 1024
	fwdMaxBatch  = 64
	fwdAttempts  = 4
	fwdBackoff   = 2 * time.Second
	fwdDrainBudg = 10 * time.Second
	fwdTimeout   = 30 * time.Second
)

type KvisiorForwarder struct {
	pushURL string
	secret  string
	client  *http.Client

	deliveryLog alertspkg.DeliveryLogger
	q           *alertspkg.PushQueue[[]json.RawMessage]
}

func NewKvisiorForwarder(pushURL, secret string, transport http.RoundTripper) *KvisiorForwarder {
	return newKvisiorForwarder(pushURL, secret, transport, fwdMaxBatch)
}

// The reader advances its source-file cursor only after the receiving service
// acknowledges the batch. The original file is its retry buffer.
type AuditLogForwarder struct {
	ctx    context.Context
	sender KvisiorForwarder
}

func NewAuditLogForwarder(ctx context.Context, pushURL, secret string, transport http.RoundTripper, federated bool) *AuditLogForwarder {
	if pushURL == "" {
		return nil
	}
	path := "/internal/push/audit"
	if federated {
		path = "/internal/push/audit-policy-input"
	}
	return &AuditLogForwarder{ctx: ctx, sender: KvisiorForwarder{pushURL: pushURL + path, secret: secret, client: &http.Client{Transport: transport, Timeout: fwdTimeout}}}
}

func (f *AuditLogForwarder) Forward(events []json.RawMessage) error {
	if !f.sender.deliverBatch(f.ctx, [][]json.RawMessage{events}) {
		return fmt.Errorf("audit policy batch was not acknowledged")
	}
	return nil
}

func newKvisiorForwarder(pushURL, secret string, transport http.RoundTripper, maxBatch int) *KvisiorForwarder {
	if pushURL == "" {
		return nil
	}
	f := &KvisiorForwarder{
		pushURL: pushURL + "/internal/push/audit",
		secret:  secret,
		client:  &http.Client{Transport: transport, Timeout: fwdTimeout},
	}
	f.q = alertspkg.NewPushQueue("kvisior-fwd/audit", fwdQueueCap, maxBatch,
		fwdAttempts, fwdBackoff, fwdDrainBudg, f.deliverBatch)
	return f
}

func (f *KvisiorForwarder) Forward(events []json.RawMessage) error {
	if f == nil || len(events) == 0 {
		return fmt.Errorf("audit forwarding is not configured or batch is empty")
	}
	return f.q.Push(events)
}

func (f *KvisiorForwarder) Stats() alertspkg.QueueStats {
	if f == nil {
		return alertspkg.QueueStats{Error: "forwarder not configured"}
	}
	return f.q.Stats()
}

func (f *KvisiorForwarder) Close() {
	if f == nil {
		return
	}
	f.q.Close()
}

func (f *KvisiorForwarder) deliverBatch(ctx context.Context, batches [][]json.RawMessage) bool {
	events := make([]json.RawMessage, 0, len(batches))
	for _, b := range batches {
		events = append(events, b...)
	}
	body, err := json.Marshal(map[string]interface{}{"events": events})
	if err != nil {
		f.deliveryLog.LogErrOnce("marshal failed, dropping %d event(s): %v", len(events), err)
		return false
	}
	reqCtx, cancel := context.WithTimeout(ctx, fwdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, f.pushURL, bytes.NewReader(body))
	if err != nil {
		f.deliveryLog.LogErrOnce("build request failed, dropping %d event(s): %v", len(events), err)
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
