package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wolfee-watcher/pkg/env"
)

type AlertLog struct {
	ID          int64     `json:"id,omitempty"`
	DeliveryID  string    `json:"deliveryId,omitempty"`
	ClusterID   string    `json:"clusterId,omitempty"`
	ClusterName string    `json:"clusterName,omitempty"`
	Timestamp   time.Time `json:"timestamp,omitempty"`
	DetType     string    `json:"detType"`
	Source      string    `json:"source"`
	RuleID      string    `json:"ruleId,omitempty"`
	RuleName    string    `json:"ruleName"`
	Severity    string    `json:"severity,omitempty"`
	Namespace   string    `json:"namespace,omitempty"`
	Target      string    `json:"target,omitempty"`
	Syscall     string    `json:"syscall,omitempty"`
	Detail      string    `json:"detail,omitempty"`

	Persist     bool            `json:"persist,omitempty"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
}

const (
	defaultQueueCap        = 1024
	defaultMaxAlertBatch   = 64
	defaultDeliverAttempts = 4
	defaultDeliverBackoff  = 2 * time.Second
	defaultDrainTimeout    = 10 * time.Second
	defaultHTTPTimeout     = 5 * time.Second
)

type Forwarder struct {
	url     string
	secret  string
	hc      *http.Client
	timeout time.Duration

	q          *PushQueue[AlertLog]
	spool      *DiskSpool
	require2xx bool
}

func NewForwarder() *Forwarder {
	base := strings.TrimRight(os.Getenv("KVISIOR_URL"), "/")
	if base == "" {
		return &Forwarder{}
	}
	httpTimeout := env.Duration("ALERT_FORWARD_HTTP_TIMEOUT_SEC", defaultHTTPTimeout)
	queueCap := env.Int("ALERT_FORWARD_QUEUE_CAP", defaultQueueCap)
	maxBatch := env.Int("ALERT_FORWARD_MAX_BATCH", defaultMaxAlertBatch)
	attempts := env.Int("ALERT_FORWARD_ATTEMPTS", defaultDeliverAttempts)
	backoff := env.Duration("ALERT_FORWARD_BACKOFF_SEC", defaultDeliverBackoff)
	drain := env.Duration("ALERT_FORWARD_DRAIN_SEC", defaultDrainTimeout)
	f := &Forwarder{
		url:     base + "/internal/alert-log",
		secret:  os.Getenv("INTERNAL_PUSH_SECRET"),
		hc:      &http.Client{Timeout: httpTimeout},
		timeout: httpTimeout,
	}
	f.q = NewPushQueue("alert-fwd",
		queueCap,
		maxBatch,
		attempts,
		backoff,
		drain,
		f.deliverBatch)
	slog.Info("alert_forwarder_enabled",
		"component", "pkg/alerts/forwarder",
		"url", f.url,
		"queue_capacity", queueCap,
		"max_batch", maxBatch,
		"attempts", attempts,
		"backoff", backoff.String(),
		"drain_timeout", drain.String(),
		"http_timeout", httpTimeout.String(),
		"secret_configured", f.secret != "")
	return f
}

func (f *Forwarder) Send(a AlertLog) {
	if f == nil || f.url == "" {
		return
	}
	if f.spool != nil {
		if err := f.Enqueue(a); err != nil {
			f.q.LogErrOnce("alert spool enqueue failed: %v", err)
		}
		return
	}
	f.q.Push(withCluster(a))
}

func withCluster(a AlertLog) AlertLog {
	a.ClusterID = clusterID()
	if a.ClusterName == "" {
		a.ClusterName = firstNonEmpty(os.Getenv("CLUSTER_NAME"), a.ClusterID)
	}
	return a
}

func (f *Forwarder) OnDeliveryFailed(fn func(batch []AlertLog)) {
	if f == nil || f.q == nil {
		return
	}
	f.q.OnDrop(fn)
}

func (f *Forwarder) SpillWhenFull() {
	if f == nil || f.q == nil {
		return
	}
	f.q.SpillWhenFull()
}

func (f *Forwarder) QueueStats() (buffered, capacity int, dropped, lost int64) {
	if f == nil || f.q == nil || f.spool != nil {
		return 0, 0, 0, 0
	}
	return f.q.Len(), f.q.Cap(), f.q.Dropped(), f.q.Lost()
}

func (f *Forwarder) Close() {
	if f == nil || f.url == "" {
		return
	}
	if f.spool != nil {
		f.spool.Close()
		return
	}
	f.q.Close()
}

func (f *Forwarder) deliverBatch(ctx context.Context, batch []AlertLog) DeliveryResult {
	body, err := json.Marshal(map[string]any{"alerts": batch})
	if err != nil {
		f.q.LogErrOnce("marshal failed for %d alert(s): %v", len(batch), err)
		return DeliveryPermanent
	}
	reqCtx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, f.url, bytes.NewReader(body))
	if err != nil {
		f.q.LogErrOnce("build request failed for %d alert(s): %v", len(batch), err)
		return DeliveryPermanent
	}
	req.Header.Set("Content-Type", "application/json")
	if f.secret != "" {
		req.Header.Set("X-Internal-Push-Secret", f.secret)
		req.Header.Set("X-Cluster-ID", clusterID())
	}
	resp, err := f.hc.Do(req)
	if err != nil {
		f.q.LogErrOnce("post: %v", err)
		return DeliveryRetry
	}

	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	result := ClassifyHTTPStatus(resp.StatusCode)
	if f.require2xx && result == DeliveryOK && resp.StatusCode/100 != 2 {
		result = DeliveryRetry
	}
	if result != DeliveryOK {
		f.q.LogErrOnce("kvisior responded %d (%s)", resp.StatusCode, result)
	}
	return result
}

func ClassifyHTTPStatus(status int) DeliveryResult {
	if status < 400 {
		return DeliveryOK
	}
	switch status {
	case http.StatusBadRequest,
		http.StatusRequestEntityTooLarge,
		http.StatusUnprocessableEntity,
		http.StatusNotImplemented:
		return DeliveryPermanent
	}
	return DeliveryRetry
}

func clusterID() string {
	id := strings.TrimSpace(os.Getenv("CLUSTER_ID"))
	if id == "" {
		return "default"
	}
	return id
}
