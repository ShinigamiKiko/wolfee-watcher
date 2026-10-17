package kv

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const maxInFlight = 8

type AuditRun struct {
	Tool      string    `json:"tool"`
	RunID     string    `json:"runId"`
	Status    string    `json:"status"`
	StartedAt time.Time `json:"startedAt,omitempty"`
	DoneAt    time.Time `json:"doneAt,omitempty"`
	Parsed    any       `json:"parsed"`
	Error     string    `json:"error,omitempty"`
}

type Client struct {
	base   string
	secret string
	hc     *http.Client
	sem    chan struct{}

	errMu  sync.Mutex
	lastEr time.Time
}

func New(base, secret string) *Client {
	base = strings.TrimRight(base, "/")
	if base == "" {
		return &Client{}
	}
	return &Client{
		base:   base,
		secret: secret,
		hc:     &http.Client{Timeout: 10 * time.Second},
		sem:    make(chan struct{}, maxInFlight),
	}
}

func (c *Client) enabled() bool { return c != nil && c.base != "" }

func (c *Client) PushAuditRun(run AuditRun) {
	if !c.enabled() {
		return
	}
	body, err := json.Marshal(run)
	if err != nil {
		return
	}
	select {
	case c.sem <- struct{}{}:
	default:
		c.logErrOnce("audit_run_dropped", "tool", run.Tool, "run_id", run.RunID, "reason", "forward pool full")
		return
	}
	go func() {
		defer func() { <-c.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/internal/push/audit-run", bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if c.secret != "" {
			req.Header.Set("X-Internal-Push-Secret", c.secret)
			req.Header.Set("X-Cluster-ID", clusterID())
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			c.logErrOnce("audit_run_push_failed", "tool", run.Tool, "run_id", run.RunID, "error", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			c.logErrOnce("audit_run_push_rejected", "tool", run.Tool, "run_id", run.RunID, "status", resp.StatusCode)
		}
	}()
}

func (c *Client) logErrOnce(msg string, args ...any) {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if time.Since(c.lastEr) < time.Minute {
		return
	}
	c.lastEr = time.Now()
	slog.Warn(msg, append([]any{"component", "audit-runner/kv-sync"}, args...)...)
}

func clusterID() string {
	id := strings.TrimSpace(os.Getenv("CLUSTER_ID"))
	if id == "" {
		return "default"
	}
	return id
}
