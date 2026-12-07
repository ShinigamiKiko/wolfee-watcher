package fswatch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type CentralClient struct {
	base   string
	secret string
	hc     *http.Client
}

type ActiveWatch struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Source    string `json:"source"`
}

func NewCentralClient() *CentralClient {
	base := strings.TrimRight(os.Getenv("KVISIOR_URL"), "/")
	if base == "" {
		return nil
	}
	return &CentralClient{
		base:   base,
		secret: os.Getenv("INTERNAL_PUSH_SECRET"),
		hc:     &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *CentralClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.secret != "" {
		req.Header.Set("X-Internal-Push-Secret", c.secret)
		req.Header.Set("X-Cluster-ID", clusterID())
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("kvisior responded %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *CentralClient) PushEvents(ctx context.Context, ns, pod string, entries []FileEntry) error {
	return c.do(ctx, http.MethodPost, "/internal/push/forensic", map[string]any{
		"ns": ns, "pod": pod, "entries": entries,
	}, nil)
}

func (c *CentralClient) UpsertWatch(ctx context.Context, ns, pod, source string) error {
	q := nsPodQuery(ns, pod)
	if source != "" {
		q += "&source=" + url.QueryEscape(source)
	}
	return c.do(ctx, http.MethodPost, "/internal/push/forensic-watch?"+q, nil, nil)
}

func (c *CentralClient) DeleteWatch(ctx context.Context, ns, pod string) error {
	return c.do(ctx, http.MethodDelete, "/internal/push/forensic-watch?"+nsPodQuery(ns, pod), nil, nil)
}

func (c *CentralClient) PullActiveWatches(ctx context.Context) ([]ActiveWatch, error) {
	var out struct {
		Watches []ActiveWatch `json:"watches"`
	}
	if err := c.do(ctx, http.MethodGet, "/internal/pull/forensic-watches", nil, &out); err != nil {
		return nil, err
	}
	return out.Watches, nil
}

func (c *CentralClient) PullDiff(ctx context.Context, ns, pod string) ([]FileEntry, error) {
	var out struct {
		Entries []FileEntry `json:"entries"`
	}
	if err := c.do(ctx, http.MethodGet, "/internal/pull/forensic?"+nsPodQuery(ns, pod), nil, &out); err != nil {
		return nil, err
	}
	return out.Entries, nil
}

func nsPodQuery(ns, pod string) string {
	return url.Values{"ns": {ns}, "pod": {pod}}.Encode()
}

type LogEntry struct {
	Ts  time.Time `json:"ts"`
	Log string    `json:"log"`
}

type LogFileBatch struct {
	Node      string     `json:"node"`
	NS        string     `json:"ns"`
	Pod       string     `json:"pod"`
	Container string     `json:"container"`
	Source    string     `json:"source"`
	Start     int64      `json:"start"`
	End       int64      `json:"end"`
	ResetFrom *int64     `json:"resetFrom,omitempty"`
	Entries   []LogEntry `json:"entries"`
}

func (c *CentralClient) LogFileOffset(ctx context.Context, node, source string) (int64, error) {
	q := url.Values{"node": {node}, "source": {source}}
	return c.fileOffset(ctx, http.MethodGet, "/internal/pull/log-file-offset?"+q.Encode(), nil)
}

func (c *CentralClient) PushLogFile(ctx context.Context, b LogFileBatch) (int64, error) {
	return c.fileOffset(ctx, http.MethodPost, "/internal/push/log-file", b)
}

func (c *CentralClient) fileOffset(ctx context.Context, method, path string, body any) (int64, error) {
	var reply struct {
		Offset *int64 `json:"offset"`
	}
	if err := c.do(ctx, method, path, body, &reply); err != nil {
		return 0, err
	}
	if reply.Offset == nil || *reply.Offset < 0 {
		return 0, fmt.Errorf("missing valid log file checkpoint")
	}
	return *reply.Offset, nil
}

func clusterID() string {
	id := strings.TrimSpace(os.Getenv("CLUSTER_ID"))
	if id == "" {
		return "default"
	}
	return id
}
