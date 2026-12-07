package central

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type LogLine struct {
	Timestamp string `json:"timestamp"`
	Log       string `json:"log"`
}

type Client struct {
	base   string
	secret string
	hc     *http.Client
}

func New() *Client {
	base := strings.TrimRight(os.Getenv("KVISIOR_URL"), "/")
	if base == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 10 * time.Second
	return &Client{
		base:   base,
		secret: os.Getenv("INTERNAL_PUSH_SECRET"),
		hc:     &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: refuseRedirect},
	}
}

func refuseRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func (c *Client) newReq(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("X-Internal-Push-Secret", c.secret)
		req.Header.Set("X-Cluster-ID", clusterID())
	}
	return req, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := c.newReq(ctx, method, path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("kvisior responded %d", resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *Client) PullLogs(ctx context.Context, ns, pod, container string, sinceSeconds int64) ([]LogLine, bool, error) {
	q := url.Values{
		"ns": {ns}, "pod": {pod}, "container": {container},
		"sinceSeconds": {strconv.FormatInt(sinceSeconds, 10)},
	}
	var out struct {
		Lines     []LogLine `json:"lines"`
		Truncated bool      `json:"truncated"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/internal/pull/logs?"+q.Encode(), nil, &out); err != nil {
		return nil, false, err
	}
	return out.Lines, out.Truncated, nil
}

func (c *Client) StreamLogs(ctx context.Context, ns, pod, container string, sinceSeconds int64) (io.ReadCloser, bool, error) {
	q := url.Values{
		"ns": {ns}, "pod": {pod}, "container": {container},
		"sinceSeconds": {strconv.FormatInt(sinceSeconds, 10)},
		"stream":       {"1"},
	}
	req, err := c.newReq(ctx, http.MethodGet, "/internal/pull/logs?"+q.Encode(), nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := (&http.Client{Transport: c.hc.Transport, CheckRedirect: c.hc.CheckRedirect}).Do(req)
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, false, fmt.Errorf("kvisior responded %d", resp.StatusCode)
	}
	return resp.Body, resp.Header.Get("X-Logs-Truncated") == "true", nil
}

func (c *Client) PushSnapshotCache(ctx context.Context, gz []byte, etag string) error {
	req, err := c.newReq(ctx, http.MethodPost,
		"/internal/push/snapshot-cache?"+url.Values{"etag": {etag}}.Encode(), bytes.NewReader(gz))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/gzip")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("kvisior responded %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) PullSnapshotCache(ctx context.Context) ([]byte, string, error) {
	req, err := c.newReq(ctx, http.MethodGet, "/internal/pull/snapshot-cache", nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("kvisior responded %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	return data, resp.Header.Get("X-Snapshot-ETag"), nil
}

func clusterID() string {
	id := strings.TrimSpace(os.Getenv("CLUSTER_ID"))
	if id == "" {
		return "default"
	}
	return id
}
