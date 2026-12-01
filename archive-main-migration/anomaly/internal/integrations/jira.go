package integrations

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

type jiraClient struct {
	cfg JiraConfig
	hc  *http.Client
}

func newJira(cfg JiraConfig) *jiraClient {
	return &jiraClient{cfg: cfg, hc: secureHTTPClient(10 * time.Second)}
}

func (j *jiraClient) auth(req *http.Request) {
	if j.cfg.Email != "" {
		req.SetBasicAuth(j.cfg.Email, j.cfg.Token)
	} else {
		req.Header.Set("Authorization", "Bearer "+j.cfg.Token)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
}

func (j *jiraClient) Test(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimSlash(j.cfg.URL)+"/rest/api/2/myself", nil)
	if err != nil {
		return err
	}
	j.auth(req)
	resp, err := j.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("jira: %d %s", resp.StatusCode, string(body))
	}
	return nil
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
