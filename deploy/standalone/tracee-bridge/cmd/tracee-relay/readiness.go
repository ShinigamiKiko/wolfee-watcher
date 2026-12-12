package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// Tracee 0.24.1 returns 200 for both "OK" and "NOT OK". Translate its
// heartbeat into a kubelet status without executing processes in the pod.
func traceeReadiness(endpoint string) http.Handler {
	client := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		if !heartbeatOK(client, r, endpoint) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

func heartbeatOK(client *http.Client, r *http.Request, endpoint string) bool {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// Read one byte past "OK" to reject longer responses with an OK prefix.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 3))
	return err == nil && resp.StatusCode == http.StatusOK && string(body) == "OK"
}

func startReadiness(port string) (*http.Server, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, fmt.Errorf("listen for relay readiness: %w", err)
	}
	srv := &http.Server{
		Handler:      traceeReadiness("http://127.0.0.1:3366/healthz"),
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
		IdleTimeout:  10 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("relay readiness stopped: %v", err)
		}
	}()
	return srv, nil
}
