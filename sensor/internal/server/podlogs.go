package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (s *Server) handlePodLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/pods/"), "/")
	if len(parts) != 3 || parts[2] != "logs" {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"error": "use /api/pods/{namespace}/{name}/logs"})
		return
	}
	ns, name := parts[0], parts[1]
	q := r.URL.Query()
	container := q.Get("container")
	previous := q.Get("previous") == "true"
	sinceSeconds := parseSinceSeconds(q.Get("sinceSeconds"))
	s.serveLogsFromKubelet(w, r, ns, name, container, previous, sinceSeconds)
}

func parseSinceSeconds(secStr string) int64 {
	if secStr == "" {
		return 0
	}
	if v, err := strconv.ParseInt(secStr, 10, 64); err == nil && v > 0 {
		return v
	}
	return 0
}

const maxPodLogBytes = int64(8 << 20)

func (s *Server) serveLogsFromKubelet(w http.ResponseWriter, r *http.Request, ns, name, container string, previous bool, sinceSeconds int64) {
	limitBytes := maxPodLogBytes
	opts := &corev1.PodLogOptions{Previous: previous, Timestamps: true, LimitBytes: &limitBytes}
	if container != "" {
		opts.Container = container
	}
	applyLogTimeFilters(r, opts, sinceSeconds)
	stream, err := s.client.CoreV1().Pods(ns).GetLogs(name, opts).Stream(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	defer stream.Close()
	raw, err := io.ReadAll(io.LimitReader(stream, maxPodLogBytes+1))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	if int64(len(raw)) > maxPodLogBytes {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		json.NewEncoder(w).Encode(map[string]any{"error": "live log response exceeds 8 MiB; request a smaller time range or tail"})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"namespace": ns,
		"pod":       name,
		"container": container,
		"source":    "kubelet",
		"logs":      string(raw),
		"fetchedAt": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func applyLogTimeFilters(r *http.Request, opts *corev1.PodLogOptions, sinceSeconds int64) {
	q := r.URL.Query()
	if sinceStr := q.Get("sinceTime"); sinceStr != "" {
		t, err := time.Parse(time.RFC3339Nano, sinceStr)
		if err != nil {
			t, err = time.Parse(time.RFC3339, sinceStr)
		}
		if err == nil {
			mt := metav1.NewTime(t)
			opts.SinceTime = &mt
		}
	} else if sinceSeconds > 0 {
		opts.SinceSeconds = &sinceSeconds
	}
	applyTailFilter(q.Get("tail"), opts)
}

func applyTailFilter(tailStr string, opts *corev1.PodLogOptions) {
	if tailStr != "" && tailStr != "all" {
		if v, err := strconv.ParseInt(tailStr, 10, 64); err == nil && v > 0 && v <= 10000 {
			opts.TailLines = &v
		}
		return
	}
	if tailStr == "" {
		tail := int64(500)
		opts.TailLines = &tail
	}
}
