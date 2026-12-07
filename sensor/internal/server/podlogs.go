package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wolfee-watcher/sensor/internal/logstore"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const maxPodLogBytes = 4 << 20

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

	if q.Get("format") == "text" {
		s.serveLogsText(w, r, ns, name, container, previous, sinceSeconds)
		return
	}
	if s.tryServeLogsFromStore(w, r, ns, name, container, previous, sinceSeconds) {
		return
	}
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

const maxKubeletTailLines = 10000

func (s *Server) tryServeLogsFromStore(w http.ResponseWriter, r *http.Request, ns, name, container string, previous bool, sinceSeconds int64) bool {
	if s.ls == nil || previous || sinceSeconds <= 0 || r.URL.Query().Get("sinceTime") != "" {
		return false
	}
	lines, truncated, err := s.ls.Get(r.Context(), ns, name, container, sinceSeconds)
	if err != nil {
		slog.Warn("logstore_read_failed", "component", "sensor/podlogs", "ns", ns, "pod", name, "container", container, "error", err)
		return false
	}
	if len(lines) == 0 {
		return false
	}
	lines = append(lines, s.freshKubeletLines(r.Context(), ns, name, container, lines[len(lines)-1].Timestamp)...)
	kept, cut := keepNewestWithin(lines, maxPodLogBytes)
	rawLines := make([]string, 0, len(kept))
	for _, l := range kept {
		text := l.Log
		if l.Timestamp != "" {
			text = l.Timestamp + " " + text
		}
		rawLines = append(rawLines, text)
	}
	json.NewEncoder(w).Encode(map[string]any{
		"namespace": ns,
		"pod":       name,
		"container": container,
		"source":    "postgres",
		"lines":     kept,
		"logs":      strings.Join(rawLines, "\n"),
		"truncated": truncated || cut,
		"fetchedAt": time.Now().UTC().Format(time.RFC3339Nano),
	})
	return true
}

func (s *Server) freshKubeletLines(ctx context.Context, ns, name, container, lastTS string) []logstore.LogLine {
	last, err := time.Parse(time.RFC3339Nano, lastTS)
	if err != nil || s.client == nil {
		return nil
	}
	since := metav1.NewTime(last)
	opts := &corev1.PodLogOptions{Container: container, Timestamps: true, SinceTime: &since}
	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stream, err := s.client.CoreV1().Pods(ns).GetLogs(name, opts).Stream(opCtx)
	if err != nil {
		return nil
	}
	defer stream.Close()
	var out []logstore.LogLine
	sc := bufio.NewScanner(io.LimitReader(stream, maxPodLogBytes))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		ts, msg, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || t.Before(last.Add(time.Microsecond)) || strings.TrimSpace(msg) == "" {
			continue
		}
		out = append(out, logstore.LogLine{Timestamp: t.UTC().Format(time.RFC3339Nano), Log: msg})
	}
	return out
}

func keepNewestWithin(lines []logstore.LogLine, limit int) ([]logstore.LogLine, bool) {
	total := 0
	start := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i].Log == "" {
			continue
		}
		size := len(lines[i].Log) + len(lines[i].Timestamp) + 2
		if total+size > limit {
			break
		}
		total += size
		start = i
	}
	out := make([]logstore.LogLine, 0, len(lines)-start)
	for _, l := range lines[start:] {
		if l.Log != "" {
			out = append(out, l)
		}
	}
	return out, start > 0
}

func tailWithin(raw []byte, limit int) ([]byte, bool) {
	if len(raw) <= limit {
		return raw, false
	}
	start := len(raw) - limit
	cut := raw[start:]
	if raw[start-1] == '\n' {
		return cut, true
	}
	if i := bytes.IndexByte(cut, '\n'); i >= 0 {
		cut = cut[i+1:]
	}
	return cut, true
}

// Keep one extra byte to distinguish a complete first line from a partial one.
func readLogTail(r io.Reader, limit int) ([]byte, bool, error) {
	buf := make([]byte, limit+1)
	wrapped := false
	for {
		n, err := io.ReadFull(r, buf)
		if err == nil {
			wrapped = true
			continue
		}
		if err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, false, err
		}
		if !wrapped {
			return buf[:n], false, nil
		}
		ordered := append(buf[n:], buf[:n]...)
		tail, cut := tailWithin(ordered, limit)
		return tail, cut, nil
	}
}

func (s *Server) serveLogsFromKubelet(w http.ResponseWriter, r *http.Request, ns, name, container string, previous bool, sinceSeconds int64) {
	opts := &corev1.PodLogOptions{Previous: previous}
	if container != "" {
		opts.Container = container
	}
	applyLogTimeFilters(r, opts, sinceSeconds)
	if opts.TailLines == nil && (opts.SinceSeconds != nil || opts.SinceTime != nil) {
		tail := int64(maxKubeletTailLines)
		opts.TailLines = &tail
	}
	ctx, cancel := context.WithTimeout(r.Context(), logStreamTimeout)
	defer cancel()
	stream, err := s.client.CoreV1().Pods(ns).GetLogs(name, opts).Stream(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	defer stream.Close()
	raw, truncated, err := readLogTail(stream, maxPodLogBytes)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"namespace": ns,
		"pod":       name,
		"container": container,
		"source":    "kubelet",
		"logs":      string(raw),
		"truncated": truncated,
		"fetchedAt": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

const (
	logStreamTimeout = 5 * time.Minute
	maxTextLogBytes  = 512 << 20
)

func (s *Server) serveLogsText(w http.ResponseWriter, r *http.Request, ns, name, container string, previous bool, sinceSeconds int64) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(logStreamTimeout))
	ctx, cancel := context.WithTimeout(r.Context(), logStreamTimeout)
	defer cancel()
	if s.ls != nil && !previous && sinceSeconds > 0 && r.URL.Query().Get("sinceTime") == "" && s.streamLogsFromStore(ctx, w, ns, name, container, sinceSeconds) {
		return
	}
	s.streamLogsFromKubelet(ctx, w, r, ns, name, container, previous, sinceSeconds)
}

func (s *Server) streamLogsFromStore(ctx context.Context, w http.ResponseWriter, ns, name, container string, sinceSeconds int64) bool {
	body, truncated, err := s.ls.Stream(ctx, ns, name, container, sinceSeconds)
	if err != nil {
		slog.Warn("logstore_stream_failed", "component", "sensor/podlogs", "ns", ns, "pod", name, "container", container, "error", err)
		return false
	}
	defer body.Close()
	br := bufio.NewReaderSize(body, 64<<10)
	if _, err := br.Peek(1); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Logs-Source", "postgres")
	w.Header().Set("X-Logs-Truncated", strconv.FormatBool(truncated))
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	var last []byte
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			last = line
			if _, werr := bw.Write(line); werr != nil {
				return true
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			slog.Warn("log_stream_interrupted", "component", "sensor/podlogs", "ns", ns, "pod", name, "container", container, "error", err)
			bw.WriteString("WOLFEE: log export interrupted: " + err.Error() + "\n")
			return true
		}
	}
	lastTS, _, _ := strings.Cut(string(last), " ")
	for _, l := range s.freshKubeletLines(ctx, ns, name, container, lastTS) {
		bw.WriteString(l.Timestamp)
		bw.WriteByte(' ')
		bw.WriteString(l.Log)
		bw.WriteByte('\n')
	}
	return true
}

func (s *Server) streamLogsFromKubelet(ctx context.Context, w http.ResponseWriter, r *http.Request, ns, name, container string, previous bool, sinceSeconds int64) {
	opts := &corev1.PodLogOptions{Previous: previous, Timestamps: true, Container: container}
	applyLogTimeFilters(r, opts, sinceSeconds)
	stream, err := s.client.CoreV1().Pods(ns).GetLogs(name, opts).Stream(ctx)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	defer stream.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Logs-Source", "kubelet")
	if _, err := io.Copy(w, io.LimitReader(stream, maxTextLogBytes)); err != nil && ctx.Err() == nil {
		slog.Error("kubelet_log_stream_failed", "component", "sensor/podlogs", "ns", ns, "pod", name, "container", container, "error", err)
	}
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
			return
		}
	}
	if sinceSeconds > 0 {
		opts.SinceSeconds = &sinceSeconds
		return
	}
	applyTailFilter(q.Get("tail"), opts, opts.Previous)
}

func applyTailFilter(tailStr string, opts *corev1.PodLogOptions, previous bool) {
	if tailStr != "" && tailStr != "all" {
		if v, err := strconv.ParseInt(tailStr, 10, 64); err == nil && v > 0 && v <= 10000 {
			opts.TailLines = &v
		}
		return
	}
	if tailStr == "" && !previous {
		tail := int64(500)
		opts.TailLines = &tail
	}
}
