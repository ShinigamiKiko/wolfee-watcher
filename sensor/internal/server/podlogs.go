package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	if s.kubeletLogsOnly || s.ls == nil || previous || sinceSeconds <= 0 || r.URL.Query().Get("sinceTime") != "" {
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
	var watermark archiveWatermark
	tail := logTail{limit: maxPodLogBytes}
	for _, l := range lines {
		watermark.observe(l.Timestamp, l.Log)
		tail.add(l)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	err = s.visitFreshLogs(ctx, ns, name, container, watermark, func(l logstore.LogLine) error {
		tail.add(l)
		return nil
	})
	if err != nil {
		slog.Warn("fresh_logs_interrupted", "ns", ns, "pod", name, "error", err)
	}
	kept := tail.lines
	rawLines := make([]string, 0, len(kept))
	for _, l := range kept {
		text := l.Log
		if l.Timestamp != "" {
			text = l.Timestamp + " " + text
		}
		rawLines = append(rawLines, text)
	}
	json.NewEncoder(w).Encode(map[string]any{
		"namespace":   ns,
		"pod":         name,
		"container":   container,
		"source":      "postgres",
		"lines":       kept,
		"logs":        strings.Join(rawLines, "\n"),
		"truncated":   truncated || tail.cut || err != nil,
		"interrupted": err != nil,
		"fetchedAt":   time.Now().UTC().Format(time.RFC3339Nano),
	})
	return true
}

// PostgreSQL stores microseconds. Match archived messages within the final
// timestamp bucket so distinct kubelet lines in that same bucket survive.
type archiveWatermark struct {
	last       time.Time
	messages   map[string]int
	textExport bool
}

func (m *archiveWatermark) observe(ts, message string) {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return
	}
	if !t.Equal(m.last) || m.messages == nil {
		m.last = t
		if m.messages == nil {
			m.messages = make(map[string]int)
		} else {
			clear(m.messages)
		}
	}
	m.messages[message]++
}

func (s *Server) visitFreshLogs(ctx context.Context, ns, name, container string, mark archiveWatermark, emit func(logstore.LogLine) error) error {
	if mark.last.IsZero() || s.client == nil {
		return errors.New("fresh log source unavailable")
	}
	since := metav1.NewTime(mark.last)
	opts := &corev1.PodLogOptions{Container: container, Timestamps: true, SinceTime: &since}
	stream, err := s.client.CoreV1().Pods(ns).GetLogs(name, opts).Stream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	return scanFreshLogs(stream, mark, emit)
}

func scanFreshLogs(r io.Reader, mark archiveWatermark, emit func(logstore.LogLine) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxPodLogBytes+1)
	for sc.Scan() {
		ts, msg, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || t.Before(mark.last) || strings.TrimSpace(msg) == "" {
			continue
		}
		if t.Equal(mark.last) || t.Truncate(time.Microsecond).Equal(mark.last) {
			key := msg
			if mark.textExport {
				key = strings.ReplaceAll(key, "\r", `\r`)
			}
			if mark.messages[key] > 0 {
				mark.messages[key]--
				continue
			}
		}
		if err := emit(logstore.LogLine{Timestamp: t.UTC().Format(time.RFC3339Nano), Log: msg}); err != nil {
			return err
		}
	}
	return sc.Err()
}

type logTail struct {
	lines       []logstore.LogLine
	size, limit int
	cut         bool
}

func (t *logTail) add(l logstore.LogLine) {
	if l.Log == "" {
		return
	}
	t.lines = append(t.lines, l)
	t.size += len(l.Log) + len(l.Timestamp) + 2
	for t.size > t.limit {
		first := t.lines[0]
		t.size -= len(first.Log) + len(first.Timestamp) + 2
		t.lines[0] = logstore.LogLine{}
		t.lines = t.lines[1:]
		t.cut = true
	}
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
	opts := &corev1.PodLogOptions{Previous: previous, Timestamps: s.kubeletLogsOnly}
	if container != "" {
		opts.Container = container
	}
	applyLogTimeFilters(r, opts, sinceSeconds)
	lineCapped := opts.TailLines == nil && (opts.SinceSeconds != nil || opts.SinceTime != nil)
	if lineCapped {
		tail := int64(maxKubeletTailLines + 1)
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
	if lineCapped {
		count := bytes.Count(raw, []byte{'\n'})
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			count++
		}
		for count > maxKubeletTailLines {
			raw = raw[bytes.IndexByte(raw, '\n')+1:]
			count--
			truncated = true
		}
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
	if !s.kubeletLogsOnly && s.ls != nil && !previous && sinceSeconds > 0 && r.URL.Query().Get("sinceTime") == "" && s.streamLogsFromStore(ctx, w, ns, name, container, sinceSeconds) {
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
	br := bufio.NewReaderSize(io.LimitReader(body, maxTextLogBytes+1), 64<<10)
	if _, err := br.Peek(1); err != nil {
		return false
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Logs-Source", "postgres")
	w.Header().Set("X-Logs-Truncated", strconv.FormatBool(truncated))
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	out := &exportWriter{dst: bw, left: maxTextLogBytes}
	mark, err := copyArchivedLogs(out, br)
	if err != nil {
		finishExport(bw, err)
		return true
	}
	err = s.visitFreshLogs(ctx, ns, name, container, mark, func(l logstore.LogLine) error {
		_, err := fmt.Fprintf(out, "%s %s\n", l.Timestamp, l.Log)
		return err
	})
	finishExport(bw, err)
	return true
}

// Copy large archived lines in chunks. Only lines small enough to be parsed
// by scanFreshLogs need their full message retained for overlap detection.
func copyArchivedLogs(out io.Writer, br *bufio.Reader) (archiveWatermark, error) {
	mark := archiveWatermark{textExport: true}
	var line []byte
	var oversized bool
	for {
		part, err := br.ReadSlice('\n')
		if len(part) > 0 {
			if _, writeErr := out.Write(part); writeErr != nil {
				return mark, writeErr
			}
			if !oversized {
				if len(line)+len(part) <= maxPodLogBytes+1 {
					line = append(line, part...)
				} else {
					oversized = true
				}
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if ts, msg, ok := strings.Cut(strings.TrimSuffix(string(line), "\n"), " "); ok {
			if oversized {
				msg = ""
			}
			mark.observe(ts, msg)
		}
		line, oversized = line[:0], false
		if err == io.EOF {
			return mark, nil
		}
		if err != nil {
			return mark, err
		}
	}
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
	_, err = io.Copy(&exportWriter{dst: w, left: maxTextLogBytes}, stream)
	finishExport(w, err)
}

var errExportLimit = errors.New("log export size limit reached")

type exportWriter struct {
	dst  io.Writer
	left int64
}

func (w *exportWriter) Write(p []byte) (int, error) {
	want := len(p)
	if int64(want) > w.left {
		p = p[:w.left]
	}
	n, err := w.dst.Write(p)
	w.left -= int64(n)
	if err == nil && n < want {
		err = errExportLimit
	}
	return n, err
}

func finishExport(w io.Writer, err error) {
	switch {
	case errors.Is(err, errExportLimit):
		fmt.Fprintln(w, "\nWOLFEE: log export truncated at byte limit")
	case err != nil:
		slog.Warn("log_export_interrupted", "error", err)
		fmt.Fprintln(w, "\nWOLFEE: log export interrupted")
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
