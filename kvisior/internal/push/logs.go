package push

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

func (h *Handler) HandleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBody)
	var body struct {
		NS        string `json:"ns"`
		Pod       string `json:"pod"`
		Container string `json:"container"`

		Node    string                    `json:"node"`
		Entries []store.ContainerLogEntry `json:"entries"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.NS == "" || body.Pod == "" || body.Container == "" || len(body.Entries) == 0 {
		http.Error(w, `{"error":"ns, pod, container and entries required"}`, http.StatusBadRequest)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := h.cluster(r).InsertContainerLogEntries(ctx, body.Node, body.NS, body.Pod, body.Container, body.Entries); err != nil {
		slog.Error("container_logs_insert_failed",
			"component", "kvisior/push",
			"node", body.Node,
			"namespace", body.NS,
			"pod", body.Pod,
			"container", body.Container,
			"error", err)
		http.Error(w, `{"error":"insert failed"}`, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleLogsPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	ns, pod, container := q.Get("ns"), q.Get("pod"), q.Get("container")
	sinceSeconds, _ := strconv.ParseInt(q.Get("sinceSeconds"), 10, 64)
	if ns == "" || pod == "" || container == "" || sinceSeconds <= 0 {
		http.Error(w, `{"error":"ns, pod, container and sinceSeconds required"}`, http.StatusBadRequest)
		return
	}
	if q.Get("stream") == "1" {
		h.streamLogs(w, r, ns, pod, container, sinceSeconds)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	lines, truncated, err := h.cluster(r).QueryContainerLogs(ctx, ns, pod, container, sinceSeconds)
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"lines": lines, "truncated": truncated})
}

const logStreamTimeout = 5 * time.Minute

var logLineEscaper = strings.NewReplacer("\r", `\r`, "\n", `\n`)

func (h *Handler) streamLogs(w http.ResponseWriter, r *http.Request, ns, pod, container string, sinceSeconds int64) {
	ctx, cancel := context.WithTimeout(r.Context(), logStreamTimeout)
	defer cancel()
	scope := h.cluster(r)
	now := time.Now()
	start, truncated, err := scope.ContainerLogStart(ctx, ns, pod, container, now.Add(-time.Duration(sinceSeconds)*time.Second), store.MaxStreamedLogLines)
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Logs-Truncated", strconv.FormatBool(truncated))
	bw := bufio.NewWriterSize(w, 64<<10)
	err = scope.StreamContainerLogs(ctx, ns, pod, container, start, now, func(l store.ContainerLogLine) error {
		bw.WriteString(l.Timestamp)
		bw.WriteByte(' ')
		logLineEscaper.WriteString(bw, l.Log)
		return bw.WriteByte('\n')
	})
	if flushErr := bw.Flush(); err == nil {
		err = flushErr
	}
	if err != nil && r.Context().Err() == nil {
		slog.Warn("log_stream_failed", "component", "kvisior/push", "ns", ns, "pod", pod, "container", container, "error", err)
	}
}

func (h *Handler) HandleLogCursors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	cursors, err := h.cluster(r).LoadLogCursors(ctx, r.URL.Query().Get("node"))
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"cursors": cursors})
}

func validFileSource(node, source string) bool {
	if node == "" || len(source) != 64 {
		return false
	}
	_, err := hex.DecodeString(source)
	return err == nil
}

func (h *Handler) HandleLogFileOffset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	if !validFileSource(q.Get("node"), q.Get("source")) {
		http.Error(w, "invalid log file identity", 400)
		return
	}
	if h.store == nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	offset, err := h.cluster(r).LogFileOffset(ctx, q.Get("node"), q.Get("source"))
	writeFileOffset(w, offset, err)
}

func (h *Handler) HandleLogFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var b store.LogFileBatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 9<<20)).Decode(&b); err != nil {
		http.Error(w, "invalid log file batch", 400)
		return
	}
	if !validFileSource(b.Node, b.Source) || b.NS == "" || b.Pod == "" || b.Container == "" || b.Start < 0 || b.End <= b.Start || len(b.Entries) > 5000 || (b.ResetFrom != nil && (b.Start != 0 || *b.ResetFrom <= b.End)) {
		http.Error(w, "invalid log file checkpoint", 400)
		return
	}
	if h.store == nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	offset, err := h.cluster(r).InsertLogFileBatch(ctx, b)
	writeFileOffset(w, offset, err)
}

func writeFileOffset(w http.ResponseWriter, offset int64, err error) {
	if err != nil {
		slog.Error("log_file_checkpoint_failed", "error", err)
		http.Error(w, "checkpoint failed", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]int64{"offset": offset})
}
