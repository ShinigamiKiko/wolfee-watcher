package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
	"github.com/wolfee-watcher/pkg/env"
	"github.com/wolfee-watcher/pkg/mtls"
)

type Server struct {
	addr       string
	watcher    *fswatch.Watcher
	nodeName   string
	reqTotal   atomic.Int64
	reqErrors  atomic.Int64
	reqLatency atomic.Int64
	debugLogs  bool
	started    time.Time
}

func New(addr string, watcher *fswatch.Watcher, nodeName string) *Server {
	return &Server{
		addr:      addr,
		watcher:   watcher,
		nodeName:  nodeName,
		debugLogs: env.Bool("FORENSIC_DEBUG_LOGS", false),
		started:   time.Now(),
	}
}

func (s *Server) Run(ctx context.Context) error {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"node":     s.nodeName,
			"watching": s.watcher.ActiveWatches(),
		})
	})
	mux.HandleFunc("/stats", s.handleStats)

	mux.HandleFunc("/watch/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		ns, pod, ok := parsePath(r.URL.Path, "/watch/")
		if !ok {
			http.Error(w, "use /watch/{ns}/{pod}", http.StatusBadRequest)
			return
		}
		slog.Info("watch_start_requested", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod)
		if err := s.watcher.StartWatch(r.Context(), ns, pod, r.URL.Query().Get("source")); err != nil {
			slog.Error("watch_start_failed", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod, "error", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(watchErrorStatus(err))
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		slog.Info("watch_started", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod, "node", s.nodeName)
		json.NewEncoder(w).Encode(map[string]any{
			"ok":   true,
			"pod":  pod,
			"ns":   ns,
			"node": s.nodeName,
		})
	})

	mux.HandleFunc("/unwatch/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			http.Error(w, "DELETE required", http.StatusMethodNotAllowed)
			return
		}
		ns, pod, ok := parsePath(r.URL.Path, "/unwatch/")
		if !ok {
			http.Error(w, "use /unwatch/{ns}/{pod}", http.StatusBadRequest)
			return
		}
		s.watcher.StopWatch(r.Context(), ns, pod)
		json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	mux.HandleFunc("/diff/", func(w http.ResponseWriter, r *http.Request) {
		ns, pod, ok := parsePath(r.URL.Path, "/diff/")
		if !ok {
			http.Error(w, "use /diff/{ns}/{pod}", http.StatusBadRequest)
			return
		}
		entries, err := s.watcher.GetDiff(r.Context(), ns, pod)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"ns":      ns,
			"pod":     pod,
			"node":    s.nodeName,
			"count":   len(entries),
			"entries": entries,
		})
	})

	mux.HandleFunc("/tar/", func(w http.ResponseWriter, r *http.Request) {
		ns, pod, ok := parsePath(r.URL.Path, "/tar/")
		if !ok {
			http.Error(w, "use /tar/{ns}/{pod}", http.StatusBadRequest)
			return
		}

		var upperDir string
		var err error
		slog.Info("tar_requested", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod, "watching", s.watcher.IsWatching(ns, pod))
		if s.watcher.IsWatching(ns, pod) {
			upperDir, err = s.watcher.GetUpperDir(ns, pod)
		} else {
			upperDir, err = s.watcher.FindUpperDir(r.Context(), ns, pod)
		}
		if err != nil {
			slog.Error("tar_upperdir_failed", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod, "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		select {
		case tarSlots <- struct{}{}:
			defer func() { <-tarSlots }()
		case <-r.Context().Done():
			return
		}
		root, err := os.OpenRoot(upperDir)
		if err != nil {
			http.Error(w, "could not open container layer", http.StatusInternalServerError)
			return
		}
		defer root.Close()
		if err := walkArchive(r.Context(), root, nil); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errTarLimit) {
				status = http.StatusRequestEntityTooLarge
			}
			slog.Warn("tar_refused", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod, "reason", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}

		filename := fmt.Sprintf("fs-diff-%s-%s-%d.tar.gz", ns, pod, time.Now().Unix())
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))

		if err := streamTar(r.Context(), w, root); err != nil {
			slog.Error("tar_stream_failed", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod, "error", err)
			panic(http.ErrAbortHandler)
		} else {
			slog.Info("tar_done", "component", "forensic-watcher/forensic", "ns", ns, "pod", pod)
		}
	})

	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"node":     s.nodeName,
			"watching": s.watcher.ActiveWatches(),
		})
	})
	go func() {
		slog.Info("health_listener_started", "component", "forensic-watcher/server", "addr", ":9091")
		if err := http.ListenAndServe(":9091", healthMux); err != nil {
			slog.Error("health_listener_failed", "component", "forensic-watcher/server", "error", err)
		}
	}()

	slog.Info("server_listening", "component", "forensic-watcher/server", "addr", s.addr)

	return mtls.ListenAuto(ctx, s.addr,
		mtls.RequireServiceExcept(s.logRequests(mux), []mtls.ServiceType{mtls.Sensor}, "/health"),
		mtls.ForensicWatcher, true)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		dur := time.Since(start)
		s.reqTotal.Add(1)
		s.reqLatency.Add(dur.Nanoseconds())
		if rw.status >= 400 {
			s.reqErrors.Add(1)
		}
		if s.debugLogs || rw.status >= 500 {
			slog.Info("http_request", "component", "forensic-watcher/server", "method", r.Method, "path", r.URL.Path, "status", rw.status, "duration", dur.Round(time.Millisecond))
		}
	})
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	total := s.reqTotal.Load()
	avgMs := 0.0
	if total > 0 {
		avgMs = float64(s.reqLatency.Load()) / float64(total) / float64(time.Millisecond)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"service":              "forensic-watcher",
		"node":                 s.nodeName,
		"watching":             s.watcher.ActiveWatches(),
		"http_requests_total":  total,
		"http_requests_errors": s.reqErrors.Load(),
		"http_request_avg_ms":  avgMs,
		"uptime":               time.Since(s.started).Round(time.Second).String(),
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (rw *statusRecorder) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

var skipDirs = []string{
	"/var/cache/apt/archives",
	"/var/lib/apt/lists",
	"/var/cache/debconf",
}

const maxTarFileBytes = 128 << 20
const maxTarTotalBytes = 512 << 20
const maxTarEntries = 10000
const deletedListName = "WOLFEE-DELETED-FILES.txt"

var tarSlots = make(chan struct{}, 2)

var errTarLimit = errors.New("archive limit exceeded")

func watchErrorStatus(err error) int {
	switch {
	case errors.Is(err, fswatch.ErrPodGone):
		return http.StatusNotFound
	case errors.Is(err, fswatch.ErrNotRunning), errors.Is(err, fswatch.ErrOtherNode):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func skippedDir(name string) bool {
	for _, skip := range skipDirs {
		skip = strings.TrimPrefix(skip, "/")
		if name == skip || strings.HasPrefix(name, skip+"/") {
			return true
		}
	}
	return false
}

func isWhiteout(info os.FileInfo) bool {
	if info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Rdev == 0
}

func checkArchiveRoot(root *os.Root) error {
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink == 0 {
		return fmt.Errorf("container layer removed: %w", os.ErrNotExist)
	}
	return nil
}

// A nil writer preflights the archive. Enforce the same limits during the live walk.
func walkArchive(ctx context.Context, root *os.Root, tw *tar.Writer) error {
	if err := checkArchiveRoot(root); err != nil {
		return err
	}
	var deleted strings.Builder
	var manifestNameUsed bool
	var entries int
	var total int64
	charge := func(count int, size int64) error {
		entries += count
		total += size
		if entries > maxTarEntries || total > maxTarTotalBytes {
			return fmt.Errorf("%w: maximum %d entries and %d MiB", errTarLimit, maxTarEntries, maxTarTotalBytes>>20)
		}
		return nil
	}
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if d.IsDir() && skippedDir(name) {
			return fs.SkipDir
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if err := charge(1, 0); err != nil {
			return err
		}
		if isWhiteout(info) {
			count := 0
			if deleted.Len() == 0 {
				count = 1
			} // the manifest itself
			if err := charge(count, int64(len(name)+2)); err != nil {
				return err
			}
			deleted.WriteByte('/')
			deleted.WriteString(name)
			deleted.WriteByte('\n')
			return nil
		}
		if name == deletedListName {
			manifestNameUsed = true
		}
		if info.Mode().IsRegular() {
			if info.Size() > maxTarFileBytes {
				return nil
			}
			if tw == nil {
				return charge(0, info.Size())
			}
			f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			opened, err := f.Stat()
			if err != nil {
				return err
			}
			if !opened.Mode().IsRegular() || !os.SameFile(opened, info) {
				return fmt.Errorf("archive member changed: %s", name)
			}
			if opened.Size() > maxTarFileBytes {
				return nil
			}
			if err := charge(0, opened.Size()); err != nil {
				return err
			}
			h := &tar.Header{Name: name, Size: opened.Size(), Mode: int64(opened.Mode().Perm()), ModTime: opened.ModTime()}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			_, err = io.CopyN(tw, f, h.Size)
			return err
		}
		if tw == nil {
			return nil
		}
		h := &tar.Header{Name: name, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()}
		switch {
		case info.IsDir():
			h.Typeflag = tar.TypeDir
			h.Name += "/"
		case info.Mode()&os.ModeSymlink != 0:
			h.Typeflag = tar.TypeSymlink
			h.Linkname, err = root.Readlink(name)
			if err != nil {
				return err
			}
		default:
			return nil
		}
		return tw.WriteHeader(h)
	})
	if err != nil {
		return err
	}
	if err := checkArchiveRoot(root); err != nil {
		return err
	}
	if manifestNameUsed && deleted.Len() > 0 {
		return fmt.Errorf("layer contains reserved manifest path %s", deletedListName)
	}
	if tw != nil && deleted.Len() > 0 {
		if err := tw.WriteHeader(&tar.Header{Name: deletedListName, Size: int64(deleted.Len()), Mode: 0644, ModTime: time.Now()}); err != nil {
			return err
		}
		_, err = io.WriteString(tw, deleted.String())
	}
	return err
}

func streamTar(ctx context.Context, w io.Writer, root *os.Root) error {
	gz, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	tw := tar.NewWriter(gz)
	if err := walkArchive(ctx, root, tw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func parsePath(path, prefix string) (ns, pod string, ok bool) {
	trimmed := strings.TrimPrefix(path, prefix)
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}
