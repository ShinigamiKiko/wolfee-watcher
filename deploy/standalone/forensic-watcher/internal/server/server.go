package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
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
		debugLogs: envBool("FORENSIC_DEBUG_LOGS", false),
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
		log.Printf("[forensic] START watch ns=%s pod=%s", ns, pod)
		if err := s.watcher.StartWatch(r.Context(), ns, pod); err != nil {
			log.Printf("[forensic] START watch error ns=%s pod=%s: %v", ns, pod, err)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		log.Printf("[forensic] watching ns=%s pod=%s node=%s", ns, pod, s.nodeName)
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
		if err := s.watcher.StopWatch(r.Context(), ns, pod); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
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

		var upperDirs map[string]string
		var err error
		log.Printf("[forensic] TAR request ns=%s pod=%s watching=%v", ns, pod, s.watcher.IsWatching(ns, pod))
		if s.watcher.IsWatching(ns, pod) {
			upperDirs, err = s.watcher.GetUpperDirs(ns, pod)
		} else {
			upperDirs, err = s.watcher.FindAllUpperDirs(r.Context(), ns, pod)
		}
		if err != nil {
			log.Printf("[forensic] TAR upperDir error ns=%s pod=%s: %v", ns, pod, err)
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		log.Printf("[forensic] TAR streaming containers=%d", len(upperDirs))

		select {
		case tarSlots <- struct{}{}:
			defer func() { <-tarSlots }()
		default:
			http.Error(w, "Archive service is busy", http.StatusTooManyRequests)
			return
		}
		filename := fmt.Sprintf("fs-diff-%s-%s-%d.tar.gz", ns, pod, time.Now().Unix())
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))

		if err := streamTarRoots(r.Context(), w, upperDirs); err != nil {
			log.Printf("[forensic] TAR stream error ns=%s pod=%s: %v", ns, pod, err)
			if recorder, ok := w.(*statusRecorder); ok && !recorder.wrote {
				w.Header().Del("Content-Disposition")
				w.Header().Del("Content-Type")
				status := http.StatusInternalServerError
				if errors.Is(err, errTarLimit) {
					status = http.StatusRequestEntityTooLarge
				}
				http.Error(w, http.StatusText(status), status)
				return
			}
			panic(http.ErrAbortHandler)
		} else {
			log.Printf("[forensic] TAR done ns=%s pod=%s", ns, pod)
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
		log.Printf("[server] health probe listener on :9091 (plain HTTP)")
		if err := http.ListenAndServe(":9091", healthMux); err != nil {
			log.Printf("[server] health server error: %v", err)
		}
	}()

	log.Printf("[server] listening on %s", s.addr)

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
			log.Printf("[forensic] %s %s -> %d (%s)", r.Method, r.URL.Path, rw.status, dur.Round(time.Millisecond))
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
	wrote  bool
}

func (rw *statusRecorder) WriteHeader(code int) {
	rw.wrote = true
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *statusRecorder) Write(b []byte) (int, error) {
	rw.wrote = true
	return rw.ResponseWriter.Write(b)
}

var tarSlots = make(chan struct{}, 2)
var errTarLimit = errors.New("archive limit exceeded")

var skipDirs = []string{
	"/var/cache/apt/archives",
	"/var/lib/apt/lists",
	"/var/cache/debconf",
}

const maxTarFileBytes = 128 << 20

func streamTar(ctx context.Context, w io.Writer, upperDir string) error {
	return streamTarRoots(ctx, w, map[string]string{"": upperDir})
}

func streamTarRoots(ctx context.Context, w io.Writer, roots map[string]string) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	skipped := []string{}
	addSkipped := func(path, reason string) { skipped = append(skipped, path+": "+reason) }
	addXattrs := func(h *tar.Header, path, rel string) {
		sz, err := unix.Llistxattr(path, nil)
		if err == unix.ENOTSUP {
			return
		}
		if err != nil || sz > 1<<20 {
			addSkipped(rel, "xattr list unavailable or too large")
			return
		}
		if sz == 0 {
			return
		}
		buf := make([]byte, sz)
		n, err := unix.Llistxattr(path, buf)
		if err != nil {
			addSkipped(rel, "xattr list changed: "+err.Error())
			return
		}
		for _, name := range strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), "\x00") {
			if name == "" {
				continue
			}
			length, err := unix.Lgetxattr(path, name, nil)
			if err != nil || length > 1<<20 {
				addSkipped(rel, "xattr unavailable or too large: "+name)
				continue
			}
			value := make([]byte, length)
			if length > 0 {
				n, err := unix.Lgetxattr(path, name, value)
				if err != nil {
					addSkipped(rel, "xattr read failed: "+name)
					continue
				}
				value = value[:n]
			}
			if h.PAXRecords == nil {
				h.PAXRecords = map[string]string{}
			}
			h.PAXRecords["WOLFE.xattr."+base64.RawURLEncoding.EncodeToString([]byte(name))] = base64.StdEncoding.EncodeToString(value)
		}
	}
	names := make([]string, 0, len(roots))
	for name := range roots {
		names = append(names, name)
	}
	sort.Strings(names)
	var count int
	var total int64
	for _, container := range names {
		upperDir := roots[container]
		prefix := "files/"
		if container != "" {
			prefix += "containers/" + container + "/"
		}
		note := func(path, reason string) { addSkipped(prefix+path, reason) }
		root, err := os.OpenRoot(upperDir)
		if err != nil {
			return err
		}
		walkErr := fs.WalkDir(root.FS(), ".", func(rel string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}

			if rel == "." {
				return nil
			}
			count++
			if count > 10000 {
				return errTarLimit
			}
			info, err := root.Lstat(rel)
			if err != nil {
				return err
			}
			// Keep xattr and readlink operations tied to this directory even if the workload renames it.
			parent, err := root.OpenFile(filepath.Dir(rel), os.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				return err
			}
			defer parent.Close()
			path := fmt.Sprintf("/proc/self/fd/%d/%s", parent.Fd(), filepath.Base(rel))

			if info.IsDir() {
				for _, skip := range skipDirs {
					if "/"+rel == skip || strings.HasPrefix("/"+rel, skip+"/") {
						note(rel, "excluded directory")
						return filepath.SkipDir
					}
				}
				hdr, err := tar.FileInfoHeader(info, "")
				if err != nil {
					return err
				}
				hdr.Name = prefix + rel + "/"
				addXattrs(hdr, path, prefix+rel)
				return tw.WriteHeader(hdr)
			}

			if info.Mode()&os.ModeSymlink != 0 {
				target, lerr := os.Readlink(path)
				if lerr != nil {
					note(rel, lerr.Error())
					return nil
				}
				hdr, err := tar.FileInfoHeader(info, target)
				if err != nil {
					return err
				}
				hdr.Name = prefix + rel
				addXattrs(hdr, path, prefix+rel)
				return tw.WriteHeader(hdr)
			}
			if !info.Mode().IsRegular() {
				if info.Mode()&os.ModeSocket != 0 {
					note(rel, "socket cannot be archived")
					return nil
				}
				hdr, err := tar.FileInfoHeader(info, "")
				if err != nil {
					note(rel, "special file: "+err.Error())
					return nil
				}
				hdr.Name = prefix + rel
				addXattrs(hdr, path, prefix+rel)
				return tw.WriteHeader(hdr)
			}

			if info.Size() > maxTarFileBytes {
				note(rel, "file exceeds 128 MiB")
				return nil
			}
			if total+info.Size() > 512<<20 {
				return errTarLimit
			}
			f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				note(rel, err.Error())
				return nil
			}
			opened, err := f.Stat()
			if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || info.Size() != opened.Size() {
				f.Close()
				note(rel, "file changed before reading")
				return nil
			}

			data, readErr := io.ReadAll(io.LimitReader(f, opened.Size()+1))
			after, statErr := f.Stat()
			f.Close()
			if readErr != nil {
				note(rel, readErr.Error())
				log.Printf("[streamTar] read %s: %v", path, readErr)
				return nil
			}
			if int64(len(data)) > maxTarFileBytes {
				note(rel, "file exceeds 128 MiB")
				log.Printf("[streamTar] skip oversized %s (> %d bytes)", rel, maxTarFileBytes)
				return nil
			}
			if statErr != nil || int64(len(data)) != opened.Size() || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
				note(rel, "file changed during reading")
				return nil
			}

			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			total += int64(len(data))
			hdr.Name, hdr.Size = prefix+rel, int64(len(data))
			addXattrs(hdr, path, prefix+rel)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			_, err = tw.Write(data)
			return err
		})
		if walkErr == nil {
			var info os.FileInfo
			info, walkErr = root.Stat(".")
			if walkErr == nil {
				if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink == 0 {
					walkErr = os.ErrNotExist
				}
			}
		}
		root.Close()
		if walkErr != nil {
			return walkErr
		}
	}
	manifest, err := json.MarshalIndent(map[string]any{"format": "upperdir-export-v2", "containers": names, "atomic": false, "complete_rootfs": false, "xattrs_format": "PAX WOLFE.xattr.<base64url-name>=base64-value; custom restoration required", "warning": "Archive may contain symbolic links and special files. Extract only in an isolated directory with a safe extractor.", "skipped": skipped}, "", "  ")
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: "FORENSIC-MANIFEST.json", Mode: 0600, Size: int64(len(manifest))}); err != nil {
		return err
	}
	if _, err := tw.Write(manifest); err != nil {
		return err
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("tar close: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("gzip close: %w", err)
	}
	return nil
}

func parsePath(path, prefix string) (ns, pod string, ok bool) {
	trimmed := strings.TrimPrefix(path, prefix)
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}
