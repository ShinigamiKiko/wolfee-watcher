package fswatch

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

const (
	pollInterval = 2 * time.Minute
	pgOpTimeout  = 5 * time.Second
	pushTimeout  = 15 * time.Second

	maxFilesPerDiff = 10_000
)

var (
	ErrPodGone    = errPodGone
	ErrNotRunning = errNotRunning
	ErrOtherNode  = errOtherNode
)

type FileEntry struct {
	Path        string        `json:"path"`
	Op          string        `json:"op"`
	Size        int64         `json:"size"`
	Mtime       string        `json:"mtime"`
	SHA256      string        `json:"sha256,omitempty"`
	SnappedAt   string        `json:"snapped_at"`
	ContainerID string        `json:"container_id,omitempty"`
	Baseline    bool          `json:"baseline,omitempty"`
	Metadata    *FileMetadata `json:"metadata,omitempty"`

	kind int
}

type FileMetadata struct {
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Ctime         string `json:"ctime"`
	Inode         uint64 `json:"inode"`
	Device        uint64 `json:"device"`
	Links         uint64 `json:"links"`
	Type          string `json:"type"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	XattrHash     string `json:"xattr_hash,omitempty"`
	OverlayOpaque bool   `json:"overlay_opaque,omitempty"`
	Whiteout      bool   `json:"whiteout,omitempty"`
}

type Watcher struct {
	nodePods       cache.SharedIndexInformer
	fileLimit      int
	nodeName       string
	containerdRoot string
	central        *CentralClient
	client         kubernetes.Interface

	mu        sync.RWMutex
	watches   map[string]*watchState
	lifecycle [64]sync.Mutex
	final     map[string][]*watchState
}

type watchState struct {
	ns              string
	pod             string
	containerID     string
	upperDir        string
	lowerDirs       []string
	startedAt       time.Time
	lastSnap        map[string]FileEntry
	pending         []FileEntry
	source          string
	registerPending bool
}

func New(nodeName, containerdRoot string, central *CentralClient, client kubernetes.Interface) *Watcher {
	return &Watcher{
		nodePods:       newNodePodCache(client, nodeName),
		fileLimit:      configuredFileLimit(),
		nodeName:       nodeName,
		containerdRoot: containerdRoot,
		central:        central,
		client:         client,
		watches:        make(map[string]*watchState),
		final:          make(map[string][]*watchState),
	}
}

func (w *Watcher) Run(ctx context.Context) {
	if w.nodePods != nil {
		go w.nodePods.Run(ctx.Done())
	}
	slog.Info("watcher_started", "component", "forensic-watcher/fswatch", "node", w.nodeName, "poll", pollInterval)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.pollAll(ctx)
		}
	}
}

func (w *Watcher) RestoreWatches(ctx context.Context) {
	if w.central == nil {
		return
	}
	for delay := time.Second; ctx.Err() == nil; delay = min(2*delay, time.Minute) {
		opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
		watches, err := w.central.PullActiveWatches(opCtx)
		cancel()
		retry := err != nil
		if err != nil {
			slog.Warn("watch_restore_failed", "error", err)
		}
		for _, watch := range watches {
			if ctx.Err() != nil {
				return
			}
			err := w.StartWatch(ctx, watch.Namespace, watch.Pod, watch.Source)
			switch {
			case err == nil, errors.Is(err, errOtherNode):
			case errors.Is(err, errPodGone), errors.Is(err, errNotRunning):
				opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
				err = w.central.DeleteWatch(opCtx, watch.Namespace, watch.Pod)
				cancel()
				if err != nil {
					retry = true
					slog.Warn("watch_unregister_failed", "namespace", watch.Namespace, "pod", watch.Pod, "error", err)
				}
			default:
				retry = true
				slog.Warn("watch_restore_skipped", "namespace", watch.Namespace, "pod", watch.Pod, "error", err)
			}
		}
		if !retry {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// Serialize lifecycle transitions for the same pod without holding the map lock during I/O.
func (w *Watcher) podLock(key string) *sync.Mutex {
	return &w.lifecycle[crc32.ChecksumIEEE([]byte(key))%uint32(len(w.lifecycle))]
}

func (w *Watcher) StartWatch(ctx context.Context, ns, pod, source string) error {
	key := ns + "/" + pod

	lock := w.podLock(key)
	lock.Lock()
	defer lock.Unlock()
	w.mu.RLock()
	current := w.watches[key]
	w.mu.RUnlock()
	if current != nil {
		return w.persistWatch(ctx, current)
	}

	l, err := w.resolveLayer(ctx, ns, pod, true)
	if err != nil {
		return err
	}
	state, err := w.newWatchState(ns, pod, l)
	if err != nil {
		return err
	}

	w.mu.Lock()
	state.source = source
	state.registerPending = w.central != nil
	w.watches[key] = state
	w.mu.Unlock()

	err = w.persistWatch(ctx, state)
	if w.flushFinal(ctx, key) {
		w.flushPending(ctx, state)
	}
	slog.Info("watch_started", "component", "forensic-watcher/fswatch", "key", key, "container", short(l.containerID), "upper_dir", l.upperDir, "baseline_files", len(state.lastSnap))
	return err
}

func (w *Watcher) newWatchState(ns, pod string, l layer) (*watchState, error) {
	snap, err := w.snapDir(l.upperDir, nil)
	if err != nil {
		return nil, fmt.Errorf("initial snap: %w", err)
	}
	now := time.Now()
	return &watchState{
		ns:          ns,
		pod:         pod,
		containerID: l.containerID,
		upperDir:    l.upperDir,
		lowerDirs:   l.lowerDirs,
		startedAt:   now,
		lastSnap:    snap,
		pending:     baselineEntries(snap, lowerLookup(l.lowerDirs), now.UTC().Format(time.RFC3339), l.containerID),
	}, nil
}

func (w *Watcher) persistWatch(ctx context.Context, s *watchState) error {
	if !s.registerPending {
		return nil
	}
	opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
	defer cancel()
	if err := w.central.UpsertWatch(opCtx, s.ns, s.pod, s.source); err != nil {
		return fmt.Errorf("register watch %s/%s: %w", s.ns, s.pod, err)
	}
	s.registerPending = false
	return nil
}

func (w *Watcher) StopWatch(ctx context.Context, ns, pod string) {
	key := ns + "/" + pod
	lock := w.podLock(key)
	lock.Lock()
	defer lock.Unlock()
	w.mu.Lock()
	state := w.watches[key]
	delete(w.watches, key)
	w.mu.Unlock()
	if state != nil {
		w.finalDiff(ctx, state)
	}
	if w.central != nil {
		opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
		defer cancel()
		if err := w.central.DeleteWatch(opCtx, ns, pod); err != nil {
			slog.Error("watch_unregister_failed", "component", "forensic-watcher/fswatch", "key", key, "error", err)
		}
	}
	slog.Info("watch_stopped", "component", "forensic-watcher/fswatch", "key", key)
}

func (w *Watcher) IsWatching(ns, pod string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	_, ok := w.watches[ns+"/"+pod]
	return ok
}

func (w *Watcher) ActiveWatches() []string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]string, 0, len(w.watches))
	for k := range w.watches {
		out = append(out, k)
	}
	return out
}

func (w *Watcher) FindUpperDir(ctx context.Context, ns, pod string) (string, error) {
	return w.findUpperDir(ctx, ns, pod)
}

func (w *Watcher) GetUpperDir(ns, pod string) (string, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	s, ok := w.watches[ns+"/"+pod]
	if !ok {
		return "", fmt.Errorf("not watching %s/%s", ns, pod)
	}
	return s.upperDir, nil
}

func configuredFileLimit() int {
	n, err := strconv.Atoi(os.Getenv("FORENSIC_MAX_FILES_PER_DIFF"))
	if err != nil || n <= 0 {
		return maxFilesPerDiff
	}
	return n
}
func (w *Watcher) snapshotLimit() int {
	if w.fileLimit > 0 {
		return w.fileLimit
	}
	return maxFilesPerDiff
}
