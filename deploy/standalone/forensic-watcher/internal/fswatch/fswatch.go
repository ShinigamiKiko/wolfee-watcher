package fswatch

import (
	"context"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

const (
	fsTTL        = 24 * time.Hour
	pollInterval = 2 * time.Minute
	pgOpTimeout  = 5 * time.Second

	maxFilesPerDiff = 10_000
)

type FileEntry struct {
	Path      string        `json:"path"`
	Op        string        `json:"op"`
	Size      int64         `json:"size"`
	Mtime     string        `json:"mtime"`
	SHA256    string        `json:"sha256,omitempty"`
	SnappedAt string        `json:"snapped_at"`
	Metadata  *FileMetadata `json:"metadata,omitempty"`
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
	lifecycle sync.Mutex
	watches   map[string]*watchState
	stateDir  string
}

type watchState struct {
	opMu            sync.Mutex
	ns              string
	pod             string
	upperDir        string
	upperDirs       map[string]string
	startedAt       time.Time
	lastSnap        map[string]FileEntry
	pending         []FileEntry
	registerPending bool
	pendingSnap     map[string]FileEntry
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
		stateDir:       os.Getenv("FORENSIC_STATE_DIR"),
	}
}

func (w *Watcher) Run(ctx context.Context) {
	if w.nodePods != nil {
		go w.nodePods.Run(ctx.Done())
	}
	log.Printf("[fswatch] started on node=%s poll=%s", w.nodeName, pollInterval)
	w.pollAll(ctx)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			log.Printf("[fswatch] poll tick — checking %d watches", len(w.ActiveWatches()))
			w.pollAll(ctx)
		}
	}
}

func (w *Watcher) StartWatch(ctx context.Context, ns, pod string) error {
	w.lifecycle.Lock()
	defer w.lifecycle.Unlock()
	key := ns + "/" + pod

	w.mu.RLock()
	current := w.watches[key]
	w.mu.RUnlock()
	if current != nil {
		current.opMu.Lock()
		defer current.opMu.Unlock()
		return w.persistWatch(ctx, current)
	}

	upperDirs, err := w.findAllUpperDirs(ctx, ns, pod)
	if err != nil {
		return fmt.Errorf("find upperdir for %s: %w", key, err)
	}
	state, entries, err := w.newWatchState(upperDirs, ns, pod)
	if err != nil {
		return err
	}
	state.registerPending = w.central != nil
	if err := w.saveState(state); err != nil {
		return fmt.Errorf("persist initial watch: %w", err)
	}
	state.opMu.Lock()
	defer state.opMu.Unlock()
	w.mu.Lock()
	w.watches[key] = state
	w.mu.Unlock()
	if err := w.persistWatch(ctx, state); err != nil {
		return err
	}
	log.Printf("[fswatch] watching %s (containers=%d, baseline=%d files)", key, len(upperDirs), len(entries))
	return nil
}

func (w *Watcher) newWatchState(upperDirs map[string]string, ns, pod string) (*watchState, []FileEntry, error) {
	names := make([]string, 0, len(upperDirs))
	for name := range upperDirs {
		names = append(names, name)
	}
	sort.Strings(names)
	state := &watchState{
		ns:        ns,
		pod:       pod,
		upperDir:  upperDirs[names[0]],
		upperDirs: upperDirs,
		startedAt: time.Now(),
		lastSnap:  make(map[string]FileEntry),
	}
	entries, err := w.snapContainers(upperDirs)
	if err != nil {
		return nil, nil, fmt.Errorf("initial snap: %w", err)
	}
	for _, e := range entries {
		state.lastSnap[e.Path] = e
	}
	return state, entries, nil
}

func (w *Watcher) persistWatch(ctx context.Context, s *watchState) error {
	if !s.registerPending || w.central == nil {
		return nil
	}
	opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
	defer cancel()
	if err := w.central.UpsertWatch(opCtx, s.ns, s.pod); err != nil {
		return fmt.Errorf("register watch: %w", err)
	}
	s.registerPending = false
	if err := w.saveState(s); err != nil {
		s.registerPending = true
		return err
	}
	return nil
}

func (w *Watcher) StopWatch(ctx context.Context, ns, pod string) error {
	w.lifecycle.Lock()
	defer w.lifecycle.Unlock()
	key := ns + "/" + pod
	w.mu.RLock()
	s := w.watches[key]
	w.mu.RUnlock()
	if s != nil {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if err := w.collectDiff(ctx, s, true); err != nil {
			return err
		}
	}
	if w.central != nil {
		opCtx, cancel := context.WithTimeout(ctx, pgOpTimeout)
		defer cancel()
		if err := w.central.DeleteWatch(opCtx, ns, pod); err != nil {
			return fmt.Errorf("unregister watch: %w", err)
		}
	}
	if err := w.deleteState(ns, pod); err != nil {
		return err
	}
	w.mu.Lock()
	delete(w.watches, key)
	w.mu.Unlock()
	return nil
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

func (w *Watcher) FindAllUpperDirs(ctx context.Context, ns, pod string) (map[string]string, error) {
	return w.findAllUpperDirs(ctx, ns, pod)
}

func (w *Watcher) GetUpperDirs(ns, pod string) (map[string]string, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	s, ok := w.watches[ns+"/"+pod]
	if !ok {
		return nil, fmt.Errorf("not watching %s/%s", ns, pod)
	}
	dirs := make(map[string]string, len(s.upperDirs))
	for name, dir := range s.upperDirs {
		dirs[name] = dir
	}
	if len(dirs) == 0 && s.upperDir != "" {
		dirs["legacy"] = s.upperDir
	}
	return dirs, nil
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
