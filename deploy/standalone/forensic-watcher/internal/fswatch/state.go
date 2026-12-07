package fswatch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type diskState struct {
	RegisterPending bool                 `json:"register_pending,omitempty"`
	Namespace       string               `json:"namespace"`
	Pod             string               `json:"pod"`
	UpperDir        string               `json:"upper_dir"`
	UpperDirs       map[string]string    `json:"upper_dirs,omitempty"`
	StartedAt       time.Time            `json:"started_at"`
	LastSnap        map[string]FileEntry `json:"last_snapshot"`
	Pending         []FileEntry          `json:"pending,omitempty"`
	PendingSnap     map[string]FileEntry `json:"pending_snapshot,omitempty"`
}

func (w *Watcher) statePath(ns, pod string) string {
	sum := sha256.Sum256([]byte(ns + "/" + pod))
	return filepath.Join(w.stateDir, hex.EncodeToString(sum[:])+".watch.json")
}

// saveState commits a complete baseline and any undelivered batch atomically.
func (w *Watcher) saveState(s *watchState) error {
	if w.stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(w.stateDir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(diskState{RegisterPending: s.registerPending, Namespace: s.ns, Pod: s.pod, UpperDir: s.upperDir, UpperDirs: s.upperDirs, StartedAt: s.startedAt, LastSnap: s.lastSnap, Pending: s.pending, PendingSnap: s.pendingSnap})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(w.stateDir, ".state-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, w.statePath(s.ns, s.pod)); err != nil {
		return err
	}
	dir, err := os.Open(w.stateDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (w *Watcher) deleteState(ns, pod string) error {
	if w.stateDir == "" {
		return nil
	}
	err := os.Remove(w.statePath(ns, pod))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Restore loads watches before polling; a damaged state file is never ignored.
func (w *Watcher) Restore() error {
	if w.stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(w.stateDir, 0700); err != nil {
		return err
	}
	files, err := os.ReadDir(w.stateDir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".watch.json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(w.stateDir, f.Name()))
		if err != nil {
			return err
		}
		var d diskState
		if err = json.Unmarshal(data, &d); err != nil {
			return fmt.Errorf("invalid watch state %s: %w", f.Name(), err)
		}
		if d.Namespace == "" || d.Pod == "" || d.LastSnap == nil || filepath.Base(w.statePath(d.Namespace, d.Pod)) != f.Name() {
			return fmt.Errorf("invalid watch state %s", f.Name())
		}
		w.watches[d.Namespace+"/"+d.Pod] = &watchState{registerPending: d.RegisterPending, ns: d.Namespace, pod: d.Pod, upperDir: d.UpperDir, upperDirs: d.UpperDirs, startedAt: d.StartedAt, lastSnap: d.LastSnap, pending: d.Pending, pendingSnap: d.PendingSnap}
	}
	return nil
}
