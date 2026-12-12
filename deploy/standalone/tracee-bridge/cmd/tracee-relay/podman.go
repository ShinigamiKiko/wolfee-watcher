package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Only the node's external inventory can positively identify Podman. An
// absent, stale or malformed inventory passes everything on to the bridge.
type podmanFilter struct {
	path       string
	checked    time.Time
	validUntil time.Time
	ids        map[string]struct{}
	skipped    atomic.Uint64
}

func (f *podmanFilter) refresh(now time.Time) {
	if f.path == "" || now.Sub(f.checked) < time.Second {
		return
	}
	f.checked = now
	f.ids = nil
	in, err := os.Open(f.path)
	if err != nil {
		return
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil || !st.Mode().IsRegular() || st.ModTime().After(now) || now.Sub(st.ModTime()) >= 2*time.Minute {
		return
	}
	const maxSize = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(in, maxSize+1))
	if err != nil || len(raw) > maxSize {
		return
	}
	ids := make(map[string]struct{})
	for _, line := range strings.Split(string(raw), "\n") {
		id := strings.TrimSpace(line)
		if id == "" {
			continue
		}
		if _, err := hex.DecodeString(id); len(id) != 64 || err != nil {
			log.Print("invalid Podman inventory; preserving all events")
			return
		}
		ids[id] = struct{}{}
	}
	f.ids = ids
	f.validUntil = st.ModTime().Add(2 * time.Minute)
}

func (f *podmanFilter) exclude(line []byte) bool {
	if f.path == "" {
		return false
	}
	now := time.Now()
	f.refresh(now)
	if len(f.ids) == 0 || !now.Before(f.validUntil) {
		return false
	}
	var ev struct {
		ContainerID                   string `json:"containerId"`
		Container                     struct{ ID string }
		PodName, PodNamespace, PodUID string
		Kubernetes                    struct{ PodName, PodNamespace, PodUID string }
	}
	if json.Unmarshal(line, &ev) != nil || ev.PodName != "" || ev.PodNamespace != "" || ev.PodUID != "" ||
		ev.Kubernetes.PodName != "" || ev.Kubernetes.PodNamespace != "" || ev.Kubernetes.PodUID != "" {
		return false
	}
	id := ev.ContainerID
	if id == "" {
		id = ev.Container.ID
	} else if ev.Container.ID != "" && ev.Container.ID != id {
		return false
	}
	if _, ok := f.ids[id]; !ok {
		return false
	}
	f.skipped.Add(1)
	return true
}
