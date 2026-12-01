package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"golang.org/x/sync/singleflight"
)

type forensicSummaryEntry struct {
	events  []store.BinaryEventSummary
	expires time.Time
}

type forensicSummaryCache struct {
	mu      sync.RWMutex
	entries map[string]forensicSummaryEntry
	sf      singleflight.Group
}

func (c *forensicSummaryCache) lookup(cluster string) ([]store.BinaryEventSummary, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[cluster]
	if !ok || !time.Now().Before(e.expires) {
		return nil, false
	}
	return e.events, true
}

func (c *forensicSummaryCache) invalidate(cluster string) {
	c.mu.Lock()
	delete(c.entries, cluster)
	c.mu.Unlock()
}

func (c *forensicSummaryCache) get(ctx context.Context, sc *store.Scoped) ([]store.BinaryEventSummary, error) {
	if events, ok := c.lookup(sc.ID()); ok {
		return events, nil
	}
	result, err, _ := c.sf.Do("forensic-summary/"+sc.ID(), func() (any, error) {
		if events, ok := c.lookup(sc.ID()); ok {
			return events, nil
		}
		qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		events, err := sc.QueryBinaryEventSummary(qctx)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.entries == nil {
			c.entries = make(map[string]forensicSummaryEntry)
		}
		c.entries[sc.ID()] = forensicSummaryEntry{
			events:  events,
			expires: time.Now().Add(30 * time.Second),
		}
		c.mu.Unlock()
		return events, nil
	})
	if err != nil {
		return nil, err
	}
	return result.([]store.BinaryEventSummary), nil
}

func registerForensicRoutes(mux *http.ServeMux, st *store.Store, watches *podwatch.Manager, authed func(http.Handler) http.Handler, fed *federation) {
	if st != nil {
		registerForensicHistoryRoutes(mux, st, authed)
	}

	mux.Handle("/v1/pod-watch", authed(mutationsRequireAdmin(fed.routeFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.URL.Query().Get("ns")
		pod := r.URL.Query().Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			sc, err := watches.GetWatch(r.Context(), ns, pod)
			if err != nil {
				sc = store.PodWatchSelection{}
			}
			json.NewEncoder(w).Encode(map[string]any{
				"syscalls": sc.Syscalls, "lsm_hooks": sc.LSMHooks, "tracepoints": sc.Tracepoints,
			})
		case http.MethodPut:
			var body store.PodWatchSelection
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}

			if len(body.Syscalls)+len(body.LSMHooks)+len(body.Tracepoints) > 13 {
				http.Error(w, `{"error":"max 13 watch events"}`, http.StatusBadRequest)
				return
			}
			if err := watches.SetWatch(r.Context(), ns, pod, body); err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			if err := watches.DeleteWatch(r.Context(), ns, pod); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))))

	mux.Handle("/v1/pod-syscall-events", authed(fed.routeFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.URL.Query().Get("ns")
		pod := r.URL.Query().Get("pod")
		podUID := r.URL.Query().Get("pod_uid")
		containerID := r.URL.Query().Get("container_id")
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		evts := watches.GetEvents(ns, pod, podUID, containerID)
		if evts == nil {
			evts = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": evts})
	})))
}

func registerForensicHistoryRoutes(mux *http.ServeMux, st *store.Store, authed func(http.Handler) http.Handler) {
	var summaryCache forensicSummaryCache
	mux.Handle("/v1/selected-runtime-events", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet { http.Error(w, "method not allowed", http.StatusMethodNotAllowed); return }
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events, err := st.Cluster(clusterctx.ForRead(r)).QuerySelectedRuntimeEvents(r.Context(), limit)
		if err != nil { http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError); return }
		if events == nil { events = []json.RawMessage{} }
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"events": events})
	})))

	mux.Handle("/v1/binary-events", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events, err := st.Cluster(clusterctx.ForRead(r)).QueryBinaryExecEvents(r.Context(), store.BinaryExecQuery{
			Namespace: r.URL.Query().Get("namespace"),
			Pod:       r.URL.Query().Get("pod"),
			PodUID:    r.URL.Query().Get("pod_uid"),
			Limit:     limit,
		})
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		if events == nil {
			events = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": events, "total": len(events)})
	})))

	mux.Handle("/v1/forensic-summary", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		summary, err := summaryCache.get(r.Context(), st.Cluster(clusterctx.ForRead(r)))
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"events": summary})
	})))

	mux.Handle("/v1/forensic-events/clear", authed(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ns, pod := r.URL.Query().Get("ns"), r.URL.Query().Get("pod")
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		deleted, err := st.Cluster(clusterctx.ForRead(r)).DeletePodEvents(r.Context(), ns, pod)
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		summaryCache.invalidate(clusterctx.ForRead(r))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"runtime_deleted": deleted.Runtime,
			"anomaly_deleted": deleted.Anomaly,
		})
	}))))

	mux.Handle("/v1/forensic-events", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ns, pod := r.URL.Query().Get("ns"), r.URL.Query().Get("pod")
		podUID := r.URL.Query().Get("pod_uid")
		containerID := r.URL.Query().Get("container_id")
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		scope := st.Cluster(clusterctx.ForRead(r))
		selected, err := scope.GetPodWatch(r.Context(), ns, pod)
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		sinceID, _ := strconv.ParseInt(r.URL.Query().Get("since_id"), 10, 64)
		beforeID, _ := strconv.ParseInt(r.URL.Query().Get("before_id"), 10, 64)
		page, err := scope.QueryFilteredBinaryEvents(r.Context(), store.ForensicEventQuery{
			Namespace: ns, Pod: pod, PodUID: podUID, ContainerID: containerID,
			Syscalls: store.WatchedSyscalls(selected), SinceID: sinceID, BeforeID: beforeID,
		})
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"events": page.Events, "next_since_id": page.NextID, "has_more": page.HasMore,
			"has_older": page.HasOlder, "older_cursor": page.OlderCursor,
		})
	})))

	mux.Handle("/v1/forensic-watches", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		watches, err := st.Cluster(clusterctx.ForRead(r)).ListActiveForensicWatches(r.Context())
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"watches": watches})
	})))
}
