package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

type forensicSummary struct {
	Events    []store.BinaryEventSummary `json:"events"`
	Anomalies []store.AnomalyCount       `json:"anomalies"`
}
type forensicSummaryEntry struct {
	value   *forensicSummary
	expires time.Time
	pending chan struct{}
	err     error
}
type forensicSummaryCache struct {
	mu      sync.Mutex
	entries map[string]*forensicSummaryEntry
}

func (c *forensicSummaryCache) invalidate(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
}
func (c *forensicSummaryCache) get(ctx context.Context, id string, load func(context.Context) (*forensicSummary, error)) (*forensicSummary, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*forensicSummaryEntry)
	}
	e := c.entries[id]
	if e == nil {
		e = &forensicSummaryEntry{}
		c.entries[id] = e
	}
	if e.pending == nil && !time.Now().Before(e.expires) {
		e.pending = make(chan struct{})
		go func() {
			qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			value, err := load(qctx)
			c.mu.Lock()
			defer c.mu.Unlock()
			e.err = err
			if err == nil {
				e.value = value
				e.expires = time.Now().Add(30 * time.Second)
			} else {
				e.expires = time.Now().Add(3 * time.Second)
			}
			close(e.pending)
			e.pending = nil
		}()
	}
	value, err, pending := e.value, e.err, e.pending
	c.mu.Unlock()
	// Keep warm reads non-blocking during a refresh. Once a refresh has
	// failed, report unavailability until a successful replacement exists.
	if value != nil && err == nil {
		return value, nil
	}
	if pending == nil {
		if err != nil {
			return nil, err
		}
		return value, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-pending:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.err != nil {
		return nil, e.err
	}
	return e.value, nil
}

// Include the original single-ID fields for older clients. Preserve order
// when combining them with a pod's full list of container IDs.
func podContainers(q url.Values) (string, []string) {
	var ids []string
	seen := map[string]bool{}
	for _, id := range append([]string{q.Get("container_id"), q.Get("containerID")}, strings.Split(q.Get("container_ids"), ",")...) {
		id = strings.TrimSpace(id)
		if _, v, ok := strings.Cut(id, "://"); ok {
			id = v
		}
		if id != "" && !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	if len(ids) == 0 {
		return "", nil
	}
	return ids[0], ids[1:]
}

type forensicWatch interface {
	GetWatch(context.Context, string, string) (store.PodWatchSelection, error)
	SetWatch(context.Context, string, string, store.PodWatchSelection) error
	DeleteWatch(context.Context, string, string) error
	WatchHistory(string, string, string, string, ...string) ([]json.RawMessage, bool, bool)
	ClearEventsAt(string, string, string, string, time.Time, ...string)
}

func registerForensicRoutes(mux *http.ServeMux, st *store.Store, localWatches forensicWatch, authed func(http.Handler) http.Handler, fed *federation, clusters map[string]bool, edgeWatches map[string]*podwatch.Manager) {
	watchFor := func(r *http.Request) forensicWatch {
		if p := edgeWatches[clusterctx.ForRead(r)]; p != nil {
			return p
		}
		return localWatches
	}
	route := func(h func(http.ResponseWriter, *http.Request, forensicWatch)) http.Handler {
		return fed.queueRoute(clusters, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h(w, r, watchFor(r))
		}))
	}
	if st != nil {
		registerForensicHistoryRoutes(mux, st, authed, watchFor)
	}

	mux.Handle("/v1/pod-watch", authed(mutationsRequireAdmin(route(func(w http.ResponseWriter, r *http.Request, watches forensicWatch) {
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
				http.Error(w, "watch database unavailable", http.StatusServiceUnavailable)
				return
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

			const perFamily = 6
			if len(body.Syscalls) > perFamily || len(body.LSMHooks) > perFamily || len(body.Tracepoints) > perFamily {
				http.Error(w, `{"error":"select up to 6 syscalls, 6 LSM hooks and 6 tracepoints per pod"}`, http.StatusBadRequest)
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

	mux.Handle("/v1/pod-syscall-events", authed(route(func(w http.ResponseWriter, r *http.Request, watches forensicWatch) {
		ns := r.URL.Query().Get("ns")
		pod := r.URL.Query().Get("pod")
		podUID := r.URL.Query().Get("pod_uid")
		containerID, more := podContainers(r.URL.Query())
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		var evts []json.RawMessage
		var replaying, partial bool
		if podUID != "" || containerID != "" {
			evts, replaying, partial = watches.WatchHistory(ns, pod, podUID, containerID, more...)
		}
		if evts == nil {
			evts = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": evts, "replaying": replaying, "partial": partial})
	})))
}

func registerForensicHistoryRoutes(mux *http.ServeMux, st *store.Store, authed func(http.Handler) http.Handler, watchFor func(*http.Request) forensicWatch) {
	var summaryCache forensicSummaryCache
	mux.Handle("/v1/selected-runtime-events", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events, err := st.Cluster(clusterctx.ForRead(r)).QuerySelectedRuntimeEvents(r.Context(), limit)
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		if events == nil {
			events = []json.RawMessage{}
		}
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

	mux.Handle("GET /v1/forensics/pod-stats", authed(podStatsHandler(st)))
	mux.Handle("/v1/forensic-summary", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		scope := st.Cluster(clusterctx.ForRead(r))
		summary, err := summaryCache.get(r.Context(), scope.ID(), func(ctx context.Context) (*forensicSummary, error) {
			events, err := scope.QueryBinaryEventSummary(ctx)
			if err != nil {
				return nil, err
			}
			counts, err := scope.QueryForensicAnomalyCounts(ctx)
			if err != nil {
				return nil, err
			}
			return &forensicSummary{Events: events, Anomalies: counts}, nil
		})
		if err != nil {
			http.Error(w, "summary unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(summary)
	})))

	mux.Handle("GET /v1/forensic-anomalies", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("ns") == "" || q.Get("pod") == "" {
			http.Error(w, "ns and pod required", 400)
			return
		}
		before, err := strconv.ParseInt(q.Get("before"), 10, 64)
		if q.Has("before") && (err != nil || before < 0) {
			http.Error(w, "invalid cursor", 400)
			return
		}
		first, more := podContainers(q)
		rows, err := st.Cluster(clusterctx.ForRead(r)).QueryPodAnomalies(r.Context(), q.Get("ns"), q.Get("pod"), q.Get("pod_uid"), q.Get("pod_ip"), before, append([]string{first}, more...)...)
		if err != nil {
			http.Error(w, "history unavailable", 500)
			return
		}
		if rows == nil {
			rows = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": rows})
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
		podUID := r.URL.Query().Get("pod_uid")
		containerID, more := podContainers(r.URL.Query())
		if podUID == "" && containerID == "" {
			http.Error(w, `{"error":"pod_uid or container_id required"}`, http.StatusBadRequest)
			return
		}
		deleted, err := st.Cluster(clusterctx.ForRead(r)).DeletePodEvents(r.Context(), ns, pod, podUID, containerID, more...)
		if err != nil {
			http.Error(w, `{"error":"database error"}`, http.StatusInternalServerError)
			return
		}
		if watchFor != nil {
			if watches := watchFor(r); watches != nil {
				watches.ClearEventsAt(ns, pod, podUID, containerID, deleted.ClearedAt, more...)
			}
		}
		summaryCache.invalidate(st.Cluster(clusterctx.ForRead(r)).ID())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"runtime_deleted": deleted.Runtime, "cleared_at": deleted.ClearedAt,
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
		containerID, more := podContainers(r.URL.Query())
		if ns == "" || pod == "" {
			http.Error(w, `{"error":"ns and pod required"}`, http.StatusBadRequest)
			return
		}
		scope := st.Cluster(clusterctx.ForRead(r))
		// Rows were selected at capture time. Disabling a watch preserves its history.
		sinceID, _ := strconv.ParseInt(r.URL.Query().Get("since_id"), 10, 64)
		beforeID, _ := strconv.ParseInt(r.URL.Query().Get("before_id"), 10, 64)
		page, err := scope.QueryFilteredBinaryEvents(r.Context(), store.ForensicEventQuery{
			Namespace: ns, Pod: pod, PodUID: podUID, ContainerID: containerID, ContainerIDs: more, PodIP: r.URL.Query().Get("pod_ip"),
			SinceID: sinceID, BeforeID: beforeID,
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
