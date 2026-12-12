package push

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/auditengine"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/podindex"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
)

type sysViolSSE struct {
	rules.Violation
	Fingerprint string `json:"fingerprint"`
}

const maxConcurrentWrites = 50

const (
	maxPushBody        = 16 << 20
	maxSnapshotBody    = 64 << 20
	writeAcquireWait   = 2 * time.Second
	writeRequestTimout = 15 * time.Second
)

type Handler struct {
	hub      hub.Publisher
	localHub hub.Publisher
	audit    *auditengine.Engine
	store    *store.Store
	writeSem chan struct{}
	pods     *podindex.Index
	pending  *clientQueue
}

func (h *Handler) SetPodIndex(ctx context.Context, idx *podindex.Index) {
	h.pods = idx
	h.pending = newClientQueue()
	go h.resolveLater(ctx)
}

func (h *Handler) resolveClient(cluster, ip string, at time.Time) *podindex.Client {
	if h.pods == nil || ip == "" {
		return nil
	}
	if c, ok := h.pods.Lookup(cluster, ip, at); ok {
		return &c
	}
	if !clusterctx.Hub() && cluster != clusterctx.Local() {
		if c, ok := h.pods.Lookup(clusterctx.Local(), ip, at); ok {
			return &c
		}
	}
	return nil
}

func New(pub, local hub.Publisher, audit *auditengine.Engine, st *store.Store) *Handler {
	return &Handler{
		hub:      pub,
		localHub: local,
		audit:    audit,
		store:    st,
		writeSem: make(chan struct{}, maxConcurrentWrites),
	}
}

func (h *Handler) cluster(r *http.Request) *store.Scoped {
	id := clusterctx.ForPush(r)
	h.store.EnsureClusterCached(id)
	return h.store.Cluster(id)
}

func (h *Handler) syncWrite(w http.ResponseWriter, r *http.Request, what string, fn func(context.Context) error) bool {
	if h.store == nil {
		http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
		return false
	}

	acquireCtx, cancelAcquire := context.WithTimeout(r.Context(), writeAcquireWait)
	defer cancelAcquire()
	select {
	case h.writeSem <- struct{}{}:
		defer func() { <-h.writeSem }()
	case <-acquireCtx.Done():
		slog.Warn("push_write_backlog_full",
			"component", "kvisior/push",
			"kind", what,
			"inflight", len(h.writeSem),
			"limit", cap(h.writeSem),
			"error", acquireCtx.Err())
		http.Error(w, `{"error":"write backlog full"}`, http.StatusServiceUnavailable)
		return false
	}

	ctx, cancel := context.WithTimeout(r.Context(), writeRequestTimout)
	defer cancel()
	if err := fn(ctx); err != nil {
		// The same payload cannot fix a PostgreSQL data exception on retry.
		// Returning 400 lets the agent isolate the rejected member before ACK.
		if ctx.Err() == nil && store.IsDataError(err) {
			slog.Warn("push_payload_rejected", "component", "kvisior/push", "kind", what)
			http.Error(w, "invalid payload value", http.StatusBadRequest)
			return false
		}
		slog.Error("push_persist_failed",
			"component", "kvisior/push",
			"kind", what,
			"timeout", ctx.Err() != nil,
			"error", err)
		if ctx.Err() != nil {
			http.Error(w, `{"error":"write timeout"}`, http.StatusServiceUnavailable)
			return false
		}
		http.Error(w, `{"error":"write failed"}`, http.StatusInternalServerError)
		return false
	}
	return true
}

func (h *Handler) HandleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPushBody)
	var body struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	matcher, err := h.store.Cluster(clusterctx.ForPush(r)).RuntimeMatcher(r.Context())
	if err != nil {
		http.Error(w, "policy store unavailable", http.StatusServiceUnavailable)
		return
	}
	for _, raw := range body.Events {
		var ev map[string]any
		if err := json.Unmarshal(raw, &ev); err != nil || ev == nil {
			http.Error(w, "invalid runtime event", http.StatusBadRequest)
			return
		}
		{
			sc, _ := ev["syscall"].(string)
			matches := matcher.Match(ev)
			if rules.IsBinaryExec(sc) || len(matches) > 0 {
				var stored json.RawMessage
				if !h.syncWrite(w, r, "selected runtime event", func(ctx context.Context) error {
					var err error
					stored, err = h.cluster(r).PersistSelectedRuntimeEvent(ctx, raw)
					return err
				}) {
					return
				}
				if len(stored) > 0 {
					h.hub.Publish(hub.Event{Cluster: clusterctx.ForPush(r), Type: "tracee_event", Data: stored})
				}
			}
			for _, v := range matches {
				ns, _ := ev["namespace"].(string)
				pod, _ := ev["pod"].(string)
				node, _ := ev["node"].(string)
				fp := store.Fingerprint(clusterctx.ForPush(r), v.RuleID, ns, pod, node)
				ruleID, ruleName, sev := v.RuleID, v.Rule, v.Sev
				rawCopy := append(json.RawMessage(nil), raw...)
				var publish bool
				if !h.syncWrite(w, r, "syscall violation", func(ctx context.Context) error {
					var err error
					publish, err = h.cluster(r).WriteViolationAt(ctx, "syscall", ruleID, ruleName, sev, ns, pod, fp, rawCopy, runtimepolicy.EventTime(ev, time.Time{}))
					return err
				}) {
					return
				}
				if !publish {
					continue
				}
				sseData, _ := json.Marshal(sysViolSSE{Violation: v, Fingerprint: fp})
				h.hub.Publish(hub.Event{Cluster: clusterctx.ForPush(r), Type: "violation", Data: sseData})
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleAnomalyEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPushBody)
	var body struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for _, raw := range body.Events {
		h.hub.Publish(hub.Event{Cluster: clusterctx.ForPush(r), Type: "anomaly_event", Data: raw})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleAlertRules(w http.ResponseWriter, r *http.Request) {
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
	rules, err := h.store.LoadAlertRules(ctx, r.URL.Query().Get("detType"))
	if err != nil {
		http.Error(w, `{"error":"query failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"policies": rules})
}
