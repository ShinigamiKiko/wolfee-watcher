package push

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/podindex"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func (h *Handler) HandleHoneypotEvents(w http.ResponseWriter, r *http.Request) {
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
		var ev honeypotEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			continue
		}
		ev.ID = honeypotEventID(ev)
		ev.ClientSnapshot = h.resolveClient(clusterctx.ForPush(r), ev.SrcIP, time.Now())

		enriched, err := json.Marshal(ev)
		if err != nil {
			enriched = raw
		}
		if ev.HoneypotName != "" && ev.Namespace != "" {
			ns, name, id, ts := ev.Namespace, ev.HoneypotName, ev.ID, ev.Timestamp
			data := append(json.RawMessage(nil), enriched...)
			if !h.syncWrite(w, r, "honeypot event", func(ctx context.Context) error {
				return h.cluster(r).WriteHoneypotEvent(ctx, ns, name, id, ts, data)
			}) {
				return
			}
			if ev.ClientSnapshot == nil && ev.SrcIP != "" && h.pending != nil {
				h.pending.add(pendingClient{cluster: clusterctx.ForPush(r), ns: ns, honeypot: name, id: id, ip: ev.SrcIP, at: time.Now()})
			}
		}
		h.hub.Publish(hub.Event{Cluster: clusterctx.ForPush(r), Type: "honeypot_event", Data: enriched})
		slog.Info("honeypot_hit",
			"component", "kvisior/push",
			"honeypot", ev.HoneypotName,
			"src_ip", ev.SrcIP,
			"server", ev.Server)
	}
	w.WriteHeader(http.StatusNoContent)
}

type honeypotEvent struct {
	ID           string `json:"id"`
	HoneypotID   string `json:"honeypotId,omitempty"`
	HoneypotName string `json:"honeypotName"`
	Namespace    string `json:"namespace"`
	Kind         string `json:"kind,omitempty"`
	Service      string `json:"service,omitempty"`
	Pod          string `json:"pod,omitempty"`
	Timestamp    string `json:"timestamp"`
	Server       string `json:"server"`
	SrcIP        string `json:"src_ip"`
	SrcPort      string `json:"src_port"`
	DestIP       string `json:"dest_ip,omitempty"`
	DestPort     string `json:"dest_port"`
	Action       string `json:"action"`
	Status       string `json:"status,omitempty"`
	Data         string `json:"data,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`

	ClientSnapshot *podindex.Client `json:"client_snapshot,omitempty"`
}

func honeypotEventID(ev honeypotEvent) string {
	raw := strings.Join([]string{
		ev.Timestamp, ev.Server, ev.SrcIP, ev.SrcPort,
		ev.DestIP, ev.DestPort, ev.Action, ev.Status,
		ev.Data, ev.Username, ev.Password,
	}, "\x1f")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (h *Handler) HandleHoneypotRegistry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Op     string               `json:"op"`
		ID     string               `json:"id"`
		Record store.HoneypotRecord `json:"record"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), writeRequestTimout)
	defer cancel()
	var err error
	switch body.Op {
	case "register":
		if body.Record.ID == "" || body.Record.Namespace == "" || body.Record.Name == "" || body.Record.WorkloadUID == "" {
			http.Error(w, "record needs id, namespace, name and workloadUid", http.StatusBadRequest)
			return
		}
		err = h.cluster(r).RegisterHoneypot(ctx, body.Record)
	case "unregister":
		if body.ID == "" {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		err = h.cluster(r).UnregisterHoneypot(ctx, body.ID)
	default:
		http.Error(w, "op must be register or unregister", http.StatusBadRequest)
		return
	}
	if err != nil {
		slog.Error("honeypot_registry_write_failed", "component", "kvisior/push", "op", body.Op, "error", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	slog.Info("honeypot_registry_updated", "component", "kvisior/push", "op", body.Op,
		"cluster", clusterctx.ForPush(r), "namespace", body.Record.Namespace, "name", body.Record.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleHoneypotRegistryPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	items, err := h.cluster(r).ListHoneypotRegistry(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
}
