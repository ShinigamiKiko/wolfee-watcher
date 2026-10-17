package main

import (
	"encoding/json"
	"net/http"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func registerHoneypotRoutes(mux *http.ServeMux, st *store.Store, authed func(http.Handler) http.Handler) {
	mux.Handle("/v1/honeypot-hidden", authed(mutationsRequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
			return
		}
		ns := r.URL.Query().Get("ns")
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			if ns == "" || name == "" {
				http.Error(w, `{"error":"ns and name required"}`, http.StatusBadRequest)
				return
			}
			ids, err := st.Cluster(clusterctx.ForRead(r)).HiddenHoneypotEvents(r.Context(), ns, name)
			if err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
				return
			}
			if ids == nil {
				ids = []string{}
			}
			json.NewEncoder(w).Encode(map[string]any{"ids": ids})
		case http.MethodPost:
			var body struct {
				NS   string `json:"ns"`
				Name string `json:"name"`
				ID   string `json:"id"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}
			if body.NS == "" || body.Name == "" || body.ID == "" {
				http.Error(w, `{"error":"ns, name and id required"}`, http.StatusBadRequest)
				return
			}
			if err := st.Cluster(clusterctx.ForRead(r)).HideHoneypotEvent(r.Context(), body.NS, body.Name, body.ID); err != nil {
				http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))))

	mux.Handle("/v1/honeypot-events", authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, `{"error":"postgresql not configured"}`, http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ns := r.URL.Query().Get("ns")
		name := r.URL.Query().Get("name")
		if ns == "" || name == "" {
			http.Error(w, `{"error":"ns and name required"}`, http.StatusBadRequest)
			return
		}
		events, err := st.Cluster(clusterctx.ForRead(r)).ListHoneypotEvents(r.Context(), ns, name)
		if err != nil {
			http.Error(w, `{"error":"db error"}`, http.StatusInternalServerError)
			return
		}
		if events == nil {
			events = []json.RawMessage{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"events": events, "total": len(events)})
	})))
}
