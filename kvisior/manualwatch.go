package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

// Only an authenticated Watch click and a matching agent acknowledgement
// enable recording. Anomaly requests and agent retries cannot opt a pod in.
func manualWatchHandler(st *store.Store, next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("source") != "" {
			next.ServeHTTP(w, r)
			return
		}
		ns, pod, cluster := r.PathValue("ns"), r.PathValue("pod"), clusterctx.ForRead(r)
		// Hold the small JSON reply until the hub has persisted the selection.
		r.Header.Set("Accept-Encoding", "identity")
		reply := httptest.NewRecorder()
		next.ServeHTTP(reply, r)
		if reply.Code < 200 || reply.Code >= 300 {
			http.Error(w, "watcher could not start observation", reply.Code)
			return
		}
		var ack struct {
			OK      bool
			NS, Pod string
		}
		if json.Unmarshal(reply.Body.Bytes(), &ack) != nil || !ack.OK || ack.NS != ns || ack.Pod != pod {
			http.Error(w, "invalid watch acknowledgement", http.StatusBadGateway)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := st.Cluster(cluster).UpsertForensicWatch(ctx, ns, pod, "manual"); err != nil {
			http.Error(w, "cannot enable FS Diff", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply.Body.Bytes())
	}
}
