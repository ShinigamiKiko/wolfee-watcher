package podterminal

import (
	"context"
	"encoding/json"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"net/http"
	"time"
)

// Snapshots deliberately omit container statuses. Resolve the live IDs under
// the same Kubernetes identity used for exec, and check them again at start.
func (s *Service) Containers(w http.ResponseWriter, r *http.Request, user string) {
	q := r.URL.Query()
	t := target{ns: q.Get("ns"), pod: q.Get("pod"), uid: q.Get("uid")}
	if !s.Allowed(user, t.ns) || len(validation.IsDNS1123Subdomain(t.pod)) != 0 || t.uid == "" {
		http.Error(w, "invalid target", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	k, err := s.runner(user)
	if err != nil {
		http.Error(w, "Kubernetes unavailable", http.StatusServiceUnavailable)
		return
	}
	p, err := k.pod(ctx, t)
	if err != nil {
		http.Error(w, "cannot read this pod", http.StatusForbidden)
		return
	}
	if string(p.UID) != t.uid || p.DeletionTimestamp != nil || p.Status.Phase != v1.PodRunning {
		http.Error(w, "pod is no longer running", http.StatusConflict)
		return
	}
	type container struct {
		Name  string `json:"name"`
		ID    string `json:"id"`
		Image string `json:"image"`
	}
	live := []container{}
	for _, c := range p.Status.ContainerStatuses {
		if c.State.Running != nil && c.ContainerID != "" {
			live = append(live, container{c.Name, c.ContainerID, c.Image})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "containers": live})
}
