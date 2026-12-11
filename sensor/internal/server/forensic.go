package server

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/wolfee-watcher/pkg/mtls"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
)

func (s *Server) handleNodeRoutes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/nodes/"), "/")
	if len(parts) != 2 {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"error": "use /api/nodes/{name}/events"})
		return
	}
	nodeName, action := parts[0], parts[1]
	switch action {
	case "events":
		s.handleNodeEvents(w, r, nodeName)
	default:
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"error": "unknown action: " + action})
	}
}

func (s *Server) handleNodeEvents(w http.ResponseWriter, r *http.Request, nodeName string) {
	sel := "involvedObject.name=" + nodeName + ",involvedObject.kind=Node"
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	evList, err := s.client.CoreV1().Events("").List(ctx, metav1.ListOptions{FieldSelector: sel})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	type evRow struct {
		Time    string `json:"time"`
		Type    string `json:"type"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
		Count   int32  `json:"count"`
		Source  string `json:"source"`
	}
	rows := make([]evRow, 0, len(evList.Items))
	for _, e := range evList.Items {
		rows = append(rows, evRow{Time: eventTimestamp(e), Type: e.Type, Reason: e.Reason, Message: e.Message, Count: e.Count, Source: e.Source.Component})
	}
	json.NewEncoder(w).Encode(map[string]any{"node": nodeName, "events": rows, "fetchedAt": time.Now().UTC().Format(time.RFC3339Nano)})
}

func eventTimestamp(e corev1.Event) string {
	if !e.LastTimestamp.IsZero() {
		return e.LastTimestamp.UTC().Format(time.RFC3339)
	}
	if !e.EventTime.IsZero() {
		return e.EventTime.UTC().Format(time.RFC3339)
	}
	return ""
}

func (s *Server) handleForensicWatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	slog.Debug("forensic_watch_request", "component", "sensor/forensic", "path", r.URL.Path, "method", r.Method)
	ns, pod, ok := parseForensicTarget(strings.TrimPrefix(r.URL.Path, "/sensor"), "/api/forensic/watch/")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"error": "use /api/forensic/watch/{ns}/{pod}"})
		return
	}
	switch r.Method {
	case http.MethodPost:
		path := "watch/" + ns + "/" + pod
		if source := r.URL.Query().Get("source"); source != "" {
			path += "?source=" + url.QueryEscape(source)
		}
		s.proxyToForensicWatcher(w, r, ns, pod, path, http.MethodPost)
	case http.MethodDelete:
		s.proxyToForensicWatcher(w, r, ns, pod, "unwatch/"+ns+"/"+pod, http.MethodDelete)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(map[string]any{"error": "use POST to start or DELETE to stop a watch"})
	}
}

func (s *Server) handleForensicDiff(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ns, pod, ok := parseForensicTarget(strings.TrimPrefix(r.URL.Path, "/sensor"), "/api/forensic/diff/")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"error": "use /api/forensic/diff/{ns}/{pod}"})
		return
	}
	s.proxyToForensicWatcher(w, r, ns, pod, "diff/"+ns+"/"+pod, http.MethodGet)
}

func (s *Server) handleForensicTar(w http.ResponseWriter, r *http.Request) {
	slog.Debug("forensic_tar_request", "component", "sensor/forensic", "path", r.URL.Path)
	ns, pod, ok := parseForensicTarget(strings.TrimPrefix(r.URL.Path, "/sensor"), "/api/forensic/tar/")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.proxyToForensicWatcher(w, r, ns, pod, "tar/"+ns+"/"+pod, http.MethodGet)
}

func parseForensicTarget(path, prefix string) (string, string, bool) {
	parts := strings.Split(strings.TrimPrefix(path, prefix), "/")
	slog.Debug("forensic_path_parsed", "component", "sensor/forensic", "path", path, "parts", parts, "count", len(parts))
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func (s *Server) proxyToForensicWatcher(w http.ResponseWriter, r *http.Request, ns, pod, path, method string) {
	s.mu.RLock()
	nodeName, ok := s.podNode[ns+"/"+pod]
	ready := s.podNode != nil
	s.mu.RUnlock()
	if !ok && s.client != nil {
		obj, err := s.client.CoreV1().Pods(ns).Get(r.Context(), pod, metav1.GetOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			http.Error(w, "pod lookup unavailable", http.StatusServiceUnavailable)
			return
		}
		if err == nil {
			nodeName, ok = obj.Spec.NodeName, true
		}
		ready = true
	}
	if !ready {
		http.Error(w, "snapshot not ready", http.StatusServiceUnavailable)
		return
	}
	if !ok {
		http.Error(w, "pod not found", 404)
		return
	}
	if nodeName == "" {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]any{"error": "pod has not been scheduled on a node"})
		return
	}
	path = replaceForensicPod(path, pod)
	watcherIP, err := s.findForensicWatcherIP(r.Context(), nodeName)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("forensic-watcher not found on node %s: %v", nodeName, err)})
		return
	}
	targetURL := fmt.Sprintf("https://%s:9090/%s", watcherIP, path)
	slog.Debug("forensic_proxying", "component", "sensor/forensic", "target", targetURL)
	proxyReq, err := http.NewRequestWithContext(r.Context(), method, targetURL, r.Body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	resp, err := s.httpClient.Do(proxyReq)
	if err != nil {
		slog.Error("forensic_proxy_failed", "component", "sensor/forensic", "error", err)
		w.WriteHeader(http.StatusBadGateway)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	copyResponseHeaders(w, resp)
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		slog.Warn("forensic_stream_broken", "component", "sensor/forensic", "error", err)
	}
}

func replaceForensicPod(path, pod string) string {
	query := ""
	if i := strings.IndexByte(path, '?'); i >= 0 {
		query = path[i:]
		path = path[:i]
	}
	parts := strings.Split(path, "/")
	if len(parts) > 0 {
		parts[len(parts)-1] = pod
	}
	return strings.Join(parts, "/") + query
}

func copyResponseHeaders(w http.ResponseWriter, resp *http.Response) {
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
}

func (s *Server) startWatcherIndex() {
	if s.client == nil {
		return
	}
	f := informers.NewSharedInformerFactoryWithOptions(s.client, 0, informers.WithNamespace(mtls.Namespace()), informers.WithTweakListOptions(func(opts *metav1.ListOptions) { opts.LabelSelector = "app=forensic-watcher" }))
	i := f.Core().V1().Pods().Informer()
	if err := i.AddIndexers(cache.Indexers{"node": func(obj any) ([]string, error) { p := obj.(*corev1.Pod); return []string{p.Spec.NodeName}, nil }}); err != nil {
		return
	}
	s.watcherPods = i
	f.Start(s.ctx.Done())
}

func (s *Server) findForensicWatcherIP(ctx context.Context, nodeName string) (string, error) {
	if i := s.watcherPods; i != nil && i.HasSynced() {
		items, err := i.GetIndexer().ByIndex("node", nodeName)
		if err != nil {
			return "", err
		}
		for _, obj := range items {
			p := obj.(*corev1.Pod)
			if p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning && p.Status.PodIP != "" {
				return p.Status.PodIP, nil
			}
		}
		return "", fmt.Errorf("no running forensic-watcher on node %s", nodeName)
	}

	pods, err := s.client.CoreV1().Pods(mtls.Namespace()).List(ctx, metav1.ListOptions{
		LabelSelector: "app=forensic-watcher",
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		return "", err
	}
	for _, p := range pods.Items {
		if p.Status.Phase == corev1.PodRunning && p.Status.PodIP != "" {
			return p.Status.PodIP, nil
		}
	}
	return "", fmt.Errorf("no running forensic-watcher on node %s", nodeName)
}
