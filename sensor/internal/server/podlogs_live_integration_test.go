package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func TestLivePodLogsFromKubernetes(t *testing.T) {
	if os.Getenv("SENSOR_LIVE_LOG_TEST") == "" {
		t.Skip("set SENSOR_LIVE_LOG_TEST=1 to read a real pod log through the Kubernetes API")
	}
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		kubeconfig = "/root/.kube/config"
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{client: client}
	req := httptest.NewRequest(http.MethodGet, "/api/pods/default/postgres-0/logs?container=postgresql&tail=5", nil)
	rec := httptest.NewRecorder()
	s.handlePodLogs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Source string `json:"source"`
		Logs   string `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Source != "kubelet" || strings.TrimSpace(body.Logs) == "" {
		t.Fatalf("unexpected live response: source=%q logBytes=%d", body.Source, len(body.Logs))
	}
}
