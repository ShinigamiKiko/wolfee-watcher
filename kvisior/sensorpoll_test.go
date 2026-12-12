package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/hub"
)

func TestSensorSnapshotViaEdge(t *testing.T) {
	var count int
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		if r.URL.Path != "/edge/sensor/api/snapshot" || r.Header.Get(clusterctx.Header) != "test-cluster" || r.Header.Get(federatedRoleHeader) != "ro" || r.Header.Get(federationTokenHeader) != "test-federation" {
			t.Errorf("wrong edge route or identity")
			http.Error(w, "bad request", 400)
			return
		}
		if count == 1 {
			w.Header().Set("ETag", `"v1"`)
			w.Write([]byte(`{"pods":[]}`))
			return
		}
		if r.Header.Get("If-None-Match") != `"v1"` {
			t.Error("missing revalidation")
		}
		if count == 2 {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write([]byte("<invalid>"))
	}))
	defer upstream.Close()
	f := &federation{token: "test-federation", transport: upstream.Client().Transport}
	h := hub.New(4)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var tag string
	for i := 1; i <= 3; i++ {
		v, err := f.fetchSensor(ctx, "test-cluster", upstream.URL+"/edge", tag, h)
		if i == 3 {
			if err == nil {
				t.Error("accepted invalid snapshot")
			}
			break
		}
		if err != nil || v != `"v1"` {
			t.Fatalf("request %d failed: %s %v", i, v, err)
		}
		tag = v
	}
	got := h.Latest("sensor_snapshot")
	if len(got) != 1 || got[0].Cluster != "test-cluster" || string(got[0].Data) != `{"pods":[]}` {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
}

func TestIdleStreamOpensImmediately(t *testing.T) {
	srv := httptest.NewServer(hub.New(1))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("missing SSE headers")
	}
}
