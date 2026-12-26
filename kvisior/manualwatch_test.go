package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/agentwire"
	"github.com/wolfee-watcher/kvisior/internal/clusterctx"
	"github.com/wolfee-watcher/kvisior/internal/push"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func TestDiffControlRoutes(t *testing.T) {
	routes := agentHandlers(push.New(nil, nil, nil, nil), nil, nil)
	for _, path := range []string{"/internal/push/forensic", "/internal/push/forensic-v2"} {
		if !agentwire.ValidControl("POST", path) || agentwire.ValidControl("GET", path) || agentwire.ValidWrite("POST", path) {
			t.Fatalf("unexpected routing for %s", path)
		}
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader("{}")))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	if agentwire.ValidControl("POST", "/internal/push/logs-v4") {
		t.Fatal("enabled container log delivery")
	}
}

func TestManualWatchDiffDelivery(t *testing.T) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable migrated PostgreSQL")
	}
	ctx := t.Context()
	st, err := store.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := fmt.Sprintf("diff-%d", time.Now().UnixNano())
	for _, cluster := range []string{id, id + "-other"} {
		if err := st.EnsureCluster(ctx, cluster); err != nil {
			t.Fatal(err)
		}
	}
	routes := agentHandlers(push.New(nil, nil, nil, st), st, nil)
	send := func(cluster, method, path, body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(clusterctx.WithAuthenticatedAgent(ctx, cluster), method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
	}
	const watch = "/internal/push/forensic-watch?ns=default&pod=p"
	const post = "/internal/push/forensic"
	const good = `{"ok":true,"ns":"default","pod":"p"}`
	acks := make(chan string, 3)
	acks <- good
	acks <- `{"ok":true,"pod":"other","ns":"default"}`
	acks <- good
	close(acks)
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sensor/api/forensic/watch/default/p" || r.Header.Get(clusterctx.Header) != id {
			t.Errorf("unexpected edge request %s for %s", r.URL.Path, r.Header.Get(clusterctx.Header))
		}
		_, _ = w.Write([]byte(<-acks))
	}))
	defer edge.Close()
	fed := &federation{
		st: st, token: "fixture", transport: edge.Client().Transport,
		cache: map[string]cachedEndpoint{id: {url: edge.URL, enabled: true, expires: time.Now().Add(time.Minute)}},
	}
	mux := http.NewServeMux()
	registerBackendProxies(mux, "https", fed.transport, func(h http.Handler) http.Handler { return h }, fed, nil)
	mux.Handle("/sensor/api/forensic/diff/", forensicDiffHandler(st))
	click := func(role, query string, status int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/sensor/api/forensic/watch/default/p?cluster="+id+query, nil)
		r.Header.Set("X-Acting-Role", role)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("watch: %d %s", w.Code, w.Body)
		}
	}
	batch := func(op string, at time.Time, baseline bool) string {
		return fmt.Sprintf(`{"ns":"default","pod":"p","entries":[{"path":"/containers/agent/tmp/sample","op":%q,"snapped_at":%q,"baseline":%t,"metadata":{"type":"file"}}]}`, op, at.UTC().Format(time.RFC3339Nano), baseline)
	}
	check := func(cluster, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/sensor/api/forensic/diff/default/p?limit=500&cluster="+cluster, nil))
		var reply struct{ Entries []store.ForensicEntry }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
			t.Fatalf("UI response %d %s", w.Code, w.Body)
		}
		var got []string
		for _, e := range reply.Entries {
			got = append(got, e.Op)
		}
		if strings.Join(got, ",") != want {
			t.Fatalf("got %v, want %s", got, want)
		}
	}
	send(id, "POST", post, batch("added", time.Now(), false))
	send(id, "POST", watch, "")
	send(id, "POST", watch+"&source=manual", "")
	click("ro", "", 403)
	click("admin", "&source=anomaly", 200)
	click("admin", "", 502)
	early := batch("modified", time.Now().Add(-time.Second), false)
	send(id, "POST", post+"-v2", batch("added", time.Now(), false))
	check(id, "")
	click("admin", "", 200)
	send(id, "POST", post, early)
	send(id, "POST", post, batch("added", time.Now(), true))
	send(id, "POST", watch+"&source=anomaly", "")
	added := batch("added", time.Now(), false)
	send(id+"-other", "POST", post, added)
	check(id+"-other", "")
	send(id, "POST", post+"-v2", added)
	send(id, "POST", post+"-v2", added)
	send(id, "POST", post, batch("modified", time.Now(), false))
	send(id, "POST", post, batch("deleted", time.Now(), false))
	send(id, "DELETE", watch, "")
	send(id, "POST", post, batch("modified", time.Now(), false))
	check(id, "deleted,modified,added")
}
