package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
)

func fullWatchSelection() store.PodWatchSelection {
	return store.PodWatchSelection{
		Syscalls:    []string{"ptrace", "process_vm_writev", "memfd_create", "bpf", "mmap", "mprotect"},
		LSMHooks:    []string{"security_file_open", "security_inode_unlink", "security_inode_rename", "security_inode_symlink", "security_inode_mknod", "security_bprm_check"},
		Tracepoints: []string{"sched_process_fork", "sched_process_exec", "sched_process_exit", "task_rename", "sched_switch", "module_load"},
	}
}

func podWatchRequest(t *testing.T, m *podwatch.Manager, method string, selection store.PodWatchSelection, want int) []byte {
	t.Helper()
	mux := http.NewServeMux()
	registerForensicRoutes(mux, nil, m, func(h http.Handler) http.Handler { return h }, nil, nil, nil)
	body, err := json.Marshal(selection)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, "/v1/pod-watch?ns=test&pod=worker", bytes.NewReader(body))
	req.Header.Set("X-Acting-Role", "admin")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s %s: got %d %s, expected %d", method, body, w.Code, w.Body, want)
	}
	return w.Body.Bytes()
}

func TestWatchLimitsPerFamily(t *testing.T) {
	m := podwatch.New(nil, watchring.New(t.Context()))
	s := fullWatchSelection()
	podWatchRequest(t, m, "PUT", s, 204)
	// Each seventh choice must fail even when the other two groups are empty.
	for _, over := range []store.PodWatchSelection{
		{Syscalls: append(s.Syscalls, "openat")},
		{LSMHooks: append(s.LSMHooks, "security_mmap_file")},
		{Tracepoints: append(s.Tracepoints, "module_free")},
	} {
		podWatchRequest(t, m, "PUT", over, 400)
	}
}

func TestWatchLimitsAfterReload(t *testing.T) {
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
	id := fmt.Sprintf("watch-limits-%d", time.Now().UnixNano())
	if err := st.EnsureCluster(ctx, id); err != nil {
		t.Fatal(err)
	}
	scope := st.Cluster(id)
	want := fullWatchSelection()
	m := podwatch.New(scope, watchring.New(ctx))
	podWatchRequest(t, m, "PUT", want, 204)
	podWatchRequest(t, m, "PUT", store.PodWatchSelection{Syscalls: append(want.Syscalls, "openat")}, 400)
	restored := podwatch.New(scope, watchring.New(ctx))
	if err := restored.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if got := restored.Watches()["test/worker"].PodWatchSelection; !reflect.DeepEqual(got, want) {
		t.Fatalf("reloaded selection: %+v", got)
	}
	body := podWatchRequest(t, restored, "GET", store.PodWatchSelection{}, 200)
	var got store.PodWatchSelection
	if err := json.Unmarshal(body, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after reload: %s, err %v", body, err)
	}
}
