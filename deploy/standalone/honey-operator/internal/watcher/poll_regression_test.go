package watcher

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	k8sclient "github.com/wolfee-watcher/honey-operator/internal/k8s"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestWatcherPollReadsPodLogsConcurrently(t *testing.T) {
	logStarted := make(chan string, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseLogs := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseLogs()

	manager := newPollingTestManager(t, []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "h-one", Namespace: "test"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "h-two", Namespace: "test"}},
	}, func(req *http.Request) io.ReadCloser {
		logStarted <- req.URL.Path
		return &watcherBlockingLogBody{ctx: req.Context(), release: release}
	})
	w := New(manager, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		w.poll(ctx)
		close(done)
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-logStarted:
		case <-time.After(time.Second):
			t.Fatalf("only %d pod log requests started while the first response was blocked", i)
		}
	}
	releaseLogs()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("poll did not finish after both log responses were released")
	}
}

func TestWatcherPollTimesOutStalledPodLog(t *testing.T) {
	logStarted := make(chan struct{}, 1)
	manager := newPollingTestManager(t, []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "h-stalled", Namespace: "test"}},
	}, func(req *http.Request) io.ReadCloser {
		logStarted <- struct{}{}
		return &watcherBlockingLogBody{ctx: req.Context()}
	})
	w := New(manager, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		w.poll(ctx)
		close(done)
	}()

	select {
	case <-logStarted:
	case <-time.After(time.Second):
		t.Fatal("pod log request did not start")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("one stalled pod log kept poll blocked without a per-pod timeout")
	}
}

func TestWatcherPollCommitsAcceptedEventsAfterReadError(t *testing.T) {
	eventLine := append(mustRawEventLine(t, "2026-01-01T00:00:00Z", "10001"), '\n')
	manager := newPollingTestManager(t, []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "h-demo", Namespace: "test", UID: "uid-a"}},
	}, func(*http.Request) io.ReadCloser {
		return io.NopCloser(io.MultiReader(bytes.NewReader(eventLine), iotest.ErrReader(io.ErrUnexpectedEOF)))
	})
	w, events := newEventTestWatcher(manager)
	defer w.Close()
	defer w.Unsubscribe(events)

	w.poll(context.Background())
	receiveTestEvent(t, events)
	w.poll(context.Background())
	assertNoTestEvent(t, events)
}

func TestWatcherPollSeparatesCursorByPodUID(t *testing.T) {
	pods := []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "h-demo", Namespace: "test", UID: "uid-a"}},
	}
	eventLine := append(mustRawEventLine(t, "2026-01-01T00:00:00Z", "10001"), '\n')
	manager := newPollingTestManager(t, pods, func(*http.Request) io.ReadCloser {
		return io.NopCloser(bytes.NewReader(eventLine))
	})
	w, events := newEventTestWatcher(manager)
	defer w.Close()
	defer w.Unsubscribe(events)

	w.poll(context.Background())
	receiveTestEvent(t, events)
	pods[0].UID = "uid-b"
	w.poll(context.Background())
	receiveTestEvent(t, events)
}

func newEventTestWatcher(manager *k8sclient.Manager) (*Watcher, chan []byte) {
	w := New(manager, "http://kvisior.test", "")
	w.fwd.client.Transport = watcherRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return watcherTestResponse(req, http.StatusOK, "application/json", io.NopCloser(strings.NewReader("{}"))), nil
	})
	return w, w.Subscribe()
}

func receiveTestEvent(t *testing.T, events chan []byte) {
	t.Helper()
	select {
	case <-events:
	case <-time.After(time.Second):
		t.Fatal("expected a honeypot event")
	}
}

func assertNoTestEvent(t *testing.T, events chan []byte) {
	t.Helper()
	select {
	case event := <-events:
		t.Fatalf("unexpected duplicate event: %s", event)
	case <-time.After(150 * time.Millisecond):
	}
}

type watcherRoundTripFunc func(*http.Request) (*http.Response, error)

func (f watcherRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type watcherBlockingLogBody struct {
	ctx     context.Context
	release <-chan struct{}
}

func (b *watcherBlockingLogBody) Read([]byte) (int, error) {
	if b.release != nil {
		select {
		case <-b.release:
			return 0, io.EOF
		case <-b.ctx.Done():
			return 0, b.ctx.Err()
		}
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *watcherBlockingLogBody) Close() error { return nil }

func newPollingTestManager(t *testing.T, pods []corev1.Pod, logBody func(*http.Request) io.ReadCloser) *k8sclient.Manager {
	t.Helper()
	client, err := kubernetes.NewForConfig(&rest.Config{
		Host: "http://honey-operator.test",
		Transport: watcherRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/log") {
				return watcherTestResponse(req, http.StatusOK, "application/octet-stream", logBody(req)), nil
			}
			body, err := json.Marshal(corev1.PodList{
				TypeMeta: metav1.TypeMeta{Kind: "PodList", APIVersion: "v1"},
				Items:    pods,
			})
			if err != nil {
				return nil, err
			}
			return watcherTestResponse(req, http.StatusOK, "application/json", io.NopCloser(bytes.NewReader(body))), nil
		}),
	})
	if err != nil {
		t.Fatalf("build polling test client: %v", err)
	}
	return k8sclient.New(client, "test")
}

func watcherTestResponse(req *http.Request, status int, contentType string, body io.ReadCloser) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{contentType}},
		Body:       body,
		Request:    req,
	}
}
