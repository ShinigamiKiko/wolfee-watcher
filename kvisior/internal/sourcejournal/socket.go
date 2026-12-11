package sourcejournal

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"time"
)

const Path = "/sentry/api/source-journal"
const socket = "/run/kvisior-journal/reader.sock"

func Serve(ctx context.Context, node string) error {
	// This emptyDir is shared only with the federation proxy in this pod.
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0660); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("GET "+Path, Handler("/source-audit", node))
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func Proxy() http.Handler {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 30 * time.Second}
	return &httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme = "http"
		pr.Out.URL.Host = "reader"
		pr.Out.URL.Path = Path
		pr.Out.URL.RawPath = ""
		pr.Out.Header = make(http.Header)
	}}
}
