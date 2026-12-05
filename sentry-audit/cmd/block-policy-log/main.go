// block-policy-log forwards admission policy hits to a federated edge when
// the cluster's existing audit reader delivers its records to a different UI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wolfee-watcher/pkg/logging"
	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
	"golang.org/x/sync/errgroup"
)

func run(ctx context.Context) error {
	endpoint, secret := os.Getenv("KVISIOR_PUSH_URL"), os.Getenv("INTERNAL_PUSH_SECRET")
	dest, err := url.Parse(endpoint)
	if err != nil || dest.Scheme != "https" || dest.Host == "" || dest.User != nil || secret == "" {
		return errors.New("an HTTPS KVISIOR_PUSH_URL and INTERNAL_PUSH_SECRET are required")
	}
	path, state := os.Getenv("AUDIT_LOG_PATH"), os.Getenv("AUDIT_LOG_STATE_DIR")
	if path == "" || state == "" {
		return errors.New("AUDIT_LOG_PATH and a dedicated AUDIT_LOG_STATE_DIR are required")
	}
	if err := os.MkdirAll(state, 0700); err != nil {
		return err
	}
	forwarder := webhook.NewLogForwarder(endpoint, secret, nil)
	defer forwarder.Close()
	sink := policySink(forwarder.Send)
	group, ctx := errgroup.WithContext(ctx)
	if addr := os.Getenv("AUDIT_WEBHOOK_ADDR"); addr != "" {
		reserve, err := openReserve(state, sink)
		if err != nil {
			return err
		}
		defer reserve.db.Close()
		server, err := auditServer(addr, os.Getenv("AUDIT_WEBHOOK_TLS_DIR"), reserve)
		if err != nil {
			return err
		}
		sink = reserve.primary
		group.Go(func() error { reserve.run(ctx); return nil })
		group.Go(func() error {
			err := server.ListenAndServeTLS("", "")
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		})
		group.Go(func() error {
			<-ctx.Done()
			stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			return server.Shutdown(stop)
		})
	}
	tailer := logtail.New(path, state, logtail.DefaultFilter(), sink)
	tailer.Probe = forwarder.Reachable
	group.Go(func() error { tailer.Run(ctx); return nil })
	return group.Wait()
}

func policySink(send func(context.Context, []json.RawMessage) error) logtail.Sink {
	return func(ctx context.Context, records []logtail.Record) error {
		var batch []json.RawMessage
		for _, record := range records {
			if len(record.PolicyHits) == 0 {
				continue
			}
			raw, err := json.Marshal(record)
			if err != nil {
				return err
			}
			batch = append(batch, raw)
		}
		if len(batch) == 0 {
			return nil
		}
		err := send(ctx, batch)
		if errors.Is(err, webhook.ErrPermanent) {
			return fmt.Errorf("%w: %v", logtail.ErrRejected, err)
		}
		return err
	}
}

func main() {
	logging.Setup("block-policy-log")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("block_policy_log_failed", "error", err)
		os.Exit(1)
	}
}
