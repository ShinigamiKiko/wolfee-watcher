// block-policy-log forwards admission policy hits to a federated edge when
// the cluster's existing audit reader delivers its records to a different UI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"syscall"

	"github.com/wolfee-watcher/pkg/logging"
	"github.com/wolfee-watcher/sentry-audit/internal/logtail"
	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

func run(ctx context.Context) error {
	endpoint, secret := os.Getenv("KVISIOR_PUSH_URL"), os.Getenv("AUDIT_READER_SECRET")
	dest, err := url.Parse(endpoint)
	if err != nil || dest.Scheme != "https" || dest.Host == "" || dest.User != nil || secret == "" || secret == os.Getenv("INTERNAL_PUSH_SECRET") {
		return errors.New("an HTTPS KVISIOR_PUSH_URL and a dedicated AUDIT_READER_SECRET are required")
	}
	node := os.Getenv("NODE_NAME")
	if node == "" {
		node, _ = os.Hostname()
	}
	path := logtail.PathForNode(os.Getenv("AUDIT_LOG_PATH"), os.Getenv("AUDIT_LOG_NODE_PATHS"), node)
	state := os.Getenv("AUDIT_LOG_STATE_DIR")
	if path == "" || state == "" {
		return errors.New("AUDIT_LOG_PATH and a dedicated AUDIT_LOG_STATE_DIR are required")
	}
	if err := os.MkdirAll(state, 0700); err != nil {
		return err
	}
	forwarder := webhook.NewLogForwarder(endpoint, secret, webhook.ReaderTransport{})
	defer forwarder.Close()
	tailer := logtail.New(path, state, logtail.DefaultFilter(), policySink(forwarder.SendBatch))
	tailer.Probe = forwarder.Reachable
	reportDone := make(chan struct{})
	go func() {
		defer close(reportDone)
		tailer.ReportStatus(ctx, node, forwarder)
	}()
	tailer.Run(ctx)
	<-reportDone
	return nil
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
