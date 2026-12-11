package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/wolfee-watcher/kvisior/internal/edgeproxy"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, key := range []string{"POSTGRES_DSN", "POSTGRES_CONTROL_DSN", "KVISIOR_CLUSTER_DATABASES", "KVISIOR_SOURCE_JOURNAL_DSN"} {
		if os.Getenv(key) != "" {
			log.Fatalf("%s is forbidden in a database-free proxy", key)
		}
	}
	addr := os.Getenv("KVISIOR_ADDR")
	if addr == "" {
		addr = ":8443"
	}
	if os.Getenv("KVISIOR_AGENT_TOPIC") != "" {
		if err := edgeproxy.ServeIntake(ctx, addr); err != nil {
			log.Fatal(err)
		}
		return
	}
	if upstream := os.Getenv("KVISIOR_ANOMALY_READER_URL"); upstream != "" {
		if err := edgeproxy.ServeAnomalyReads(ctx, addr, upstream, os.Getenv("KVISIOR_HUB_CA"), os.Getenv("CLUSTER_ID"), os.Getenv("KVISIOR_ANOMALY_READER_KEY")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Getenv("KVISIOR_EDGE_METADATA") == "true" {
		if err := edgeproxy.ServeMetadata(ctx, addr, os.Getenv("KVISIOR_HUB_CA"), os.Getenv("KVISIOR_TLS_CERT_FILE"), os.Getenv("KVISIOR_TLS_KEY_FILE"), os.Getenv("KVISIOR_HUB_TLS_NAME")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Getenv("KVISIOR_KAFKA_BROKER") != "" {
		if err := edgeproxy.ServeKafka(ctx, addr, os.Getenv("KVISIOR_KAFKA_BROKER"), os.Getenv("KVISIOR_HUB_CA"), os.Getenv("KVISIOR_TLS_CERT_FILE"), os.Getenv("KVISIOR_TLS_KEY_FILE"), os.Getenv("KVISIOR_HUB_TLS_NAME")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := edgeproxy.Run(ctx, addr, os.Getenv("KVISIOR_UPSTREAM_ADDR")); err != nil {
		log.Fatal(err)
	}
}
