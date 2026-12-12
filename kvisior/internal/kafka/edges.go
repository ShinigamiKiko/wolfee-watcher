package kafka

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/engine"
	"github.com/wolfee-watcher/kvisior/internal/hub"
	"github.com/wolfee-watcher/kvisior/internal/podwatch"
	"github.com/wolfee-watcher/kvisior/internal/rules"
	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/kvisior/internal/watchring"
	"k8s.io/client-go/rest"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"time"
)

type edgeConfig struct {
	AuditKeyFile  string            `json:"auditKeyFile,omitempty"`
	AgentTopic    string            `json:"agentTopic,omitempty"`
	AgentKeyFile  string            `json:"agentKeyFile,omitempty"`
	ReaderKeyFile string            `json:"readerKeyFile,omitempty"`
	MetadataURL   string            `json:"metadataURL,omitempty"`
	Cluster       string            `json:"cluster"`
	Topic         string            `json:"topic"`
	Group         string            `json:"group"`
	Brokers       map[string]string `json:"brokers"`
	ServerName    string            `json:"serverName"`
	CA            string            `json:"ca"`
	Cert          string            `json:"cert"`
	Key           string            `json:"key"`
}

// Metadata contains addresses internal to each cluster. Route only the broker IDs
// explicitly configured for that cluster, including metadata refreshes and commits.
func (e edgeConfig) dialer() (func(context.Context, string, string) (net.Conn, error), error) {
	if !store.ValidClusterID(e.Cluster) || e.Topic == "" || e.Group == "" || len(e.Brokers) == 0 || e.ServerName == "" {
		return nil, errors.New("incomplete Kafka edge configuration")
	}
	for broker, edge := range e.Brokers {
		for _, address := range []string{broker, edge} {
			h, p, err := net.SplitHostPort(address)
			if err != nil || h == "" || p == "" {
				return nil, fmt.Errorf("invalid broker mapping for %s", e.Cluster)
			}
		}
	}
	pem, err := os.ReadFile(e.CA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid Kafka edge CA")
	}
	pair, err := tls.LoadX509KeyPair(e.Cert, e.Key)
	if err != nil {
		return nil, err
	}
	dial := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: e.ServerName, Certificates: []tls.Certificate{pair}}}
	return func(ctx context.Context, network, broker string) (net.Conn, error) {
		target, ok := e.Brokers[broker]
		if !ok {
			return nil, fmt.Errorf("broker %s has no edge in cluster %s", broker, e.Cluster)
		}
		return dial.DialContext(ctx, network, target)
	}, nil
}

func RunEdges(ctx context.Context, path string, pub hub.Publisher, st *store.Store, pool *pgxpool.Pool, detectors map[string]http.Handler, readerKeys map[string]string, agentRoutes http.Handler, agentKeys, auditKeys map[string]string, watches map[string]*podwatch.Manager, consumers map[string]*Consumer) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var edges []edgeConfig
	if err = json.Unmarshal(content, &edges); err != nil {
		return err
	}
	if len(edges) == 0 {
		return errors.New("no Kafka edges configured")
	}

	for _, edge := range edges {
		if consumers[edge.Cluster] != nil {
			err = fmt.Errorf("duplicate cluster %s", edge.Cluster)
			break
		}
		var dial func(context.Context, string, string) (net.Conn, error)
		dial, err = edge.dialer()
		if err != nil {
			break
		}
		seeds := make([]string, 0, len(edge.Brokers))
		for b := range edge.Brokers {
			seeds = append(seeds, b)
		}
		sort.Strings(seeds)
		watch := podwatch.New(st.Cluster(edge.Cluster), watchring.New(ctx))
		watches[edge.Cluster] = watch
		var c *Consumer
		c, err = newConsumer(edge.Cluster, seeds, edge.Topic, edge.Group, pub, rules.New(), st, watch, kgo.Dialer(dial))
		if err != nil {
			break
		}
		c.captureEdgeWatch = true
		c.warmWatch = func(ctx context.Context) { WarmWatchRing(ctx, seeds, edge.Topic, watch, kgo.Dialer(dial)) }
		consumers[edge.Cluster] = c
		if edge.AgentTopic != "" || edge.AgentKeyFile != "" {
			var key []byte
			key, err = os.ReadFile(edge.AgentKeyFile)
			if err != nil {
				break
			}
			if len(key) < 32 || edge.AgentTopic == "" || edge.AgentTopic == edge.Topic {
				err = fmt.Errorf("invalid agent config for %s", edge.Cluster)
				break
			}
			var client *kgo.Client
			c.agent = &agentDelivery{}
			client, err = newAgentConsumer(seeds, edge.AgentTopic, kgo.Dialer(dial), c.agent)
			if err != nil {
				break
			}
			agentKeys[edge.Cluster] = string(key)
			var auditKey []byte
			if edge.AuditKeyFile != "" {
				auditKey, err = os.ReadFile(edge.AuditKeyFile)
				if err != nil || len(auditKey) < 32 || string(auditKey) == string(key) {
					client.Close()
					err = fmt.Errorf("invalid audit identity for %s", edge.Cluster)
					break
				}
				auditKeys[edge.Cluster] = string(auditKey)
			}
			go consumeAgents(ctx, client, edge.Cluster, key, auditKey, agentRoutes, c.agent)
		}
		if edge.MetadataURL != "" {
			u, e := url.Parse(edge.MetadataURL)
			if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
				err = fmt.Errorf("invalid metadata endpoint for cluster %s", edge.Cluster)
				break
			}
			if edge.ReaderKeyFile != "" {
				key, readErr := os.ReadFile(edge.ReaderKeyFile)
				if readErr != nil {
					err = readErr
					break
				}
				if len(key) < 32 {
					err = fmt.Errorf("short anomaly reader key for %s", edge.Cluster)
					break
				}
				readerKeys[edge.Cluster] = string(key)
			}
			meta := &rest.Config{Host: edge.MetadataURL, TLSClientConfig: rest.TLSClientConfig{CAFile: edge.CA, CertFile: edge.Cert, KeyFile: edge.Key, ServerName: edge.ServerName}}
			// Keep the routing map immutable after registration. Each detector
			// recovers independently of the HTTP listener and runtime group.
			endpoint := &detectorEndpoint{}
			detectors[edge.Cluster] = endpoint
			go endpoint.run(ctx, edge.Cluster, time.Second, func(attempt context.Context) (http.Handler, error) {
				return engine.Start(attempt, edge.Cluster, seeds, edge.Topic, dial, meta, pool, func(kind string, data []byte) {
					pub.Publish(hub.Event{Cluster: edge.Cluster, Type: kind, Data: data})
				})
			})
		}
	}
	if err != nil {
		for _, c := range consumers {
			c.client.Close()
		}
		return err
	}
	for cluster, c := range consumers {
		slog.Info("edge_kafka_consumer_started", "cluster", cluster)
		go c.Run(ctx)
	}
	return nil
}
