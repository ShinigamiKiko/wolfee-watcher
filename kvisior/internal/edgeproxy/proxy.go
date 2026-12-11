package edgeproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"
)

// Run forwards an opaque connection to a fixed central endpoint.
// TLS terminates at the central kvisior, which verifies the original agent.
// The proxy has no database credentials or application authentication logic.
func Run(ctx context.Context, address, upstream string) error {
	if os.Getenv("POSTGRES_DSN") != "" {
		return fmt.Errorf("edge-proxy cannot have POSTGRES_DSN")
	}
	host, port, err := net.SplitHostPort(upstream)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("KVISIOR_UPSTREAM_ADDR must be a host:port address")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	return serveEdgeProxy(ctx, listener, upstream)
}

func serveEdgeProxy(ctx context.Context, listener net.Listener, upstream string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopListener := context.AfterFunc(ctx, func() { listener.Close() })
	defer stopListener()
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 256)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	for {
		connection, err := listener.Accept()
		if err != nil {
			stopped := ctx.Err() != nil
			cancel()
			if stopped {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			connection.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer connection.Close()
			stopClient := context.AfterFunc(ctx, func() { connection.Close() })
			defer stopClient()
			if peer, ok := connection.(*tls.Conn); ok {
				timeout, stop := context.WithTimeout(ctx, 10*time.Second)
				err := peer.HandshakeContext(timeout)
				stop()
				if err != nil {
					return
				}
			}
			remote, err := dialer.DialContext(ctx, "tcp", upstream)
			if err != nil {
				if ctx.Err() == nil {
					slog.Warn("edge_upstream_unavailable", "component", "kvisior/edge-proxy", "error", err)
				}
				return
			}
			defer remote.Close()
			stopRemote := context.AfterFunc(ctx, func() { remote.Close() })
			defer stopRemote()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, copyErr := io.Copy(remote, connection)
				if copyErr != nil {
					remote.Close()
				} else if tcp, ok := remote.(*net.TCPConn); ok {
					if err := tcp.CloseWrite(); err != nil {
						remote.Close()
					}
				}
			}()
			_, copyErr := io.Copy(connection, remote)
			if copyErr != nil {
				connection.Close()
			} else if tcp, ok := connection.(interface{ CloseWrite() error }); ok {
				if err := tcp.CloseWrite(); err != nil {
					connection.Close()
				}
			}
			<-done
		}()
	}
}
