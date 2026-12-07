package podterminal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"k8s.io/client-go/tools/remotecommand"
)

type channel struct {
	cancel  context.CancelFunc
	ctx     context.Context
	ws      *websocket.Conn
	input   chan []byte
	sizes   chan remotecommand.TerminalSize
	pending []byte
	mu      sync.Mutex
	output  int
}

func newChannel(ctx context.Context, ws *websocket.Conn, cancel context.CancelFunc) *channel {
	return &channel{cancel: cancel, ctx: ctx, ws: ws, input: make(chan []byte, 16), sizes: make(chan remotecommand.TerminalSize, 1)}
}
func (c *channel) read(cancel context.CancelFunc, idle *time.Timer) {
	defer cancel()
	defer idle.Stop()
	c.ws.SetReadLimit(16 << 10)
	for {
		kind, b, err := c.ws.ReadMessage()
		if err != nil {
			return
		}
		switch kind {
		case websocket.BinaryMessage:
			if len(b) == 0 {
				continue
			}
			idle.Reset(3 * time.Minute)
			select {
			case c.input <- b:
			default:
				return
			}
		case websocket.TextMessage:
			var size remotecommand.TerminalSize
			if json.Unmarshal(b, &size) != nil || size.Width == 0 || size.Width > 500 || size.Height == 0 || size.Height > 200 {
				return
			}
			select {
			case <-c.sizes:
			default:
			}
			c.sizes <- size
		default:
			return
		}
	}
}
func (c *channel) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	if len(c.pending) == 0 {
		select {
		case <-c.ctx.Done():
			return 0, io.EOF
		case c.pending = <-c.input:
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
func (c *channel) Next() *remotecommand.TerminalSize {
	select {
	case <-c.ctx.Done():
		return nil
	case s := <-c.sizes:
		return &s
	}
}
func (c *channel) send(kind int, b []byte) error {
	if err := c.ws.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	return c.ws.WriteMessage(kind, b)
}
func (c *channel) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.output+len(p) > 8<<20 {
		c.cancel()
		return 0, errors.New("terminal output limit reached")
	}
	n := 0
	for n < len(p) {
		end := min(n+(16<<10), len(p))
		if err := c.send(websocket.BinaryMessage, p[n:end]); err != nil {
			c.cancel()
			return n, err
		}
		n = end
	}
	c.output += n
	return n, nil
}
func (c *channel) status(kind, message string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := json.Marshal(map[string]string{"type": kind, "message": message})
	return err == nil && c.send(websocket.TextMessage, b) == nil
}
