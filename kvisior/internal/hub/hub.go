package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Event struct {
	Replay  bool            `json:"replay,omitempty"`
	Type    string          `json:"type"`
	Cluster string          `json:"cluster,omitempty"`
	Data    json.RawMessage `json:"data"`
}

type Publisher interface {
	Publish(Event)
}

type Hub struct {
	mu       sync.Mutex
	clients  map[*subscriber]struct{}
	buf      []Event
	bufBytes int
	bufMax   int
	latest   map[string]Event
}

const (
	maxClients  = 512
	maxBufBytes = 32 << 20
)

var latestOnly = map[string]bool{
	"sensor_snapshot": true,
}

func New(bufMax int) *Hub {
	return &Hub{
		clients: make(map[*subscriber]struct{}),
		bufMax:  bufMax,
		latest:  make(map[string]Event),
	}
}

func (h *Hub) Publish(e Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if latestOnly[e.Type] {
		h.latest[e.Type+"/"+e.Cluster] = e
	} else {
		h.buf = append(h.buf, e)
		h.bufBytes += len(e.Data)
		for len(h.buf) > 0 && (len(h.buf) > h.bufMax || h.bufBytes > maxBufBytes) {
			h.bufBytes -= len(h.buf[0].Data)
			h.buf[0] = Event{}
			h.buf = h.buf[1:]
		}
	}
	for sub := range h.clients {
		if !sub.filter.match(e) || sub.slow {
			continue
		}
		msg := streamEvent(e, sub.filter.refs)
		n := int64(len(msg.Data))
		// Allow one full-size legacy snapshot, but never let a stalled
		// subscriber pin an unbounded sequence of them.
		if pending := sub.bytes.Add(n); pending <= maxBufBytes || pending == n {
			select {
			case sub.live <- msg:
				continue
			default:
			}
		}
		sub.bytes.Add(-n)
		sub.slow = true
		close(sub.overflow)
		slog.Warn("sse_client_overflow", "component", "kvisior/hub", "cluster", sub.filter.cluster)
	}
}

type streamFilter struct {
	cluster                                 string
	refs, auditOnly, markReplay, skipReplay bool
}

func (f streamFilter) match(e Event) bool {
	if f.cluster != "" && f.cluster != "*" && e.Cluster != "" && e.Cluster != f.cluster {
		return false
	}
	return !f.auditOnly || e.Type == "audit_event" || e.Type == "audit_event_update" || e.Type == "audit_event_silenced"
}

type subscriber struct {
	filter   streamFilter
	live     chan Event
	overflow chan struct{}
	bytes    atomic.Int64
	slow     bool // protected by Hub.mu
}

func (h *Hub) Latest(typ string) []Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []Event
	for _, e := range h.latest {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func (h *Hub) Subscribe(ctx context.Context) <-chan Event {
	out, _ := h.subscribe(ctx, streamFilter{})
	if out == nil {
		closed := make(chan Event)
		close(closed)
		return closed
	}
	return out
}

func (h *Hub) subscribe(ctx context.Context, filter streamFilter) (<-chan Event, <-chan struct{}) {
	h.mu.Lock()
	if len(h.clients) >= maxClients {
		h.mu.Unlock()
		slog.Warn("sse_client_rejected", "component", "kvisior/hub", "max_clients", maxClients)
		return nil, nil
	}
	sub := &subscriber{filter: filter, live: make(chan Event, 256), overflow: make(chan struct{})}
	var snap []Event
	if !filter.skipReplay {
		add := func(e Event) {
			if filter.match(e) {
				e.Replay = filter.markReplay
				snap = append(snap, streamEvent(e, filter.refs))
			}
		}
		for _, e := range h.latest {
			add(e)
		}
		for _, e := range h.buf {
			add(e)
		}
	}
	h.clients[sub] = struct{}{}
	nClients := len(h.clients)
	h.mu.Unlock()
	slog.Info("sse_client_connected", "component", "kvisior/hub", "clients", nClients, "replayed", len(snap), "summary", summarizeBuffer(snap))

	out := make(chan Event)
	go func() {
		defer close(out)
		defer func() {
			h.mu.Lock()
			delete(h.clients, sub)
			n := len(h.clients)
			h.mu.Unlock()
			slog.Info("sse_client_disconnected", "component", "kvisior/hub", "clients", n)
		}()
		send := func(e Event) bool {
			select {
			case out <- e:
				return true
			case <-sub.overflow:
			case <-ctx.Done():
			}
			return false
		}
		for i, e := range snap {
			if !send(e) {
				return
			}
			snap[i] = Event{}
		}
		snap = nil
		for {
			select {
			case e := <-sub.live:
				sub.bytes.Add(-int64(len(e.Data)))
				if !send(e) {
					return
				}
			case <-sub.overflow:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, sub.overflow
}

func summarizeBuffer(buf []Event) string {
	if len(buf) == 0 {
		return "buffer empty"
	}
	counts := make(map[string]int, 8)
	for _, e := range buf {
		counts[e.Type]++
	}
	parts := make([]string, 0, len(counts))
	for t, n := range counts {
		parts = append(parts, fmt.Sprintf("%s=%d", t, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	ch, overflow := h.subscribe(ctx, streamFilter{
		cluster: strings.TrimSpace(q.Get("cluster")), refs: q.Get("snapshot") == "ref",
		auditOnly: q.Get("feed") == "audit", markReplay: q.Get("replay") == "mark",
		skipReplay: q.Get("replay") == "none",
	})
	if ch == nil {
		w.Header().Set("Retry-After", "10")
		http.Error(w, "stream capacity exhausted", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	control := http.NewResponseController(w)
	write := func(data string) error {
		_ = control.SetWriteDeadline(time.Now().Add(15 * time.Second))
		defer func() { _ = control.SetWriteDeadline(time.Time{}) }()
		if data != "" {
			if _, err := io.WriteString(w, data); err != nil {
				return err
			}
		}
		return control.Flush()
	}
	if write("") != nil {
		return
	}
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				select {
				case <-overflow:
					_ = write("event: resync\ndata: {}\n\n")
				default:
				}
				return
			}
			b, err := json.Marshal(e)
			if err != nil || write("data: "+string(b)+"\n\n") != nil {
				return
			}
		case <-ping.C:
			if write(": ping\n\n") != nil {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func streamEvent(e Event, refs bool) Event {
	if refs && e.Type == "sensor_snapshot" {
		e.Type = "sensor_snapshot_ref"
		e.Data = json.RawMessage(`{}`)
	}
	return e
}
