package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type Event struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type Publisher interface {
	Publish(Event) error
}

type Journal interface {
	AppendEvent(context.Context, Event) error
	EventsAfter(context.Context, int64, int) ([]JournalEvent, error)
}

type JournalEvent struct {
	ID    int64
	Event Event
}

type Hub struct {
	mu           sync.Mutex
	clients      map[chan<- Event]struct{}
	buf          []Event
	bufMax       int
	journal      Journal
	journalSlots chan struct{}
}

const maxClients = 512

func New(bufMax int) *Hub {
	return &Hub{
		clients: make(map[chan<- Event]struct{}),
		bufMax:  bufMax,
	}
}

func (h *Hub) SetJournal(j Journal) {
	h.mu.Lock()
	h.journal = j
	h.journalSlots = make(chan struct{}, maxClients)
	h.mu.Unlock()
}
func (h *Hub) JournalEnabled() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.journal != nil }

// These views have no independent Policy Management rule. Serve them live.
func (e Event) LiveOnly() bool {
	switch e.Type {
	case "sensor_snapshot", "honeypot_event", "anomaly_event":
		return true
	}
	return false
}

func (h *Hub) Publish(e Event) error {
	h.mu.Lock()
	journal := h.journal
	h.mu.Unlock()
	if journal != nil && !e.LiveOnly() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return journal.AppendEvent(ctx, e)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e.Type == "sensor_snapshot" {
		for i, old := range h.buf {
			if old.Type == e.Type {
				h.buf = append(h.buf[:i], h.buf[i+1:]...)
				break
			}
		}
	}
	if len(h.buf) >= h.bufMax {
		h.buf = h.buf[1:]
	}
	h.buf = append(h.buf, e)
	for ch := range h.clients {
		select {
		case ch <- e:
		default:
		}
	}
	return nil
}

func (h *Hub) Subscribe(ctx context.Context) <-chan Event {
	live := make(chan Event, 256)
	h.mu.Lock()
	if len(h.clients) >= maxClients {
		h.mu.Unlock()
		log.Printf("[hub] SSE client rejected: hub at capacity (%d clients)", maxClients)
		closed := make(chan Event)
		close(closed)
		return closed
	}
	snap := make([]Event, len(h.buf))
	copy(snap, h.buf)
	h.clients[live] = struct{}{}
	nClients := len(h.clients)
	h.mu.Unlock()
	log.Printf("[hub] SSE client connected: clients=%d replaying %d buffered events (%s)", nClients, len(snap), summarizeBuffer(snap))

	out := make(chan Event, 256)
	go func() {
		defer close(out)
		defer func() {
			h.mu.Lock()
			delete(h.clients, live)
			n := len(h.clients)
			h.mu.Unlock()
			log.Printf("[hub] SSE client disconnected: clients=%d", n)
		}()
		for _, e := range snap {
			select {
			case out <- e:
			case <-ctx.Done():
				return
			}
		}
		for {
			select {
			case e := <-live:
				select {
				case out <- e:
				case <-ctx.Done():
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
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
	h.mu.Lock()
	journal, slots := h.journal, h.journalSlots
	h.mu.Unlock()
	if journal != nil {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "stream capacity reached", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		serveJournalAndLive(w, r, journal, h.Subscribe(ctx))
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := h.Subscribe(r.Context())
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()

	for {
		select {
		case e, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(streamEvent(e, r.URL.Query().Get("snapshot") == "ref"))
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-ping.C:
			fmt.Fprintf(w, ": ping\n\n")
			fl.Flush()
		case <-r.Context().Done():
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
