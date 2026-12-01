package watcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"time"

	k8sclient "github.com/wolfee-watcher/honey-operator/internal/k8s"
	corev1 "k8s.io/api/core/v1"
)

type Event struct {
	HoneypotName string `json:"honeypotName"`
	Namespace    string `json:"namespace"`
	Timestamp    string `json:"timestamp"`
	Server       string `json:"server"`
	SrcIP        string `json:"src_ip"`
	SrcPort      string `json:"src_port"`
	DestIP       string `json:"dest_ip,omitempty"`
	DestPort     string `json:"dest_port"`
	Action       string `json:"action"`
	Status       string `json:"status,omitempty"`
	Data         string `json:"data,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
}

type rawEvent struct {
	Timestamp string `json:"timestamp"`
	Server    string `json:"server"`
	SrcIP     string `json:"src_ip"`
	SrcPort   string `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  string `json:"dest_port"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	Data      string `json:"data"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

type Watcher struct {
	manager *k8sclient.Manager
	mu      sync.RWMutex
	seen    map[string]string
	subs    map[chan []byte]struct{}
	fwd     *kvisiorForwarder
}

func New(manager *k8sclient.Manager, pushURL, secret string) *Watcher {
	return &Watcher{
		manager: manager,
		seen:    make(map[string]string),
		subs:    make(map[chan []byte]struct{}),
		fwd:     newKvisiorForwarder(pushURL, secret),
	}
}

func (w *Watcher) Close() {
	w.fwd.close()
}

func (w *Watcher) Subscribe() chan []byte {
	ch := make(chan []byte, 64)
	w.mu.Lock()
	w.subs[ch] = struct{}{}
	w.mu.Unlock()
	return ch
}

func (w *Watcher) Unsubscribe(ch chan []byte) {
	w.mu.Lock()
	delete(w.subs, ch)
	w.mu.Unlock()
	close(ch)
}

func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	log.Printf("[watcher] started, poll interval=%s", interval)
	w.poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.poll(ctx)
		}
	}
}

func (w *Watcher) poll(ctx context.Context) {
	pods, err := w.manager.List(ctx, "")
	if err != nil {
		log.Printf("[watcher] list honeypot pods error: %v", err)
		return
	}
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, pod := range pods {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(pod corev1.Pod) {
			defer wg.Done()
			defer func() { <-sem }()
			userName := pod.Labels["honeypot-name"]
			if userName == "" {

				userName = strings.TrimPrefix(pod.Name, "h-")
			}
			ns := pod.Namespace
			key := ns + "/" + userName
			if pod.UID != "" {
				key += "/" + string(pod.UID)
			}

			w.mu.RLock()
			lastSeen := w.seen[key]
			w.mu.RUnlock()
			parser := newEventParser(lastSeen)
			logCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := w.manager.StreamLogs(logCtx, userName, ns, func(line []byte) error {
				previousCursor := parser.cursor()
				ev, ok := parser.parse(line)
				if !ok {
					return nil
				}

				log.Printf("[honeypot-hit] %s/%s server=%s action=%s status=%s src=%s:%s dst_port=%s",
					ns, userName, ev.Server, ev.Action, ev.Status, ev.SrcIP, ev.SrcPort, ev.DestPort)
				out := Event{
					HoneypotName: userName,
					Namespace:    ns,
					Timestamp:    ev.Timestamp,
					Server:       ev.Server,
					SrcIP:        ev.SrcIP,
					SrcPort:      ev.SrcPort,
					DestIP:       ev.DestIP,
					DestPort:     ev.DestPort,
					Action:       ev.Action,
					Status:       ev.Status,
					Data:         ev.Data,
					Username:     ev.Username,
					Password:     ev.Password,
				}
				b, err := json.Marshal(out)
				if err != nil {
					parser = newEventParser(previousCursor)
					return err
				}
				if err := w.broadcast(b); err != nil {
					parser = newEventParser(previousCursor)
					log.Printf("[watcher] event retained for retry: %v", err)
					return err
				}
				return nil
			})
			cancel()
			w.mu.Lock()
			w.seen[key] = parser.cursor()
			w.mu.Unlock()
			if err != nil {
				log.Printf("[watcher] logs error %s/%s: %v", ns, userName, err)
				return
			}
		}(pod)
	}
	wg.Wait()
}

func (w *Watcher) broadcast(payload []byte) error {
	if err := w.fwd.forward(payload); err != nil {
		return err
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	for ch := range w.subs {
		select {
		case ch <- payload:
		default:
			log.Printf("[watcher] dropped live SSE event: slow subscriber")
		}
	}
	return nil
}

type eventCursor struct {
	Timestamp string         `json:"timestamp"`
	Counts    map[string]int `json:"counts"`
}
type eventParser struct {
	old, latest eventCursor
	observed    map[string]int
	valid       bool
}

func newEventParser(lastSeen string) *eventParser {
	old := eventCursor{Timestamp: lastSeen, Counts: map[string]int{}}
	if strings.HasPrefix(lastSeen, "v1:") {
		if err := json.Unmarshal([]byte(strings.TrimPrefix(lastSeen, "v1:")), &old); err != nil {
			return &eventParser{}
		}
	}
	latest := eventCursor{Timestamp: old.Timestamp, Counts: map[string]int{}}
	for id, n := range old.Counts {
		latest.Counts[id] = n
	}
	return &eventParser{old: old, latest: latest, observed: map[string]int{}, valid: true}
}

func (p *eventParser) parse(rawLine []byte) (rawEvent, bool) {
	var ev rawEvent
	if !p.valid {
		return ev, false
	}
	line := strings.TrimSpace(string(rawLine))
	if !strings.HasPrefix(line, "{") {
		return ev, false
	}
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return ev, false
	}
	if ev.Action == "process" && ev.SrcIP == "0.0.0.0" {
		return ev, false
	}
	if ev.Timestamp == "" || ev.Timestamp < p.old.Timestamp {
		return ev, false
	}
	canonical, err := json.Marshal(ev)
	if err != nil {
		return ev, false
	}
	sum := sha256.Sum256(canonical)
	id := hex.EncodeToString(sum[:])
	if ev.Timestamp == p.old.Timestamp {
		p.observed[id]++
		if p.observed[id] <= p.old.Counts[id] {
			return ev, false
		}
	}
	if ev.Timestamp > p.latest.Timestamp {
		p.latest.Timestamp = ev.Timestamp
		p.latest.Counts = map[string]int{}
	}
	if ev.Timestamp == p.latest.Timestamp {
		p.latest.Counts[id]++
	}
	return ev, true
}

func (p *eventParser) cursor() string {
	b, err := json.Marshal(p.latest)
	if err != nil {
		return ""
	}
	return "v1:" + string(b)
}

func parseNewEvents(raw []byte, lastSeen string) ([]rawEvent, string) {
	var events []rawEvent
	p := newEventParser(lastSeen)
	if !p.valid {
		return nil, lastSeen
	}
	for _, rawLine := range bytes.Split(raw, []byte{'\n'}) {
		if len(rawLine) > 16<<20 {
			log.Printf("[watcher] skipped oversized log record: %d bytes", len(rawLine))
			continue
		}
		if ev, ok := p.parse(rawLine); ok {
			events = append(events, ev)
		}
	}
	return events, p.cursor()
}
