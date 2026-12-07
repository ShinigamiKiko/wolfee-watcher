package store

import (
	"crypto/rand"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wolfee-watcher/sentry-audit/internal/webhook"
)

const (
	ringCap = 1000

	AuditEventTTL = 24 * time.Hour
)

type entry struct {
	id int64
	ts time.Time
	ev webhook.AuditEvent
}

type Store struct {
	mu         sync.RWMutex
	events     []entry
	nextID     int64
	generation string
}

func New() *Store {
	return &Store{nextID: 1, generation: rand.Text()}
}

func (s *Store) Push(ev webhook.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, entry{id: s.nextID, ts: time.Now(), ev: ev})
	s.nextID++
	if len(s.events) > ringCap {
		s.events = s.events[len(s.events)-ringCap:]
	}
}

func (s *Store) GetSince(since string) (webhook.EventPage, error) {
	generation, sequence, _ := strings.Cut(since, ":")
	sinceID, err := strconv.ParseInt(sequence, 10, 64)
	cutoff := time.Now().Add(-AuditEventTTL)

	s.mu.RLock()
	defer s.mu.RUnlock()
	events := []webhook.AuditEvent{}
	if generation != s.generation || err != nil || sinceID < 0 || sinceID >= s.nextID {
		sinceID = 0
	}
	for _, e := range s.events {
		if e.id <= sinceID || e.ts.Before(cutoff) {
			continue
		}
		events = append(events, e.ev)
		sinceID = e.id
		if len(events) >= 200 {
			break
		}
	}
	return webhook.EventPage{Events: events, LastID: s.generation + ":" + strconv.FormatInt(sinceID, 10)}, nil
}

func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events)
}
