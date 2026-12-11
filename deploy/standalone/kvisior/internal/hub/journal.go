package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func serveJournal(w http.ResponseWriter, r *http.Request, journal Journal) {
	serveJournalAndLive(w, r, journal, nil)
}

func serveJournalAndLive(w http.ResponseWriter, r *http.Request, journal Journal, live <-chan Event) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	cursor := r.Header.Get("Last-Event-ID")
	if cursor == "" {
		cursor = r.URL.Query().Get("since")
	}
	after, err := strconv.ParseInt(cursor, 10, 64)
	if cursor != "" && (err != nil || after < 0) {
		http.Error(w, "invalid cursor", 400)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	var types map[string]struct{}
	if raw := r.URL.Query().Get("types"); raw != "" {
		types = make(map[string]struct{})
		for _, kind := range strings.Split(raw, ",") {
			if kind = strings.TrimSpace(kind); kind != "" {
				types[kind] = struct{}{}
			}
		}
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	writeEvent := func(ev JournalEvent) error {
		data, err := json.Marshal(streamEvent(ev.Event, r.URL.Query().Get("snapshot") == "ref"))
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.ID, data)
		return err
	}
	if r.URL.Query().Get("latest") == "1" {
		if len(types) != 1 {
			http.Error(w, "latest requires exactly one event type", 400)
			return
		}
		reader, ok := journal.(interface {
			LatestEvent(context.Context, string) (*JournalEvent, error)
		})
		if !ok {
			http.Error(w, "latest event replay unsupported", 500)
			return
		}
		for kind := range types {
			latest, err := reader.LatestEvent(r.Context(), kind)
			if err != nil {
				return
			}
			if latest != nil && latest.ID > after {
				if err := writeEvent(*latest); err != nil {
					return
				}
				after = latest.ID
			}
		}
	}
	for {
		events, err := journal.EventsAfter(r.Context(), after, 200)
		if err != nil {
			return
		} // reconnect resumes from the last delivered ID
		for _, ev := range events {
			after = ev.ID
			if types != nil {
				if _, ok := types[ev.Event.Type]; !ok {
					continue
				}
			}
			if err := writeEvent(ev); err != nil {
				return
			}
		}
		if len(events) == 200 {
			fl.Flush()
			continue
		}
		if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
			return
		}
		fl.Flush()
		nextPage := false
		for !nextPage {
			select {
			case <-r.Context().Done():
				return
			case ev, ok := <-live:
				if !ok {
					return
				}
				if _, want := types[ev.Type]; types != nil && !want {
					continue
				}
				data, err := json.Marshal(streamEvent(ev, r.URL.Query().Get("snapshot") == "ref"))
				if err != nil {
					return
				}
				if _, err = fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
					return
				}
				fl.Flush()
			case <-tick.C:
				nextPage = true
			}
		}
	}
}
