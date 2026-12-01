package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

func serveJournal(w http.ResponseWriter, r *http.Request, journal Journal) {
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
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		events, err := journal.EventsAfter(r.Context(), after, 200)
		if err != nil {
			return
		} // reconnect resumes from the last delivered ID
		for _, ev := range events {
			data, err := json.Marshal(ev.Event)
			if err != nil {
				return
			}
			if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.ID, data); err != nil {
				return
			}
			after = ev.ID
		}
		if len(events) == 200 {
			fl.Flush()
			continue
		}
		if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
			return
		}
		fl.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
	}
}
