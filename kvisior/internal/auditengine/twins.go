package auditengine

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
	"github.com/wolfee-watcher/pkg/auditrules"
)

const twinClockSkew = 5 * time.Second

func differ(a, b string) bool { return a != "" && b != "" && a != b }

func laterRevision(a, b string) bool {
	x, errA := strconv.ParseUint(a, 10, 64)
	y, errB := strconv.ParseUint(b, 10, 64)
	return errA == nil && errB == nil && x > y
}

const twinWatchLag = 15 * time.Second

func completion(ev *auditrules.Event) time.Time {
	if ev.CompletedAt != nil {
		return *ev.CompletedAt
	}
	return ev.Timestamp
}

func observedAfter(watch, received, completed time.Time) bool {
	return !watch.Before(received.Add(-twinClockSkew)) && !watch.After(completed.Add(twinWatchLag+twinClockSkew))
}

func earlierChange(a, b *store.AuditTwin) bool {
	if laterRevision(b.ResourceVersion, a.ResourceVersion) {
		return true
	}
	if laterRevision(a.ResourceVersion, b.ResourceVersion) {
		return false
	}
	return a.At.Before(b.At)
}

type twinMatch struct {
	uid       string
	confirmed bool
}

func (m twinMatch) attribution() string {
	if m.confirmed {
		return ""
	}
	return auditrules.AttributionUnconfirmed
}

func chosen(exact, chained, ordered *store.AuditTwin, candidates int) (twinMatch, bool) {
	switch {
	case exact != nil:
		return twinMatch{exact.EventUID, true}, true
	case chained != nil:
		return twinMatch{chained.EventUID, true}, true
	case ordered != nil:
		return twinMatch{ordered.EventUID, candidates == 1}, true
	}
	return twinMatch{}, false
}

func informerTwin(ev *auditrules.Event, twins []store.AuditTwin) (twinMatch, bool) {
	var exact, chained, ordered *store.AuditTwin
	candidates := 0
	inOrder := func(t *store.AuditTwin) {
		if !observedAfter(t.At, ev.Timestamp, completion(ev)) {
			return
		}
		candidates++
		if ordered == nil || earlierChange(t, ordered) {
			ordered = t
		}
	}
	for i := range twins {
		t := &twins[i]
		if t.Source != sourceInformer || t.Origin != store.AuditOriginAdmission || differ(ev.UID, t.ObjectUID) {
			continue
		}
		switch {
		case ev.ResourceVersion != "" && t.ResourceVersion != "":
			if exact == nil && ev.ResourceVersion == t.ResourceVersion {
				exact = t
			}
		case ev.Kind != auditrules.KindUpdate:
			if ev.UID != "" && t.ObjectUID != "" {
				if exact == nil {
					exact = t
				}
			} else {
				inOrder(t)
			}
		case ev.PrevResourceVersion == "" || t.PrevResourceVersion == "":
			inOrder(t)
		case ev.PrevResourceVersion == t.PrevResourceVersion:
			if exact == nil {
				exact = t
			}
		case laterRevision(t.PrevResourceVersion, ev.PrevResourceVersion):
			if chained == nil || laterRevision(chained.PrevResourceVersion, t.PrevResourceVersion) {
				chained = t
			}
		}
	}
	return chosen(exact, chained, ordered, candidates)
}

func logTwin(ev *auditrules.Event, twins []store.AuditTwin) (twinMatch, bool) {
	var exact, chained, ordered *store.AuditTwin
	candidates := 0
	inOrder := func(t *store.AuditTwin) {
		if !observedAfter(ev.Timestamp, t.At, t.CompletedAt) {
			return
		}
		candidates++
		if ordered == nil || t.CompletedAt.Before(ordered.CompletedAt) {
			ordered = t
		}
	}
	for i := range twins {
		t := &twins[i]
		if t.Origin != store.AuditOriginAPILog || differ(ev.UID, t.ObjectUID) {
			continue
		}
		switch {
		case ev.ResourceVersion != "" && t.ResourceVersion != "":
			if exact == nil && ev.ResourceVersion == t.ResourceVersion {
				exact = t
			}
		case ev.Kind != auditrules.KindUpdate:
			if ev.UID != "" && t.ObjectUID != "" {
				if exact == nil {
					exact = t
				}
			} else {
				inOrder(t)
			}
		case ev.PrevResourceVersion == "" || t.PrevResourceVersion == "":
			inOrder(t)
		case ev.PrevResourceVersion == t.PrevResourceVersion || laterRevision(ev.PrevResourceVersion, t.PrevResourceVersion):
			started := !t.At.After(ev.Timestamp.Add(twinClockSkew))
			if started && (chained == nil || t.CompletedAt.Before(chained.CompletedAt)) {
				chained = t
			}
		}
	}
	return chosen(exact, chained, ordered, candidates)
}

func objectTwins(ctx context.Context, scoped *store.Scoped, ev *auditrules.Event) ([]store.AuditTwin, error) {
	if err := scoped.LockAuditObject(ctx, ev.Kind, ev.Resource, ev.Name); err != nil {
		return nil, fmt.Errorf("audit object lock: %w", err)
	}
	twins, err := scoped.FindAuditTwins(ctx, ev.Kind, ev.Resource, ev.Name, ev.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("audit twin lookup: %w", err)
	}
	return twins, nil
}
