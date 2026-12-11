package consumer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func (a *AnomalyEvent) groupable() bool {
	return a.Kind == KindUnexpectedBinary || a.Kind == KindUnexpectedListen
}

// accept4 reports the peer port. Its ephemeral value changes on reconnect.
func (a *AnomalyEvent) groupID(r *kgo.Record) string {
	components := []string{r.Topic, strconv.Itoa(int(r.Partition)), r.Timestamp.UTC().Truncate(time.Hour).Format(time.RFC3339),
		a.PolicyID, string(a.Kind), a.SrcNode, a.SrcNamespace, a.PodUID, a.SrcPod, a.ContainerID, a.SrcContainer, a.SrcProcess, a.Parent, a.contextSignature, a.Syscall, a.Detail, a.DstIP, a.Protocol}
	encoded, _ := json.Marshal(components)
	return fmt.Sprintf("group:%x", sha256.Sum256(encoded))
}

type liveGroup struct {
	event   AnomalyEvent
	offset  int64
	member  int
	touched time.Time
}

// Called serially by the Kafka consumer. New groups after expiry or a restart
// start a fresh snapshot; source ID keeps these independent in the UI.
func (c *Consumer) liveOccurrence(a *AnomalyEvent, r *kgo.Record) bool {
	now := time.Now()
	if c.liveGroups == nil {
		c.liveGroups = make(map[string]liveGroup)
	}
	if now.After(c.liveSweep) {
		for k, g := range c.liveGroups {
			if now.Sub(g.touched) > time.Hour {
				delete(c.liveGroups, k)
			}
		}
		c.liveSweep = now.Add(time.Minute)
	}
	key := a.groupID(r)
	_, memberText, _ := strings.Cut(runtimewire.OffsetID(r), ".")
	member, _ := strconv.Atoi(memberText)
	g, ok := c.liveGroups[key]
	if ok && (g.offset > r.Offset || (g.offset == r.Offset && g.member >= member)) {
		return false
	}
	if !ok {
		g.event = *a
		g.event.Ts = r.Timestamp.UTC()
	}
	ts := r.Timestamp.UTC()
	if g.event.LastSeen == nil || ts.After(*g.event.LastSeen) {
		g.event.LastSeen = &ts
	}
	g.event.Occurrences++
	g.offset, g.member, g.touched = r.Offset, member, now
	c.liveGroups[key] = g
	*a = g.event
	return true
}

func (c *Consumer) emitGrouped(ctx context.Context, a *AnomalyEvent, r *kgo.Record) error {
	cluster := c.cluster
	group := a.groupID(r)
	pos := runtimewire.OffsetID(r)
	single := fmt.Sprintf("%s:%d:%s:%s", r.Topic, r.Partition, pos, a.Kind)
	sample := *a
	sample.Ts = r.Timestamp.UTC()
	sample.Occurrences = 1
	stamp := sample.Ts
	sample.LastSeen = &stamp
	data, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	var update []byte
	var alert alertspkg.AlertLog
	err = pgx.BeginFunc(ctx, c.pool, func(tx pgx.Tx) error {
		var id int64
		var stored []byte
		var silenced bool
		// Kafka records and packed members arrive in order within one partition.
		// Compare integer components (100.10 follows 100.9) so retries do not count twice.
		err := tx.QueryRow(ctx, `INSERT INTO anomaly_events(cluster_id,ts,kind,data,ext_id)
 SELECT $1,$2,$3, $4::jsonb || jsonb_build_object('position',$5::text),$6
 WHERE NOT EXISTS (SELECT 1 FROM anomaly_events WHERE cluster_id=$1 AND ext_id=$7)
 ON CONFLICT(cluster_id,ext_id) DO UPDATE SET data=anomaly_events.data || jsonb_build_object(
 'occurrences',(anomaly_events.data->>'occurrences')::bigint+1,
 'last_seen',greatest((anomaly_events.data->>'last_seen')::timestamptz,EXCLUDED.ts),
 'position',$5::text)
 WHERE string_to_array(anomaly_events.data->>'position','.')::bigint[] < string_to_array($5,'.')::bigint[]
 RETURNING id,data,silenced_at IS NOT NULL`, cluster, sample.Ts, string(a.Kind), data, pos, group, single).Scan(&id, &stored, &silenced)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if silenced {
			return nil
		}
		if err = json.Unmarshal(stored, &sample); err != nil {
			return err
		}
		sample.ID = strconv.FormatInt(id, 10)
		update, err = json.Marshal(sample)
		if err != nil {
			return err
		}
		if sample.Occurrences > 1 {
			return nil
		}
		alert, err = makeAlert(&sample)
		if err != nil {
			return err
		}
		return insertAlert(ctx, tx, cluster, group, &alert)
	})
	if err != nil {
		return err
	}
	if alert.Data != nil {
		c.fwd.Send(alert)
	}
	if update != nil {
		c.bcast.Broadcast(update)
	}
	return nil
}
