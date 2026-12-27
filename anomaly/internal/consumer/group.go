package consumer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/internal/history"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func (a *AnomalyEvent) groupable() bool {
	switch a.Kind {
	case KindUnexpectedBinary, KindUnexpectedListen, KindSensitiveOpen, KindSensitiveRead, KindReadCheck, KindContainerRecon:
		return true
	default:
		return false
	}
}

func (a *AnomalyEvent) eventTime(r *kgo.Record) time.Time {
	if !a.Ts.IsZero() {
		return a.Ts.UTC()
	}
	return r.Timestamp.UTC()
}

// The same call may arrive at a new Kafka position after an unacknowledged
// publish. The source hash identifies the call, the kind identifies its result.
func (a *AnomalyEvent) receipt(r *kgo.Record) [32]byte {
	if a.SourceID != "" {
		return sha256.Sum256([]byte("event\x00" + string(a.Kind) + "\x00" + a.SourceID))
	}
	return sha256.Sum256([]byte(fmt.Sprintf("offset:%s:%d:%s:%s", r.Topic, r.Partition, runtimewire.OffsetID(r), a.Kind)))
}

// accept4 reports the peer port. Its ephemeral value changes on reconnect.
func (a *AnomalyEvent) groupID(r *kgo.Record) string {
	components := []string{r.Topic, a.eventTime(r).Truncate(time.Hour).Format(time.RFC3339),
		a.PolicyID, string(a.Kind), a.SrcNode, a.SrcNamespace, a.PodUID, a.SrcPod, a.ContainerID, a.SrcContainer, a.SrcProcess, a.Parent, a.contextSignature, a.Syscall, a.Detail, a.DstIP, a.Protocol, a.SrcUID}
	encoded, _ := json.Marshal(components)
	return fmt.Sprintf("g2:%x", sha256.Sum256(encoded))
}

type liveGroup struct {
	event   AnomalyEvent
	touched time.Time
}

// Live-only results are deliberately volatile. Bound exact replay tracking
// independently of the number of source records in each group.
const liveReceiptLimit = 131072
const liveGroupLimit = 8192

type occurrenceCache struct {
	seen map[[32]byte]struct{}
	fifo [][32]byte
	next int
}

func (cache *occurrenceCache) add(key [32]byte) bool {
	if cache.seen == nil {
		cache.seen = make(map[[32]byte]struct{})
	}
	if _, exists := cache.seen[key]; exists {
		return false
	}
	if len(cache.fifo) < liveReceiptLimit {
		cache.fifo = append(cache.fifo, key)
	} else {
		delete(cache.seen, cache.fifo[cache.next])
		cache.fifo[cache.next] = key
		cache.next = (cache.next + 1) % liveReceiptLimit
	}
	cache.seen[key] = struct{}{}
	return true
}

func (c *Consumer) liveOccurrence(a *AnomalyEvent, r *kgo.Record) bool {
	receipt := a.receipt(r)
	if !c.liveReceipts.add(receipt) {
		return false
	}
	if a.SourceID != "" {
		a.ID = fmt.Sprintf("live:%x", receipt)
	}
	if !a.groupable() {
		return true
	}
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
	g, ok := c.liveGroups[key]
	stamp := a.eventTime(r)
	if !ok {
		if len(c.liveGroups) >= liveGroupLimit {
			// Keep serving all new detections even under high cardinality.
			for k := range c.liveGroups {
				delete(c.liveGroups, k)
				break
			}
		}
		g.event = *a
		g.event.SourceID = ""
		g.event.contextSignature = ""
		g.event.Ts = stamp
	} else {
		g.event.ReadBytes += a.ReadBytes
	}
	if stamp.Before(g.event.Ts) {
		g.event.Ts = stamp
	}
	if g.event.LastSeen == nil || stamp.After(*g.event.LastSeen) {
		g.event.LastSeen = &stamp
	}
	g.event.Occurrences++
	g.touched = now
	c.liveGroups[key] = g
	*a = g.event
	return true
}

func (c *Consumer) emitGrouped(ctx context.Context, a *AnomalyEvent, r *kgo.Record) (bool, error) {
	cluster := c.cluster
	group := a.groupID(r)
	pos := runtimewire.OffsetID(r)
	single := fmt.Sprintf("%s:%d:%s:%s", r.Topic, r.Partition, pos, a.Kind)
	sample := *a
	sample.Ts = a.eventTime(r)
	sample.Occurrences = 1
	stamp := sample.Ts
	sample.LastSeen = &stamp
	data, err := json.Marshal(sample)
	if err != nil {
		return false, err
	}
	receipt := a.receipt(r)
	var update []byte
	var alert alertspkg.AlertLog
	changed := false
	err = history.Write(ctx, c.pool, cluster, func(tx pgx.Tx) error {
		if cleared, err := sample.clearedBeforeWrite(ctx, tx, cluster); err != nil || cleared {
			return err
		}
		var id, revision int64
		var stored []byte
		var silenced bool
		// The deferred FK lets us claim the source receipt and update the
		// group in one transaction. Deleting a group retires all its receipts.
		err := tx.QueryRow(ctx, `WITH accepted AS (
 INSERT INTO anomaly_group_receipts(cluster_id,receipt,group_id)
 SELECT $1,$5,$6 WHERE NOT EXISTS (SELECT 1 FROM anomaly_events WHERE cluster_id=$1 AND ext_id=$7)
 ON CONFLICT(cluster_id,receipt) DO NOTHING RETURNING 1)
 INSERT INTO anomaly_events(cluster_id,ts,kind,data,ext_id)
 SELECT $1,$2,$3,$4::jsonb,$6 FROM accepted
 ON CONFLICT(cluster_id,ext_id) DO UPDATE SET
 revision=EXCLUDED.id, ts=GREATEST(anomaly_events.ts,EXCLUDED.ts),
 data=anomaly_events.data || jsonb_build_object(
 'occurrences',(anomaly_events.data->>'occurrences')::bigint+1,
 'ts',LEAST((anomaly_events.data->>'ts')::timestamptz, EXCLUDED.ts),
 'last_seen',GREATEST(anomaly_events.ts,EXCLUDED.ts))
 || CASE WHEN EXCLUDED.data ? 'read_bytes' THEN
   jsonb_build_object('read_bytes',COALESCE((anomaly_events.data->>'read_bytes')::bigint,0)
                                 + (EXCLUDED.data->>'read_bytes')::bigint)
 ELSE '{}'::jsonb END
 RETURNING id,coalesce(revision,id),data,silenced_at IS NOT NULL`, cluster, stamp, string(a.Kind), data, receipt[:], group, single).Scan(&id, &revision, &stored, &silenced)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		changed = true
		if silenced {
			return nil
		}
		if err = json.Unmarshal(stored, &sample); err != nil {
			return err
		}
		sample.ID = strconv.FormatInt(id, 10)
		sample.Revision = strconv.FormatInt(revision, 10)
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
		return false, err
	}
	if alert.Data != nil {
		c.fwd.Send(alert)
	}
	if update != nil {
		c.bcast.Broadcast(update)
	}
	return changed, nil
}
