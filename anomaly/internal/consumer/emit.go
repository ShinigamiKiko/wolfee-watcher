package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/anomaly-detector/internal/history"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func (c *Consumer) emit(ctx context.Context, event *AnomalyEvent, r *kgo.Record) (bool, error) {
	// Each evaluator emits at most one event of a given kind per source record.
	prefix := fmt.Sprintf("%d:%s:", r.Partition, runtimewire.OffsetID(r))
	transportID := r.Topic + ":" + prefix + string(event.Kind)
	extID := transportID
	if event.SourceID != "" {
		extID = fmt.Sprintf("event:%x", event.receipt(r))
	}
	cluster := c.cluster
	var alert alertspkg.AlertLog
	changed := false
	err := history.Write(ctx, c.pool, cluster, func(tx pgx.Tx) error {
		if cleared, err := event.clearedBeforeWrite(ctx, tx, cluster); err != nil || cleared {
			return err
		}
		a := *event
		var id int64
		// The old single-topic consumer produced at most four results per record.
		// Match their kind as well as their offset before adopting a positional ID.
		legacyIDs := []string{prefix + "0", prefix + "1", prefix + "2", prefix + "3"}
		if transportID != extID {
			legacyIDs = append(legacyIDs, transportID)
		}
		var original []byte
		err := tx.QueryRow(ctx, `SELECT id, data FROM anomaly_events
    WHERE cluster_id=$1 AND ext_id=ANY($2) AND kind=$3
      AND NOT EXISTS (SELECT 1 FROM anomaly_events WHERE cluster_id=$1 AND ext_id=$4)
    ORDER BY id LIMIT 1 FOR UPDATE`, cluster, legacyIDs, string(a.Kind), extID).Scan(&id, &original)
		switch {
		case err == nil:
			a = AnomalyEvent{}
			if err := json.Unmarshal(original, &a); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE anomaly_events SET ext_id=$1 WHERE cluster_id=$2 AND id=$3`, extID, cluster, id); err != nil {
				return err
			}
			var delivered bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
     SELECT 1 FROM alerts WHERE cluster_id=$1 AND ts=$2
     AND source='anomaly-detector' AND data->>'id'=$3)`, cluster, a.Ts, strconv.FormatInt(id, 10)).Scan(&delivered); err != nil {
				return err
			}
			if delivered {
				return nil
			}
		case errors.Is(err, pgx.ErrNoRows):
			data, err := json.Marshal(a)
			if err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `INSERT INTO anomaly_events(cluster_id,ts,kind,data,ext_id)
     VALUES($1,$2,$3,$4,$5) ON CONFLICT(cluster_id,ext_id) DO NOTHING RETURNING id`, cluster, a.Ts, string(a.Kind), data, extID).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
		default:
			return err
		}
		changed = true
		a.ID = strconv.FormatInt(id, 10)
		a.Revision = a.ID
		alert, err = makeAlert(&a)
		if err != nil {
			return err
		}
		return insertAlert(ctx, tx, cluster, extID, &alert)
	})
	if err != nil {
		return false, err
	}
	if alert.Data != nil {
		slog.Warn("anomaly_detected", "kind", alert.RuleName, "target", alert.Target)
		c.fwd.Send(alert)
		c.bcast.Broadcast(alert.Data)
	}
	return changed, nil
}

func insertAlert(ctx context.Context, tx pgx.Tx, cluster, extID string, alert *alertspkg.AlertLog) error {
	tag, err := tx.Exec(ctx, `INSERT INTO alerts
   (cluster_id,ts,source,det_type,rule_id,rule_name,severity,namespace,target,syscall,detail,fingerprint,data,source_delivery_id)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
   ON CONFLICT(cluster_id,source_delivery_id) WHERE source_delivery_id IS NOT NULL DO NOTHING`,
		cluster, alert.Timestamp, alert.Source, alert.DetType, alert.RuleID, alert.RuleName, alert.Severity,
		alert.Namespace, alert.Target, alert.Syscall, alert.Detail, alert.Fingerprint, alert.Data, "anomaly:"+extID)
	if err == nil && tag.RowsAffected() == 0 {
		*alert = alertspkg.AlertLog{}
	}
	return err
}

func makeAlert(a *AnomalyEvent) (alertspkg.AlertLog, error) {
	dst := a.DstIP
	if a.DstService != "" {
		dst = a.DstService + " (" + a.DstIP + ")"
	}
	if dst == "" {
		dst = a.Detail
	}
	target := a.SrcPod
	if target == "" {
		target = a.SrcDeployment
	}
	detail := a.Detail
	if detail == "" {
		detail = dst
	}
	payload, err := json.Marshal(a)
	if err != nil {
		return alertspkg.AlertLog{}, err
	}
	return alertspkg.AlertLog{
		Timestamp:   a.Ts,
		DetType:     "Anomaly",
		Source:      "anomaly-detector",
		RuleID:      a.PolicyID,
		RuleName:    string(a.Kind),
		Namespace:   a.SrcNamespace,
		Target:      target,
		Syscall:     a.Syscall,
		Detail:      detail,
		Fingerprint: a.SrcNamespace + "/" + a.SrcPod + "/" + string(a.Kind) + "/" + a.DstIP + a.dedupExtra(),
		Data:        payload,
	}, nil
}

const dedupWindow = 5 * time.Minute

func (a *AnomalyEvent) dedupExtra() string {
	switch a.Kind {
	case KindUnexpectedBinary, KindBinaryTampering, KindSensitiveOpen, KindSensitiveRead, KindReadCheck, KindContainerRecon:
		return a.Detail
	case KindSuspiciousBind, KindSuspiciousPort, KindUnexpectedListen, KindUnauthorizedFlow, KindPolicyBlocked, KindHoneypotProbe:
		return strconv.FormatUint(uint64(a.DstPort), 10)
	default:
		return ""
	}
}

func (c *Consumer) dedupKey(a *AnomalyEvent) string {
	// Length-safe encoding avoids collisions between commands and paths.
	key, _ := json.Marshal([]string{a.PolicyID, a.SrcNamespace, a.SrcPod, a.PodUID, a.ContainerID, a.SrcContainer, a.SrcProcess, a.Syscall, string(a.Kind), a.DstIP, a.Protocol, a.dedupExtra()})
	return string(key)
}

func (c *Consumer) isDuplicate(a *AnomalyEvent) bool {
	key := c.dedupKey(a)
	t := a.Ts
	if t.IsZero() {
		t = time.Now()
	}
	c.dedupMu.Lock()
	defer c.dedupMu.Unlock()
	last, ok := c.dedupSeen[key]
	return ok && t.Sub(last).Abs() < dedupWindow
}

func (c *Consumer) markEmitted(a *AnomalyEvent) {
	key := c.dedupKey(a)
	t := a.Ts
	if t.IsZero() {
		t = time.Now()
	}
	c.dedupMu.Lock()
	defer c.dedupMu.Unlock()
	// Expire old keys in batches; avoid a full scan for each call.
	if len(c.dedupSeen) >= 32768 {
		for k, at := range c.dedupSeen {
			if t.Sub(at) > dedupWindow {
				delete(c.dedupSeen, k)
			}
		}
		for k := range c.dedupSeen {
			if len(c.dedupSeen) < 30000 {
				break
			}
			delete(c.dedupSeen, k)
		}
	}
	c.dedupSeen[key] = t
}
