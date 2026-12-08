package consumer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"log/slog"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kgo"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"github.com/wolfee-watcher/pkg/mtls"
)

func (c *Consumer) emit(ctx context.Context, event *AnomalyEvent, r *kgo.Record) error {
	// Each evaluator emits at most one event of a given kind per source record.
	prefix := fmt.Sprintf("%d:%s:", r.Partition, runtimewire.OffsetID(r))
	extID := r.Topic + ":" + prefix + string(event.Kind)
	cluster := mtls.ClusterID()
	var alert alertspkg.AlertLog
	err := pgx.BeginFunc(ctx, c.pool, func(tx pgx.Tx) error {
		a := *event
		var id int64
		// The old single-topic consumer produced at most four results per record.
		// Match their kind as well as their offset before adopting a positional ID.
		legacyIDs := []string{prefix + "0", prefix + "1", prefix + "2", prefix + "3"}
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
		a.ID = strconv.FormatInt(id, 10)
		alert, err = makeAlert(&a)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO alerts
   (cluster_id,ts,source,det_type,rule_id,rule_name,severity,namespace,target,syscall,detail,fingerprint,data,source_delivery_id)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
   ON CONFLICT(cluster_id,source_delivery_id) WHERE source_delivery_id IS NOT NULL DO NOTHING`,
			cluster, alert.Timestamp, alert.Source, alert.DetType, alert.RuleID, alert.RuleName, alert.Severity,
			alert.Namespace, alert.Target, alert.Syscall, alert.Detail, alert.Fingerprint, alert.Data, "anomaly:"+extID)
		if err == nil && tag.RowsAffected() == 0 {
			alert = alertspkg.AlertLog{}
		}
		return err
	})
	if err != nil {
		return err
	}
	if alert.Data != nil {
		slog.Warn("anomaly_detected", "component", "anomaly-detector/consumer", "kind", alert.RuleName, "src_namespace", alert.Namespace, "target", alert.Target, "detail", alert.Detail)
		// Kvisior only needs the log notification. Its alerts table was written above.
		c.fwd.Send(alert)
		c.bcast.Broadcast(alert.Data)
	}
	return nil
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
	case KindUnexpectedBinary, KindBinaryTampering:
		return a.Detail
	case KindSuspiciousBind, KindSuspiciousPort, KindUnexpectedListen:
		return strconv.FormatUint(uint64(a.DstPort), 10)
	default:
		return ""
	}
}

func (c *Consumer) dedupKey(a *AnomalyEvent) string {
	key := a.PolicyID + "/" + a.SrcNamespace + "/" + a.SrcPod + "/" + a.SrcProcess + "/" + a.Syscall + "/" + string(a.Kind)
	if a.DstIP != "" {
		key += "/" + a.DstIP
	}
	if extra := a.dedupExtra(); extra != "" {
		key += "/" + extra
	}
	return key
}

func (c *Consumer) isDuplicate(a *AnomalyEvent) bool {
	key := c.dedupKey(a)
	now := time.Now()
	c.dedupMu.Lock()
	defer c.dedupMu.Unlock()
	for k, t := range c.dedupSeen {
		if now.Sub(t) > dedupWindow {
			delete(c.dedupSeen, k)
		}
	}
	last, ok := c.dedupSeen[key]
	return ok && now.Sub(last) < dedupWindow
}

func (c *Consumer) markEmitted(a *AnomalyEvent) {
	key := c.dedupKey(a)
	c.dedupMu.Lock()
	c.dedupSeen[key] = time.Now()
	c.dedupMu.Unlock()
}
