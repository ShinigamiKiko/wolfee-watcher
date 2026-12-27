package consumer

import (
	"context"
	"encoding/json"
	alertspkg "github.com/wolfee-watcher/pkg/alerts"
	"strconv"
	"time"
)

type pendingAnomaly struct {
	event *AnomalyEvent
	extID string
}

func (c *Consumer) emit(ctx context.Context, a *AnomalyEvent, extID string) error {
	return c.emitBatch(ctx, []pendingAnomaly{{a, extID}})
}

func (c *Consumer) emitBatch(ctx context.Context, pending []pendingAnomaly) error {
	if len(pending) == 0 {
		return nil
	}
	var times []time.Time
	var kinds, payloads, keys []string
	for _, item := range pending {
		data, err := json.Marshal(item.event)
		if err != nil {
			return err
		}
		times = append(times, item.event.Ts)
		kinds = append(kinds, string(item.event.Kind))
		payloads = append(payloads, string(data))
		keys = append(keys, item.extID)
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `INSERT INTO anomaly_events(ts,kind,data,ext_id)
 SELECT ts, kind, payload::jsonb, key FROM unnest($1::timestamptz[],$2::text[],$3::text[],$4::text[])
 WITH ORDINALITY AS r(ts,kind,payload,key,ord) ORDER BY ord
 ON CONFLICT(ext_id) DO NOTHING RETURNING ext_id,id`, times, kinds, payloads, keys)
	if err != nil {
		return err
	}
	inserted := make(map[string]int64)
	for rows.Next() {
		var key string
		var id int64
		if err = rows.Scan(&key, &id); err != nil {
			rows.Close()
			return err
		}
		inserted[key] = id
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	var outKeys, outData []string
	var published []pendingAnomaly
	var messages [][]byte
	for _, item := range pending {
		id, ok := inserted[item.extID]
		if !ok {
			continue
		}
		delete(inserted, item.extID)
		event := *item.event
		event.ID = strconv.FormatInt(id, 10)
		payload, err := json.Marshal(&event)
		if err != nil {
			return err
		}
		alert, err := json.Marshal(anomalyAlert(&event, item.extID, payload))
		if err != nil {
			return err
		}
		outKeys = append(outKeys, item.extID)
		outData = append(outData, string(alert))
		published = append(published, pendingAnomaly{&event, item.extID})
		messages = append(messages, payload)
	}
	if len(outKeys) > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO anomaly_delivery_outbox(event_id,data)
    SELECT key,payload::jsonb FROM unnest($1::text[],$2::text[]) r(key,payload)
    ON CONFLICT(event_id) DO NOTHING`, outKeys, outData); err != nil {
			return err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	for i, item := range published {
		c.bcast.Broadcast(messages[i])
		if c.notifier != nil {
			c.notifier.Notify(item.event)
		}
	}
	if len(outKeys) > 0 {
		select {
		case c.wakeOutbox <- struct{}{}:
		default:
		}
	}
	return nil
}

func anomalyAlert(a *AnomalyEvent, extID string, payload []byte) alertspkg.AlertLog {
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
	return alertspkg.AlertLog{
		DeliveryID:  extID,
		Timestamp:   &a.Ts,
		DetType:     "Anomaly",
		Source:      "anomaly-detector",
		RuleID:      a.PolicyID,
		RuleName:    string(a.Kind),
		Namespace:   a.SrcNamespace,
		Target:      target,
		Syscall:     a.Syscall,
		Detail:      detail,
		Persist:     true,
		Fingerprint: a.SrcNamespace + "/" + a.SrcPod + "/" + string(a.Kind) + "/" + a.DstIP + a.dedupExtra(),
		Data:        payload,
	}
}

func (a *AnomalyEvent) dedupExtra() string {
	switch a.Kind {
	case KindUnexpectedBinary, KindBinaryTampering, KindSensitiveOpen, KindSensitiveRead, KindReadCheck, KindContainerRecon:
		return a.Detail
	default:
		return ""
	}
}
