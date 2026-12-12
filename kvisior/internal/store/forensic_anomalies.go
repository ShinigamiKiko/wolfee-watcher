package store

import (
	"context"
	"encoding/json"
	"time"
)

type AnomalyCount struct {
	Namespace   string    `json:"namespace"`
	Pod         string    `json:"pod"`
	PodUID      string    `json:"podUID"`
	PodIP       string    `json:"podIP"`
	ContainerID string    `json:"containerId"`
	LastTS      time.Time `json:"last_ts"`
	Count       int64     `json:"count"`
}

const forensicAnomalies = ` FROM anomaly_events WHERE cluster_id=$1 AND ts>now()-interval '24 hours' AND silenced_at IS NULL
 AND (COALESCE(data->>'syscall','')<>'' OR kind IN ('port_scan','suspicious_port','unauthorized_flow','policy_blocked','suspicious_bind','unexpected_listen'))`

func (c *Scoped) QueryForensicAnomalyCounts(ctx context.Context) ([]AnomalyCount, error) {
	rows, err := c.s.pool.Query(ctx, `SELECT COALESCE(data->>'src_namespace',''),COALESCE(data->>'src_pod',''),
 COALESCE(NULLIF(data->>'src_pod_uid',''),data->>'pod_uid',data->>'podUID',''), COALESCE(data->>'src_ip',''), COALESCE(NULLIF(data->>'src_container_id',''),data->>'container_id',data->>'containerId',''), MAX(ts), SUM(COALESCE((data->>'occurrences')::bigint,1))`+forensicAnomalies+` GROUP BY 1,2,3,4,5`, c.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AnomalyCount{}
	for rows.Next() {
		var row AnomalyCount
		if err := rows.Scan(&row.Namespace, &row.Pod, &row.PodUID, &row.PodIP, &row.ContainerID, &row.LastTS, &row.Count); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
func (c *Scoped) QueryPodAnomalies(ctx context.Context, ns, pod, uid, ip string, before int64, containers ...string) ([]json.RawMessage, error) {
	ids := historyContainerIDs("", containers)
	if uid == "" && ip == "" && len(ids) == 0 {
		return []json.RawMessage{}, nil
	}
	const uidExpr = `COALESCE(NULLIF(data->>'src_pod_uid',''),NULLIF(data->>'pod_uid',''),data->>'podUID','')`
	const cidExpr = `COALESCE(NULLIF(data->>'src_container_id',''),data->>'container_id',data->>'containerId','')`
	return c.listJSONBlobs(ctx, `SELECT data || jsonb_build_object('id',id::text,'ts',ts)`+forensicAnomalies+`
 AND data->>'src_namespace'=$2 AND data->>'src_pod'=$3
 AND (($4<>'' AND `+uidExpr+`=$4)
   OR (($4='' OR `+uidExpr+`='') AND `+cidExpr+`=ANY($7::text[]))
   OR ($5<>'' AND data->>'src_ip'=$5 AND
       (($4='' AND cardinality($7::text[])=0) OR (`+uidExpr+`='' AND `+cidExpr+`=''))))
 AND ($6::bigint=0 OR id<$6) ORDER BY id DESC LIMIT 200`, c.id, ns, pod, uid, ip, before, ids)
}
