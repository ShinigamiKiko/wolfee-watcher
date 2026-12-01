package store

import (
	"context"
	"encoding/json"
)

type AnomalyCount struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	PodUID    string `json:"podUID"`
	PodIP     string `json:"podIP"`
	Count     int64  `json:"count"`
}

const forensicAnomalies = ` FROM anomaly_events WHERE cluster_id=$1 AND ts>now()-interval '24 hours' AND silenced_at IS NULL
 AND (COALESCE(data->>'syscall','')<>'' OR kind IN ('port_scan','suspicious_port','unauthorized_flow','policy_blocked','suspicious_bind','unexpected_listen'))`

func (c *Scoped) QueryForensicAnomalyCounts(ctx context.Context) ([]AnomalyCount, error) {
	rows, err := c.s.pool.Query(ctx, `SELECT COALESCE(data->>'src_namespace',''),COALESCE(data->>'src_pod',''),
 COALESCE(NULLIF(data->>'src_pod_uid',''),data->>'pod_uid',data->>'podUID',''), COALESCE(data->>'src_ip',''),COUNT(*)`+forensicAnomalies+` GROUP BY 1,2,3,4`, c.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AnomalyCount{}
	for rows.Next() {
		var row AnomalyCount
		if err := rows.Scan(&row.Namespace, &row.Pod, &row.PodUID, &row.PodIP, &row.Count); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
func (c *Scoped) QueryPodAnomalies(ctx context.Context, ns, pod, uid, ip string, before int64) ([]json.RawMessage, error) {
	return c.listJSONBlobs(ctx, `SELECT data || jsonb_build_object('id',id::text,'ts',ts)`+forensicAnomalies+`
 AND data->>'src_namespace'=$2 AND data->>'src_pod'=$3
 AND ($4='' OR COALESCE(NULLIF(data->>'src_pod_uid',''),data->>'pod_uid',data->>'podUID','')=$4
  OR (COALESCE(NULLIF(data->>'src_pod_uid',''),data->>'pod_uid',data->>'podUID','')='' AND $5<>'' AND data->>'src_ip'=$5))
 AND ($6::bigint=0 OR id<$6) ORDER BY id DESC LIMIT 200`, c.id, ns, pod, uid, ip, before)
}
