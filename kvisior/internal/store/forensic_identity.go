package store

import (
	"fmt"
	"strings"
)

const runtimeHistoryWindow = "ts > NOW() - INTERVAL '24 hours' AND ts <= NOW()"

func historyContainerIDs(first string, more []string) []string {
	seen := make(map[string]bool, len(more)+1)
	ids := make([]string, 0, len(more)+1)
	for _, id := range append([]string{first}, more...) {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// PodHistoryPredicate is shared by the cursor watermark, detail pages and
// activity aggregation. A known UID always wins over a recycled pod IP.
func PodHistoryPredicate(uid string, containers []string, ip string, args *[]any) string {
	ids := historyContainerIDs("", containers)
	bind := func(v any) string { *args = append(*args, v); return fmt.Sprintf("$%d", len(*args)) }
	var criteria []string
	if uid != "" {
		criteria = append(criteria, "pod_uid="+bind(uid))
	}
	if len(ids) > 0 {
		match := "summary_container_id=ANY(" + bind(ids) + "::text[])"
		if uid != "" {
			match = "(pod_uid='' AND " + match + ")"
		}
		criteria = append(criteria, match)
	}
	if ip != "" {
		match := "pod_ip=" + bind(ip)
		if uid != "" || len(ids) > 0 {
			match = "(pod_uid='' AND summary_container_id='' AND " + match + ")"
		}
		criteria = append(criteria, match)
	}
	if len(criteria) == 0 {
		return "TRUE"
	}
	return "(" + strings.Join(criteria, " OR ") + ")"
}

func forensicClearLock(cluster, ns, pod string) string {
	return "forensic-clear:" + cluster + ":" + ns + "/" + pod
}

// All runtime write paths use the same first 14 parameters. Check expiration
// here as well as on reads so delayed retries cannot recreate expired groups
// after their clear markers have been swept.
const runtimeWriteAllowed = `$4::timestamptz > NOW() - INTERVAL '24 hours' AND NOT EXISTS (
 SELECT 1 FROM public.forensic_clear_cutoffs
 WHERE cluster_id=$1 AND ns=$5 AND pod=$6 AND
 identity_key=CASE WHEN $7::text<>'' THEN 'uid:'||$7 ELSE 'container:'||$9::text END
 AND cleared_at >= $4::timestamptz)`
