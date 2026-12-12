-- Run as the table owner with all hub writers stopped. No hashes are
-- removed. The FK still cleans up the receipts with their parent groups.
BEGIN;
SET LOCAL lock_timeout = '4s';
LOCK TABLE public.binary_exec_events, public.binary_exec_receipts IN SHARE ROW EXCLUSIVE MODE;

WITH restored AS (
    SELECT cluster_id, group_hash, jsonb_object_agg(right(event_hash, 64), true) AS receipts
    FROM public.binary_exec_receipts
    WHERE event_hash ~ '^fg[45]:[0-9a-f]{64}:[0-9a-f]{64}$'
    GROUP BY cluster_id, group_hash
)
UPDATE public.binary_exec_events AS e
SET seen_receipts = coalesce(e.seen_receipts, '{}'::jsonb) || r.receipts
                    || jsonb_build_object('count', e.local_receipt_count),
    local_receipt_count = NULL
FROM restored AS r
WHERE e.cluster_id = r.cluster_id AND e.event_hash = r.group_hash
  AND e.local_receipt_count IS NOT NULL;

COMMIT;
