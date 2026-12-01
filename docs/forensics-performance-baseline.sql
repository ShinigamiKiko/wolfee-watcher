EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
SELECT data->>'namespace', data->>'pod', coalesce(data->>'podUID',''),
       count(*) FILTER (WHERE data->>'syscall' IN ('execve','execveat'))
FROM runtime_events
WHERE ts >= now() - interval '24 hours'
  AND coalesce(data->>'namespace','') <> ''
  AND coalesce(data->>'pod','') <> ''
GROUP BY 1,2,3 ORDER BY 1,2,3;

EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
SELECT event_id,ts,data FROM runtime_events
WHERE data->>'namespace'='default' AND data->>'pod'='postgres-0'
  AND ts >= now() - interval '24 hours'
ORDER BY ts DESC,event_id DESC LIMIT 101;
