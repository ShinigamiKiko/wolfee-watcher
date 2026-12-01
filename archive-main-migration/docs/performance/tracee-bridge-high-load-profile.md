# Tracee Bridge High-Load Profile (Production)

Recommended starting point for clusters with large syscall volume.

## How ingest works

`POST /tracee/event` is not rate-limited. Tracee is a trusted upstream, and with a full
security policy it produces 1000-4000 events/s on an average cluster; rejecting part of
that traffic with 429 makes Tracee retry and loses exactly the detections that matter
under load.

The handler parses and maps the batch synchronously, puts every event into a bounded
in-memory queue (`eventQueue`) and always answers `200 OK`. A pool of workers drains the
queue and does the slow part: pod/namespace enrichment from the pod cache, filtering of
system namespaces and the hand-off to the hub, which deduplicates events and produces
them to Kafka.

When the queue is full, the event is dropped: it is counted in `events_dropped` and an
`ingest_queue_full` warning is logged (sampled). Tracee still gets `200 OK`, so a
downstream slowdown never turns into a retry storm.

Rate limits and a concurrency cap apply only to the external `GET /events/query` API.

## Environment variables

| Variable | Default | High-load starting point | Notes |
|---|---:|---:|---|
| `TRACEE_INGEST_QUEUE_SIZE` | `50000` | `50000-200000` | Ingest queue capacity, ~2 KB per queued event |
| `TRACEE_INGEST_WORKERS` | `8` | `16-32` | Enrichment workers (Helm default: `32`) |
| `TRACEE_QUERY_MAX_CONCURRENCY` | `4` | `4-8` | Concurrent `/events/query` handlers, extra requests get 503 |
| `TRACEE_QUERY_RATE_PER_MIN` | `240` | `600-1200` | Per-user token bucket for `/events/query`, 429 when exceeded |
| `TRACEE_QUERY_TIMEOUT_MS` | `4000` | `2000-4000` | Query path timeout, 504 when exceeded |
| `HUB_DEDUP_TTL_SEC` | `300` | `60-300` | Window in which a repeated event is skipped, `0` disables dedup |
| `HUB_DEDUP_MAX_ENTRIES` | `100000` | `100000-500000` | Dedup table size, flushed when full |
| `HUB_KAFKA_MAX_BUFFERED_RECORDS` | `20000` | `20000-100000` | Kafka producer buffer size |
| `HUB_KAFKA_DELIVERY_TIMEOUT_SEC` | `120` | `60-120` | Kafka produce delivery timeout |
| `SSE_HISTORY_BACKFILL` | `5000` | `5000` | Records per partition replayed into the in-memory history on start |

In Helm the ingest settings are `traceeBridge.ingestQueueSize` and
`traceeBridge.ingestWorkers`. A 50k queue fits in the default 512Mi limit; raise
`traceeBridge.resources.limits.memory` together with the queue size.

## Operational signals

All counters are exposed on `/stats` (mTLS port `:8081`).

Ingest:

- `ingest_queue_len`, `ingest_queue_cap`, `ingest_queue_pct` — queue fill; should stay
  near zero under normal load
- `events_dropped` — events dropped because the queue was full
- `ingest_p99_ms`, `ingest_avg_ms` — handler latency
- `hub_received`, `hub_passed`, `hub_dropped`, `dedup_skipped`, `dedup_entries`,
  `dedup_flushes` — hub pipeline
- `kafka_buffered_records`, `kafka_buffered_bytes` — Kafka producer backlog

Query API:

- `events_rate_limited`, `events_busy`, `query_timeouts` (sum in `events_rejected`)
- `history`, `history_backfilled` — events kept in memory for `/events/query`

A sustained `ingest_queue_pct` near 100 together with a growing `events_dropped`
means the workers cannot keep up: add workers first, then look at what slows down the
hub (usually PostgreSQL or Kafka).

## Suggested rollout

1. Start with defaults in staging.
2. Run burst + soak tests.
3. Increase ingest workers and queue size in small increments.
4. Keep `query` limits strict: it is the only path exposed to users.
5. Confirm p95/p99 and drop rate before production rollout.
