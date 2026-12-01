# Event delivery and recovery

The delivery path is at least once. An accepted Tracee HTTP request is fsynced
to the bridge delivery PVC before HTTP 200. Without `DELIVERY_SPOOL_DIR`, the
bridge waits for Kafka acknowledgement instead. Kafka failures leave queued
records on disk and retry with capped backoff. The bridge accepts HTTP bodies
up to 16 MiB and normalized Kafka records up to 9,000,000 bytes; larger
records are rejected before acknowledgement. A kernel file lock permits only
one worker per queue on shared storage, including during rolling replacement.
The old ingest worker-count setting is superseded by ordered batch delivery.

Original Tracee JSON is retained in `source`. Event IDs are derived from source
identity instead of a per-process counter. Source events are no longer removed
by the bridge's namespace, syscall, or five-minute similarity filters.
Detection policies and notification aggregation remain separate from capture.

Alert-only rules are consumed by the `tracee-bridge-alerts` Kafka group.
The consumer waits for the first successful rules load and commits only after
matching alerts enter the persistent delivery queue. The first deployment of
this group starts from the oldest Kafka record still retained, so it can
evaluate retained records from before the upgrade. Each resulting alert uses
the source event and rule as a retry-safe delivery identity. Suppression and
violation fingerprints include the node when available.

Alert history retention defaults to 24 hours and can be set with the Helm
value `ui.alertRetention` as a Go duration, for example `48h`. Bridge
historical queries read `runtime_events` when PostgreSQL is configured.

The processing consumer writes selected runtime events before committing Kafka
offsets. A failed record is retried before processing subsequent records.
Rebalances are blocked during a polled batch. Initial policy loading must
succeed before consumption starts. Duplicate delivery is safe at storage and
journal boundaries.

Anomaly results and their outgoing alert are inserted in one PostgreSQL
transaction. An outbox worker removes an alert only after Central returns a
successful HTTP response. Each detection has its own ID, including when one
source event produces several detections. Central's alert delivery IDs prevent
duplicates after an ambiguous HTTP response.

Audit and honeypot forwarding use the same persistent queue as alerts. Queue
capacity and retry-count settings apply only to legacy in-memory mode. With a
delivery directory, records survive retry exhaustion and shutdown. A failed
disk write returns an error to ingress instead of a success acknowledgement.
Unreadable queue records remain in place and block that queue with a warning;
operators must inspect and repair the affected record rather than delete it.

## History and browser reconnects

The UI reads `ui_event_stream` in PostgreSQL. The underlying
`ui_event_journal` stores cursors and references to canonical runtime and audit
rows. Other event kinds and unmatched legacy payloads remain inline. Foreign
keys remove references when their canonical records expire. SSE responses include an `id`
and accept `Last-Event-ID` or `?since=...`. The mounted browser view carries its
cursor across reconnects. Full views replay the retained journal. Forensics
requests only `sensor_snapshot` events and keeps this cursor separate from the
full journal cursor, so leaving Forensics resumes full replay without skipping
intervening events. A fresh Forensics stream receives only the latest retained
sensor snapshot before live updates. Replay uses database pagination rather than
bounded live channels, so a slow client can catch up. Runtime state updates are batched to
avoid re-sorting the browser's event list for every individual message.

Binary groups use fixed five-minute event-time windows. The current key includes
`execpath`, `cmdline`, the structured `args.argv` array, `process`, and
`containerId`. PID and environment variables do not affect grouping. Events
without a container ID remain individual. Versioned keys preserve earlier groups,
and the migration cutover is recorded once. Federation imports update the same
group row using its stable key and increasing `repeatCount`.

For an existing installation, apply `journal_references.sql` first, roll out
both standalone and federation readers, then enable
`journal_references_enable.sql`. Run `deploy/federation/compact_journal.py`
after the reader rollout to replace matching historical payloads with references.
It preserves unmatched legacy records.

Container logs are read from Kubernetes on demand. The Helm value
`forensicWatcher.archiveContainerLogs` defaults to false. Previously archived
rows expire through the existing retention worker.

Authenticated clients can also page through `GET /v1/events?since=0&limit=200`.
The response contains `events` and `lastId`; pass `lastId` as the next `since`.
The maximum page size is 1000. The browser's bounded list is a view, not the
event archive.

Runtime events and the UI journal currently follow the existing 24-hour ingest
retention. Pending delivery files and anomaly outbox rows are not expired.
Kafka retention is unchanged. Monitor disk use and consumer lag before either
storage retention or available capacity is exhausted.

Binary executions are grouped into five-minute event-time windows using
`cmdline`, `args`, `process`, and `containerId` (or pod UID when the container
ID is unavailable). PID and unrelated fields do not split a group. Groups created
by the previous three-minute algorithm remain unchanged.

The Forensics summary is prewarmed and refreshed every 30 seconds. The
authenticated browser shell prefetches summary and anomaly counters every 30
seconds even before Forensics is opened. Clients receive the last successful
summary while a refresh is in progress. Runtime and
anomaly history is loaded only for the selected pod, 100 events per page, using
keyset cursors and the selected time cutoff. Changing pods cancels obsolete
browser requests. Namespace cards use aggregate anomaly counters rather than
loading the complete anomaly history. Schema version
`0017-forensic-history-index` adds stored search columns and indexes for these
queries; deploy its migrator together with the corresponding UI image.

## Storage and deployment

`DELIVERY_SPOOL_DIR` must be on persistent Linux storage. The Helm chart mounts
per-service PVCs. A ReadWriteOnce claim constrains placement of that service's
replicas; use appropriate shared storage or per-replica durable queues before
scaling across nodes. Filesystem durability depends on the storage backend.
Loss of the node disk, events lost in the kernel/eBPF buffer, and events never
received by bridge are outside the accepted-event guarantee.

Schema version `0009-event-delivery` adds runtime history, the UI journal,
anomaly delivery outbox, and delivery IDs for retry-safe inserts. It must be
deployed with the new migrator image and Helm schema version together.

Build immutable images using `bash deploy/build-delivery.sh TAG`. The script
uses Podman and imports images into the local containerd node. It does not
replace `latest`, so an existing Podman hub using `latest` is preserved. Set
each service's Helm image tag to `TAG` and set
`honeyOperator.honeypotImage=localhost/wolfee-watcher/honeypot:TAG`.

Do not use Helm `--wait`: the post-install migration hook and schema-waiting
init containers otherwise deadlock. Verify the migration Job, then wait for
individual workload rollouts. Existing Kafka PVCs and cluster identity must be
preserved when restoring a previously installed cluster.

## Verification

`bash deploy/verify-delivery.sh` runs the service test suites. Linux disk-queue
tests cover retained backlog after restart, retries beyond the legacy attempt
limit, and refusal to acknowledge failed persistence. Mapper and publisher tests
cover separate events and failed Kafka acknowledgements. Journal tests cover
cursor-based reconnects.

For PostgreSQL integration tests, first apply `central-migrate` to a disposable
database, then set `DELIVERY_TEST_DSN` and run the store and anomaly consumer
tests. Never point these integration tests at a user's application database.
They check duplicate delivery, concurrent journal inserts, pagination, and
atomic persistence of multiple anomaly results with their pending deliveries.
