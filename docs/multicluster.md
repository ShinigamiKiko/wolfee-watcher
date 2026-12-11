# Multi-cluster and database scaling

In the queue-managed deployment, the external Kvisior hub reads runtime and agent records through each cluster's queue edge. Only the hub connects to the shared application database. The [architecture diagram](../README.md#external-hub-architecture) shows the request direction for each service.

## Cluster identity

`global.clusterId` in the Helm chart is the identity of the cluster a release is
installed into. It must be stable and unique — it is written into every row and
stamped into every client certificate issued by that cluster's `cert-server`, as
an `OU=cluster:<id>` entry. The chart rejects anything that is not a valid
lowercase DNS-style label.

For installations using the legacy HTTP push endpoint, Kvisior resolves the source in this order:

1. `OU=cluster:<id>` in the client certificate — authoritative, and the only
   option that a compromised agent cannot forge.
2. The `X-Cluster-ID` header, but only when `global.trustClusterHeader=true`.
   Use this for development, or for a topology where mTLS terminates before
   kvisior. It lets any agent that holds the push secret claim any cluster, so
   do not enable it in production.
3. `KVISIOR_CLUSTER_ID`, the cluster kvisior itself runs in.

Clusters register themselves: the first push from an unknown id inserts a row in
`clusters` and it appears in the UI switcher. `last_seen_at` is refreshed at most
once every five minutes per cluster.

Reads are scoped by the `X-Cluster-ID` header, which the UI sets from the
switcher; the SSE stream at `/v1/stream?cluster=<id>` is filtered server-side.

## External hub

Set `KVISIOR_MODE=hub`, `POSTGRES_DSN` and `KVISIOR_KAFKA_EDGES_FILE` on the external Kvisior. Each queue entry identifies its cluster and maps advertised Kafka broker addresses to externally reachable mTLS queue edges. Configure the matching signing key for the agent topic. The hub reads that cluster's metadata through its metadata edge and routes live UI operations to its federation endpoint.

For an upgrade from split storage, migrate the required accounts and cluster history into the target database first. Kvisior rejects a configured `POSTGRES_CONTROL_DSN` or a nonempty legacy cluster database routing file. See the [hub deployment guide](../deploy/hub/README.md).

## Database

### Partitioning

`container_logs` and `audit_events` are `PARTITION BY RANGE (ts)` with hourly
partitions. Retention drops whole partitions instead of deleting rows, which is
what keeps the table from bloating faster than autovacuum can follow — the old
hourly `DELETE ... WHERE ts < now() - interval` across three large tables was the
first thing that would have fallen over as clusters were added.

Partition maintenance runs in kvisior's retention loop, hourly and at startup,
through `ww_maintain_partitions(retention_hours, ahead_hours)`. The function is
`SECURITY DEFINER` and `EXECUTE` is granted to `ww_ui`, so kvisior can create and
drop partitions without owning the tables. It pre-creates 48 hours ahead; since
kvisior is itself the only writer to these tables, partitions can never be needed
while it is down.

`alerts` is deliberately not partitioned. It is a delivery queue with a
five-minute TTL, so partitioning buys nothing; it gets aggressive per-table
autovacuum settings and a lower fillfactor instead. `forensic_events`,
`anomaly_events` and `binary_exec_events` keep row-level retention because their
dedup constraints span time and cannot include the partition key; they are swept
in bounded `ctid` batches outside the retention transaction.

### Uniqueness

Every per-cluster primary key and unique index now starts with `cluster_id`, and
`store.Fingerprint` hashes the cluster in. Without this, two clusters with the
same namespace and pod names — `kube-system/coredns`, say — would collapse into
one violation row and silently lose events. The same applied to `image_scans`
keyed by image reference, `honeypot_events`, `forensic_events`, `log_cursors`,
`snapshot_cache` and the rest.

### Connection pooling

`pgbouncer.enabled=true` puts PgBouncer in transaction mode in front of
PostgreSQL. Application DSNs then carry `default_query_exec_mode=exec`, because
pgx's default prepared-statement caching does not survive transaction pooling.
`central-migrate` always connects directly to PostgreSQL — DDL and role
management need a session.

Retention holds `pg_try_advisory_xact_lock` inside a transaction rather than a
session-level lock, which is what makes it correct behind a transaction pooler.

### Database placement

Run PostgreSQL outside Kubernetes for queue-managed clusters. Configure the connection at the hub. Kafka retains queued records locally until the hub can resume consumption, subject to the broker retention settings.

### Retention

| Table | TTL | Mechanism |
|---|---|---|
| `alerts` | 5 min | row delete, tuned autovacuum |
| `container_logs` | 24 h | drop partition |
| `audit_events` | 24 h | drop partition |
| `forensic_events` | 24 h | batched row delete |
| `binary_exec_events` | 24 h | batched row delete |
| `audit_runs` | 14 d, 50 per tool per cluster | row delete |
| `kvisior_violations` | 30 d | row delete |
| `honeypot_events` | 30 d | row delete |

## Upgrading an existing install

Schema `0012-multicluster` converts in place and is idempotent. It has been run
against a copy of the k8s-test stand's live database (schema
`0011-image-scan-workloads`) with every row preserved. Existing rows get
`cluster_id = 'default'`; set `global.clusterId` to the real id before upgrading
if you want the existing data attributed to a named cluster instead.

The conversion rewrites `container_logs` and `audit_events` into partitioned
tables, copying rows into hourly partitions. Anything already past the 26-hour
retention window is dropped during the conversion, which is within both tables'
24-hour TTL.

`central-migrate` is a plain Job named after the release revision, not a hook.
It runs alongside the rollout while the services wait for the expected schema
in an init container, so both `helm install --wait` and `helm upgrade --wait`
complete. Finished Jobs are removed after a day.

Two things to know when upgrading a release installed from an older chart:

- `postgres.storage.size` cannot be changed on an existing StatefulSet. Pass the
  size the release already uses, or recreate the StatefulSet first with
  `kubectl delete sts postgres -n <ns> --cascade=orphan`, which leaves the pod
  and the PVC running.
- A release installed from a chart that stamped `helm.sh/chart` onto the
  `volumeClaimTemplates` needs that same orphan delete once, because the label
  changes with every chart version and volume claim templates are immutable.
  This chart no longer sets it.

Verified end to end on the k8s-test stand: schema `0012-multicluster` applied to
the live database, all thirteen pods healthy, and every event ingested since the
upgrade carries `cluster_id = k8s-test` while the existing history stays under
`default`.

Durable audit delivery and separate ingestion/worker roles are described in
[audit-delivery.md](audit-delivery.md).
