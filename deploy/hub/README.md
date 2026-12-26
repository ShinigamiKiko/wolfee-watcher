# External hub: kvisior and PostgreSQL outside Kubernetes

In the k8s-test deployment, the external Kvisior serves the UI, consumes the
cluster queues over the mTLS Kafka edge, and writes to the external PostgreSQL
instance. The cluster exposes an authenticated federation proxy for live requests.
Its agent intake accepts audit and scan results into Kafka. Cluster workloads
carry a cluster identity and have no PostgreSQL connection settings. Forensics retains binary execution history. Only a successful manual **Watch** enables FS Diff. Anomaly Watch does not enable recording. Container log batches are acknowledged and discarded.

```text
k8s-test runtime    -> Tracee bridge -> Kafka
k8s-test audit/scan -> agent edge    -> Kafka
k8s-test FS Diff    -> agent edge    -> external Kvisior (Watch and changes)
external Kvisior    -> Kafka edge    -> Kafka (pull)
external Kvisior    -> external PostgreSQL (5433)
```

The k8s-test agent settings live in
[the cluster values file](../standalone/deploy/federation/k8s-test-intake.values.yaml).
The [federation proxy installer](../standalone/deploy/federation/install.py)
uses the cluster's existing TLS and service credentials.

The hub Compose service defaults to 2 warm PostgreSQL connections and a maximum of 20. Override `HUB_DB_MIN_CONNS` and `HUB_DB_MAX_CONNS` to fit the database connection budget. For a custom deployment, use `pool_min_conns` and `pool_max_conns` in the hub DSN. The FS Diff handler limits acquisition and query execution together to three seconds.

## Tracee delivery and Forensics

FS Diff compares the writable container layer every two minutes. Changes that disappear between snapshots and files on separate volume mounts are outside this view. The watcher submits changes synchronously through the same authenticated edge as Watch so its final batch is handled before Unwatch. The hub checks the cluster, namespace, pod and manual Watch start time in the insert. It keeps file paths, operations and metadata in the external `forensic_events` table for 24 hours, without file contents. Unwatch stops new writes and leaves the existing history to expire. Upgrade the hub before the agent edge. Older edges discard both versions of the FS Diff protocol.

The node relay journals the in-flight batch before handing it to the disk queue. Both relay and bridge limit queued files to 1 GiB each by default. Configure `TRACEE_SOURCE_SPOOL_MAX_BYTES` on Tracee and `TRACEE_INGEST_SPOOL_MAX_BYTES` on the bridge in bytes. Leave room for the active batch, quarantine, and filesystem overhead. When the bridge queue fills, its HTTP `/ready` probe on port 8080 fails and the relay retries. The HTTP `/health` response includes queue usage, oldest batch age, quarantine count and delivery counters. Sustained backpressure can exhaust upstream Tracee buffers. Events generated while the probe is down cannot be recovered from Kafka.

After applying migration `0033-runtime-receipts` and before switching the hub, check that its UI role can update pod metadata and the local delivery count. For deployments with column-level permissions, grant the following access.

```sql
GRANT UPDATE (ns, pod, pod_uid, pod_ip, local_receipt_count) ON public.binary_exec_events TO ww_ui;
GRANT SELECT, INSERT ON public.binary_exec_receipts TO ww_ui;
```

Only executions and policy-selected runtime events enter PostgreSQL. An invalid record rejected by PostgreSQL for a known input error goes to the Kafka quarantine topic. The hub waits for broker confirmation before advancing the source offset. Storage, permission and connection failures keep the offset pending. Monitor `tracee_consumer_stats` and compare the `event_id` on sampled `tracee_delivery_sample` entries across relay, bridge and hub. These counters restart with each process and can include redeliveries.

Each pod can watch up to six syscalls, six LSM hooks and six tracepoints simultaneously. Watch keeps up to 500 calls per pod instance and selected event type, with a 64 MiB payload budget per cluster. On restart it replays at most the last 24 hours within the active selection, 5,000 Kafka records per partition by default (`KVISIOR_WATCH_REPLAY_RECORDS`), 32 MiB expanded data and 45 seconds. The UI flags incomplete history. Clear uses pod UID and falls back to container ID for events with no UID. A cutoff in the watch settings keeps cleared calls out of subsequent replays.

### Forensic history and recovery

Apply `0033-runtime-receipts` before starting the new hub. Switch all runtime writers together. Each selected delivery adds a group-scoped hash to `binary_exec_receipts` in the same transaction as the group update. Existing `seen_receipts` sets stay readable and no longer grow. The local count is independent of the maximum reported by a federated snapshot. Clear and the 24-hour history sweep remove associated receipts by cascade.

To roll back to a writer older than 0033, stop ingestion first. Run [the receipt rollback](rollback-runtime-receipts.sql) as the database owner while the writers are stopped, then start the old hub. This restores the older receipt sets for groups touched since the upgrade. It can generate substantial WAL on busy clusters. The additive column remains available for a later upgrade.

Migration `0032-forensic-clear` adds `forensic_clear_cutoffs` with read/write privileges for `ww_ui` and read privileges for `ww_anomaly`. The hub remembers Clear per cluster, namespace, pod and UID or container ID for 30 days. It suppresses earlier execution and anomaly replays, including a write waiting behind the Clear transaction. Existing deletions have no retroactive cutoff. A new pod with the same name and a different UID keeps its own history.

The summary, pod activity chart and history endpoint use a 24-hour window. A repeat group uses its latest timestamp. Each continuously enabled Watch event keeps its start time through selection changes. The UI retries unavailable history, including for terminated pods. UID takes precedence over container IDs. Historical records with only an IP still cannot distinguish reuse of the same address by a pod with the same name.

Monitor `runtime_ready` and `runtime_total` alongside `anomaly_ready` on the hub. Failed writes, unavailable rules, missing Kafka fetch responses or repeated commit failures can make the runtime consumer unready. Compare `tracee_consumer_stats` with group lag. Bridge retries pending records independently, isolates individual broker rejections to disk, and exposes `publish_quarantined`. The relay reserves 128 MiB above the regular 64 MiB quarantine budget. If both fill, free space and review the rejected inputs before resuming. Bridge journals pod identity mappings on the delivery volume and restores entries seen within 24 hours. Containers never seen by the metadata cache may remain unidentified.

### Nodes shared with Podman

The k8s-test profile runs [the inventory helper](wolfee-podman-inventory.py) through [systemd](wolfee-podman-inventory.service) on its single node. For the same profile on a new node, install the helper in `/usr/local/libexec`, install its unit in `/etc/systemd/system`, run `systemctl daemon-reload` and enable the unit with `systemctl enable --now wolfee-podman-inventory.service`. The helper publishes full local Podman IDs to `/var/lib/wolfee-watcher/tracee-source/podman.ids`. If a custom spool directory is used, adjust the helper accordingly.

Set `tracee.podmanInventory=true` only on clusters using that inventory. The relay skips exact matches without Kubernetes ownership metadata and logs `podman_skipped`. A stale, invalid or missing file preserves incoming events. Short-lived containers can still produce events before the node publishes their ID. This filter applies to new events. Historical rows expire normally.

## Anomaly delivery

Run schema migration `0031-anomaly-delivery` before updating the external hub. The embedded detector reads each cluster's Tracee topic through its Kafka edge as group `anomaly-v1`. Its working profile is saved in `network_baselines`. Existing Deployment profiles keep their keys. StatefulSets, DaemonSets, Jobs and standalone pods use distinct owner or pod identities and learn for 24 hours when first seen under a new key.

A detection appears live in the UI. A matching enabled runtime policy also saves the event and alert in one database transaction. Live-only detections have bounded in-memory grouping and no retrievable history after a disconnect. The UI catches up on saved changes by revision and pages older rows by ID. Review inactive legacy ACK patterns in Silent and acknowledge the narrower matches as needed.

Unexpected binaries and listeners group by source hour and context. Each saved occurrence has a digest in `anomaly_group_receipts` that expires with its parent group. Replays use the source event ID and detection kind, falling back to Kafka coordinates for older producers. The detector commits a batch only after required writes, quarantine acknowledgements and a successful profile flush. The default quarantine topic is the source topic with `-quarantine` appended. A crash between quarantine acknowledgement and source commit can repeat a quarantine entry. Its headers include the source partition, offset and packed member.

Compare `anomaly_ready` and `anomaly_total` on the hub's `/health`. Check the per-cluster `/anomaly/api/stats` delivery object or the `anomaly-detector/consumer` heartbeat for processing progress, retries, quarantine counts and commit time. Counters start over with the process. Empty fetch responses count as healthy. A blocked delivery or absent fetch responses for 60 seconds fail readiness. Compare the consumer group lag with Kafka retention when diagnosing an outage.

## On-demand Kubernetes audit journal

The Kubernetes audit log tab reads the selected control-plane node through the authenticated federation edge. The default window is 24 hours. Select 7 days or All available to include older files. The file selector jumps to an archive. Numbered pages share a snapshot of the retained files. The reader indexes offsets and time bounds in memory, then loads the requested 50, 100 or 150 events across file boundaries. Refresh opens a new snapshot. If a file expires, refresh the journal.

The k8s-test federation installer mounts the kube-apiserver log directory read-only in a dedicated reader container. Only its Unix socket is shared with the edge. For clusters with several control-plane nodes, set `AUDIT_JOURNAL_NODE` to the hostname whose journal this edge serves. Source file retention and gaps determine available history. Journal pages are served with `Cache-Control: no-store` and do not write to PostgreSQL. Every available source event is visible regardless of configured detection rules or silences. The hub stores policy-selected event metadata for Policy events and Investigation. Rules and silences remain in PostgreSQL. Reading journal pages creates no database records. The standalone reader checkpoints a file offset after acknowledgement. Its policy batches go directly through the cluster agent edge without a disk spool or Kafka topic. Existing audit event history is left intact.

## Legacy direct database deployment

The following setup provisions SQL access for older installations. The k8s-test
profile uses the queue and proxy configuration above.

## Hub host

```bash
cp hub.env.example hub.env        # fill in: openssl rand -hex 24 for each secret
chmod 600 hub.env
sed -e s/HUB_PUBLIC_IP/<hub-ip>/ -e s/EDGE_PUBLIC_IP/<edge-ip>/ pg_hba.conf.example > pg_hba.conf
./pki.sh /srv/wolfee <hub-ip> <edge-ip> [<edge-ip> ...]
./pg-firewall.sh <edge-ip> <hub-ip> <pod-cidr>
docker compose --env-file hub.env up -d          # or podman-compose
```

- `pki.sh` creates one private CA and issues the PostgreSQL server certificate,
  the hub's HTTPS certificate and one federation certificate per edge address.
  The CA key stays in `/srv/wolfee/pki` and never leaves the host.
- `pg-firewall.sh` installs `wolfee-pg-firewall.service`: an nftables table that
  drops 5432 from anything not listed. It does not touch other rules, so it is
  safe next to a Kubernetes CNI on the same host.
- `migrate` runs on every `up`; it is idempotent. The hub refuses to start
  without a migrated database and restarts until it is ready.
- On podman, enable `podman-restart.service` so the `restart: always`
  containers come back after a reboot.

## Each cluster (edge)

The quick way is the interactive installer, run from any machine that has
`kubectl`, `helm`, `openssl` and root SSH access to the hub:

```bash
deploy/edge/install.sh
```

It takes a kubeconfig and asks for the hub's kvisior IP, the database IP, the
cluster name and the cluster's own IP. Over SSH it runs `add-edge.sh` on the hub,
which allows the edge through the PostgreSQL firewall and `pg_hba` (reloaded,
not restarted), issues the edge's federation certificate and returns the
credentials. The installer then creates the namespace, the federation TLS and
agents' CA secrets, and runs `helm install --atomic`. When it finishes it asks
for the next kubeconfig, so several clusters can be added in one go, now or at
any later time, without touching the running ones.

A cluster that already has wolfee-watcher is never upgraded: the installer
prints what is installed there (cluster id, namespace, release revision and
status, federation URL, hub and database, pod readiness) and moves on to the
next kubeconfig. Upgrades are a separate, deliberate `helm upgrade`.
Environment overrides: `HUB_SSH_USER`, `HUB_DIR`, `CHART`, `RELEASE`,
`HELM_TIMEOUT`, and `EXTRA_VALUES` for a values file with image registries or
other site settings.

The manual way вЂ” create two secrets in the release namespace first:

```bash
kubectl create secret generic wolfee-watcher-ca --from-file=ca.crt --from-file=ca.key   # agents' CA, EC P-256
kubectl create secret tls kvisior-federation-tls --cert=edges/<edge-ip>/tls.crt --key=edges/<edge-ip>/tls.key
```

Values:

```yaml
global:
  clusterId: <unique id>
  federationToken: <FEDERATION_TOKEN from hub.env>
postgres:
  enabled: false
  external:
    enabled: true
    host: <hub-ip>
    sslMode: verify-ca
    caBundle: |
      <contents of /srv/wolfee/pki/ca.crt>
  serviceCredentials:          # PG_*_PASSWORD from hub.env
    ui: { user: ww_ui, password: ... }
    traceeBridge: { user: ww_tracee_bridge, password: ... }
    anomaly: { user: ww_anomaly, password: ... }
centralMigrate:
  enabled: false               # the hub host runs migrations
ui:
  advertiseURL: https://<edge-ip>:30443
  federation:
    nodePort: 30443
    allowedSources: [<hub-ip>/32]
  ingress:
    enabled: false
```

On k3s also set `tracee.containerdSocketDir: /run/k3s/containerd`, and for a
single node `kafka.replicaCount: 1`, `kafka.replicationFactor: 1` with
`kafka.brokers` listing only `kafka-0`.

The edge writes its address into the hub's `clusters` table on start; it shows
up in the UI switcher without any registration step.

## Single database

The hub uses POSTGRES_DSN for accounts, sessions, policies and cluster data.
A separate POSTGRES_CONTROL_DSN and nonempty cluster database routes are rejected
at startup. The old route file stays mounted so upgrades detect unmigrated data.
Before upgrading an installation that uses these settings, consolidate its
existing databases and validate cluster row counts and account mappings, then
remove the legacy settings. Removing a route alone does not migrate data.

The edge installation above still writes directly to this database. Moving
those writers into the external backend requires a separate deployment change.
