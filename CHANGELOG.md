# Changelog

## 3.4.3 - 2026-12-27

### Forensics

- Each pod now supports up to six syscalls, six LSM hooks and six tracepoints at the same time. Each Watch tab has its own limit.
- FS Diff now shows files added, modified or deleted in a watched pod's writable container layer. This includes `/tmp` when it is part of that layer.
- Only a successful manual **Watch** starts recording. **Anomaly Watch** leaves FS Diff off. **Unwatch** stops new writes and keeps earlier changes visible until they expire.
- The external hub keeps paths, operations and file metadata for 24 hours in PostgreSQL. File contents and container logs are excluded.

The watcher compares snapshots every two minutes. Files created and removed between snapshots and changes on separate volume mounts can go unseen.

### Upgrade

Update the external Kvisior hub first, then the cluster's agent edge. Reload open browser tabs. The Helm chart is `1.3.3`. No database migration or watcher update is required.

## 3.4.2 - 2026-12-16

- Anomaly now updates repeat counts and timestamps in place, keeping the selected row visible.
- Audit Logs now show the full local date and time in `DD.MM.YYYY HH:mm:ss` format.

## 3.4.1 - 2026-12-16

### Violations

- Repeated events in Syscalls, Tracepoints, LSM Hooks and Audit now update the existing row in place when sorted by First seen. The open details panel follows the same finding and shows its latest event.
- Build and Deploy keep the original detection time across refreshes while a finding remains present. Deploy distinguishes workloads of different kinds that share a name and namespace.
- Dismissed findings stay hidden when the live stream reconnects or saved history arrives late.

### Upgrading from 3.4.0

Update Kvisior and reload any open browser tabs. The root Helm chart is now `1.3.1`. The database schema remains `0033-runtime-receipts`. No database migration or agent update is required.

## 3.4.0 - 2026-12-12

### Event delivery and recovery

- Tracee now journals in-flight batches. The bridge tracks Kafka acknowledgements per record and retries failed deliveries. Records rejected permanently go to quarantine. New readiness checks cover the relay, bridge, hub database and consumers.
- Sensor queues deployment alerts on disk. Sentry Audit recovers across log rotations, reports gaps and links admission decisions to API server events. The Kubernetes Audit Log tab still reads the source files directly.
- The hub saves scanner batches atomically and keeps full reports when a digest update arrives. Alert and anomaly views reconcile recent history when the live connection returns.

### Forensics and anomalies

- Repeated executions and connections retain accurate counts across retries. PostgreSQL records each delivery separately, so a busy group no longer rewrites a growing list of IDs on every event.
- Clearing history applies to the selected pod instance. Older deliveries for that instance stay cleared. Watch can rebuild recent activity from Kafka within the configured replay limits.
- Anomaly detection restores recent context after a restart. Enabled policies determine which detections enter history. Live detections outside those policies remain visible in the stream.

### Upgrading from 3.3.0

1. Run the new central migrator against the external PostgreSQL database before switching runtime writers. Root Helm chart `1.3.0` expects schema `0033-runtime-receipts`. Update any explicit `centralMigrate.schemaVersion` override. Deployments with column-level grants need UPDATE on `binary_exec_events.local_receipt_count` and SELECT and INSERT on `binary_exec_receipts`.
2. Upgrade the hub, check PostgreSQL and agent, runtime and anomaly readiness at `/health`, then update the cluster components with their matching templates. Keep the delivery volumes and audit reader cursor. Single-replica replacements can briefly interrupt delivery.
3. Before rolling back to an older hub, stop runtime writers and run `deploy/hub/rollback-runtime-receipts.sql` as the database owner. The previous writer needs the restored receipt sets.

## 3.3.0 - 2026-12-11

### Kubernetes audit journal

- Open Kubernetes Audit Log to read the selected control-plane node's kube-apiserver files through the authenticated cluster edge. The default view covers 24 hours. Choose 7 days or All available to browse older rotations, including gzip archives. Available history follows the node's file retention.
- Browse 50, 100 or 150 events per page, jump to a page number or select an archive. Page positions stay stable as new events arrive. The reader makes complete pages available while it counts older files. The UI preloads the next page and reuses recently visited pages for back navigation.

### Policy events and investigations

- Browsing the source journal is independent of detection rules and silences. Raw journal entries stay on the control-plane node. The hub stores policy-selected event metadata in PostgreSQL for Policy events and Investigation, alongside the rules and silences.
- The standalone audit reader checkpoints its source offset after the policy batch is acknowledged. A failed delivery can be retried from the previous checkpoint.

### Upgrading from 3.2.0

Update the external hub and the federation edge, including its audit-journal reader. The reader needs read-only access to the kube-apiserver audit directory. On clusters with multiple control-plane nodes, set `AUDIT_JOURNAL_NODE` to the hostname whose journal the edge should serve. The root Helm chart is now 1.2.0.

## 3.2.0 - 2026-12-11

### External hub and cluster edges

- One external Kvisior serves the UI, evaluates anomalies and owns the PostgreSQL connection for queue-managed clusters. Accounts, policies and retained cluster history share one database.
- Each cluster keeps its Kafka queue. The hub pulls records through per-broker mTLS edges, verifies signed agent results against the source cluster, reads Kubernetes metadata through the metadata edge and sends live operations through the federation proxy.
- In the k8s-test profile, `kvisior-ui` is a single-replica agent intake for audit and scan results. The cluster runs without a local UI or PostgreSQL.

### Anomalies and Forensics

- New workload baselines learn for 24 hours by default. Repeated unexpected binary and listening events are grouped in hourly windows with occurrence counts.
- FS Diff loads when its tab opens. Watched pods refresh every 30 seconds while the tab is open. Refreshes keep the last page visible, and switching pods or tabs cancels the request. The hub gives the database read three seconds and the browser gives the request ten seconds. A timeout can be retried.
- The queue-managed profile retains binary execution history. Its agent intake acknowledges legacy filesystem diff and container log batches without archiving them. FS Diff can still read retained history.
- Forensic pod views fetch paginated history and activity summaries. Concurrent page reads share requests within the active session and cluster.

### Upgrading from 3.1.0

Migrate accounts and any required per-cluster history into the database named by `POSTGRES_DSN` before switching. The hub rejects a legacy `POSTGRES_CONTROL_DSN` or populated cluster database routing file. Configure `KVISIOR_KAFKA_EDGES_FILE` with the broker mappings, certificates and per-cluster keys, and verify consumption before retiring the old writers. The root Helm chart is now 1.1.0.

## 3.1.0 - 2026-12-08

Wolfee-Watcher 3.1.0 reduces repeated runtime history in PostgreSQL and packs repeated Tracee calls in Kafka while retaining the details needed by detectors and replay.

- Forensics groups selected syscalls into five-minute windows using syscall, command, process and container ID. Each group occupies one PostgreSQL history row and carries a repeat count through edge, hub and live updates.
- Tracee Bridge sends the first call immediately and packs subsequent calls into bounded, self-contained Kafka records. Timestamps, arguments, process IDs and event identities remain available for every call.
- Kvisior, Alerts, Anomaly and Forensics replay read both legacy events and packed records. Processing completes for every member before the parent Kafka offset is committed.
- Federation exports the final repeat count after batched inserts. This fixes a case where PostgreSQL stored twelve calls while the main interface showed one.

## 1.0.0 - 2026-10-17

First public release of Wolfee-Watcher: runtime security, Kubernetes audit, supply chain and
compliance for Kubernetes clusters, managed from one console.

### Components

| Component | Role |
|---|---|
| `kvisior` | UI, API, rule engine and the only writer to PostgreSQL. Runs in a cluster or as a hub for many clusters |
| `tracee-bridge` | Receives Tracee eBPF events (syscalls, tracepoints, LSM hooks) and streams them through Kafka |
| `anomaly-detector` | Per-deployment baselines for binaries, network peers and processes |
| `sentry-audit` | Validating admission webhook and kube-apiserver audit log tail |
| `scanner-agent` | Trivy image scanning with EPSS, CISA KEV, public PoCs and FSTEC BDU enrichment |
| `sensor` | Live snapshot of workloads, RBAC, network policies and webhooks for posture checks |
| `forensic-watcher` | Per-pod file system diffs, binary exec history and container log collection |
| `honey-operator` | Decoy services inside the cluster that record connections and login attempts |
| `audit-runner` | kube-bench and kube-hunter runs on demand |
| `cert-server` | Issues and rotates the mTLS certificates for every component |
| `central-migrate` | Owns the database schema, roles and grants |

### Detection

- Runtime policies for syscalls, binaries, tracepoints and LSM hooks, evaluated on the live event stream.
- Anomaly detection: unexpected binaries, fileless execution, raw sockets, process injection,
  namespace escapes and binary tampering.
- Kubernetes API audit: admission events plus the API server audit log, rules grouped by risk,
  silences, per-user rollups and configurable retention.
- Build and Deploy policies evaluated server-side against image scans and workload specs.

### Investigation

- Forensics per pod: syscall, LSM and tracepoint watches, file change history, container logs
  with 24h export and upper-dir TAR download, kept after the pod is gone.
- Network policy graph, policy viewer and network anomaly events.
- Vulnerability management by CVE, image, workload, node and library, with SBOM, risk score from
  CVSS and EPSS, KEV and PoC flags, CSV and PDF export.
- Compliance views for CIS, FSTEC Order No. 118, NIST, PCI DSS and HIPAA.
- kube-bench and kube-hunter results kept per run, with PDF reports.

### Alerting

- Discord, Mattermost and Jira integrations; Harbor as an image source.
- Durable delivery: alerts are queued in PostgreSQL and retried with backoff; agents spool to disk
  when kvisior is unreachable.

### Deployment

- Standalone: everything in one cluster, PostgreSQL in the cluster or outside.
- Hub with edges: one hub UI for many clusters, data in the hub's PostgreSQL or in a dedicated
  database per cluster.
- Helm chart `kvisior` 1.0.0; images are built from the repository root with
  `deploy/build-images.sh --tag <version>`.
- Pods wait for the exact schema version applied by `central-migrate` before they start.

### Security

- mTLS (TLS 1.3) between every component, certificates rotated by `cert-server`.
- One PostgreSQL role per service with the minimum grants it needs.
- Network policies for every component, admin and read-only UI accounts, API tokens.

### Operations

- Structured JSON logs (`log/slog`, ECS field names) with `LOG_LEVEL` and `LOG_FORMAT`.
- Kafka with replication and min ISR for the event stream, retention by partitions in PostgreSQL.
- `/health` endpoints report database, Kafka consumer and dead-letter queue state.

### Requirements

- Kubernetes on containerd (k3s works best) with a kernel that supports eBPF (5.10 or newer).
- PostgreSQL 16 and Kafka (the chart can run both in the cluster).
- Helm 3. Do not use `helm --wait`: pods hold in an init container until the schema is ready.
