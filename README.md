<div align="center">
  <img src="docs/logo.png" alt="Wolfee-Watcher" width="340">

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0"></a>
    <img src="https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.25">
    <img src="https://img.shields.io/badge/Kubernetes-runtime_security-326CE5?logo=kubernetes&amp;logoColor=white" alt="Kubernetes runtime security">
    <img src="https://img.shields.io/badge/Helm_chart-1.3.3-0F1689?logo=helm&amp;logoColor=white" alt="Helm chart 1.3.3">
  </p>

  <h3>Runtime security for Kubernetes, from one console</h3>

  <p>Wolfee-Watcher watches what runs in your clusters, who changes them and what they are built from,
  and lets you reconstruct an incident without shelling into a node. One hub UI, any number of clusters,
  mandatory mTLS between every component.</p>
</div>

## How Wolfee-Watcher Sees a Cluster

- **Runtime** — Tracee (eBPF) on every node reports syscalls, tracepoints and LSM hooks; `tracee-bridge` streams them through Kafka to the rule engine and the anomaly detector.
- **Kubernetes API** — `sentry-audit` is a validating admission webhook for creates, updates, deletes, `exec`, `attach` and `port-forward`; it can also tail the kube-apiserver audit log for reads, users and source IPs.
- **Supply chain** — `scanner-agent` scans every image running in the cluster with Trivy, adds EPSS, CISA KEV, public PoCs and FSTEC BDU, and keeps a package inventory.
- **Cluster state** — `sensor` keeps a live snapshot of workloads, RBAC, network policies, secrets metadata and webhooks for posture checks and configuration views.
- **Deception and forensics** — `honey-operator` deploys honeypots, and `forensic-watcher` keeps per-pod file changes and binary exec history that survive the pod.

## Features

- 🛡️ **Runtime policies**: syscall, binary, tracepoint and LSM-hook rules evaluated on the live event stream.
- 🧠 **Anomaly detection**: per-deployment baselines flag unexpected binaries, fileless execution, raw sockets, process injection, namespace escapes and binary tampering.
- 📜 **Kubernetes audit logs**: monitoring and investigation views, audit checks grouped by risk, silences, per-user rollups and a configurable retention.
- 🔍 **Vulnerability management**: CVEs by image, workload and node, risk score from CVSS and EPSS, KEV and PoC flags, fixable counts, SBOM and FSTEC BDU mapping.
- 📋 **Compliance and posture**: CIS, FSTEC, NIST, PCI DSS and HIPAA controls, plus Build and Deploy policies evaluated server-side.
- 🍯 **Honeypots**: decoy services inside the cluster that record connections and login attempts.
- 🧪 **Forensics**: per-pod syscall watch, file change history, container logs and TAR export.
- 🌐 **Network**: network policy graph, policy viewer and network anomaly events.
- 🏢 **Multi-cluster**: one external Kvisior UI and one PostgreSQL database for all queue-managed clusters.
- 🔔 **Alerting**: Discord, Mattermost and Jira integrations with a durable delivery queue and retries; Harbor as an image source.
- 🔐 **Secure by default**: mTLS everywhere with certificates rotated by `cert-server`, least-privilege database roles, network policies and admin / read-only accounts.

### External hub architecture

```mermaid
flowchart TB
    browser["User browser"]
    subgraph external["Outside Kubernetes"]
        hub["Kvisior hub · UI, API and consumers"]
        db[("PostgreSQL · shared across clusters")]
    end
    subgraph cluster["Each queue-managed Kubernetes cluster"]
        tracee["Tracee"] --> bridge["Tracee bridge"] --> kafka[("Kafka")]
        agents["Audit and scan agents"] --> intake["Agent intake · kvisior-ui"]
        intake -->|signed results| kafka
        queue["kvisior-queue-edge · per broker"] --> kafka
        metadata["kvisior-metadata-edge"] --> api["Kubernetes API"]
        edge["kvisior-edge"] --> live["Live cluster services"]
    end
    browser -->|HTTPS| hub
    hub -->|pull records over mTLS| queue
    hub -->|read metadata| metadata
    hub -->|live requests| edge
    intake -->|agent control requests| hub
    hub -->|read and write| db
```

Arrows show who initiates each request. When the hub polls Kafka, the records travel back through the queue edge to the hub. The hub associates each record with its source cluster and persists the applicable history in PostgreSQL. The browser opens the external hub. The pod named `kvisior-ui` in this profile serves the agent intake API.

## Table of Contents

- [Get Started](#get-started)
  - [Standalone Cluster](#standalone-cluster)
  - [Hub with Many Clusters](#hub-with-many-clusters)
- [Detection](#detection)
- [Alerts and Integrations](#alerts-and-integrations)
- [Multi-Cluster](#multi-cluster)
- [Configuration](#configuration)
- [FSTEC Database](#fstec-database)
- [Production Notes](#production-notes)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Get Started

Standalone installations run their own UI and database. In the external hub deployment, each cluster runs its collectors, Kafka queue and edge services. One hub serves the UI and owns database access for all connected clusters.

### Standalone Cluster

Requirements: a Kubernetes cluster on containerd (k3s works best; Tracee is a privileged eBPF
DaemonSet with `hostPID`), plus `podman` or `docker`, `ctr`, `helm`, `kubectl`, `go` and `openssl`
on the build host.

```bash
# 1. Build every image and import it into the node's containerd
deploy/build-images.sh

# 2. Generate a CA and the per-service certificates
cd pkg/certgen && go run . -out ../../deploy/certs -namespace wolfee-watcher && cd ../..

# 3. Namespace and CA secret
kubectl create ns wolfee-watcher
kubectl apply -f deploy/certs/00-ca-key-secret.yaml -n wolfee-watcher

# 4. Install
helm install wolfee-watcher ./helm -n wolfee-watcher \
  --set namespace.create=false \
  --set global.internalPushSecret="$(openssl rand -hex 32)" \
  --set ui.ingress.enabled=true \
  --set ui.ingress.host=kvisior.127.0.0.1.nip.io \
  --set ui.ingress.denyInternalPaths=true \
  --set networkPolicy.nodeCIDRs="{10.0.0.0/8}"
```

The initial `admin` password is printed once by the migration job:

```bash
kubectl logs -n wolfee-watcher job/central-migrate
```

Open the UI at the `ui.ingress.host` you set.

> **Tip:** on a multi-node cluster push the images to a registry with
> `deploy/build-images.sh --push <registry> --tag <tag>` and set `image.repository`, `image.tag`
> and `image.pullPolicy: IfNotPresent` for each component. The single-node default
> (`localhost/wolfee-watcher/*`, `pullPolicy: Never`) needs the image on every node.

### Hub with Many Clusters

Give each cluster a stable ID. Configure its agent intake, queue edges and federation proxy, then register its broker mappings and TLS identity with the hub. The hub connects to PostgreSQL using `POSTGRES_DSN`.

The [cluster values](deploy/standalone/deploy/federation/k8s-test-intake.values.yaml) show the single-replica intake used on k8s-test. The [hub guide](deploy/hub/README.md) describes the deployment and identifies the provisioning scripts for legacy installations.

## Detection

Policies are created in **Policy Management** and apply to every cluster connected to the hub.

| Type | Evaluated on | Example |
|---|---|---|
| Runtime — syscall | Tracee syscall events | `setns` from a workload pod |
| Runtime — binary | process and path | `nc` started anywhere in `production` |
| Tracepoint | kernel tracepoints | kernel module load |
| LSM hook | LSM decisions | `security_inode_unlink` on a system binary |
| Build | image layers and registry | image not from a trusted registry, `curl \| sh` in a layer |
| Deploy | workload specs | privileged container, `hostPID`, missing limits |
| Audit | Kubernetes API activity | `exec` into a pod, ClusterRoleBinding created |

Matches become **violations** with severity, workload and evidence. A policy marked **Alert** also
produces an **alert**. False positives can be marked per instance or silenced per category.

> **Note:** the anomaly detector works without policies: it learns a baseline per deployment during
> the observation period and reports deviations on its own.

### File activity in Anomaly and Forensics

**Anomaly → Evil Syscalls** shows **Sensitive File Open** for credentials, process environments
and privileged configuration. **Container Recon** covers container markers, namespace information
and kernel settings. Both checks run during baseline learning. Kubernetes clients and runtimes
can legitimately access these files, so check the pod, process and path before escalating.

Tracee uses eBPF syscall entry and exit tracepoints for `open` and `openat`. The detector checks
read-capable flags and reports the result of the open. An open alone does not establish that the
process read bytes. The `security_file_open` hook adds resolved paths, including relative opens,
before the final result is available. The hub groups repeats by workload, process, path and outcome
within each hour. Without a matching active runtime policy, these detections appear only in the live feed.

**Sensitive File Read** shows `vfs_read` and `vfs_readv` on monitored paths. A positive
return is the number of bytes the kernel returned to the caller. A zero return can mean
EOF or a zero-length request. Errors and unknown results have separate groups. Byte
totals count each distinct event once, including repeated reads of the same file.
`count` is the requested size, and `vlen` is the number of buffers. Neither measures bytes
returned. These hooks do not cover every way to read a file, including memory mapping.

**Read Permission Check** shows `security_file_permission` with `MAY_READ` before the
kernel makes a decision. A check alone cannot confirm permission or data transfer.
For container and kernel paths, the same stages appear under **Container Recon**.
In Forensics, select the VFS events under **Syscall Watch → Filesystem** and the
permission check under **LSM Hooks**. File contents are never collected by these rules.

**Watch history.** After a hub restart, Watch rebuilds the in-memory history
from Kafka for up to 24 hours, newest intervals first. It uses a separate reader
with a two-minute deadline and skips records keyed to other pods before
unpacking them. Set `KVISIOR_WATCH_REPLAY_RECORDS` to a positive number
to cap the total records scanned per partition. By default the time horizon
and deadline bound the scan. Live consumption continues independently.

Runtime Events names the affected calls when replay cannot cover their watch
period. A separate message indicates eviction from the in-memory buffer
(500 events per pod identity and call, 64 MiB total per cluster).
Selecting a hook changes which events the hub retains in memory. It does
not change Tracee collection rules or persist call payloads in PostgreSQL.

The standard chart enables `tracee.vfsReads`. Tracee 0.24.1 filters these two events
in userspace, so monitor node CPU and event loss on busy systems. Set the value to
`false` to disable both. The permission event requires the [extended Tracee image](deploy/tracee/README.md)
and `tracee.filePermission=true`. It is disabled for the stock image.

**Forensics → Syscall Watch → Filesystem → linkat** shows hard link attempts, including the source
and destination paths, directory descriptors, flags and return value. Upgrade Tracee's policy,
the bridge and the hub together to enable the new events and fields.

## Alerts and Integrations

Alerts from every source land in the **Alert Log** and fan out to the integrations configured in
**Settings → Integrations**:

| Integration | Purpose |
|---|---|
| Discord | alert messages to a channel webhook |
| Mattermost | alert messages to an incoming webhook |
| Jira | an issue for every anomaly |
| Harbor | registry credentials the scanner uses to pull images for Trivy |

Delivery is durable: each alert is queued in PostgreSQL, retried with backoff and marked delivered
once accepted, so a webhook outage does not lose alerts.

## Multi-Cluster

The hub tracks the source cluster when it consumes Kafka records. Selecting a cluster in the UI scopes history reads to that cluster in the shared database. Live requests go from the hub to the selected cluster's federation endpoint.

## Configuration

| Setting | Where it is used | Purpose |
| --- | --- | --- |
| `POSTGRES_DSN` | External hub | Connects the hub to the database that holds accounts, policies and cluster history. |
| `KVISIOR_KAFKA_EDGES_FILE` | External hub | Names the JSON file containing each cluster's ID, Kafka topic, consumer group, broker-to-edge mappings and TLS files. |
| `ui.agentEdge.cluster` | Cluster intake | Identifies the cluster when signing queued agent records. Use the same ID in the hub configuration. |
| `ui.agentEdge.hubURL` | Cluster intake | Routes agent control requests to the external hub over HTTPS. |
| `postgres.enabled: false`, `centralMigrate.enabled: false` | Cluster intake profile | Keeps PostgreSQL and its migration job outside the cluster. |

See the [hub guide](deploy/hub/README.md) and [multi-cluster reference](docs/multicluster.md) for deployment details.

## FSTEC Database

The FSTEC BDU database is not included in this repository. To enable BDU enrichment, download the
latest database file from the official FSTEC website and make it available to `scanner-agent`.

## Production Notes

- **Own your CA.** The test CA in `deploy/certs/` has its key committed: development only.
- **mTLS is mandatory.** There is no plaintext fallback; pods refuse to start without CA material.
- **Install with Helm only, without `--wait`.** The `central-migrate` hook and the pods'
  `wait-for-schema` init containers deadlock under `--wait`.
- **Database access.** In the external hub profile, run schema migrations against the hub database. Cluster agents and edge proxies require no SQL credentials.
- **Network access.** Allow the hub to reach each configured queue edge, metadata endpoint and federation endpoint. The intake needs HTTPS access to the hub for agent control requests.
- **Queue capacity.** Size Kafka retention for the event rate and the longest expected hub outage. Size PostgreSQL for retained history across all clusters.

> **Warning:** on a hub set `ADMIN_BOOTSTRAP_PASSWORD` in `hub.env` before the first `up`, or read the
> generated one-time password from the first migration log.

## Documentation

- [`DEPLOY.md`](DEPLOY.md) — deployment reference, step by step
- [`deploy/hub/README.md`](deploy/hub/README.md) — hub host, edges and dedicated cluster databases
- [`docs/multicluster.md`](docs/multicluster.md) — cluster identity and database scaling
- [`docs/audit-logs.md`](docs/audit-logs.md) — Kubernetes audit sources, rules and retention
- [`docs/audit-delivery.md`](docs/audit-delivery.md) — durable audit event delivery
- [`docs/logging.md`](docs/logging.md) — structured logs and alert context
- [`docs/api/tracee-events-query.md`](docs/api/tracee-events-query.md) — runtime event query API
- [`CHANGELOG.md`](CHANGELOG.md) — release notes

## Contributing

Each service is its own Go module and the React UI ships inside `kvisior`. Build, layout and
conventions are in [`CONTRIBUTING.md`](CONTRIBUTING.md). Please report vulnerabilities privately as
described in [`SECURITY.md`](SECURITY.md).

---

## License

Wolfee-Watcher is licensed under the Apache License 2.0. See [`LICENSE`](LICENSE).
