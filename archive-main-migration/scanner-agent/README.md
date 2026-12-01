# scanner-agent

Scans container images running in the cluster with [Trivy](https://github.com/aquasecurity/trivy),
enriches findings with NVD, EPSS, CISA KEV and FSTEC BDU data, and pushes results and
scanner state to kvisior.

## HTTP API

Listens on `SCANNER_ADDR` (default `:9090`, mTLS when deployed through Helm).

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Liveness/readiness |
| `/images` | GET | Images currently running in the cluster |
| `/results` | GET | Latest scan results |
| `/scan` | POST | Start a scan of all running images, or of `{"images": [...]}` if given |
| `/scan/stop` | POST | Cancel the running scan: drops the queue and kills in-flight Trivy processes |
| `/stream` | GET | SSE stream of scan progress |
| `/schedule` | GET/PUT | Periodic scan schedule |
| `/histories` | GET | Per-image scan history |
| `/baselines` | GET/POST | Digest baselines watched for image changes |
| `/baselines/status` | GET | Baseline status for `?name=` |

## Configuration

| Variable | Default | Description |
|---|---|---|
| `SCANNER_ADDR` | `:9090` | Listen address |
| `TRIVY_PATH` | `trivy` | Path to the Trivy binary |
| `TRIVY_CACHE_DIR` | `/trivy-cache` | Trivy DB cache directory |
| `TRIVY_JAVA_DB` | `false` | Also download the Java DB (JAR scanning) |
| `SCANNER_DB_REFRESH_INTERVAL` | `24h` | How often the vulnerability DB is refreshed |
| `SCAN_WORKSPACE_DIR` | `/scan-workspace` | Scratch space for image layers |
| `SCAN_WORKERS` | `2` | Parallel Trivy processes. `1` for small nodes, `4` on 16 GB+ |
| `SCAN_QUEUE_LIMIT` | `5000` | Max queued images per scan, `0` for no limit |
| `SCAN_DEBUG_LOGS` | `false` | Verbose per-image scan logs |
| `SCANNER_POD_LIST_CHUNK_SIZE` | `500` | Page size when listing pods |
| `DIGEST_WATCH_INTERVAL` | `120` | Seconds between digest-change checks (min 10) |
| `DIGEST_WATCH_MAX_IMAGES` | `500` | Max images tracked by the digest watcher |
| `NVD_API_KEY` | | Optional NVD API key (higher rate limit) |
| `INSECURE_REGISTRIES` | | Comma-separated registries to access over plain HTTP |
| `KVISIOR_URL` | | kvisior base URL for state sync and Harbor credentials |
| `CLUSTER_ID` | | Cluster the scan results belong to (multi-cluster setups) |
| `INTERNAL_PUSH_SECRET` | | Shared secret for kvisior `/internal/*` endpoints |
| `BDU_LOCAL_PATH` | | Load BDU from a local `vulxml.xml` or `vulxml.zip` |
| `BDU_ARCHIVE_URL` | `https://bdu.fstec.ru/files/documents/vulxml.zip` | Download BDU from this URL (used only when `BDU_LOCAL_PATH` is empty) |
| `BDU_NO_DETAIL` | | Keep only the CVE → BDU-ID map, skip full BDU records (less memory) |
| `BDU_DISABLE` | | Disable BDU enrichment entirely |

## FSTEC BDU

The BDU enricher maps CVE IDs to FSTEC BDU identifiers; matching CVEs get `bduId` and
`bduSeverity` fields, which the UI shows in the vulnerability table and the FSTEC 118
compliance view. BDU covers only a subset of CVEs, so many findings will have no BDU ID.

The source is reloaded every 24 hours. A failed refresh is not fatal: the agent keeps the
previous map (empty on first start) and logs `[bdu] initial refresh failed`.

The image is built with a local copy of the database, because `bdu.fstec.ru` is often
unreachable from clusters and uses certificates outside the default trust store. Before
building, put the unpacked `vulxml.xml` (~570 MB) into `scanner-agent/`; the Dockerfile
copies it to `/opt/bdu/vulxml.xml` and sets `BDU_LOCAL_PATH`. A `vulxml.zip` works too,
the format is detected by its magic bytes.

## Build

```bash
cd scanner-agent
go build ./...
go test ./...
```

The Docker build context is the repository root (the module depends on `pkg/`), see
[`deploy/build-images.sh`](../deploy/build-images.sh).
