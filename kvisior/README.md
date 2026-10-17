# kvisior

Web UI and API gateway of Wolfee-Watcher. A Go server (`main.go`) embeds the React
frontend built by Vite, handles authentication and RBAC, stores state in PostgreSQL,
receives pushes from the agents on `/internal/push/*` and proxies UI requests to the
backend services (`proxy.go`).

## Development

```bash
npm ci
npm run dev
```

The dev server runs on http://localhost:5173 and proxies `/v1/` and `/auth/` to a local
kvisior on `:8080`, the other prefixes (`/api/`, `/sensor/`, `/scanner/`, ...) to the
in-cluster services, see `vite.config.js`.

Lint and format with ESLint and Prettier:

```bash
npm run lint
npm run format
```

## Build

The Go binary embeds `dist/`, so the frontend has to be built first:

```bash
npm ci
npm run build
go build ./...
```

The container image is built from the repository root, see
[`deploy/build-images.sh`](../deploy/build-images.sh).

## Layout

```
main.go, proxy.go, middleware.go   HTTP server, backend proxies, auth middleware
internal/                          accounts, auth, store, Kafka consumer, gRPC push server, ...
api/wolfeewatcher/                 gRPC push API
src/
  App.jsx                          routes
  components/                      shared UI (Topbar, Sidebar, Modal, Toast, badges)
  context/                         data providers for tracee-bridge, scanner, sensor, permissions
  data/                            API clients and static syscall/tracepoint catalogs
  pages/<section>/                 one directory per page: alerts, compliance, forensics,
                                   network, policy, violations, vuln, settings, ...
  styles/                          SCSS, entry point styles/main.scss
```

Compliance covers CIS, NIST, PCI DSS, HIPAA and FSTEC Order No. 118. The FSTEC checks
(`pages/compliance/frameworks/fstec/`) use the sensor snapshot and scanner-agent results;
the BDU coverage check and the BDU column in the vulnerability table need scanner-agent
with BDU enrichment enabled.
