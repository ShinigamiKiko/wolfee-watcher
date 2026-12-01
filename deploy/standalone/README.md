# Standalone delivery installation

This directory is the build context for installations using the standalone runtime schema and its federation adapter. Run the existing Podman image build from this directory. The chart, migrator and Kvisior image in this directory belong to the same installation. The deployment scripts with a dated release path are specific to the original test installation.

The repository root builds the multi-cluster hub and edge with their own versioned schema. Check the installed migrator before upgrading an existing database.

See [event delivery and recovery](docs/event-delivery.md) for the standalone queues, retention and replay behavior.

Supply the existing PostgreSQL DSN, PostgreSQL password and all three service role passwords through private Helm values. For a fresh installation generate a new CA and per-service credentials with `go run ./pkg/certgen -out deploy/certs -namespace wolfee-watcher` from this directory. Keep those generated Secrets private. For an upgrade, reuse the installation’s existing trust configuration.
