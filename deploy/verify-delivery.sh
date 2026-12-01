#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOMAXPROCS="${GOMAXPROCS:-2}"
for module in pkg/alerts tracee-bridge anomaly sentry-audit honey-operator sensor scanner-agent audit-runner central kvisior; do
  echo "Testing $module"
  (cd "$module" && go test -p 2 -timeout 5m ./...)
done
