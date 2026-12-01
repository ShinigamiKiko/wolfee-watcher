#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:?usage: build-delivery.sh IMMUTABLE_TAG}"
for entry in central:central-migrate tracee-bridge:tracee-bridge sensor:sensor anomaly:anomaly-detector sentry-audit:sentry-audit honey-operator:honey-operator honeypot:honeypot audit-runner:audit-runner scanner-agent:scanner-agent cert-server:cert-server forensic-watcher:forensic-watcher kvisior:kvisior8; do
  module="${entry%%:*}"
  if [[ $# -gt 1 && " ${*:2} " != *" $module "* ]]; then continue; fi
  image="localhost/wolfee-watcher/${entry##*:}:$tag"
  echo "Building $image"
  podman build --layers -t "$image" -f "$module/Dockerfile" .
  podman save "$image" | ctr -n k8s.io images import -
done
