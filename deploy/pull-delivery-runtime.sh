#!/usr/bin/env bash
set -euo pipefail
for image in docker.io/apache/kafka:4.2.1 docker.io/aquasec/tracee:0.24.1; do
  podman pull "$image"
  podman save "$image" | ctr -n k8s.io images import -
done
