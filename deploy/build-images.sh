#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "usage: $0 [--push <registry>] [--tag <tag>] [image ...]" >&2
  echo "  builds the wolfee-watcher images from the repo root and imports them into containerd" >&2
  echo "  --push <registry>  push to <registry>/wolfee-watcher/<image>:<tag> instead of importing" >&2
  echo "  --tag <tag>        image tag (default: latest)" >&2
  echo "  image ...          build only these images (default: all)" >&2
  exit 1
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG=latest
REGISTRY=""
ONLY=()
while [ $# -gt 0 ]; do
  case "$1" in
    --push) REGISTRY="${2:?}"; shift 2 ;;
    --tag) TAG="${2:?}"; shift 2 ;;
    -h|--help) usage ;;
    *) ONLY+=("$1"); shift ;;
  esac
done

GO=deploy/go-service.Dockerfile
IMAGES=(
  "central-migrate|$GO|--build-arg SERVICE=central --build-arg MAIN=./cmd/migrate"
  "cert-server|$GO|--target scratch --build-arg SERVICE=cert-server --build-arg MAIN=./cmd"
  "sensor|$GO|--build-arg SERVICE=sensor --build-arg MAIN=./cmd/sensor"
  "tracee-bridge|$GO|--build-arg SERVICE=tracee-bridge --build-arg MAIN=./cmd/bridge"
  "anomaly-detector|$GO|--build-arg SERVICE=anomaly --build-arg MAIN=./cmd/detector --build-arg APK_PACKAGES=curl,wget"
  "sentry-audit|$GO|--target scratch --build-arg SERVICE=sentry-audit --build-arg MAIN=./cmd"
  "block-policy-log|$GO|--target scratch --build-arg SERVICE=sentry-audit --build-arg MAIN=./cmd/block-policy-log"
  "scanner-agent|scanner-agent/Dockerfile|"
  # Reads host /proc, containerd snapshots, and pod logs mounted by the DaemonSet.
  # The Helm securityContext intentionally keeps this process root for host access.
  "forensic-watcher|$GO|--build-arg SERVICE=forensic-watcher --build-arg MAIN=./cmd/watcher --build-arg RUN_AS=0:0"
  "honey-operator|$GO|--build-arg SERVICE=honey-operator --build-arg MAIN=./cmd/operator"
  "honeypot|honeypot/Dockerfile|"
  "audit-runner|audit-runner/Dockerfile|"
  "kvisior|kvisior/Dockerfile|"
)

BUILDER="$(command -v podman || command -v docker || true)"
[ -n "$BUILDER" ] || { echo "podman or docker is required" >&2; exit 1; }
if [ -z "$REGISTRY" ]; then
  command -v ctr >/dev/null || { echo "ctr is required to import into containerd (or use --push)" >&2; exit 1; }
fi

wanted() {
  [ ${#ONLY[@]} -eq 0 ] && return 0
  local n
  for n in "${ONLY[@]}"; do [ "$n" = "$1" ] && return 0; done
  return 1
}

cd "$ROOT"
for entry in "${IMAGES[@]}"; do
  IFS='|' read -r name file args <<< "$entry"
  read -ra extra <<< "$args"
  wanted "$name" || continue
  if [ -n "$REGISTRY" ]; then
    ref="$REGISTRY/wolfee-watcher/$name:$TAG"
  else
    ref="localhost/wolfee-watcher/$name:$TAG"
  fi
  echo "### $name ($file)"
  "$BUILDER" build -t "$ref" -f "$file" --build-arg VERSION="$TAG" "${extra[@]}" "$ROOT"
  if [ -n "$REGISTRY" ]; then
    "$BUILDER" push "$ref"
  else
    "$BUILDER" save "$ref" | ctr -n k8s.io images import -
  fi
done
echo "### done"
