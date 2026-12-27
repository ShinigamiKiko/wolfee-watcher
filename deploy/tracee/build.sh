#!/usr/bin/env bash
# Build the Wolfee-Watcher extension on a Linux host with kernel BTF and libbpf 1.5.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
base=$PWD
version=0.24.1
digest=5e5a5e504807fd6c83a2dba75e53c81f71b02150b54fd8f07bbebbcd4ac4f57f
case $(uname -m) in
  x86_64) arch=x86 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported build architecture" >&2; exit 1 ;;
esac
umask 022
if [ ! -f tracee.tgz ]; then
  curl -fsSL --retry 2 -o tracee.tgz "https://codeload.github.com/aquasecurity/tracee/tar.gz/refs/tags/v$version"
fi
echo "$digest  tracee.tgz" | sha256sum -c -
work=$(mktemp -d "$base/source.XXXXXXXX")
tar xzf tracee.tgz --strip-components=1 -C "$work"
cd "$work"
git apply "$src/tracee-0.24.1.patch"
mkdir -p dist/{lsm_support,btfhub}
touch dist/btfhub/.keep
flags=(-D__TARGET_ARCH_"$arch" -D__BPF_TRACING__ -DMETRICS -I./pkg/ebpf/c -target bpf -O2 -g -mcpu=v2)
multiarch=$(gcc -print-multiarch 2>/dev/null || true)
if [ -n "$multiarch" ]; then flags+=("-I/usr/include/$multiarch"); fi
for f in pkg/ebpf/c/lsmsupport/*.bpf.c; do
  clang "${flags[@]}" -c "$f" -o "dist/lsm_support/$(basename "$f" .c).o"
done
clang "${flags[@]}" -DCORE -DCOMMON_BUILD -c pkg/ebpf/c/tracee.bpf.c -o dist/tracee.bpf.o
export GOWORK=off GOMAXPROCS=2 CGO_CFLAGS="-O2 -g0" CGO_LDFLAGS="-lbpf -lelf -lz"
root=$(mktemp -d "$base/image.XXXXXXXX")
mkdir -p "$root"/{tracee/signatures,tmp,etc}
chmod 1777 "$root/tmp"
opts=(-mod=readonly -p 2 -tags core,ebpf,lsmsupport)
go build "${opts[@]}" -ldflags="-s -w -X github.com/aquasecurity/tracee/pkg/version.version=$version-wolfee -X github.com/aquasecurity/tracee/pkg/version.metrics=1" -o "$root/tracee/tracee" ./cmd/tracee
go build "${opts[@]}" -ldflags="-s -w" -buildmode=plugin -o "$root/tracee/signatures/builtin.so" ./signatures/golang
cp LICENSE NOTICE "$root/tracee/"
cp -r docs/man "$root/tracee/"
cp -L /etc/os-release "$root/etc/os-release"
# Keep the dynamic loader and the libraries of both Go artifacts together.
for f in "$root/tracee/tracee" "$root/tracee/signatures/builtin.so"; do
  ldd "$f" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' | while read -r lib; do
    cp -L --parents "$lib" "$root"
  done
done
"$root/tracee/tracee" version
"$root/tracee/tracee" list > "$work/event-list"
for name in security_file_permission hooked_proc_fops vfs_read vfs_readv; do
  grep -qw "$name" "$work/event-list"
done
echo "$root" > "$base/runtime.path"
