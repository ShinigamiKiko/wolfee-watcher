# Tracee read permission event

The patch adds a separate `security_file_permission` event to upstream Tracee
0.24.1. The existing procfs detector and its probe remain intact. The new
entry probe checks the Linux `MAY_READ` bit, applies scope and kernel path
filters, then emits the resolved path, access mask, device and inode. Its
entry-time return field has no meaning and the bridge discards it. It does
not enforce access, capture file contents or request file capture.

Build on Linux with Bash, Git, curl, GNU coreutils, GCC, Go 1.24 or newer,
Clang with BPF support, libbpf 1.5 development headers, libelf and zlib.
The metrics-enabled build keeps the upstream module scan as a bounded
330-iteration loop. Fully unrolling it exceeds the verifier jump limit
on Linux 5.14. Target kernels must support bounded BPF loops (Linux 5.3+
or a compatible backport).
The node needs kernel BTF and the corresponding kprobe symbols. Build on a
trusted, clean host of the target architecture. The build checks the
upstream archive SHA-256, compiles CO-RE probes, and builds the binary and
its built-in signature plugin with the same Go toolchain. The image includes
the build host's dynamic loader and libraries. Rebuild when they are updated.

```sh
src="$PWD/deploy/tracee"
work=$(mktemp -d)
cd "$work"
bash "$src/build.sh"
podman build --network=none -f "$src/Containerfile" -t localhost/wolfee-watcher/tracee:0.24.1-reads "$(cat runtime.path)"
podman run --rm --network none --cap-drop=ALL localhost/wolfee-watcher/tracee:0.24.1-reads list
```

Use only the runtime directory from `runtime.path` as build context. Load the
image onto every target node or publish it to the cluster's registry. Use the
same settings with either chart. This example assumes a preloaded local image.
If admission policy pins the sensor image, use the same verified image digest
in the DaemonSet and its existing admission rule. Set `tracee.image.digest`
to the registry manifest digest (`sha256:` and 64 hex digits). With a digest,
the chart renders `repository@digest` and omits the tag from the image name.
Keep the namespace, service account and controller restrictions in place
and retain the previous image and rule for rollback.

```yaml
tracee:
  image:
    repository: localhost/wolfee-watcher/tracee
    tag: 0.24.1-reads
    pullPolicy: Never
  vfsReads: true
  filePermission: true
```

These are independent switches. Disable `filePermission` before switching
back to the stock image. Its `hooked_proc_fops` probe does not provide a
general read permission event. VFS filters support paths containing a home
directory marker such as `*/.ssh/*`. The kernel permission filter accepts
only exact, prefix and suffix patterns. The chart covers those directories
under `/home` and `/root` and matches single-file suffixes in any home.
The anomaly detector applies the final sensitive-path checks to both sources.

Verify readiness, Tracee error and loss counters and the bridge queue after
rollout. For a smoke test, read a known number of bytes from a synthetic
file under an isolated temporary directory ending in `.kube/config`.
Expect a permission check followed by a VFS result. Aggregation separates
the operations, status and path. Persistence still requires an active
runtime policy matching the original event.
