package consumer

import (
	"context"
	"strings"
	"testing"
)

func TestReadAttemptTargets(t *testing.T) {
	for kind, names := range map[AnomalyKind][]string{
		KindSensitiveOpen: {
			"/var/run/secrets/kubernetes.io/serviceaccount/token",
			"/var/run/secrets/kubernetes.io/serviceaccount/namespace",
			"/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
			"/run/secrets/kubernetes.io/serviceaccount/..data/token",
			"/run/secrets/kubernetes.io/serviceaccount/..2026_12_27_03_00_00.1234/ca.crt",
			"/proc/self/environ", "/proc/1/environ", "/proc/201/environ",
			"/root/.ssh/id_ed25519", "/home/user/.ssh/config", "/home/user/.aws/credentials",
			"/srv/app/.config/gcloud/sub/file", "/home/user/.azure/settings",
			"/home/user/.netrc", "/root/.git-credentials", "/app/.docker/config.json",
			"/app/.kube/config", ".kube/config", "/app/.vault-token", "/app/.config/gh/hosts.yml",
			"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/team",
			"/etc/kubernetes/pki/example", "/var/lib/kubelet/config.yaml",
		},
		KindContainerRecon: {
			"/proc/self/status", "/proc/self/uid_map", "/proc/self/gid_map",
			"/proc/1/mountinfo", "/proc/1/cgroup", "/proc/1/cmdline",
			"/.dockerenv", "/run/.containerenv", "/proc/sys/kernel/io_uring_disabled",
			"/proc/sys/kernel/unprivileged_bpf_disabled", "/proc/sys/kernel/perf_event_paranoid",
			"/proc/sys/kernel/yama/ptrace_scope", "/sys/kernel/security/lsm",
			"/proc/kallsyms", "/proc/modules", "/proc/iomem", "/proc/config.gz",
		},
		"": {
			"/etc/shadow.bak", "/etc/sudoers.draft/a", "/etc/kubernetes-old/admin.conf",
			"/proc/self/stat", "/proc/20/cmdline", "/proc/random/environ", "/proc/0/environ",
			"/tmp/environ", "/root/.ssh2/config", "/home/x/.aws/credentials.bak",
			"/.ssh/../ordinary", "/root/.docker/config.json.tmp", "/tmp/.netrc.txt",
			"/run/secrets/kubernetes.io/serviceaccount/extra/token", "/tmp/etc/shadow", "",
		},
	} {
		for _, name := range names {
			if got := openTarget(name); got != kind {
				t.Errorf("%q: got %q, want %q", name, got, kind)
			}
		}
	}
}

func TestReadAttemptFromTracee(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	check := func(sc string, args map[string]any, want string) {
		t.Helper()
		got := c.evaluateRaw(context.Background(), event(map[string]any{
			"namespace": "prod", "pod": "demo", "syscall": sc, "process": "worker",
			"cmdline": "unrelated", "args": args,
		}))
		if want == "" {
			if len(got) != 0 {
				t.Fatalf("unexpected %s detection: %+v", sc, got[0])
			}
			return
		}
		if len(got) != 1 || got[0].Syscall != sc || got[0].SrcProcess != "worker" ||
			got[0].FilePath != args["pathname"] || !strings.Contains(got[0].OpenResult, want) ||
			got[0].Kind != openTarget(args["pathname"].(string)) ||
			!strings.Contains(got[0].Detail, want) || !strings.Contains(got[0].Detail, args["pathname"].(string)) {
			t.Fatalf("%s %v: expected one event with %q, got %v", sc, args, want, got)
		}
	}
	for _, f := range []any{0, 2, 0x80000, "0", "O_RDONLY|O_CLOEXEC", "O_RDWR"} {
		check("openat", map[string]any{"pathname": "/etc/shadow", "flags": f, "returnValue": -13}, "denied")
	}
	for _, f := range []any{1, 3, 0x200000, 0x10000, 0x80001, "O_WRONLY", "O_RDONLY|O_PATH", "unknown", nil} {
		check("open", map[string]any{"pathname": "/etc/shadow", "flags": f}, "")
	}
	check("open", map[string]any{"pathname": "/proc/self/status", "flags": 0, "returnValue": 0}, "opened")
	check("openat", map[string]any{"pathname": "/.dockerenv", "flags": 0, "returnValue": -2}, "failed")
	check("openat2", map[string]any{"pathname": "/etc/sudoers", "how": 12345}, "")
	check("openat2", map[string]any{"pathname": "/etc/sudoers", "how": map[string]any{"flags": 0}}, "unknown")
	check("security_file_open", map[string]any{"pathname": "/etc/shadow", "flags": 0, "returnValue": 0}, "hook")
	check("security_file_open", map[string]any{"pathname": "/etc/shadow", "flags": 0,
		"origin_syscall": "openat", "syscall_pathname": "shadow"}, "hook")
	check("security_file_open", map[string]any{"pathname": "/etc/shadow", "flags": 0,
		"origin_syscall": "openat", "syscall_pathname": "/etc/shadow"}, "")
	check("security_file_open", map[string]any{"pathname": "/proc/21/environ", "flags": 0,
		"origin_syscall": "open", "syscall_pathname": "/proc/self/environ"}, "")
	check("security_file_open", map[string]any{"pathname": "/root/.kube/config", "flags": 1}, "")
	check("openat", map[string]any{"argv": []string{"cat", "/etc/shadow"}, "flags": 0}, "")
}
