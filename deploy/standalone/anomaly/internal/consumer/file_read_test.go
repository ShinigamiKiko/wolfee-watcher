package consumer

import (
	"context"
	"testing"
)

func TestVFSReadOutcomes(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	for _, op := range []string{"vfs_read", "vfs_readv"} {
		for _, tc := range []struct {
			ret    any
			result string
			bytes  int64
		}{
			{17, "read", 17}, {"1", "read", 1}, {0, "zero bytes", 0},
			{-13, "denied, ret=-13", 0}, {-1, "denied, ret=-1", 0},
			{-5, "failed, ret=-5", 0}, {nil, "result unknown", 0}, {"invalid", "result unknown", 0},
		} {
			got := c.evaluateRaw(context.Background(), event(map[string]any{
				"namespace": "demo", "pod": "worker", "syscall": op, "process": "worker",
				"args": map[string]any{"pathname": "/tmp/.kube/config", "returnValue": tc.ret, "count": 1024, "vlen": 2},
			}))
			if len(got) != 1 || got[0].Kind != KindSensitiveRead || got[0].FilePath != "/tmp/.kube/config" ||
				got[0].Syscall != op || got[0].ReadResult != tc.result || got[0].OpenResult != "" || got[0].ReadBytes != tc.bytes {
				t.Fatalf("%s ret=%v: got %+v", op, tc.ret, got)
			}
		}
	}
}

func TestReadPermissionIsNotRead(t *testing.T) {
	c := testConsumer()
	defer c.recon.Stop()
	for _, mask := range []int{-1, 0, 2, 4, 6, 0x84} {
		got := c.evaluateRaw(context.Background(), event(map[string]any{
			"namespace": "demo", "pod": "worker", "syscall": "security_file_permission",
			"args": map[string]any{"pathname": "/tmp/.netrc", "mask": mask, "returnValue": 0},
		}))
		if mask < 0 || mask&4 == 0 {
			if len(got) != 0 {
				t.Errorf("unexpected permission check for mask %d", mask)
			}
			continue
		}
		if len(got) != 1 || got[0].Kind != KindReadCheck || got[0].ReadResult != "permission check, result unknown" || got[0].ReadBytes != 0 {
			t.Errorf("unconfirmed access for mask %d: %+v", mask, got)
		}
	}
}

func TestVFSReadTargets(t *testing.T) {
	for name, want := range map[string]AnomalyKind{
		"/var/run/secrets/kubernetes.io/serviceaccount/..data/token": KindSensitiveRead,
		"/proc/1/environ":           KindSensitiveRead,
		"/home/example/.ssh/config": KindSensitiveRead,
		"/proc/self/status":         KindContainerRecon,
		"/proc/41/status":           KindContainerRecon,
		"/proc/41/uid_map":          KindContainerRecon,
		"/proc/41/gid_map":          KindContainerRecon,
		"/proc/42/status":           "",
		"/tmp/status":               "",
		"/tmp/.netrc.bak":           "",
		"/tmp/normal":               "",
		"":                          "",
	} {
		ev := map[string]any{"args": map[string]any{"pathname": name, "process_id": 41}, "returnValue": 2}
		got := evalFileRead(ev, &AnomalyEvent{Syscall: "vfs_readv"})
		if want == "" {
			if len(got) != 0 {
				t.Errorf("unexpected read detection for %q", name)
			}
		} else if len(got) != 1 || got[0].Kind != want || got[0].ReadBytes != 2 || got[0].FilePath != name {
			t.Errorf("%s: want %s, got %+v", name, want, got)
		}
	}
}
