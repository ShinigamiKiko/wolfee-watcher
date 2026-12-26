package podwatch

import "testing"

func TestWithinLimits(t *testing.T) {
	syscalls := []string{"ptrace", "process_vm_writev", "memfd_create", "bpf", "mmap", "mprotect"}
	hooks := []string{"security_file_open", "security_inode_unlink", "security_inode_rename", "security_inode_symlink", "security_inode_mknod", "security_bprm_check"}
	points := []string{"sched_process_fork", "sched_process_exec", "sched_process_exit", "task_rename", "sched_switch", "module_load"}
	if !WithinLimits(append(append(syscalls, hooks...), points...)) {
		t.Fatal("expected six events in each family to be allowed")
	}
	for _, over := range [][]string{append(syscalls, "openat"), append(hooks, "security_mmap_file"), append(points, "module_free")} {
		if WithinLimits(over) {
			t.Fatalf("accepted seven in one family: %v", over)
		}
	}
}
