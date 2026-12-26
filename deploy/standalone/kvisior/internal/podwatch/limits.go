package podwatch

import "strings"

// Standalone's legacy API sends all three catalogs in one syscalls array.
func WithinLimits(names []string) bool {
	const perFamily = 6
	var syscalls, hooks, tracepoints int
	for _, name := range names {
		switch name {
		case "sched_process_fork", "sched_process_exec", "sched_process_exit", "task_rename", "sched_switch",
			"module_load", "module_free", "cgroup_mkdir", "cgroup_rmdir", "cgroup_attach_task":
			tracepoints++
		default:
			if strings.HasPrefix(name, "security_") {
				hooks++
			} else {
				syscalls++
			}
		}
		if syscalls > perFamily || hooks > perFamily || tracepoints > perFamily {
			return false
		}
	}
	return true
}
