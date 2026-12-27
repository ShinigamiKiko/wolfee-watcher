package consumer

import (
	"strconv"
	"strings"
)

// At the VFS layer /proc/self can be resolved to a numeric process ID.
// Only treat a status or namespace map as self when the namespace PID matches.
func readTarget(name string, args map[string]any) AnomalyKind {
	switch kind := openTarget(name); kind {
	case KindSensitiveOpen:
		return KindSensitiveRead
	case KindContainerRecon:
		return kind
	}
	if proc, ok := strings.CutPrefix(name, "/proc/"); ok {
		id, leaf, _ := strings.Cut(proc, "/")
		switch leaf {
		case "status", "uid_map", "gid_map":
			if pid, ok := openNumber(args["process_id"]); ok && pid > 0 && id == strconv.FormatInt(pid, 10) {
				return KindContainerRecon
			}
		}
	}
	return ""
}

func evalFileRead(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	args, _ := ev["args"].(map[string]any)
	name := strVal(args, "pathname")
	kind := readTarget(name, args)
	if kind == "" {
		return nil
	}

	if base.Syscall == "security_file_permission" {
		const mayRead = 4
		mask, ok := openNumber(args["mask"])
		if !ok || mask < 0 || mask > 0x7fffffff || mask&mayRead == 0 {
			return nil
		}
		if kind == KindSensitiveRead {
			kind = KindReadCheck
		}
		a := withDetail(base, kind, "Read permission check for "+strconv.Quote(name))
		a.FilePath, a.ReadResult = name, "permission check, result unknown"
		return []*AnomalyEvent{a}
	}

	// Tracee submits the signed return value of the VFS function. A zero
	// return can mean EOF or a zero-length request. Do not infer bytes from
	// count (requested bytes), vlen (vector length), or the file position.
	result := "result unknown"
	var bytes int64
	if n, ok := fileReturnValue(ev, args); ok {
		switch {
		case n > 0:
			result, bytes = "read", n
		case n == 0:
			result = "zero bytes"
		case n == -13 || n == -1:
			result = "denied, ret=" + strconv.FormatInt(n, 10)
		default:
			result = "failed, ret=" + strconv.FormatInt(n, 10)
		}
	}
	// The detail participates in the hourly key. Different chunk sizes
	// belong to the same group, while errors and zero returns stay separate.
	a := withDetail(base, kind, "VFS read of "+strconv.Quote(name)+" ("+result+")")
	a.FilePath, a.ReadResult, a.ReadBytes = name, result, bytes
	return []*AnomalyEvent{a}
}
