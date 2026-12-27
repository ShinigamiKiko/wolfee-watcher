package consumer

import (
	"encoding/json"
	"path"
	"strconv"
	"strings"
)

// Tracee uses Linux open(2) flags, even when the hub runs on another OS.
func openNumber(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), float64(int64(n)) == n
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(n), 0, 64)
		return i, err == nil
	}
	return 0, false
}

func readRequested(flags any) bool {
	if n, ok := openNumber(flags); ok {
		const (
			oDirectory = 0x10000
			oPath      = 0x200000
		)
		// O_RDONLY is zero. O_WRONLY and mode 3 do not grant reads.
		return n >= 0 && n <= 0xffffffff && n&(oDirectory|oPath) == 0 && (n&3 == 0 || n&3 == 2)
	}
	names, _ := flags.(string)
	read := false
	for _, name := range strings.Split(names, "|") {
		switch strings.TrimSpace(name) {
		case "O_WRONLY", "O_DIRECTORY", "O_PATH", "O_TMPFILE":
			return false
		case "O_RDONLY", "O_RDWR":
			read = true
		}
	}
	return read
}

// Match path components, including homes outside /root and /home. Never
// inspect argv, the executable name or file contents to infer an open.
func openTarget(raw string) AnomalyKind {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return ""
	}
	p := path.Clean(raw)
	switch p {
	case "/etc/shadow", "/etc/gshadow", "/etc/sudoers":
		return KindSensitiveOpen
	case "/proc/self/status", "/proc/self/uid_map", "/proc/self/gid_map",
		"/proc/1/mountinfo", "/proc/1/cgroup", "/proc/1/cmdline",
		"/.dockerenv", "/run/.containerenv", "/proc/kallsyms",
		"/proc/modules", "/proc/iomem", "/proc/config.gz":
		return KindContainerRecon
	}
	if strings.HasPrefix(p, "/proc/sys/kernel/") || strings.HasPrefix(p, "/sys/kernel/security/") {
		return KindContainerRecon
	}
	if strings.HasPrefix(p, "/etc/sudoers.d/") || strings.HasPrefix(p, "/etc/kubernetes/") ||
		strings.HasPrefix(p, "/var/lib/kubelet/") {
		return KindSensitiveOpen
	}
	if rest, ok := strings.CutPrefix(p, "/proc/"); ok {
		id, leaf, _ := strings.Cut(rest, "/")
		if leaf == "environ" {
			pid, err := strconv.ParseUint(id, 10, 32)
			if id == "self" || id == "thread-self" || (err == nil && pid > 0) {
				return KindSensitiveOpen
			}
		}
	}
	// Projected volumes resolve through ..data to a timestamped directory.
	if rest, ok := strings.CutPrefix(strings.TrimPrefix(p, "/var"), "/run/secrets/kubernetes.io/serviceaccount/"); ok {
		if dir, leaf, nested := strings.Cut(rest, "/"); nested && (dir == "..data" || strings.HasPrefix(dir, "..20")) {
			rest = leaf
		}
		switch rest {
		case "token", "ca.crt", "namespace":
			return KindSensitiveOpen
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for _, dir := range []string{"/.ssh/", "/.config/gcloud/", "/.azure/"} {
		if strings.Contains(p, dir) {
			return KindSensitiveOpen
		}
	}
	for _, suffix := range []string{"/.aws/credentials", "/.netrc", "/.git-credentials",
		"/.docker/config.json", "/.kube/config", "/.vault-token", "/.config/gh/hosts.yml"} {
		if strings.HasSuffix(p, suffix) {
			return KindSensitiveOpen
		}
	}
	return ""
}

func fileReturnValue(ev, args map[string]any) (int64, bool) {
	ret := args["returnValue"]
	if ret == nil {
		ret = ev["returnValue"]
	}
	if ret == nil {
		source, _ := ev["source"].(map[string]any)
		ret = source["returnValue"]
	}
	return openNumber(ret)
}

func evalFileOpen(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	args, _ := ev["args"].(map[string]any)
	flags := args["flags"]
	if base.Syscall == "openat2" && flags == nil {
		// A raw open_how pointer does not carry access bits. Use the
		// file-open hook unless this producer decoded the structure.
		how, _ := args["how"].(map[string]any)
		flags = how["flags"]
	}
	if !readRequested(flags) {
		return nil
	}
	name := strVal(args, "pathname")
	kind := openTarget(name)
	if kind == "" {
		return nil
	}
	outcome := "result unknown"
	if base.Syscall == "security_file_open" {
		origin := strVal(args, "origin_syscall")
		requested := strVal(args, "syscall_pathname")
		// Tracee submits open/openat at syscall exit, including failures.
		// Keep the hook for aliases, relative opens and other kernel paths.
		if (origin == "open" || origin == "openat") && openTarget(requested) == kind &&
			(requested == name || (strings.HasPrefix(requested, "/proc/") && strings.HasPrefix(name, "/proc/")) ||
				strings.Contains(requested, "/secrets/kubernetes.io/serviceaccount/")) {
			return nil
		}
		outcome = "file-open hook, result unknown"
	} else {
		if n, ok := fileReturnValue(ev, args); ok {
			switch {
			case n >= 0:
				outcome = "opened"
			case n == -13 || n == -1:
				outcome = "denied"
			default:
				outcome = "failed, ret=" + strconv.FormatInt(n, 10)
			}
		}
	}
	a := withDetail(base, kind, "Read access requested for "+strconv.Quote(name)+" ("+outcome+")")
	a.FilePath, a.OpenResult = name, outcome
	return []*AnomalyEvent{a}
}
