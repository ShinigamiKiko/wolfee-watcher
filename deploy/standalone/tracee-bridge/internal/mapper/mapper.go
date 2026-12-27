package mapper

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

type TraceeEvent struct {
	Original       json.RawMessage `json:"-"`
	Timestamp      int64           `json:"timestamp"`
	ProcessID      int             `json:"processId"`
	HostProcessID  int             `json:"hostProcessId"`
	UserID         int             `json:"userId"`
	ProcessName    string          `json:"processName"`
	HostName       string          `json:"hostName"`
	ContainerID    string          `json:"containerId"`
	ContainerImage string          `json:"containerImage"`
	ContainerName  string          `json:"containerName"`

	Container *TraceeContainerContext `json:"container"`

	PodName      string `json:"podName"`
	PodNamespace string `json:"podNamespace"`
	PodUID       string `json:"podUID"`

	Kubernetes  *TraceeK8sContext `json:"kubernetes"`
	EventName   string            `json:"eventName"`
	Syscall     string            `json:"syscall"`
	ReturnValue *int              `json:"returnValue"`
	Args        []TraceeArg       `json:"args"`
}

type TraceeContainerContext struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
}

type TraceeK8sContext struct {
	PodName      string `json:"podName"`
	PodNamespace string `json:"podNamespace"`
	PodUID       string `json:"podUID"`
}

type TraceeArg struct {
	Name  string      `json:"name"`
	Type  string      `json:"type"`
	Value interface{} `json:"value"`
}

type UIEvent struct {
	Source      json.RawMessage        `json:"source,omitempty"`
	ID          string                 `json:"id"`
	Ts          time.Time              `json:"ts"`
	Syscall     string                 `json:"syscall"`
	EventKind   string                 `json:"event_kind,omitempty"`
	Namespace   string                 `json:"namespace"`
	Pod         string                 `json:"pod"`
	PodUID      string                 `json:"podUID,omitempty"`
	Node        string                 `json:"node"`
	Container   string                 `json:"container"`
	ContainerID string                 `json:"containerId"`
	Image       string                 `json:"image"`
	PID         int                    `json:"pid"`
	UID         int                    `json:"uid"`
	Process     string                 `json:"process"`
	Execpath    string                 `json:"execpath"`
	Cmdline     string                 `json:"cmdline"`
	Args        map[string]interface{} `json:"args,omitempty"`

	Severity string `json:"severity,omitempty"`
	Category string `json:"category,omitempty"`
}

var DroppedSysNs atomic.Int64

func Map(t *TraceeEvent) *UIEvent {

	podName := t.PodName
	podNS := t.PodNamespace
	podUID := t.PodUID
	if t.Kubernetes != nil {
		if t.Kubernetes.PodName != "" {
			podName = t.Kubernetes.PodName
		}
		if t.Kubernetes.PodNamespace != "" {
			podNS = t.Kubernetes.PodNamespace
		}
		if t.Kubernetes.PodUID != "" {
			podUID = t.Kubernetes.PodUID
		}
	}

	containerName := t.ContainerName
	containerID := t.ContainerID
	containerImage := t.ContainerImage
	if t.Container != nil {
		if t.Container.Name != "" {
			containerName = t.Container.Name
		}
		if t.Container.ID != "" {
			containerID = t.Container.ID
		}
		if t.Container.Image != "" {
			containerImage = t.Container.Image
		}
	}
	_ = containerID

	args := argsMap(t.Args)
	process := t.ProcessName
	execpath := ""
	cmdline := ""

	switch t.EventName {
	case "execve", "execveat", "sched_process_exec":

		for _, name := range []string{"pathname", "cmdpath", "filepath"} {
			if p := anyStringArg(t.Args, name); p != "" {
				execpath = p
				process = basename(p)
				break
			}
		}
		if argv, ok := args["argv"].([]interface{}); ok {
			parts := make([]string, 0, len(argv))
			for _, a := range argv {
				if s, ok := a.(string); ok {
					parts = append(parts, s)
				}
			}
			cmdline = strings.Join(parts, " ")
		}

	case "openat", "open", "openat2":
		if t.ReturnValue != nil {
			args["returnValue"] = *t.ReturnValue
		}
		if p := stringArg(t.Args, "pathname"); p != "" && !isNumeric(p) {
			execpath = p
			cmdline = p
		}

	case "security_file_open":
		// This hook runs before the final syscall result is known.
		if t.Syscall != "" {
			args["origin_syscall"] = t.Syscall
		}

	case "security_file_permission", "vfs_read", "vfs_readv":
		pathname, _ := args["pathname"].(string)
		if t.Syscall != "" {
			args["origin_syscall"] = t.Syscall
		}
		if t.ProcessID > 0 && strings.HasPrefix(pathname, "/proc/") {
			args["process_id"] = t.ProcessID
		}
		if t.EventName == "security_file_permission" {
			// A kprobe at entry has no verdict, including when Tracee sets ret=0.
			delete(args, "returnValue")
			cmdline = fmt.Sprintf("%q (permission check, mask=%v)", pathname, args["mask"])
			break
		}
		// The requested count or vector length is not the result.
		var result any = "?"
		if t.ReturnValue != nil {
			result = *t.ReturnValue
			args["returnValue"] = result
		}
		cmdline = fmt.Sprintf("%q (ret=%v)", pathname, result)

	case "linkat":
		// Watch and persisted history group by cmdline. Keep both paths,
		// directory descriptors and the outcome distinct, including ret=0.
		oldPath, _ := args["oldpath"].(string)
		newPath, _ := args["newpath"].(string)
		var result any = "?"
		if t.ReturnValue != nil {
			result = *t.ReturnValue
			args["returnValue"] = result
		}
		cmdline = fmt.Sprintf("%q → %q (ret=%v, dirfd=%v→%v, flags=%v)",
			oldPath, newPath, result, args["olddirfd"], args["newdirfd"], args["flags"])

	case "socket":

		for _, a := range t.Args {
			if a.Name == "domain" {
				switch v := a.Value.(type) {
				case float64:
					cmdline = fmt.Sprintf("%d", int(v))
				case string:

					cmdline = afToNum(v)
				}
			}
		}

	case "connect":

		for _, a := range t.Args {
			if a.Name != "addr" {
				continue
			}
			addr, ok := a.Value.(map[string]interface{})
			if !ok {
				break
			}
			sa, _ := addr["sa_family"].(string)
			if sa != "AF_INET" && sa != "AF_INET6" {

				break
			}

			ip, _ := addr["sin_addr"].(string)
			if ip == "" {
				ip, _ = addr["sin6_addr"].(string)
			}
			if ip != "" {
				cmdline = ip
			}
		}

	case "mount", "security_sb_mount":

		src := stringArg(t.Args, "source")
		tgt := stringArg(t.Args, "target")
		fs := stringArg(t.Args, "filesystemtype")
		if tgt != "" {
			if src != "" && fs != "" {
				cmdline = fmt.Sprintf("%s→%s (%s)", src, tgt, fs)
			} else if src != "" {
				cmdline = fmt.Sprintf("%s→%s", src, tgt)
			} else {
				cmdline = tgt
			}
			execpath = tgt
		}

	case "umount2":
		if tgt := stringArg(t.Args, "target"); tgt != "" {
			cmdline = tgt
			execpath = tgt
		}
	}

	if cmdline == "" {
		var parts []string
		for _, a := range t.Args {
			if s, ok := a.Value.(string); ok && s != "" && !isNumeric(s) {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			cmdline = strings.Join(parts, " ")
		}
	}

	kind := ""
	if strings.HasPrefix(t.EventName, "security_") {
		kind = "lsm_hook"
	}
	return &UIEvent{
		EventKind:   kind,
		Source:      sourceJSON(t),
		ID:          EventID(t),
		Ts:          time.Unix(0, t.Timestamp),
		Syscall:     t.EventName,
		Namespace:   podNS,
		Pod:         podName,
		PodUID:      podUID,
		Node:        t.HostName,
		Container:   containerName,
		ContainerID: containerID,
		Image:       containerImage,
		PID:         t.HostProcessID,
		UID:         t.UserID,
		Process:     process,
		Execpath:    execpath,
		Cmdline:     cmdline,
		Args:        args,
	}
}

// The same source event keeps its identity across delivery retries and replicas.
func EventID(t *TraceeEvent) string {
	sum := sha256.Sum256(append([]byte(t.HostName+"\x00"), sourceJSON(t)...))
	return fmt.Sprintf("%x", sum[:])
}

func sourceJSON(t *TraceeEvent) json.RawMessage {
	if len(t.Original) != 0 {
		return t.Original
	}
	raw, _ := json.Marshal(t)
	return raw
}

func argsMap(args []TraceeArg) map[string]interface{} {
	m := make(map[string]interface{}, len(args))
	for _, a := range args {
		m[a.Name] = a.Value
	}
	return m
}

func stringArg(args []TraceeArg, name string) string {
	for _, a := range args {
		if a.Name == name && a.Type == "string" {
			if s, ok := a.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

func anyStringArg(args []TraceeArg, name string) string {
	for _, a := range args {
		if a.Name == name {
			switch v := a.Value.(type) {
			case string:
				return v
			case map[string]interface{}:

				ip, _ := v["sin_addr"].(string)
				if ip == "" {
					ip, _ = v["sin6_addr"].(string)
				}
				port := ""
				if p, ok := v["sin_port"].(float64); ok && p > 0 {
					port = fmt.Sprintf("%.0f", p)
				}
				if ip != "" && port != "" {
					return ip + ":" + port
				}
				if ip != "" {
					return ip
				}
			}
		}
	}
	return ""
}

func isNumeric(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func basename(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

func afToNum(af string) string {
	switch af {
	case "AF_UNSPEC":
		return "0"
	case "AF_UNIX":
		return "1"
	case "AF_INET":
		return "2"
	case "AF_INET6":
		return "10"
	case "AF_NETLINK":
		return "16"
	case "AF_PACKET":
		return "17"
	case "AF_BLUETOOTH":
		return "31"
	default:
		return af
	}
}
