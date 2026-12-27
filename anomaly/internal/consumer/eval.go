package consumer

import (
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/wolfee-watcher/anomaly-detector/internal/baseline"
	"github.com/wolfee-watcher/anomaly-detector/internal/checker"
	"github.com/wolfee-watcher/anomaly-detector/internal/recon"
)

func (c *Consumer) evaluateRaw(ctx context.Context, data []byte) []*AnomalyEvent {
	if len(data) == 0 {
		return nil
	}
	var ev map[string]any
	if err := json.Unmarshal(data, &ev); err != nil {
		return nil
	}

	return c.evaluateEventAt(ctx, ev, time.Time{})
}

func (c *Consumer) evaluateEventAt(ctx context.Context, ev map[string]any, timestamp time.Time) []*AnomalyEvent {
	base, labels := c.eventIdentity(ctx, ev, timestamp)
	if base == nil {
		return nil
	}
	return c.evaluate(ctx, ev, base, labels)
}

func (c *Consumer) eventIdentity(ctx context.Context, ev map[string]any, timestamp time.Time) (*AnomalyEvent, map[string]string) {
	srcNS := strVal(ev, "namespace")
	srcPod := strVal(ev, "pod")
	syscall := strVal(ev, "syscall")
	if srcNS == "" || srcPod == "" || syscall == "" || ignoredNamespaces[srcNS] {
		return nil, nil
	}

	uid := cmp.Or(strVal(ev, "podUID"), strVal(ev, "pod_uid"))
	podInfo := c.enrich.PodByUID(ctx, srcNS, srcPod, uid)
	if c.isTrapPod(ctx, srcNS, podInfo.Labels) {
		return nil, nil
	}
	srcNode := podInfo.Node
	if srcNode == "" {
		srcNode = strVal(ev, "node")
	}
	base := &AnomalyEvent{
		Ts:                sourceTime(ev, timestamp),
		SrcNamespace:      srcNS,
		SrcDeployment:     podInfo.Deployment,
		SrcPod:            srcPod,
		SrcNode:           srcNode,
		SrcProcess:        strVal(ev, "process"),
		SrcIP:             podInfo.PodIP,
		SrcContainer:      strVal(ev, "container"),
		PodUID:            uid,
		ContainerID:       cmp.Or(strVal(ev, "containerId"), strVal(ev, "containerID"), strVal(ev, "container_id")),
		Parent:            strVal(ev, "parent_process"),
		SrcPID:            numericID(ev["pid"], true),
		SrcUID:            numericID(ev["uid"], false),
		SrcServiceAccount: podInfo.ServiceAccount,
		Syscall:           syscall,
		EventKind:         strVal(ev, "event_kind"),
	}

	return base, podInfo.Labels
}

func (c *Consumer) evaluate(ctx context.Context, ev map[string]any, base *AnomalyEvent, labels map[string]string) []*AnomalyEvent {
	switch base.Syscall {
	case "connect":
		return c.evalConnect(ctx, ev, base, labels)
	case "socket":
		return c.evalSocket(ev, base)
	case "sendto":
		return c.evalSendto(ev, base)
	case "bind":
		return c.evalBind(ev, base)
	case "accept", "accept4":
		return c.evalAccept(ev, base)
	case "open", "openat", "openat2", "security_file_open":
		return evalFileOpen(ev, base)
	case "vfs_read", "vfs_readv", "security_file_permission":
		return evalFileRead(ev, base)
	case "ptrace":
		return []*AnomalyEvent{withDetail(base, KindProcessInjection, strVal(ev, "cmdline"))}
	case "process_vm_writev":
		return []*AnomalyEvent{withDetail(base, KindProcessInjection, "process_vm_writev - cross-process memory write")}
	case "memfd_create":
		c.recordMemfd(base)
		return nil
	case "execve", "execveat", "sched_process_exec":
		return c.evalExecve(ev, base)
	case "init_module", "finit_module":
		return []*AnomalyEvent{withDetail(base, KindKernelModuleLoad, strVal(ev, "cmdline"))}
	case "bpf":
		return []*AnomalyEvent{withDetail(base, KindEBPFLoad, strVal(ev, "cmdline"))}
	case "io_uring_setup", "io_uring_enter", "io_uring_register":
		return c.evalIOUring(base)
	case "pivot_root":
		return []*AnomalyEvent{withDetail(base, KindContainerEscape, "pivot_root - filesystem root change (container escape)")}
	case "unshare":
		return []*AnomalyEvent{withDetail(base, KindContainerEscape, "unshare - new namespace (isolation bypass)")}
	case "setns":
		return []*AnomalyEvent{withDetail(base, KindContainerEscape, "setns - joined existing namespace (possible host access)")}
	case "capset":
		return c.evalCapset(base)
	case "security_inode_rename", "security_inode_unlink",
		"security_inode_mknod", "security_inode_symlink":
		return c.evalBinaryTamper(ev, base)
	default:
		return nil
	}
}

func (c *Consumer) evalConnect(ctx context.Context, ev map[string]any, base *AnomalyEvent, podLabels map[string]string) []*AnomalyEvent {
	dstIP, dstPort := endpoint(ev)
	if c.debugLogs {
		slog.Debug("connect_evaluated", "component", "anomaly-detector/consumer", "ns", base.SrcNamespace, "pod", base.SrcPod, "dep", base.SrcDeployment, "dst", dstIP, "dst_port", dstPort)
	}
	if dstIP == "" {
		return nil
	}
	if tr, ok := c.matchTrap(ctx, dstIP, dstPort); ok {
		if base.SrcIP == "" {
			if info, found := c.enrich.WaitPodIP(ctx, base.SrcNamespace, base.SrcPod, base.PodUID, probeIPWait); found {
				base.SrcIP = info.PodIP
				base.SrcServiceAccount = info.ServiceAccount
				if base.SrcNode == "" {
					base.SrcNode = info.Node
				}
			}
		}
		events := []*AnomalyEvent{c.honeypotProbe(ev, base, tr, dstIP, dstPort)}
		return append(events, c.reconEvents(base, dstIP, dstPort, tr.Name, tr.Namespace)...)
	}

	dstService, dstNS := "", ""
	if svc, ok := c.enrich.IP(ctx, dstIP); ok {
		dstService = svc.Name
		dstNS = svc.Namespace
	}

	var events []*AnomalyEvent
	policyResult, err := c.check.Check(ctx, base.SrcNamespace, podLabels, checker.Destination{IP: dstIP, Port: int(dstPort), Protocol: "TCP", Service: dstService != ""})
	if err != nil {
		slog.Debug("egress_policy_unknown", "destination", dstIP, "error", err)
	}
	if policyResult == checker.Blocked {
		events = append(events, connectEvent(base, KindPolicyBlocked, dstIP, dstPort, dstService, dstNS))
	}

	srcDepKey := base.SrcNamespace + "/" + base.SrcDeployment
	conn := baseline.ConnIndicator{
		SrcEntity: baseline.Entity{ID: srcDepKey, Type: baseline.EntityDeployment, Name: base.SrcDeployment},
		DstEntity: baseline.ExternalEntity(dstIP),
		DstPort:   dstPort,
		Protocol:  baseline.TCP,
		FlowTS:    base.Ts,
	}
	baselineResult := c.base.ProcessFlowUpdate(ctx, conn)
	if c.debugLogs {
		slog.Debug("baseline_checked", "component", "anomaly-detector/consumer", "result", baselineResult, "src", srcDepKey, "dst_ip", dstIP, "dst_port", dstPort)
	}
	if baselineResult == baseline.ResultAnomaly {
		a := connectEvent(base, KindUnauthorizedFlow, dstIP, dstPort, dstService, dstNS)
		a.BaselineState = "locked"
		events = append(events, a)
	}

	return append(events, c.reconEvents(base, dstIP, dstPort, dstService, dstNS)...)
}

func (c *Consumer) reconEvents(base *AnomalyEvent, dstIP string, dstPort uint32, dstService, dstNS string) []*AnomalyEvent {
	var events []*AnomalyEvent
	for _, ra := range c.recon.Observe(base.SrcNamespace, base.SrcDeployment, dstIP, dstPort, base.Ts) {
		a := clone(base)
		a.DstIP = dstIP
		a.DstService = dstService
		a.DstNS = dstNS
		switch ra.Kind {
		case recon.KindPortScan:
			a.Kind = KindPortScan
			a.Ts = ra.WindowEnd
			a.ScannedPorts = ra.Ports
			a.PortCount = ra.Count
			a.WindowSec = int(recon.ScanWindow.Seconds())
		case recon.KindSuspiciousPort:
			a.Kind = KindSuspiciousPort
			a.DstPort = dstPort
			a.PortLabel = ra.PortLabel
		}
		events = append(events, a)
	}
	return events
}

func connectEvent(base *AnomalyEvent, kind AnomalyKind, dstIP string, dstPort uint32, dstService, dstNS string) *AnomalyEvent {
	a := clone(base)
	a.Kind = kind
	a.DstIP = dstIP
	a.DstPort = dstPort
	a.DstService = dstService
	a.DstNS = dstNS
	a.Protocol = "TCP"
	return a
}

func withDetail(base *AnomalyEvent, kind AnomalyKind, detail string) *AnomalyEvent {
	a := clone(base)
	a.Kind = kind
	a.Detail = detail
	return a
}

func (c *Consumer) evalSocket(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	args, _ := ev["args"].(map[string]any)
	if args == nil {
		return nil
	}
	domain, sockType := socketArgs(args)
	isNet := domain == "AF_INET" || domain == "AF_INET6" || domain == "AF_PACKET" || domain == "2" || domain == "10" || domain == "17"
	isRaw := strings.Contains(sockType, "RAW") || sockType == "3"
	if isNet && isRaw {
		a := withDetail(base, KindRawSocket, "socket("+domain+", "+sockType+")")
		return []*AnomalyEvent{a}
	}
	return nil
}

func socketArgs(args map[string]any) (domain, sockType string) {
	for k, v := range args {
		switch k {
		case "domain":
			domain = stringifySocketDomain(v)
		case "type":
			sockType = stringifySocketType(v)
		}
	}
	return domain, sockType
}

func stringifySocketDomain(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case float64:
		switch int(val) {
		case 2:
			return "AF_INET"
		case 10:
			return "AF_INET6"
		case 17:
			return "AF_PACKET"
		}
	}
	return ""
}

func stringifySocketType(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case float64:
		if int(val)&3 == 3 {
			return "SOCK_RAW"
		}
	}
	return ""
}

func (c *Consumer) evalSendto(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	dstIP, dstPort := endpoint(ev)
	if dstIP == "" {
		return nil
	}
	var events []*AnomalyEvent
	for _, ra := range c.recon.Observe(base.SrcNamespace, base.SrcDeployment, dstIP, dstPort, base.Ts) {
		a := clone(base)
		a.DstIP = dstIP
		switch ra.Kind {
		case recon.KindPortScan:
			a.Kind = KindPortScan
			a.Ts = ra.WindowEnd
			a.ScannedPorts = ra.Ports
			a.PortCount = ra.Count
			a.WindowSec = int(recon.ScanWindow.Seconds())
			a.Detail = "detected via sendto (raw socket)"
		case recon.KindSuspiciousPort:
			a.Kind = KindSuspiciousPort
			a.DstPort = dstPort
			a.PortLabel = ra.PortLabel
			a.Detail = "via raw socket sendto"
		}
		events = append(events, a)
	}
	return events
}

func (c *Consumer) evalBind(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	ip, port := endpoint(ev)
	if port == 0 {
		return nil
	}
	if label, bad := suspiciousBindPorts[port]; bad {
		a := clone(base)
		a.Kind = KindSuspiciousBind
		a.DstIP = ip
		a.DstPort = port
		a.PortLabel = label
		a.Detail = "listener opened on suspicious port"
		return []*AnomalyEvent{a}
	}
	return nil
}

var suspiciousBindPorts = map[uint32]string{
	4444:  "metasploit-default",
	4445:  "metasploit-alt",
	1337:  "c2-common",
	31337: "elite-c2",
	9001:  "tor",
	9050:  "tor-socks",
	6666:  "irc-c2",
	6667:  "irc",
	7777:  "c2-common",
	8888:  "c2-common",
}

func (c *Consumer) evalAccept(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	name := strings.ToLower(base.SrcDeployment + base.SrcPod)
	for _, kw := range []string{"web", "api", "server", "gateway", "nginx", "proxy", "ingress", "frontend"} {
		if strings.Contains(name, kw) {
			return nil
		}
	}
	a := clone(base)
	a.Kind = KindUnexpectedListen
	if args, ok := ev["args"].(map[string]any); ok {
		fd, _ := json.Marshal(args["sockfd"])
		a.contextSignature = string(fd)
	}

	a.DstIP, a.DstPort = endpoint(ev)
	a.Detail = "unexpected incoming connection accepted"
	if a.DstIP != "" {
		a.Detail += " from " + a.DstIP
	}
	return []*AnomalyEvent{a}
}

func (c *Consumer) evalIOUring(base *AnomalyEvent) []*AnomalyEvent {
	detail := base.Syscall + " - io_uring async I/O (syscall-monitoring evasion vector)"
	return []*AnomalyEvent{withDetail(base, KindIOUring, detail)}
}

func (c *Consumer) evalCapset(base *AnomalyEvent) []*AnomalyEvent {
	if isContainerRuntimeInit(base.SrcProcess) {
		return nil
	}
	return []*AnomalyEvent{withDetail(base, KindPrivEscalation, "capset - capability modification (privilege escalation)")}
}

func isContainerRuntimeInit(process string) bool {
	p := strings.ToLower(strings.TrimSpace(process))
	switch {
	case p == "":
		return false
	case strings.HasPrefix(p, "runc"):
		return true
	case strings.HasPrefix(p, "crun"):
		return true
	case strings.Contains(p, "containerd-shim"):
		return true
	case strings.Contains(p, "conmon"):
		return true
	default:
		return false
	}
}

var suspiciousBinaries = map[string]struct {
	kind   AnomalyKind
	detail string
}{
	"unshare":    {KindContainerEscape, "unshare binary executed - namespace isolation bypass attempt"},
	"nsenter":    {KindContainerEscape, "nsenter binary executed - namespace entry attempt"},
	"pivot_root": {KindContainerEscape, "pivot_root binary executed - filesystem root change attempt"},
	"chroot":     {KindContainerEscape, "chroot binary executed"},
	"insmod":     {KindKernelModuleLoad, "insmod binary executed - kernel module load attempt"},
	"modprobe":   {KindKernelModuleLoad, "modprobe binary executed - kernel module load attempt"},
	"rmmod":      {KindKernelModuleLoad, "rmmod binary executed - kernel module removal attempt"},
}

func (c *Consumer) evalExecve(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	if c.consumeRecentMemfd(base) {
		a := withDetail(base, KindFilelessExec, "memfd_create followed by execve - possible fileless malware")
		return []*AnomalyEvent{a}
	}

	for _, name := range []string{strVal(ev, "pathname"), base.SrcProcess} {
		binName := strings.ToLower(strings.TrimSpace(name))
		if i := strings.LastIndexByte(binName, '/'); i >= 0 {
			binName = binName[i+1:]
		}
		if sb, ok := suspiciousBinaries[binName]; ok {
			return []*AnomalyEvent{withDetail(base, sb.kind, sb.detail)}
		}
	}

	if bin := execBinaryPath(ev, base); bin != "" {
		if c.base.ProcessExecUpdate(base.SrcNamespace, base.SrcDeployment, bin, base.Ts) == baseline.ResultAnomaly {
			a := withDetail(base, KindUnexpectedBinary, "binary never seen during baseline window: "+bin)
			a.BaselineState = "locked"
			a.contextSignature = strVal(ev, "cmdline")
			return []*AnomalyEvent{a}
		}
	}
	return nil
}

func execBinaryPath(ev map[string]any, base *AnomalyEvent) string {
	if ep := strVal(ev, "execpath"); ep != "" && ep != "—" {
		return ep
	}
	if args, ok := ev["args"].(map[string]any); ok {
		for _, k := range []string{"pathname", "cmdpath", "filepath"} {
			if p, ok := args[k].(string); ok && p != "" {
				return p
			}
		}
	}
	return base.SrcProcess
}

var systemBinaryDirs = []string{
	"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
	"/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/",
}

func isSystemBinaryPath(p string) bool {
	for _, d := range systemBinaryDirs {
		if strings.HasPrefix(p, d) && len(p) > len(d) {
			return true
		}
	}
	return false
}

func tamperTargets(ev map[string]any) (paths, names []string) {
	args, _ := ev["args"].(map[string]any)
	// linkpath is the directory entry being created. A symlink's target is only referenced.
	for _, key := range []string{"pathname", "path", "filepath", "file_name", "linkpath", "old_path", "new_path", "old_pathname", "new_pathname", "name", "old_name", "new_name", "dentry", "old_dentry", "new_dentry", "basename"} {
		value := strVal(args, key)
		switch {
		case strings.HasPrefix(value, "/"):
			paths = append(paths, value)
		case value != "" && !strings.Contains(value, "/"):
			names = append(names, value)
		}
	}
	return paths, names
}

var systemBinaryNames = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ash": {}, "ksh": {},
	"python": {}, "python3": {}, "perl": {}, "ruby": {}, "node": {}, "php": {}, "lua": {},
	"cat": {}, "ls": {}, "cp": {}, "mv": {}, "rm": {}, "ln": {}, "dd": {},
	"chmod": {}, "chown": {}, "chgrp": {}, "touch": {}, "mkdir": {}, "find": {},
	"grep": {}, "awk": {}, "sed": {}, "sort": {}, "head": {}, "tail": {}, "cut": {},
	"tr": {}, "xargs": {}, "tar": {}, "gzip": {}, "base64": {}, "env": {}, "echo": {},
	"id": {}, "whoami": {}, "uname": {}, "ps": {}, "top": {}, "kill": {}, "mount": {}, "umount": {},
	"sudo": {}, "su": {}, "passwd": {}, "login": {}, "chsh": {}, "chfn": {}, "newgrp": {},
	"curl": {}, "wget": {}, "nc": {}, "ncat": {}, "netcat": {}, "ss": {}, "ip": {},
	"ifconfig": {}, "netstat": {}, "ssh": {}, "scp": {}, "sftp": {}, "telnet": {}, "socat": {},
	"openssl": {}, "dpkg": {}, "apt": {}, "apt-get": {}, "apk": {}, "yum": {}, "dnf": {},
	"rpm": {}, "crontab": {}, "at": {}, "systemctl": {}, "service": {}, "busybox": {},
}

func isSystemBinaryName(name string) bool {
	_, ok := systemBinaryNames[strings.ToLower(name)]
	return ok
}

func (c *Consumer) evalBinaryTamper(ev map[string]any, base *AnomalyEvent) []*AnomalyEvent {
	paths, names := tamperTargets(ev)
	if len(paths) > 0 {
		for _, p := range paths {
			if isSystemBinaryPath(p) {
				detail := base.Syscall + " - system binary modified/replaced: " + p
				return []*AnomalyEvent{withDetail(base, KindBinaryTampering, detail)}
			}
		}
		return nil
	}

	for _, n := range names {
		if isSystemBinaryName(n) {
			detail := base.Syscall + " - system binary modified/replaced: " + n
			return []*AnomalyEvent{withDetail(base, KindBinaryTampering, detail)}
		}
	}
	return nil
}
