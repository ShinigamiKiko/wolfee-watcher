package runtimepolicy

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wolfee-watcher/pkg/policy"
)

type Rule struct {
	ActiveFrom    time.Time `json:"-"`
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Enabled       *bool     `json:"enabled"`
	Syscall       string    `json:"syscall"`
	Category      string    `json:"category"`
	DetType       string    `json:"detType"`
	Namespace     string    `json:"namespace"`
	PodPattern    string    `json:"podPattern"`
	ProcessFilter string    `json:"processFilter"`
	PathFilter    string    `json:"pathFilter"`
	Sev           string    `json:"sev"`
}

func (r Rule) isEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

type Violation struct {
	Rule   string          `json:"rule"`
	RuleID string          `json:"ruleId"`
	Sev    string          `json:"sev"`
	Event  json.RawMessage `json:"event"`
}

type Matcher struct {
	mu       sync.RWMutex
	rules    []Rule
	allowSet map[string]struct{}
}

func New() *Matcher { return &Matcher{} }

func (m *Matcher) Replace(rules []Rule) {
	allow := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if !r.isEnabled() {
			continue
		}

		if r.Syscall == "" || r.Syscall == "*" {
			continue
		}
		allow[r.Syscall] = struct{}{}
	}
	m.mu.Lock()
	m.rules = rules
	m.allowSet = allow
	m.mu.Unlock()
}

func (m *Matcher) AllowsSyscall(syscall string) bool {
	if syscall == "" {
		return false
	}
	m.mu.RLock()
	_, ok := m.allowSet[syscall]
	m.mu.RUnlock()
	return ok
}

var binaryExec = map[string]struct{}{
	"execve":   {},
	"execveat": {},
}

func IsBinaryExec(syscall string) bool {
	_, ok := binaryExec[syscall]
	return ok
}

func (m *Matcher) AllowsLiveStream(syscall string) bool {
	if IsBinaryExec(syscall) {
		return true
	}
	return m.AllowsSyscall(syscall)
}

// EventTime uses the sensor clock first, then the legacy timestamp field,
// then the Kafka timestamp. Never substitute replay time for event time.
func EventTime(ev map[string]any, fallback time.Time) time.Time {
	for _, name := range []string{"ts", "timestamp"} {
		switch v := ev[name].(type) {
		case string:
			if t, err := time.Parse(time.RFC3339Nano, v); err == nil && !t.IsZero() {
				return t
			}
		case time.Time:
			if !v.IsZero() {
				return v
			}
		case float64:
			// The numeric schema is Unix seconds, optionally fractional.
			if v >= 0 && v < 253402300800 {
				sec := int64(v)
				return time.Unix(sec, int64((v-float64(sec))*1e9)).UTC()
			}
		}
	}
	return fallback
}

func (m *Matcher) Match(ev map[string]any) []Violation {
	return m.MatchAt(ev, time.Time{})
}

func (m *Matcher) MatchAt(ev map[string]any, fallback time.Time) []Violation {
	m.mu.RLock()
	rules := m.rules
	m.mu.RUnlock()

	at := EventTime(ev, fallback)
	raw, _ := json.Marshal(ev)
	var hits []Violation
	for _, r := range rules {
		// Missing event time cannot establish that the policy was active.
		// Legacy rules with no activation boundary remain compatible.
		if !r.isEnabled() || (!r.ActiveFrom.IsZero() && (at.IsZero() || at.Before(r.ActiveFrom))) {
			continue
		}
		if matches(ev, r) {
			hits = append(hits, Violation{
				Rule:   r.Name,
				RuleID: r.ID,
				Sev:    r.Sev,
				Event:  raw,
			})
		}
	}
	return hits
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func argsMap(ev map[string]any) map[string]any {
	if a, ok := ev["args"]; ok {
		if am, ok := a.(map[string]any); ok {
			return am
		}
	}
	return nil
}

func matches(ev map[string]any, rule Rule) bool {
	syscall := strField(ev, "syscall")
	category := strField(ev, "category")
	ns := strField(ev, "namespace")
	pod := strField(ev, "pod")

	a := argsMap(ev)
	var argsPathname, argsArgv string
	if a != nil {
		if v, ok := a["pathname"]; ok {
			argsPathname, _ = v.(string)
		}
		if v, ok := a["argv"]; ok {
			switch vt := v.(type) {
			case string:
				argsArgv = vt
			case []any:
				parts := make([]string, 0, len(vt))
				for _, p := range vt {
					if s, ok := p.(string); ok {
						parts = append(parts, s)
					}
				}
				argsArgv = strings.Join(parts, " ")
			}
		}
	}

	process := strField(ev, "process")
	if process == "" && argsPathname != "" {
		parts := strings.Split(argsPathname, "/")
		process = parts[len(parts)-1]
	}
	execpath := strField(ev, "execpath")
	if execpath == "" {
		execpath = argsPathname
	}
	cmdline := strField(ev, "cmdline")
	if cmdline == "" {
		cmdline = argsArgv
	}

	if rule.Syscall != "" && rule.Syscall != "*" {
		if syscall != rule.Syscall {
			return false
		}
	}

	if rule.Category != "" && rule.Category != "*" && rule.DetType != "Binary" {
		if category != rule.Category {
			return false
		}
	}

	if !policy.NamespaceMatches(ns, rule.Namespace) {
		return false
	}

	if !policy.PodMatches(pod, rule.PodPattern) {
		return false
	}

	if rule.ProcessFilter != "" {
		syscallPinned := rule.Syscall != "" && rule.Syscall != "*"
		if !syscallPinned && !policy.IsExecSyscall(syscall) {
			return false
		}
		if !policy.ProcessMatches(rule.ProcessFilter, process, execpath, cmdline) {
			return false
		}
	}

	if rule.PathFilter != "" {
		switch syscall {
		case "dup2", "dup3":
			allowed := splitTrim(rule.PathFilter)
			newfd := ""
			if a != nil {
				if v, ok := a["newfd"]; ok {
					newfd = fmt.Sprintf("%v", v)
				}
			}
			if !sliceContains(allowed, newfd) {
				return false
			}
		case "socket":
			allowed := splitTrim(rule.PathFilter)
			rawDomain := ""
			if a != nil {
				if v, ok := a["domain"]; ok {
					rawDomain = fmt.Sprintf("%v", v)
				}
			}
			afMap := map[string]string{
				"AF_UNSPEC": "0", "AF_UNIX": "1", "AF_INET": "2",
				"AF_INET6": "10", "AF_NETLINK": "16", "AF_PACKET": "17",
			}
			if norm, ok := afMap[rawDomain]; ok {
				rawDomain = norm
			}
			if !sliceContains(allowed, rawDomain) {
				return false
			}
		case "mmap", "mprotect":
			allowed := splitTrim(rule.PathFilter)
			prot := ""
			if a != nil {
				if v, ok := a["prot"]; ok {
					prot = fmt.Sprintf("%v", v)
				}
			}
			if !sliceContains(allowed, prot) {
				return false
			}
		default:
			pf := strings.ToLower(strings.ReplaceAll(rule.PathFilter, "*", ""))
			cmd := strings.ToLower(cmdline)
			ep := strings.ToLower(execpath)
			pn := strings.ToLower(argsPathname)
			if !strings.Contains(cmd, pf) && !strings.Contains(ep, pf) && !strings.Contains(pn, pf) &&
				!argsContain(a, pf) {
				return false
			}
		}
	}

	return true
}

func argsContain(args map[string]any, needle string) bool {
	if needle == "" || len(args) == 0 {
		return false
	}
	for _, v := range args {
		if valueContains(v, needle) {
			return true
		}
	}
	return false
}

func valueContains(v any, needle string) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(strings.ToLower(t), needle)
	case float64, int, int64:
		return strings.Contains(fmt.Sprintf("%v", t), needle)
	case map[string]any:
		ip, _ := t["sin_addr"].(string)
		if ip == "" {
			ip, _ = t["sin6_addr"].(string)
		}
		port := ""
		if p, ok := t["sin_port"]; ok {
			port = fmt.Sprintf("%v", p)
		}
		if (ip != "" || port != "") &&
			strings.Contains(strings.ToLower(ip+":"+port), needle) {
			return true
		}
		for _, nv := range t {
			if valueContains(nv, needle) {
				return true
			}
		}
	case []any:
		for _, nv := range t {
			if valueContains(nv, needle) {
				return true
			}
		}
	}
	return false
}

func splitTrim(s string) []string {
	parts := strings.Split(s, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

func sliceContains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}
