package consumer

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"time"

	"github.com/wolfee-watcher/pkg/alerts/runtimepolicy"
)

func clone(base *AnomalyEvent) *AnomalyEvent {
	cp := *base
	return &cp
}

func strVal(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

// Tracee sends numeric IDs, older relays used decimal strings. Never convert
// a missing, fractional or invalid PID into a shared correlation identity.
func numericID(value any, positive bool) string {
	var raw string
	switch v := value.(type) {
	case string:
		raw = v
	case json.Number:
		raw = v.String()
	case int:
		raw = strconv.Itoa(v)
	case float64:
		if v < 0 || v > 1<<32-1 || float64(uint32(v)) != v {
			return ""
		}
		raw = strconv.FormatUint(uint64(v), 10)
	default:
		return ""
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || (positive && (n == 0 || n > 1<<31-1)) {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

// Delayed delivery is normal after a restart. Bound future clock skew only.
func sourceTime(ev map[string]any, fallback time.Time) time.Time {
	now := time.Now().UTC()
	latest := now.Add(probeClockSkew)
	if ts := runtimepolicy.EventTime(ev, fallback); ts.After(time.Unix(0, 0)) && !ts.After(latest) {
		return ts.UTC()
	}
	if fallback.After(time.Unix(0, 0)) && !fallback.After(latest) {
		return fallback.UTC()
	}
	return now
}

func endpoint(ev map[string]any) (string, uint32) {
	args, _ := ev["args"].(map[string]any)
	var ip string
	var port uint32
	for _, key := range []string{"addr", "address", "sockaddr"} {
		addr, _ := args[key].(map[string]any)
		if addr == nil {
			continue
		}
		for _, field := range []string{"sin_addr", "sin6_addr"} {
			if parsed, err := netip.ParseAddr(strVal(addr, field)); err == nil {
				ip = parsed.String()
				break
			}
		}
		for _, field := range []string{"sin_port", "sin6_port"} {
			switch v := addr[field].(type) {
			case string:
				if n, err := strconv.ParseUint(v, 10, 16); err == nil {
					port = uint32(n)
				}
			case float64:
				if v >= 0 && v <= 65535 && v == float64(uint32(v)) {
					port = uint32(v)
				}
			}
			if port != 0 {
				break
			}
		}
		if ip != "" || port != 0 {
			break
		}
	}
	if ip != "" && port != 0 {
		return ip, port
	}
	fallbackIP, fallbackPort := parseEndpoint(strVal(ev, "cmdline"))
	if ip == "" {
		ip = fallbackIP
	}
	if port == 0 && ip == fallbackIP {
		port = fallbackPort
	}
	return ip, port
}

func parseEndpoint(value string) (string, uint32) {
	if ep, err := netip.ParseAddrPort(value); err == nil {
		return ep.Addr().String(), uint32(ep.Port())
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.String(), 0
	}
	return "", 0
}
