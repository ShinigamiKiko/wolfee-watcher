package recon

import (
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	ScanWindow      = 1 * time.Minute
	ScanThreshold   = 5
	cleanupInterval = 5 * time.Minute
)

var suspiciousPorts = map[uint32]string{
	22: "ssh", 23: "telnet", 512: "rexec", 513: "rlogin", 514: "rsh",
	1080: "socks-proxy", 1337: "c2-common", 4444: "metasploit-default",
	4445: "metasploit-alt", 5555: "android-adb", 6666: "irc-c2", 6667: "irc",
	7777: "c2-common", 8888: "c2-common", 9001: "tor", 9050: "tor-socks",
	9051: "tor-control", 31337: "elite-c2", 65535: "backdoor-common",
}

type AlertKind string

const (
	KindPortScan       AlertKind = "port_scan"
	KindSuspiciousPort AlertKind = "suspicious_port"
)

type Alert struct {
	Kind          AlertKind
	SrcDeployment string
	SrcNamespace  string
	DstIP         string
	Ports         []uint32
	Port          uint32
	PortLabel     string
	WindowStart   time.Time
	WindowEnd     time.Time
	Count         int
}

func (a Alert) String() string {
	switch a.Kind {
	case KindPortScan:
		return fmt.Sprintf("port_scan %s/%s → %s (%d ports in %s)", a.SrcNamespace, a.SrcDeployment, a.DstIP, a.Count, ScanWindow)
	case KindSuspiciousPort:
		return fmt.Sprintf("suspicious_port %s/%s → %s:%d (%s)", a.SrcNamespace, a.SrcDeployment, a.DstIP, a.Port, a.PortLabel)
	}
	return "unknown alert"
}

type windowKey struct{ depKey, dstIP string }
type portWindow struct {
	hits       map[uint32]time.Time
	end        time.Time
	alertedAt  time.Time
	observedAt time.Time
}

// Keep one timestamp per distinct port. A late record can complete the
// current window but must not move its end backwards and include future hits.
func (w *portWindow) push(port uint32, ts time.Time) []uint32 {
	if ts.After(w.end) {
		w.end = ts
		cutoff := ts.Add(-ScanWindow)
		for p, last := range w.hits {
			if !last.After(cutoff) {
				delete(w.hits, p)
			}
		}
	} else if !ts.After(w.end.Add(-ScanWindow)) {
		return nil
	}
	w.observedAt = time.Now()
	if ts.After(w.hits[port]) {
		w.hits[port] = ts
	}
	if len(w.hits) < ScanThreshold || (!w.alertedAt.IsZero() && w.end.Sub(w.alertedAt) <= 2*ScanWindow) {
		return nil
	}
	w.alertedAt = w.end
	ports := make([]uint32, 0, len(w.hits))
	for p := range w.hits {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	return ports
}

type Detector struct {
	mu          sync.Mutex
	windows     map[windowKey]*portWindow
	stopCleanup chan struct{}
}

func New() *Detector {
	d := &Detector{windows: make(map[windowKey]*portWindow), stopCleanup: make(chan struct{})}
	go d.runCleanup()
	return d
}

func (d *Detector) Stop() { close(d.stopCleanup) }

func (d *Detector) Observe(srcNS, srcDep, dstIP string, dstPort uint32, ts time.Time) []Alert {
	if dstPort == 0 || dstPort > 65535 {
		return nil
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	var alerts []Alert

	if label, bad := suspiciousPorts[dstPort]; bad {
		alerts = append(alerts, Alert{Kind: KindSuspiciousPort, SrcDeployment: srcDep, SrcNamespace: srcNS,
			DstIP: dstIP, Port: dstPort, PortLabel: label, WindowStart: ts, WindowEnd: ts, Count: 1})
	}

	key := windowKey{depKey: srcNS + "/" + srcDep, dstIP: dstIP}
	d.mu.Lock()
	w := d.windows[key]
	if w == nil {
		w = &portWindow{hits: make(map[uint32]time.Time)}
		d.windows[key] = w
	}
	ports := w.push(dstPort, ts)
	end := w.end
	d.mu.Unlock()

	if len(ports) != 0 {
		alerts = append(alerts, Alert{Kind: KindPortScan, SrcDeployment: srcDep, SrcNamespace: srcNS,
			DstIP: dstIP, Ports: ports, WindowStart: end.Add(-ScanWindow), WindowEnd: end, Count: len(ports)})
	}
	return alerts
}

func (d *Detector) Stats() (windows, hits int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, w := range d.windows {
		windows++
		hits += len(w.hits)
	}
	return
}

func (d *Detector) runCleanup() {
	t := time.NewTicker(cleanupInterval)
	defer t.Stop()
	for {
		select {
		case <-d.stopCleanup:
			return
		case now := <-t.C:
			d.cleanup(now)
		}
	}
}

func (d *Detector) cleanup(now time.Time) {
	cutoff := now.Add(-ScanWindow * 2)
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, w := range d.windows {
		if w.observedAt.Before(cutoff) {
			delete(d.windows, k)
		}
	}
}
