package consumer

import "time"

func memfdKey(a *AnomalyEvent) string {
	if a.SrcPID == "" || a.SrcPod == "" || a.SrcNamespace == "" {
		return ""
	}
	// Keep legacy name-only events separate from identified incarnations.
	container := "id:" + a.ContainerID
	if a.ContainerID == "" {
		container = "name:" + a.SrcContainer
	}
	return a.SrcNamespace + "/" + a.SrcPod + "\x00" + a.PodUID + "\x00" + a.SrcNode + "\x00" + container + "\x00" + a.SrcPID
}

func (c *Consumer) recordMemfd(a *AnomalyEvent) {
	c.recordMemfdAt(memfdKey(a), a.SrcPID, a.Ts)
}

func (c *Consumer) recordMemfdAt(key, pid string, ts time.Time) {
	if key == "" {
		return
	}
	c.memfdMu.Lock()
	defer c.memfdMu.Unlock()
	if old, ok := c.memfdSeen[key]; ok && old.ts.After(ts) {
		return
	}
	c.memfdSeen[key] = memfdState{ts: ts, observedAt: time.Now(), pid: pid}
}

func (c *Consumer) consumeRecentMemfd(a *AnomalyEvent) bool {
	return c.consumeMemfdAt(memfdKey(a), a.Ts)
}

func (c *Consumer) consumeMemfdAt(key string, ts time.Time) bool {
	if key == "" {
		return false
	}
	c.memfdMu.Lock()
	defer c.memfdMu.Unlock()
	state, found := c.memfdSeen[key]
	if !found || ts.Before(state.ts) {
		return false
	}
	delete(c.memfdSeen, key)
	return ts.Sub(state.ts) <= filelessWindow
}

func (c *Consumer) cleanupMemfd() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-filelessWindow * 2)
			c.memfdMu.Lock()
			for k, s := range c.memfdSeen {
				if s.observedAt.Before(cutoff) {
					delete(c.memfdSeen, k)
				}
			}
			c.memfdMu.Unlock()
		}
	}
}
