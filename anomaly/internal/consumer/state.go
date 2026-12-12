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
	key := memfdKey(a)
	if key == "" {
		return
	}
	c.memfdMu.Lock()
	defer c.memfdMu.Unlock()
	if old, ok := c.memfdSeen[key]; ok && old.ts.After(a.Ts) {
		return
	}
	c.memfdSeen[key] = memfdState{ts: a.Ts, observedAt: time.Now(), pid: a.SrcPID}
}

func (c *Consumer) consumeRecentMemfd(a *AnomalyEvent) bool {
	key := memfdKey(a)
	if key == "" {
		return false
	}
	c.memfdMu.Lock()
	defer c.memfdMu.Unlock()
	state, found := c.memfdSeen[key]
	if !found || a.Ts.Before(state.ts) {
		return false
	}
	delete(c.memfdSeen, key)
	return a.Ts.Sub(state.ts) <= filelessWindow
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
