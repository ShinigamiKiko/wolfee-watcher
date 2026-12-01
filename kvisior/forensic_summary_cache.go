package main

import (
	"context"
	"sync"
	"time"

	"github.com/wolfee-watcher/kvisior/internal/store"
)

type summaryReader interface {
	ForensicSummaries(context.Context) ([]store.ForensicSummary, error)
}

type forensicSummaryCache struct {
	reader summaryReader
	ttl    time.Duration

	mu         sync.RWMutex
	items      []store.ForensicSummary
	ready      bool
	fresh      time.Time
	refreshing bool
	wait       chan struct{}
	lastErr    error
}

func newForensicSummaryCache(reader summaryReader, ttl time.Duration) *forensicSummaryCache {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &forensicSummaryCache{reader: reader, ttl: ttl}
}

func (c *forensicSummaryCache) Refresh(ctx context.Context) error {
	c.mu.Lock()
	if c.refreshing {
		wait := c.wait
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait:
			return c.lastErr
		}
	}
	c.refreshing = true
	c.wait = make(chan struct{})
	c.mu.Unlock()

	items, err := c.reader.ForensicSummaries(ctx)
	c.mu.Lock()
	if err == nil {
		c.items = items
		c.ready = true
		c.fresh = time.Now()
	}
	c.lastErr = err
	close(c.wait)
	c.refreshing = false
	c.wait = nil
	c.mu.Unlock()
	return err
}

func (c *forensicSummaryCache) Get(ctx context.Context) ([]store.ForensicSummary, error) {
	c.mu.RLock()
	ready := c.ready
	stale := ready && time.Since(c.fresh) >= c.ttl
	items := c.items
	c.mu.RUnlock()
	if stale {
		go c.Refresh(context.WithoutCancel(ctx))
	}
	if ready {
		return items, nil
	}
	if err := c.Refresh(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.items, nil
}

func (c *forensicSummaryCache) Run(ctx context.Context) {
	_ = c.Refresh(ctx)
	ticker := time.NewTicker(c.ttl)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.Refresh(ctx)
		}
	}
}
