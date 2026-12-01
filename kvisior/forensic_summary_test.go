package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestExpiredSummaryRefreshesWithoutBlockingAndInvalidationWins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var c forensicSummaryCache
	first := &forensicSummary{}
	got, err := c.get(ctx, "a", func(context.Context) (*forensicSummary, error) { return first, nil })
	if err != nil || got != first {
		t.Fatal(got, err)
	}
	c.entries["a"].expires = time.Time{}
	started := make(chan struct{})
	release := make(chan struct{})
	got, err = c.get(ctx, "a", func(context.Context) (*forensicSummary, error) {
		close(started)
		<-release
		return nil, errors.New("old refresh")
	})
	if err != nil || got != first {
		t.Fatal("warm request blocked", err)
	}
	<-started
	c.invalidate("a")
	second := &forensicSummary{}
	got, err = c.get(ctx, "a", func(context.Context) (*forensicSummary, error) { return second, nil })
	close(release)
	if err != nil || got != second {
		t.Fatal("invalidated snapshot", err)
	}
}
