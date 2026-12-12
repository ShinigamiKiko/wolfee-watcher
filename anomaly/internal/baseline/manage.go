package baseline

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"
)

func (s *Store) LockBaseline(ns, depName string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := ns + "/" + depName
	b := s.baselines[key]
	if b == nil {
		return false
	}
	b.UserLocked = true
	s.markDirty(key)
	return true
}

func (s *Store) ensureBaseline(e Entity, at time.Time) string {
	if e.Type != EntityDeployment {
		return ""
	}
	key := e.ID
	if _, exists := s.baselines[key]; !exists {
		ns, _, ok := strings.Cut(key, "/")
		if !ok {
			slog.Warn("baseline_key_invalid", "component", "anomaly-detector/baseline", "key", key)
			ns = ""
		}
		s.baselines[key] = &BaselineInfo{
			Namespace:            ns,
			DeploymentID:         key,
			DeploymentName:       e.Name,
			ObservationPeriodEnd: at.Add(s.observationPeriod),
			BaselinePeers:        make(map[Peer]struct{}),
			ForbiddenPeers:       make(map[Peer]struct{}),
			BaselineBinaries:     make(map[string]struct{}),
		}
		s.markDirty(key)
		slog.Info("baseline_created", "component", "anomaly-detector/baseline", "key", key, "observe_until", s.baselines[key].ObservationPeriodEnd.Format(time.RFC3339))
	}
	return key
}

func (s *Store) persistOne(ctx context.Context, key string, b *BaselineInfo) error {
	if s.pool == nil {
		return nil
	}
	bpJSON, err := json.Marshal(b.BaselinePeers)
	if err != nil {
		return err
	}
	fpJSON, err := json.Marshal(b.ForbiddenPeers)
	if err != nil {
		return err
	}
	binaries := b.BaselineBinaries
	if binaries == nil {
		binaries = map[string]struct{}{}
	}
	bbJSON, err := json.Marshal(binaries)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
INSERT INTO network_baselines
(cluster_id, key, ns, dep_name, dep_id, observation_period_end, user_locked, baseline_peers, forbidden_peers, baseline_binaries, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW())
ON CONFLICT (cluster_id, key) DO UPDATE SET
observation_period_end = EXCLUDED.observation_period_end,
user_locked            = EXCLUDED.user_locked,
baseline_peers         = EXCLUDED.baseline_peers,
forbidden_peers        = EXCLUDED.forbidden_peers,
baseline_binaries      = EXCLUDED.baseline_binaries,
updated_at             = NOW()`,
		s.Cluster, key, b.Namespace, b.DeploymentName, b.DeploymentID,
		b.ObservationPeriodEnd, b.UserLocked, bpJSON, fpJSON, bbJSON,
	)
	return err
}

// Called under s.mu together with the mutation, so a flush cannot miss it.
func (s *Store) markDirty(key string) {
	if s.pool == nil {
		return
	}
	s.dirty[key] = struct{}{}
	s.scheduleFlush()
}

func (s *Store) scheduleFlush() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *Store) persistLoop() {
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), persistTimeout)
		defer cancel()
		s.flushDirty(ctx)
	}()
	for {
		select {
		case <-s.baseCtx.Done():
			return
		case <-s.notify:
			timer := time.NewTimer(persistDebounce)
			select {
			case <-s.baseCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			ctx, cancel := context.WithTimeout(s.baseCtx, persistTimeout)
			s.flushDirty(ctx)
			cancel()
		}
	}
}

func (s *Store) flushDirty(ctx context.Context) {
	if err := s.Flush(ctx); err != nil {
		slog.Error("baseline_persist_failed", "cluster", s.Cluster, "error", err)
	}
}

// Flush is the Kafka commit barrier. Wait for any in-flight background write,
// then persist all changes preceding this call. Mutations during SQL get their
// own dirty entry and cannot be cleared by a previous snapshot.
func (s *Store) Flush(ctx context.Context) error {
	if s.pool == nil {
		return nil
	}
	return s.flush(ctx, s.persistOne)
}

func (s *Store) flush(ctx context.Context, write func(context.Context, string, *BaselineInfo) error) error {
	select {
	case s.flushGate <- struct{}{}:
		defer func() { <-s.flushGate }()
	case <-ctx.Done():
		s.scheduleFlush()
		return ctx.Err()
	}
	s.mu.Lock()
	keys := s.dirty
	s.dirty = make(map[string]struct{})
	s.mu.Unlock()

	var firstErr error
	for key := range keys {
		if ctx.Err() != nil {
			firstErr = ctx.Err()
			break
		}
		s.mu.Lock()
		b := *s.baselines[key]
		b.BaselinePeers = maps.Clone(b.BaselinePeers)
		b.ForbiddenPeers = maps.Clone(b.ForbiddenPeers)
		b.BaselineBinaries = maps.Clone(b.BaselineBinaries)
		s.mu.Unlock()
		if err := write(ctx, key, &b); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("persist %s: %w", key, err)
			}
			continue
		}
		delete(keys, key)
	}
	if len(keys) != 0 {
		s.mu.Lock()
		maps.Copy(s.dirty, keys)
		s.mu.Unlock()
		s.scheduleFlush()
	}
	return firstErr
}
