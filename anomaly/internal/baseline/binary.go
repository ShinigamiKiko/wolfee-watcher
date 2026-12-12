package baseline

import "time"

func (s *Store) ProcessExecUpdate(ns, depName, binary string, execTS time.Time) EvaluateResult {
	if ns == "" || depName == "" || binary == "" {
		return ResultKnown
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if execTS.IsZero() {
		execTS = time.Now()
	}
	key := s.ensureBaseline(Entity{ID: ns + "/" + depName, Type: EntityDeployment, Name: depName}, execTS)
	if key == "" {
		return ResultKnown
	}
	b := s.baselines[key]
	if b.BaselineBinaries == nil {
		b.BaselineBinaries = make(map[string]struct{})
	}

	locked := b.UserLocked || !b.ObservationPeriodEnd.After(execTS)

	if !locked {
		if _, exists := b.BaselineBinaries[binary]; !exists {
			b.BaselineBinaries[binary] = struct{}{}
			s.markDirty(key)
		}
		return ResultObserving
	}

	if _, known := b.BaselineBinaries[binary]; known {
		return ResultKnown
	}
	return ResultAnomaly
}
