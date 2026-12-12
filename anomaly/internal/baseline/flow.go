package baseline

import (
	"context"
	"time"
)

type ConnIndicator struct {
	SrcEntity Entity
	DstEntity Entity
	DstPort   uint32
	Protocol  Protocol
	FlowTS    time.Time
}

type EvaluateResult int

const (
	ResultObserving EvaluateResult = iota
	ResultKnown
	ResultAnomaly
)

func (r EvaluateResult) String() string {
	switch r {
	case ResultObserving:
		return "observing"
	case ResultKnown:
		return "known"
	default:
		return "anomaly"
	}
}

func (s *Store) observePeer(depKey string, p Peer, ts time.Time) EvaluateResult {
	b := s.baselines[depKey]
	_, known := b.BaselinePeers[p]
	_, forbidden := b.ForbiddenPeers[p]
	if b.UserLocked || !b.ObservationPeriodEnd.After(ts) {
		if !known {
			return ResultAnomaly
		}
		return ResultKnown
	}
	if !known && !forbidden {
		b.BaselinePeers[p] = struct{}{}
		s.markDirty(depKey)
	}
	return ResultObserving
}

func (s *Store) ProcessFlowUpdate(ctx context.Context, conn ConnIndicator) EvaluateResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range []Entity{conn.SrcEntity, conn.DstEntity} {
		if _, valid := ValidPeerEntityTypes[e.Type]; !valid || e.ID == "" {
			return ResultKnown
		}
	}

	ts := conn.FlowTS
	if ts.IsZero() {
		ts = time.Now()
	}
	// Each workload has an independent learning period. A newly seen peer
	// must never reopen an existing locked baseline.
	result := ResultKnown
	for _, ingress := range []bool{false, true} {
		self, peer := conn.SrcEntity, conn.DstEntity
		if ingress {
			self, peer = peer, self
		}
		key := s.ensureBaseline(self, ts)
		if key == "" {
			continue
		}
		other := AnonymizeExternalDiscoveredEntity(peer)
		r := s.observePeer(key, Peer{IsIngress: ingress, Entity: other, DstPort: conn.DstPort, Protocol: conn.Protocol, CidrBlock: cidrOf(other)}, ts)
		if r == ResultAnomaly || (r == ResultObserving && result == ResultKnown) {
			result = r
		}
	}
	return result
}
