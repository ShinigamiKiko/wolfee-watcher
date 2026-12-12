package baseline

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
)

func (s *Store) Load(ctx context.Context) error {
	if s.pool == nil {
		return nil
	}
	rows, err := s.pool.Query(ctx,
		`SELECT ns, dep_name, COALESCE(dep_id, key), observation_period_end, user_locked,
        baseline_peers, forbidden_peers, baseline_binaries FROM network_baselines
        WHERE cluster_id = $1`, s.Cluster)
	if err != nil {
		return fmt.Errorf("baseline load: %w", err)
	}
	defer rows.Close()
	loaded := make(map[string]*BaselineInfo)
	for rows.Next() {
		var b BaselineInfo
		var bpJSON, fpJSON, bbJSON []byte
		if err := rows.Scan(
			&b.Namespace, &b.DeploymentName, &b.DeploymentID,
			&b.ObservationPeriodEnd, &b.UserLocked, &bpJSON, &fpJSON, &bbJSON,
		); err != nil {
			return fmt.Errorf("scan baseline: %w", err)
		}
		key := b.Namespace + "/" + b.DeploymentName
		if b.BaselinePeers, err = decodeSet[Peer](bpJSON); err != nil {
			return fmt.Errorf("baseline %s peers: %w", key, err)
		}
		if b.ForbiddenPeers, err = decodeSet[Peer](fpJSON); err != nil {
			return fmt.Errorf("baseline %s forbidden: %w", key, err)
		}
		if b.BaselineBinaries, err = decodeSet[string](bbJSON); err != nil {
			return fmt.Errorf("baseline %s binaries: %w", key, err)
		}
		loaded[key] = &b
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read baselines: %w", err)
	}
	// Publish only a complete startup snapshot. Never overwrite local changes.
	s.mu.Lock()
	for key, b := range loaded {
		if s.baselines[key] == nil {
			s.baselines[key] = b
		}
	}
	s.mu.Unlock()
	slog.Info("baselines_loaded", "component", "anomaly-detector/baseline", "count", len(loaded))
	return nil
}

func decodeSet[K comparable](raw []byte) (map[K]struct{}, error) {
	var values map[K]struct{}
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, err
	}
	// A legacy nil map was serialized as JSON null.
	if values == nil {
		values = make(map[K]struct{})
	}
	return values, nil
}
