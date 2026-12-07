package blockpolicy

import (
	"encoding/json"
	"fmt"
	"k8s.io/apimachinery/pkg/util/validation"
)

func alertNames(raw string) (map[string]bool, error) {
	allowed := map[string]bool{}
	if raw == "" {
		return allowed, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return nil, fmt.Errorf("invalid BLOCK_POLICY_ALERT_NAMES: %w", err)
	}
	for _, name := range names {
		if len(validation.IsDNS1123Label(name)) > 0 {
			return nil, fmt.Errorf("invalid policy name in BLOCK_POLICY_ALERT_NAMES")
		}
		allowed[name] = true
	}
	return allowed, nil
}
