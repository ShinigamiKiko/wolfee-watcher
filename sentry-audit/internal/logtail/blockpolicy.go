package logtail

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

type policyHit struct {
	Policy  string `json:"policy"`
	Binding string `json:"binding,omitempty"`
	Index   int    `json:"index"`
	Message string `json:"message"`
	Mode    string `json:"mode"`
	Alert   bool   `json:"alert"`
}

func policyHits(annotations map[string]string) []policyHit {
	var hits []policyHit
	type key struct {
		policy string
		index  int
	}
	seen := map[key]bool{}
	var failures []struct {
		Policy, Binding, Message string
		ExpressionIndex          int
		ValidationActions        []string
	}
	if raw := annotations["validation.policy.admission.k8s.io/validation_failure"]; raw != "" && json.Unmarshal([]byte(raw), &failures) == nil {
		for _, f := range failures {
			if f.Policy == "" || f.ExpressionIndex < 0 {
				continue
			}
			mode := "Audit"
			if slices.Contains(f.ValidationActions, "Deny") {
				mode = "Deny"
			} else if slices.Contains(f.ValidationActions, "Warn") {
				mode = "Warn"
			}
			seen[key{f.Policy, f.ExpressionIndex}] = true
			hits = append(hits, policyHit{f.Policy, f.Binding, f.ExpressionIndex, f.Message, mode, annotations[f.Policy+"/block-policy-alert"] == "true"})
		}
	}
	for k, v := range annotations {
		policy, suffix, ok := strings.Cut(k, "/block-hit-")
		if !ok {
			continue
		}
		i, err := strconv.Atoi(suffix)
		if err != nil || i < 0 || seen[key{policy, i}] {
			continue
		}
		alert, managed := annotations[policy+"/block-policy-alert"]
		if !managed {
			continue
		}
		var detail struct{ Mode, Message string }
		if json.Unmarshal([]byte(v), &detail) != nil || detail.Message == "" || (detail.Mode != "Deny" && detail.Mode != "Warn") {
			continue
		}
		hits = append(hits, policyHit{policy, "", i, detail.Message, "Configured " + detail.Mode, alert == "true"})
	}
	return hits
}
