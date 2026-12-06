package blockpolicy

import "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

// The viewer projection is an allowlist. Kyverno rule bodies and metadata can contain arbitrary Secret data.
func kyvernoSummary(src unstructured.Unstructured) unstructured.Unstructured {
	dst := unstructured.Unstructured{Object: map[string]any{}}
	dst.SetAPIVersion(src.GetAPIVersion())
	dst.SetKind(src.GetKind())
	dst.SetName(src.GetName())
	dst.SetNamespace(src.GetNamespace())
	projectAction := func(in, out map[string]any, action, overrides string) {
		if v, ok := in[action].(string); ok {
			out[action] = v
		}
		if v, ok := in[overrides].([]any); ok && len(v) > 0 {
			out[overrides] = []any{map[string]any{}}
		}
	}
	spec, _, _ := unstructured.NestedMap(src.Object, "spec")
	dstSpec := map[string]any{}
	projectAction(spec, dstSpec, "validationFailureAction", "validationFailureActionOverrides")
	rules := []any{}
	entries, _ := spec["rules"].([]any)
	for _, entry := range entries {
		rule, _ := entry.(map[string]any)
		name, ok := rule["name"].(string)
		if !ok {
			continue
		}
		view := map[string]any{"name": name}
		for _, kind := range []string{"validate", "mutate", "generate", "verifyImages"} {
			if _, found := rule[kind]; !found {
				continue
			}
			if kind == "verifyImages" {
				var checks []any
				images, _ := rule[kind].([]any)
				for _, item := range images {
					image, _ := item.(map[string]any)
					check := map[string]any{}
					projectAction(image, check, "failureAction", "failureActionOverrides")
					checks = append(checks, check)
				}
				view[kind] = checks
				continue
			}
			value := map[string]any{}
			if kind == "validate" {
				original, _ := rule[kind].(map[string]any)
				projectAction(original, value, "failureAction", "failureActionOverrides")
			}
			view[kind] = value
		}
		rules = append(rules, view)
	}
	dstSpec["rules"] = rules
	dst.Object["spec"] = dstSpec
	return dst
}
