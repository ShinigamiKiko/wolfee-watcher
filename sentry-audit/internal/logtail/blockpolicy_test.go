package logtail

import (
	"encoding/json"
	"testing"
)

func TestBlockPolicyAuditRecord(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		code    int
		enabled bool
	}{{"Deny", 422, true}, {"Warn", 201, false}} {
		t.Run(tc.mode, func(t *testing.T) {
			alert := "false"
			if tc.enabled {
				alert = "true"
			}
			annotations := map[string]string{
				"native/block-policy-alert":                             alert,
				"native/block-hit-0":                                    `{"message":"first","mode":"` + tc.mode + `"}`,
				"native/block-hit-1":                                    `{"message":"second","mode":"` + tc.mode + `"}`,
				"validation.policy.admission.k8s.io/validation_failure": `[{"policy":"native","binding":"native","message":"first","expressionIndex":0,"validationActions":["` + tc.mode + `","Audit"]}]`,
			}
			raw, err := json.Marshal(map[string]any{
				"stage": "ResponseComplete", "verb": "create", "auditID": "request-1",
				"objectRef":      map[string]string{"resource": "pods", "namespace": "test", "name": "app"},
				"responseStatus": map[string]int{"code": tc.code}, "annotations": annotations,
			})
			if err != nil {
				t.Fatal(err)
			}
			record, ok := DefaultFilter().Parse(raw)
			if !ok || len(record.PolicyHits) != 2 || record.Event.AuditID != "request-1" {
				t.Fatalf("unexpected record: %+v", record)
			}
			seen := map[int]bool{}
			for _, hit := range record.PolicyHits {
				expected := tc.mode
				if hit.Binding == "" {
					expected = "Configured " + tc.mode
				}
				if hit.Mode != expected || hit.Alert != tc.enabled || seen[hit.Index] {
					t.Fatalf("wrong hit: %+v", hit)
				}
				seen[hit.Index] = true
			}
		})
	}
}

func TestActualBindingActionsWin(t *testing.T) {
	hits := policyHits(map[string]string{"p/block-policy-alert": "true", "p/block-hit-0": `{"mode":"Deny","message":"fallback"}`, "validation.policy.admission.k8s.io/validation_failure": `[{"policy":"p","binding":"b1","expressionIndex":0,"validationActions":["Warn"]},{"policy":"p","binding":"b2","expressionIndex":0,"validationActions":["Audit"]}]`})
	if len(hits) != 2 || hits[0].Binding != "b1" || hits[0].Mode != "Warn" || hits[1].Binding != "b2" || hits[1].Mode != "Audit" {
		t.Fatal(hits)
	}
}
