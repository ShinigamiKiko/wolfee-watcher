package schema

import (
	"strings"
	"testing"
)

func TestHubEmbeddedAnomalyGrants(t *testing.T) {
	got := map[string]string{}
	for _, g := range Grants[RoleUI] {
		if _, ok := got[g.Table]; ok {
			t.Fatalf("duplicate UI grant for %s", g.Table)
		}
		got[g.Table] = g.Privs
	}
	for _, g := range Grants[RoleAnomaly] {
		for _, op := range strings.Split(g.Privs, ", ") {
			if !strings.Contains(", "+got[g.Table]+", ", ", "+op+", ") {
				t.Errorf("embedded detector needs %s on %s", op, g.Table)
			}
		}
	}
	for table, want := range map[string]string{
		"network_baselines":      "SELECT, INSERT, UPDATE",
		"anomaly_group_receipts": "SELECT, INSERT",
	} {
		if got[table] != want {
			t.Errorf("%s grants = %q, want %q", table, got[table], want)
		}
	}
}
