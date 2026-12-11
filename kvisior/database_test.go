package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingleDatabaseConfiguration(t *testing.T) {
	t.Setenv("POSTGRES_CONTROL_DSN", "")
	path := filepath.Join(t.TempDir(), "databases.conf")
	t.Setenv("KVISIOR_CLUSTER_DATABASES", path)
	if err := validateSingleDatabase(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, content string
		reject        bool
	}{
		{"empty", "# Legacy routes cleared after migration\n", false},
		{"routed", "k8s-test postgres://user:private-password@legacy/db\n", true},
		{"invalid", "bad route with extra fields\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			err := validateSingleDatabase()
			if (err != nil) != tc.reject {
				t.Fatalf("reject=%v, got %v", tc.reject, err)
			}
			if err != nil && strings.Contains(err.Error(), "private-password") {
				t.Fatal("credentials exposed")
			}
		})
	}
	t.Setenv("KVISIOR_CLUSTER_DATABASES", "")
	t.Setenv("POSTGRES_CONTROL_DSN", "postgres://user:private-password@legacy/db")
	err := validateSingleDatabase()
	if err == nil || !strings.Contains(err.Error(), "POSTGRES_CONTROL_DSN") {
		t.Fatalf("expected legacy control database rejection, got %v", err)
	}
	if strings.Contains(err.Error(), "private-password") {
		t.Fatal("credentials exposed")
	}
}
