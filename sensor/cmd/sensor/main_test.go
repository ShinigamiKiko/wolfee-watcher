package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKubeconfigPathListAndExplicitFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cluster := write("cluster", `apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: https://cluster.example
`)
	config := write("user", `apiVersion: v1
kind: Config
current-context: ctx
contexts:
- name: ctx
  context: {cluster: test, user: test}
users:
- name: test
  user: {token: sample}
`)
	t.Setenv("KUBECONFIG", cluster+string(os.PathListSeparator)+config)
	_, cfg, err := buildClient("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "https://cluster.example" || cfg.BearerToken != "sample" {
		t.Fatal("kubeconfig files were not merged")
	}
	if _, _, err := buildClient(config); err == nil {
		t.Fatal("explicit file unexpectedly used the environment path list")
	}
}
