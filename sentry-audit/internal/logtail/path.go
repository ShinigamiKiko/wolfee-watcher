package logtail

import "strings"

// PathForNode resolves the reader's configured per-node path, retaining the base path for other nodes.
func PathForNode(base, overrides, node string) string {
	for _, pair := range strings.Split(overrides, ",") {
		if name, path, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && name == node && path != "" {
			base = path
		}
	}
	return base
}
