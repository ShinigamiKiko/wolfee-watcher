package podwatch

import (
	"context"
	"github.com/wolfee-watcher/kvisior/internal/events"
	"github.com/wolfee-watcher/kvisior/internal/store"
)

func Selected(ctx context.Context, scope *store.Scoped, event map[string]any) (bool, error) {
	ns, _ := event["namespace"].(string)
	pod, _ := event["pod"].(string)
	name, _ := event["syscall"].(string)
	if ns == "" || pod == "" || name == "" {
		return false, nil
	}
	sel, err := scope.GetPodWatch(ctx, ns, pod)
	if err != nil {
		return false, err
	}
	kind := events.KindFor(name)
	if k, ok := event["event_kind"].(string); ok && k != "" {
		kind = events.Kind(k)
	}
	return Matches(sel, kind, name), nil
}
