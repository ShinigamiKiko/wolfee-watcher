package hub

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
	"github.com/wolfee-watcher/tracee-bridge/internal/mapper"
)

// A collision or a restart simply sends another independent first event.
// Only successful Kafka writes populate this bounded hint cache.
type repeatGroups struct {
	mu    sync.Mutex
	slots [8192][32]byte
}

func groupSlot(key [32]byte) int { return int(binary.BigEndian.Uint16(key[:2])) % 8192 }
func (g *repeatGroups) remember(keys map[[32]byte]bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key := range keys {
		g.slots[groupSlot(key)] = key
	}
}
func repeatKey(e *mapper.UIEvent) ([32]byte, bool) {
	if e.Ts.IsZero() || e.Syscall == "" || e.ContainerID == "" {
		return [32]byte{}, false
	}
	cmd := e.Cmdline
	if cmd == "" {
		cmd = e.Execpath
	}
	window := strconv.FormatInt(e.Ts.UTC().Truncate(5*time.Minute).Unix()/300, 10)
	return sha256.Sum256([]byte(strings.Join([]string{window, e.Syscall, cmd, e.Process, e.ContainerID}, "\x00"))), true
}

func (g *repeatGroups) pack(events []*mapper.UIEvent, records []*kgo.Record) ([]*kgo.Record, map[[32]byte]bool) {
	known := make(map[[32]byte]bool)
	keys := make([][32]byte, len(events))
	repeat := make([]bool, len(events))
	for i, e := range events {
		key, ok := repeatKey(e)
		if !ok {
			continue
		}
		keys[i] = key
	}
	g.mu.Lock()
	for i, key := range keys {
		if key == ([32]byte{}) {
			continue
		}
		repeat[i] = known[key] || g.slots[groupSlot(key)] == key
		known[key] = true
	}
	g.mu.Unlock()

	// Within each existing pod-key run, keep the first new call separate. A
	// repeated call may have other syscalls between it and its next occurrence.
	// Keep those intervening calls in the same frame and in original order.
	out := make([]*kgo.Record, 0, len(records))
	for i := 0; i < len(records); {
		if !repeat[i] {
			out = append(out, records[i])
			i++
			continue
		}
		end := i + 1
		size := len(records[i].Value) + 5
		window := events[i].Ts.UTC().Truncate(5 * time.Minute)
		for end < len(records) && end-i < runtimewire.MaxCalls {
			if string(records[end].Key) != string(records[i].Key) ||
				!events[end].Ts.UTC().Truncate(5*time.Minute).Equal(window) ||
				size+len(records[end].Value)+5 > runtimewire.MaxBytes {
				break
			}
			size += len(records[end].Value) + 5
			end++
		}
		if packed := runtimewire.Pack(records[i:end]); packed != nil {
			out = append(out, packed)
		} else {
			out = append(out, records[i:end]...)
		}
		i = end
	}
	return out, known
}
