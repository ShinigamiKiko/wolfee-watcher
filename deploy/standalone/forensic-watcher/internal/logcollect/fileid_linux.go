//go:build linux

package logcollect

import (
	"fmt"
	"os"
	"syscall"
)

func fileIdentity(info os.FileInfo) (string, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok { return "", fmt.Errorf("file identity unavailable") }
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino), nil
}
