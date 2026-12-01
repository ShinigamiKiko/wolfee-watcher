//go:build linux

package fswatch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func readMetadata(path string, info os.FileInfo) (*FileMetadata, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("missing stat metadata for %s", path)
	}
	m := &FileMetadata{
		Mode:   st.Mode,
		UID:    st.Uid,
		GID:    st.Gid,
		Ctime:  time.Unix(st.Ctim.Sec, st.Ctim.Nsec).UTC().Format(time.RFC3339Nano),
		Inode:  st.Ino,
		Device: st.Dev,
		Links:  uint64(st.Nlink), //nolint:unconvert // Linux arm64 uses a 32-bit link count.
		Type:   info.Mode().Type().String(),
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return nil, err
		}
		m.SymlinkTarget = target
	}
	m.Whiteout = info.Mode()&os.ModeCharDevice != 0 && st.Rdev == 0
	size, err := unix.Llistxattr(path, nil)
	if err == unix.ENOTSUP {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return m, nil
	}
	if size > 1<<20 {
		return nil, fmt.Errorf("xattr names exceed limit: %s", path)
	}
	buf := make([]byte, size)
	n, err := unix.Llistxattr(path, buf)
	if err != nil {
		return nil, err
	}
	names := strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), "\x00")
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		if name == "" {
			continue
		}
		sz, err := unix.Lgetxattr(path, name, nil)
		if err != nil {
			return nil, err
		}
		if sz > 1<<20 {
			return nil, fmt.Errorf("xattr value exceeds limit: %s", path)
		}
		value := make([]byte, sz)
		if sz > 0 {
			n, err := unix.Lgetxattr(path, name, value)
			if err != nil {
				return nil, err
			}
			value = value[:n]
		}
		if (name == "trusted.overlay.opaque" || name == "user.overlay.opaque") && string(value) == "y" {
			m.OverlayOpaque = true
		}
		if name == "trusted.overlay.whiteout" || name == "user.overlay.whiteout" {
			m.Whiteout = true
		}
		fmt.Fprintf(h, "%d:%s:%d:", len(name), name, len(value))
		h.Write(value)
	}
	m.XattrHash = hex.EncodeToString(h.Sum(nil))
	return m, nil
}
