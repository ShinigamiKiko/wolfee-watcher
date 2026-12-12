package alerts

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Count a filesystem block even for very small batches. This also bounds
// the number of files when a low-rate source is disconnected for days.
func diskBytes(n int64) int64 { return max(4096, (n+4095)&^4095) }

func spoolCapacity(name string) (int64, error) {
	var key string
	switch name {
	case "tracee-source":
		key = "TRACEE_SOURCE_SPOOL_MAX_BYTES"
	case "tracee-ingest":
		key = "TRACEE_INGEST_SPOOL_MAX_BYTES"
	default:
		return 0, nil
	}
	if os.Getenv(key) == "" {
		return 1 << 30, nil
	}
	n, err := strconv.ParseInt(os.Getenv(key), 10, 64)
	if err != nil || n < 4096 {
		return 0, fmt.Errorf("%s must be at least 4096 bytes", key)
	}
	return n, nil
}

func (s *diskSpool[T]) stats() QueueStats {
	out := QueueStats{CapacityBytes: s.capacity}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	var oldest time.Time
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || name == ".lock" || name == ".used" {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			out.Error = err.Error()
			continue
		}
		out.UsedBytes += diskBytes(info.Size())
		if strings.HasSuffix(name, ".quarantine") {
			out.Quarantined++
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		out.Records++
		out.Bytes += info.Size()
		if oldest.IsZero() || info.ModTime().Before(oldest) {
			oldest = info.ModTime()
		}
	}
	if !oldest.IsZero() {
		out.OldestAgeSeconds = max(0, time.Since(oldest).Seconds())
	}
	out.Full = s.capacity > 0 && out.UsedBytes > s.capacity-max(4096, s.rejectedSize.Load())
	return out
}

// The reader's .lock allows several producers on a shared volume. Serialize
// file changes separately and reconstruct the counter at every startup. Charge
// before writing, release only after unlink, so a crash cannot free live data.
func (s *diskSpool[T]) withUsage(fn func(*os.File) error) error {
	f, err := os.OpenFile(filepath.Join(s.dir, ".used"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = lockSpoolBlocking(f); err != nil {
		return err
	}
	return fn(f)
}

func storeUsage(f *os.File, n int64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n))
	_, err := f.WriteAt(b[:], 0)
	return err
}
func (s *diskSpool[T]) readUsage(f *os.File) (int64, error) {
	var b [8]byte
	if _, err := f.ReadAt(b[:], 0); err == nil {
		return int64(binary.BigEndian.Uint64(b[:])), nil
	} else if !errors.Is(err, io.EOF) {
		return 0, err
	}
	return s.recount(f)
}

func (s *diskSpool[T]) recount(f *os.File) (int64, error) {
	stats := s.stats()
	if stats.Error != "" {
		return 0, errors.New(stats.Error)
	}
	s.lastRecount = time.Now()
	return stats.UsedBytes, storeUsage(f, stats.UsedBytes)
}

func (s *diskSpool[T]) recover() error {
	return s.withUsage(func(f *os.File) error {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), ".pending-") || entry.IsDir() {
				continue
			}
			path := filepath.Join(s.dir, entry.Name())
			info, err := entry.Info()
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var batch T
			name := fmt.Sprintf("%020d-%s.json", info.ModTime().UnixNano(), NewDeliveryID())
			if json.Unmarshal(raw, &batch) != nil || len(raw) == 0 || raw[0] != '[' {
				name += ".quarantine"
			}
			if err = os.Rename(path, filepath.Join(s.dir, name)); err != nil {
				return err
			}
		}
		if err = syncDir(s.dir); err != nil {
			return err
		}
		_, err = s.recount(f)
		return err
	})
}

func (s *diskSpool[T]) reserveAndWrite(raw []byte) error {
	return s.withUsage(func(f *os.File) error {
		used, err := s.readUsage(f)
		if err != nil {
			return err
		}
		cost := diskBytes(int64(len(raw)))
		// Repair conservative accounting after an interrupted writer or an
		// operator moving old quarantine files off this volume.
		if used > s.capacity-cost && time.Since(s.lastRecount) > 30*time.Second {
			used, err = s.recount(f)
			if err != nil {
				return err
			}
		}
		if used > s.capacity-cost {
			s.rejectedSize.Store(cost)
			return fmt.Errorf("spool limit reached: %d bytes in use, batch requires %d, capacity %d", used, cost, s.capacity)
		}
		s.rejectedSize.Store(0)
		if err = storeUsage(f, used+cost); err != nil {
			return err
		}
		if err = s.write(raw); err != nil {
			_, recountErr := s.recount(f)
			return errors.Join(err, recountErr)
		}
		return nil
	})
}

func (s *diskSpool[T]) acknowledge(paths []string) error {
	if s.capacity == 0 {
		var err error
		for _, path := range paths {
			if removeErr := os.Remove(path); removeErr != nil {
				err = errors.Join(err, removeErr)
			}
		}
		return errors.Join(err, syncDir(s.dir))
	}
	return s.withUsage(func(f *os.File) error {
		used, err := s.readUsage(f)
		if err != nil {
			return err
		}
		for _, path := range paths {
			info, removeErr := os.Stat(path)
			if removeErr == nil {
				removeErr = os.Remove(path)
			}
			if removeErr != nil {
				err = errors.Join(err, removeErr)
				continue
			}
			used -= diskBytes(info.Size())
		}
		if syncErr := syncDir(s.dir); syncErr != nil {
			return errors.Join(err, syncErr)
		}
		return errors.Join(err, storeUsage(f, max(0, used)))
	})
}
