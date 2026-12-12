package alerts

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// Keep a separate allowance for unsendable input. Replaying a failed batch
// must not create another copy of a record already quarantined.
var quarantineMu sync.Mutex

const quarantineBudget = 64 << 20
const QuarantineCapacity = quarantineBudget + 128<<20

// QuarantineRecord acknowledges a rejected input only after its complete
// contents and directory entry have been synced. Use a separate bounded
// reserve instead of evicting accepted records when the normal budget fills.
func QuarantineRecord(dir string, raw []byte, reason string) error {
	return quarantineWithBudget(dir, raw, reason, quarantineBudget, QuarantineCapacity-quarantineBudget)
}
func quarantineWithBudget(dir string, raw []byte, reason string, budget, reserve int64) error {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	if filepath.Base(reason) != reason || reason == "" {
		return errors.New("invalid quarantine reason")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%x.raw", reason, sha256.Sum256(raw))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	used := int64(0)
	for _, entry := range entries {
		if entry.Name() == name {
			return syncDir(dir)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		used += diskBytes(info.Size())
	}
	if used+diskBytes(int64(len(raw))) > budget {
		if used+diskBytes(int64(len(raw))) > budget+reserve {
			return errors.New("tracee quarantine and reserve full; retaining input")
		}
		log.Printf("tracee_quarantine_reserve_in_use dir=%s used_bytes=%d capacity=%d", dir, used, budget+reserve)
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}
