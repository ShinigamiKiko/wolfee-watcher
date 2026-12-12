package alerts

import (
	"os"
	"syscall"
)

func lockSpool(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }

func lockSpoolBlocking(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }
