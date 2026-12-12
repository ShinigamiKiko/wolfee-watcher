//go:build !linux

package alerts

import (
	"fmt"
	"os"
)

func lockSpool(*os.File) error { return fmt.Errorf("durable delivery requires Linux file locking") }

func lockSpoolBlocking(f *os.File) error { return lockSpool(f) }
