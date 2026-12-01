//go:build !linux

package logcollect

import (
	"fmt"
	"os"
)

func fileIdentity(info os.FileInfo) (string, error) {
	return "", fmt.Errorf("durable log collection requires Linux file identities")
}
