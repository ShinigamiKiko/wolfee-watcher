package auditlog

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// Sample both ends of the acknowledged record. The front normally contains its
// audit ID. Checking a large record on each poll still costs at most two short reads.
const sampleBytes = 512

type cursor struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
	Start  int64  `json:"sampleStart,omitempty"`
	Digest string `json:"digest,omitempty"`
}

func fingerprint(head, tail []byte) string {
	h := sha256.New()
	h.Write(head)
	h.Write(tail)
	return hex.EncodeToString(h.Sum(nil))
}

func (c cursor) fileDigest(r io.ReaderAt) (string, error) {
	n := min(int64(sampleBytes), c.Offset-c.Start)
	var head, tail [sampleBytes]byte
	if _, err := r.ReadAt(head[:n], c.Start); err != nil {
		return "", err
	}
	if _, err := r.ReadAt(tail[:n], c.Offset-n); err != nil {
		return "", err
	}
	return fingerprint(head[:n], tail[:n]), nil
}
