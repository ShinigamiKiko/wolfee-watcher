package logtail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"
)

const probeTail = 512 << 10
const maxProbeBytes = 32 << 20

type probeReader struct {
	ctx  context.Context
	file *os.File
}

func (p probeReader) ReadAt(buf []byte, off int64) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := p.file.ReadAt(buf, off)
	if n < len(buf) && errors.Is(err, io.EOF) {
		return n, errors.New("audit file changed during probe")
	}
	return n, err
}

func since(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < 0:
		return "just now"
	case d < 90*time.Second:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < 90*time.Minute:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 36*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d d ago", int(d.Hours()/24))
}

func lastLine(buf []byte) []byte {
	buf = bytes.TrimRight(buf, "\n")
	if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
		return buf[i+1:]
	}
	return buf
}

func Probe(ctx context.Context, path string) (bool, string) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, fmt.Sprintf("%s does not exist on this node", path)
	case errors.Is(err, fs.ErrPermission):
		return false, fmt.Sprintf("no permission to read %s", path)
	case err != nil:
		return false, err.Error()
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return false, err.Error()
	case info.IsDir():
		return false, fmt.Sprintf("%s is a directory, not a log file", path)
	case !info.Mode().IsRegular():
		return false, "audit path is not a regular file"
	case info.Size() == 0:
		return false, fmt.Sprintf("%s is empty: the API server has not written to it", path)
	}
	reader := probeReader{ctx, f}
	start := info.Size() - probeTail
	if start < 0 {
		start = 0
	}
	buf := make([]byte, info.Size()-start)
	if _, err := reader.ReadAt(buf, start); err != nil {
		return false, fmt.Sprintf("cannot read %s: %v", path, err)
	}
	var record struct {
		Kind           string    `json:"kind"`
		APIVersion     string    `json:"apiVersion"`
		StageTimestamp time.Time `json:"stageTimestamp"`
	}
	line := lastLine(buf)
	if start > 0 && !bytes.Contains(bytes.TrimRight(buf, "\n"), []byte{'\n'}) {
		end := start + int64(len(bytes.TrimRight(buf, "\n")))
		for start > 0 {
			remaining := maxProbeBytes - (info.Size() - start)
			if remaining <= 0 {
				return false, "audit log probe inconclusive: last record exceeds scan budget"
			}
			n := min(start, int64(len(buf)), remaining)
			start -= n
			if _, err := reader.ReadAt(buf[:n], start); err != nil {
				return false, fmt.Sprintf("cannot read %s: %v", path, err)
			}
			if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
				start += int64(i + 1)
				break
			}
		}
		line, err = projectAuditLine(io.NewSectionReader(reader, start, end-start))
		if err != nil {
			return false, fmt.Sprintf("cannot read audit metadata in %s: %v", path, err)
		}
	}
	if json.Unmarshal(line, &record) != nil || record.Kind != "Event" || record.APIVersion != "audit.k8s.io/v1" {
		return false, fmt.Sprintf("%s is readable but its last line is not a Kubernetes audit record", path)
	}
	written := info.ModTime()
	if !record.StageTimestamp.IsZero() {
		written = record.StageTimestamp
	}
	return true, fmt.Sprintf("%s is readable, %d MB, last record %s", path, info.Size()>>20, since(written))
}
