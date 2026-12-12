package auditlog

import (
	"compress/flate"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// A generation refers to one physical file. Its cursor uses uncompressed offsets.
type generation struct {
	path, scheme string
	order        int64
	id           cursor
}

func (r *Reader) backups(active os.FileInfo) ([]generation, error) {
	dir, base := filepath.Dir(r.Path), filepath.Base(r.Path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []generation
	for _, e := range entries {
		name := e.Name()
		if name == base || e.IsDir() {
			continue
		}
		scheme, order := rotationOrder(base, name)
		if scheme == "" && !strings.HasPrefix(name, strings.TrimSuffix(base, filepath.Ext(base))+"-") && !strings.HasPrefix(name, base+".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		dev, ino, err := identity(info)
		if err != nil {
			return nil, err
		}
		// Keep a custom backup name only when the checkpoint proves its identity.
		if scheme == "" && (dev != r.state.Device || ino != r.state.Inode) {
			continue
		}
		path := filepath.Join(dir, name)
		if uncompressed, ok := strings.CutSuffix(path, ".gz"); ok {
			if _, err := os.Stat(uncompressed); err == nil {
				continue
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		}
		files = append(files, generation{path, scheme, order, cursor{Device: dev, Inode: ino}})
	}
	current, err := os.Stat(r.Path)
	if err != nil || !os.SameFile(active, current) {
		return nil, errors.New("audit log changed during rotation scan; retrying")
	}
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].scheme != files[j].scheme {
			return files[i].scheme < files[j].scheme
		}
		return files[i].order < files[j].order
	})
	return files, nil
}

// Reopen the gzip stream only for backwards reads (checkpoint validation and
// large-record metadata projection). Never unpack an archive to disk.
type gzipSource struct {
	file   *os.File
	stream *gzip.Reader
	offset int64
}

func (s *gzipSource) ReadAt(buf []byte, off int64) (int, error) {
	if s.stream == nil || off < s.offset {
		if s.stream != nil {
			s.stream.Close()
		}
		z, err := gzip.NewReader(io.NewSectionReader(s.file, 0, 1<<63-1))
		if err != nil {
			return 0, err
		}
		s.offset, s.stream = 0, z
	}
	if skip := off - s.offset; skip > 0 {
		n, err := io.CopyN(io.Discard, s.stream, skip)
		s.offset += n
		if err != nil {
			return 0, err
		}
	}
	n := 0
	for n < len(buf) {
		count, err := s.stream.Read(buf[n:])
		n += count
		s.offset += int64(count)
		if err != nil {
			if err == io.EOF && n == len(buf) {
				err = nil
			}
			return n, err
		}
	}
	return n, nil
}

type sourceFile struct {
	*os.File
	data io.ReaderAt
	info os.FileInfo
}

func (g generation) open() (*sourceFile, error) {
	f, err := os.Open(g.path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	d, i, err := identity(fi)
	if err != nil || i != g.id.Inode || d != g.id.Device {
		f.Close()
		return nil, errors.New("audit log rotated while opening; retrying")
	}
	src := &sourceFile{File: f, data: f, info: fi}
	if strings.HasSuffix(g.path, ".gz") {
		src.data = &gzipSource{file: f}
	}
	return src, nil
}

func (s *sourceFile) Close() error {
	if z, ok := s.data.(*gzipSource); ok && z.stream != nil {
		z.stream.Close()
	}
	return s.File.Close()
}

func sameGeneration(a, b cursor) bool { return a.Inode == b.Inode && a.Device == b.Device }

func (r *Reader) matches(g generation) (bool, error) {
	same := sameGeneration(g.id, r.state)
	probe := r.state
	if probe.PendingLength > 0 {
		probe.Offset = probe.PendingLength
	}
	if probe.Offset == 0 || (!same && probe.Digest == "") {
		return same, nil
	}
	f, err := g.open()
	if err != nil {
		return false, err
	}
	defer f.Close()
	digest, err := probe.fileDigest(f.data)
	if errors.Is(err, io.EOF) || damagedArchive(f, err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return digest == r.state.Digest || (same && r.state.Digest == ""), nil
}

func damagedArchive(src *sourceFile, err error) bool {
	var corrupt flate.CorruptInputError
	_, compressed := src.data.(*gzipSource)
	return compressed && time.Since(src.info.ModTime()) >= 10*time.Second &&
		(errors.Is(err, gzip.ErrHeader) || errors.Is(err, gzip.ErrChecksum) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &corrupt))
}

// Handle rename, copytruncate and compression. A copied/compressed successor
// has a new inode but can still prove continuity by the last ACKed record.
func (r *Reader) rotation(active os.FileInfo, current generation) (generation, generation, error) {
	files, err := r.backups(active)
	if err != nil {
		return generation{}, generation{}, err
	}
	index := -1
	// First try the saved inode. Only scan other files on an actual discontinuity.
	for _, same := range []bool{true, false} {
		for i := len(files) - 1; i >= 0; i-- {
			if sameGeneration(files[i].id, r.state) != same {
				continue
			}
			ok, err := r.matches(files[i])
			if err != nil {
				return generation{}, generation{}, err
			}
			if ok {
				index = i
				break
			}
		}
		if index >= 0 {
			break
		}
	}
	files = append(files, current)
	if index < 0 {
		// With the old inode gone, process every retained generation, oldest
		// first. On an in-place rewrite with no matching copy, start at byte zero.
		index = 0
		reason := "saved generation missing"
		if sameGeneration(current.id, r.state) {
			index = len(files) - 1
			reason = "active log rewritten without a matching backup"
		}
		if err := r.recoverAt(files[index].id, 0, reason); err != nil {
			return generation{}, generation{}, err
		}
	} else if !sameGeneration(files[index].id, r.state) {
		moved := r.state
		moved.Inode, moved.Device = files[index].id.Inode, files[index].id.Device
		if err := r.save(moved); err != nil {
			return generation{}, generation{}, err
		}
	}
	if index == len(files)-1 {
		return current, generation{}, nil
	}
	return files[index], files[index+1], nil
}
