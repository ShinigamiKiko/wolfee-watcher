// Package runtimewire stores bounded, self-contained runs of Tracee calls in Kafka.
// Old records are JSON. A frame is magic, expanded byte length, then a DEFLATE
// stream of [uvarint length, original JSON bytes] pairs. The shared compression
// dictionary removes repeated fields while preserving even the exact JSON bytes.
package runtimewire

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"sync"

	"github.com/twmb/franz-go/pkg/kgo"
)

const magic = "\x00ww.tracee/1\n"
const MaxCalls = 64
const MaxBytes = 128 << 10

var writers = sync.Pool{New: func() any {
	w, err := flate.NewWriter(io.Discard, flate.BestSpeed)
	if err != nil {
		panic(err)
	}
	return w
}}

// Pack returns nil when a standalone frame would take more space than the originals.
func Pack(records []*kgo.Record) *kgo.Record {
	if len(records) < 2 || len(records) > MaxCalls {
		return nil
	}
	var plain []byte
	var rawSize int
	for _, r := range records {
		if len(r.Value) == 0 || len(plain)+len(r.Value)+binary.MaxVarintLen32 > MaxBytes || !bytes.Equal(records[0].Key, r.Key) {
			return nil
		}
		plain = binary.AppendUvarint(plain, uint64(len(r.Value)))
		plain = append(plain, r.Value...)
		rawSize += len(r.Value)
	}
	var buf bytes.Buffer
	buf.WriteString(magic)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(plain)))
	buf.Write(length[:])
	w := writers.Get().(*flate.Writer)
	w.Reset(&buf)
	_, writeErr := w.Write(plain)
	closeErr := w.Close()
	w.Reset(io.Discard)
	writers.Put(w)
	if writeErr != nil || closeErr != nil || buf.Len() >= rawSize {
		return nil
	}
	out := *records[0]
	out.Value = buf.Bytes()
	return &out
}

// ExpandedSize bounds processing chunks before materializing member records.
func ExpandedSize(value []byte) int {
	if bytes.HasPrefix(value, []byte(magic)) && len(value) >= len(magic)+4 {
		n := binary.BigEndian.Uint32(value[len(magic):])
		if n > 0 && n <= MaxBytes {
			return int(n)
		}
	}
	return len(value)
}

// Decode validates the complete frame before exposing any of its children.
// A nil slice with no error denotes a legacy single JSON event.
func Decode(value []byte) ([][]byte, error) {
	if !bytes.HasPrefix(value, []byte(magic)) {
		return nil, nil
	}
	data := value[len(magic):]
	if len(data) < 5 || len(data) > MaxBytes+4 {
		return nil, fmt.Errorf("invalid frame size %d", len(data))
	}
	size := binary.BigEndian.Uint32(data[:4])
	if size == 0 || size > MaxBytes {
		return nil, fmt.Errorf("invalid expanded size %d", size)
	}
	src := bytes.NewReader(data[4:])
	rd := flate.NewReader(src)
	defer rd.Close()
	plain, err := io.ReadAll(io.LimitReader(rd, int64(size)+1))
	if err != nil || len(plain) != int(size) || src.Len() != 0 {
		return nil, fmt.Errorf("invalid compressed frame")
	}
	var values [][]byte
	for len(plain) > 0 {
		n, h := binary.Uvarint(plain)
		if h <= 0 || n == 0 || n > uint64(len(plain)-h) || len(values) >= MaxCalls {
			return nil, fmt.Errorf("invalid member length or count")
		}
		values = append(values, plain[h:h+int(n)])
		plain = plain[h+int(n):]
	}
	if len(values) < 2 {
		return nil, fmt.Errorf("missing repeat calls")
	}
	return values, nil
}

// Visit preserves the parent Kafka offset. Commit it only after every callback
// succeeds. Corrupt frames go through the caller's existing malformed-input path.
func Visit(r *kgo.Record, fn func(*kgo.Record) error) error {
	vals, err := Decode(r.Value)
	if err != nil {
		slog.Error("invalid_tracee_frame", "topic", r.Topic, "partition", r.Partition, "offset", r.Offset, "error", err)
	}
	if vals == nil {
		return fn(r)
	}
	for i, v := range vals {
		child := *r
		child.Value = v
		ctx := r.Context
		if ctx == nil {
			ctx = context.Background()
		}
		child.Context = context.WithValue(ctx, memberIndex{}, i)
		if err := fn(&child); err != nil {
			return err
		}
	}
	return nil
}

type memberIndex struct{}

func OffsetID(r *kgo.Record) string {
	off := strconv.FormatInt(r.Offset, 10)
	if r.Context != nil {
		if i, ok := r.Context.Value(memberIndex{}).(int); ok {
			return off + "." + strconv.Itoa(i)
		}
	}
	return off
}

func Each(fetches kgo.Fetches, fn func(*kgo.Record)) {
	fetches.EachRecord(func(r *kgo.Record) {
		_ = Visit(r, func(child *kgo.Record) error { fn(child); return nil })
	})
}
