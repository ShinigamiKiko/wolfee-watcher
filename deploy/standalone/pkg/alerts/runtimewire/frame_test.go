package runtimewire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/twmb/franz-go/pkg/kgo"
	"testing"
)

func TestMalformedAndPartialReplay(t *testing.T) {
	var rows []*kgo.Record
	for i := 0; i < 4; i++ {
		rows = append(rows, &kgo.Record{Key: []byte("pod"), Value: []byte(fmt.Sprintf("{\"seq\":%d,\"same\":\"%s\"}", i, bytes.Repeat([]byte("abcd"), 40)))})
	}
	frame := Pack(rows)
	if frame == nil {
		t.Fatal("no frame")
	}
	frame.Offset = 27
	stop := errors.New("write failed")
	var ids []string
	visit := func(fail bool) error {
		return Visit(frame, func(r *kgo.Record) error {
			id := OffsetID(r)
			ids = append(ids, id)
			if fail && id == "27.1" {
				return stop
			}
			return nil
		})
	}
	if !errors.Is(visit(true), stop) || len(ids) != 2 {
		t.Fatal(ids)
	}
	ids = nil
	if err := visit(false); err != nil || fmt.Sprint(ids) != "[27.0 27.1 27.2 27.3]" {
		t.Fatal(ids, err)
	}
	for _, value := range [][]byte{frame.Value[:len(frame.Value)-1], append(bytes.Clone(frame.Value), 0), []byte(magic)} {
		if vals, err := Decode(value); err == nil || vals != nil {
			t.Fatal("accepted corrupt frame")
		}
	}
	bad := bytes.Clone(frame.Value)
	binary.BigEndian.PutUint32(bad[len(magic):], MaxBytes+1)
	if _, err := Decode(bad); err == nil {
		t.Fatal("accepted oversized expansion")
	}
	if vals, err := Decode(rows[0].Value); err != nil || vals != nil {
		t.Fatal("legacy record")
	}
}
