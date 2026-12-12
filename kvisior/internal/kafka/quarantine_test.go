package kafka

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/wolfee-watcher/pkg/alerts/runtimewire"
)

func TestQuarantineOnlyPermanentInputErrors(t *testing.T) {
	for _, code := range []string{"08006", "40001", "55P03", "42P01", "53300", "23505", "57014"} {
		if permanentRecordError(&pgconn.PgError{Code: code}) != "" {
			t.Fatalf("must retry %s", code)
		}
	}
	if permanentRecordError(errors.New("connection closed")) != "" {
		t.Fatal("unknown error must retry")
	}
	err := fmt.Errorf("jsonb write: %w", &pgconn.PgError{Code: "22P05"})
	if permanentRecordError(err) != "22P05" {
		t.Fatal("unrepresentable input not recognized")
	}
}

func TestQuarantinePreservesPackedLocation(t *testing.T) {
	records := []*kgo.Record{{Topic: "tracee", Partition: 3, Offset: 71, Value: bytes.Repeat([]byte("a"), 250)}, {Value: bytes.Repeat([]byte("b"), 250)}}
	parent := runtimewire.Pack(records)
	if parent == nil {
		t.Fatal("failed to pack fixture")
	}
	index := 0
	err := runtimewire.Visit(parent, func(child *kgo.Record) error {
		out := quarantineRecord(child, "example", "quarantine", "22P05")
		headers := map[string]string{}
		for _, h := range out.Headers {
			headers[h.Key] = string(h.Value)
		}
		if headers["source_partition"] != "3" || headers["source_topic"] != "tracee" || headers["source_member"] != fmt.Sprintf("71.%d", index) || !bytes.Equal(out.Value, records[index].Value) {
			t.Fatalf("bad quarantine for member %d: %v", index, headers)
		}
		index++
		return nil
	})
	if err != nil || index != 2 {
		t.Fatalf("visited %d: %v", index, err)
	}
}
