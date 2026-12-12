package main

import "testing"

func TestReceiptSchemaReapply(t *testing.T) {
	pool := migrationDatabase(t)
	ctx := t.Context()
	// The test schema uses a private search path. Model the public v0031
	// dependency here so an unconditional DROP INDEX fails on the second run.
	if _, err := pool.Exec(ctx, `CREATE TABLE receipt_reference (
		cluster_id text, group_id text,
		FOREIGN KEY (cluster_id, group_id) REFERENCES anomaly_events(cluster_id, ext_id)
	)`); err != nil {
		t.Fatal(err)
	}
	if err := applyDDL(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "SELECT local_receipt_count FROM binary_exec_events LIMIT 0"); err != nil {
		t.Fatal(err)
	}
}
