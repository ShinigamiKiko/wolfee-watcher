package schema

// Leave the old JSONB set intact for retries. NULL means this group still
// takes its local total from that set, or has only a federated count.
const RuntimeReceiptDDL = `ALTER TABLE binary_exec_events
    ADD COLUMN IF NOT EXISTS local_receipt_count bigint`

func init() {
	DDL = append(DDL, RuntimeReceiptDDL)
}
