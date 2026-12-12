package schema

const (
	RoleUI           = "ww_ui"
	RoleTraceeBridge = "ww_tracee_bridge"
	RoleAnomaly      = "ww_anomaly"
)

var PasswordEnv = map[string]string{
	RoleUI:           "SERVICE_DB_PASSWORD_UI",
	RoleTraceeBridge: "SERVICE_DB_PASSWORD_TRACEE_BRIDGE",
	RoleAnomaly:      "SERVICE_DB_PASSWORD_ANOMALY",
}

var DroppedRoles = []string{
	"ww_sentry_audit",
	"ww_forensic_watcher",
	"ww_sensor",
	"ww_scanner_agent",
}

type TableGrant struct {
	Table string
	Privs string
}

var FunctionGrants = map[string][]string{
	RoleUI: {"ww_maintain_partitions(INT, INT, INT, BOOLEAN)"},
}

var Grants = map[string][]TableGrant{
	RoleUI: {
		{"alerts", "SELECT, INSERT, UPDATE, DELETE"},
		{"alert_deliveries", "SELECT, INSERT, UPDATE, DELETE"},
		{"clusters", "SELECT, INSERT, UPDATE, DELETE"},
		// The hub serves the embedded detector's integration settings too.
		{"integrations", "SELECT, INSERT, UPDATE, DELETE"},
		{"admin_groups", "SELECT, INSERT, UPDATE, DELETE"},
		{"admin_users", "SELECT, INSERT, UPDATE, DELETE"},
		{"admin_sessions", "SELECT, INSERT, UPDATE, DELETE"},
		{"admin_tokens", "SELECT, INSERT, UPDATE, DELETE"},
		{"kvisior_violations", "SELECT, INSERT, UPDATE, DELETE"},
		{"pod_syscall_watches", "SELECT, INSERT, UPDATE, DELETE"},
		{"image_scans", "SELECT, INSERT, UPDATE, DELETE"},
		{"image_histories", "SELECT, INSERT, UPDATE, DELETE"},
		{"image_scan_workloads", "SELECT, INSERT, UPDATE, DELETE"},
		{"scanner_state", "SELECT, INSERT, UPDATE"},
		{"audit_runs", "SELECT, INSERT, DELETE"},
		{"runtime_policies", "SELECT, INSERT, UPDATE, DELETE"},
		{"violation_acks", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_events", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_rules", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_violations", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_inbox", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_spool_status", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_ingest_state", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_rule_matches", "SELECT, INSERT, DELETE"},
		{"audit_thresholds", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_log_settings", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_log_nodes", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_trusted_proxies", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_silences", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_silenced_events", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_user_hourly", "SELECT, INSERT, UPDATE, DELETE"},
		{"audit_rollup_marks", "SELECT, INSERT, UPDATE, DELETE"},
		{"platform_settings", "SELECT, INSERT, UPDATE"},
		{"posture_findings", "SELECT, INSERT, UPDATE, DELETE"},
		{"forensic_events", "SELECT, INSERT, DELETE"},
		{"binary_exec_events", "SELECT, INSERT, UPDATE, DELETE"},
		{"forensic_clear_cutoffs", "SELECT, INSERT, UPDATE, DELETE"},
		{"forensic_runtime_cutover", "SELECT"},
		{"binary_exec_receipts", "SELECT, INSERT"},
		{"forensic_watches", "SELECT, INSERT, UPDATE, DELETE"},
		{"honeypot_hidden_events", "SELECT, INSERT, DELETE"},
		{"honeypot_events", "SELECT, INSERT, DELETE"},
		{"honeypots", "SELECT, INSERT, UPDATE, DELETE"},
		// The embedded detector uses the hub pool, including on cold start.
		// INSERT also causes the migrator to grant sequence use for revisions.
		{"network_baselines", "SELECT, INSERT, UPDATE"},
		{"anomaly_events", "SELECT, INSERT, UPDATE, DELETE"},
		{"anomaly_group_receipts", "SELECT, INSERT"},
		{"anomaly_silents", "SELECT, INSERT, UPDATE, DELETE"},
		{"container_logs", "SELECT, INSERT, DELETE"},

		{"log_cursors", "SELECT, INSERT, UPDATE, DELETE"},
		{"snapshot_cache", "SELECT, INSERT, UPDATE"},
	},

	RoleTraceeBridge: {
		{"clusters", "SELECT"},
		{"alerts", "SELECT, INSERT"},
		{"runtime_policies", "SELECT"},
	},

	RoleAnomaly: {
		{"runtime_policies", "SELECT"},
		{"alerts", "SELECT, INSERT"},
		{"clusters", "SELECT"},
		{"integrations", "SELECT, INSERT, UPDATE, DELETE"},
		{"network_baselines", "SELECT, INSERT, UPDATE"},
		{"anomaly_events", "SELECT, INSERT, UPDATE, DELETE"},
		{"anomaly_group_receipts", "SELECT, INSERT"},
		{"forensic_clear_cutoffs", "SELECT"},
		{"anomaly_silents", "SELECT, INSERT, UPDATE, DELETE"},
		{"honeypots", "SELECT"},
	},
}
