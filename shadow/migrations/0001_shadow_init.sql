-- Shadow clean cloud schema (C25). Operator control only.
-- No payment-plane tables. No credential values: operator keys are
-- stored as SHA-256 hashes only, signing keys never enter cloud.
CREATE TABLE operators (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  collector TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'suspended'))
);
CREATE TABLE operator_keys (
  id TEXT PRIMARY KEY,
  operator_id TEXT NOT NULL REFERENCES operators(id),
  key_hash TEXT NOT NULL,
  scopes TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE fee_policies (
  chain_id INTEGER NOT NULL,
  operator_collector TEXT NOT NULL,
  recipient TEXT NOT NULL,
  flat_fee_usd_micros INTEGER NOT NULL,
  platform_fee_bps INTEGER NOT NULL,
  operator_fee_bps INTEGER NOT NULL,
  epoch INTEGER NOT NULL,
  PRIMARY KEY (chain_id, operator_collector, recipient)
);
CREATE TABLE fee_policy_audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL
);
CREATE TABLE factory_deployments (
  chain_id INTEGER PRIMARY KEY,
  factory TEXT NOT NULL,
  token TEXT NOT NULL
);
CREATE TABLE licence_state (
  operator_id TEXT PRIMARY KEY REFERENCES operators(id),
  epoch INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  grace_secs INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE TABLE heartbeats (
  operator_id TEXT PRIMARY KEY REFERENCES operators(id),
  node_version TEXT NOT NULL,
  config_epoch INTEGER NOT NULL,
  licence_state TEXT NOT NULL,
  healthy INTEGER NOT NULL,
  settled_count INTEGER NOT NULL
);
CREATE TABLE catchup_events (
  operator_id TEXT NOT NULL REFERENCES operators(id),
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL,
  PRIMARY KEY (operator_id, seq)
);
CREATE TABLE fee_schedule (
  epoch INTEGER PRIMARY KEY,
  schedule_json TEXT NOT NULL,
  applied_by TEXT NOT NULL,
  approved_by TEXT NOT NULL
);
CREATE TABLE fee_drafts (
  id TEXT PRIMARY KEY,
  proposer TEXT NOT NULL,
  schedule_json TEXT NOT NULL,
  status TEXT NOT NULL,
  approver TEXT
);
CREATE TABLE signed_config_versions (
  operator_id TEXT NOT NULL REFERENCES operators(id),
  epoch INTEGER NOT NULL,
  config_json TEXT NOT NULL,
  signature_hex TEXT NOT NULL,
  PRIMARY KEY (operator_id, epoch)
);
