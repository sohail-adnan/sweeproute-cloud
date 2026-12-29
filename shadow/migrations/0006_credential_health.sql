-- Secret health metadata (packet 5f). Nodes report the health of
-- their own secrets as SHA-256 fingerprints only: no secret value,
-- no master key, and no key material ever enters the cloud. One
-- row per operator and secret name; a fresh report replaces the
-- previous one.
CREATE TABLE credential_health (
  operator_id TEXT NOT NULL REFERENCES operators(id),
  name TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok', 'expiring', 'expired', 'missing')),
  expires_at INTEGER,
  reported_at INTEGER NOT NULL,
  PRIMARY KEY (operator_id, name)
);
