-- MCP-C2: operator control tables ported from shadow control plane.
-- Zero merchant tables, zero private keys, zero plaintext secrets:
-- operator keys are stored as SHA-256 hashes only.

CREATE TABLE IF NOT EXISTS operator_keys (
    id          TEXT PRIMARY KEY,
    operator_id TEXT NOT NULL REFERENCES operators(id),
    key_hash    TEXT NOT NULL,
    scopes      TEXT NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS signed_config_versions (
    operator_id   TEXT NOT NULL REFERENCES operators(id),
    epoch         INTEGER NOT NULL,
    config_json   TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    published_at  TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (operator_id, epoch)
);

CREATE TABLE IF NOT EXISTS licence_state (
    operator_id             TEXT PRIMARY KEY REFERENCES operators(id),
    epoch                   INTEGER NOT NULL,
    expires_at              INTEGER NOT NULL,
    grace_secs              INTEGER NOT NULL,
    revoked_at              INTEGER,
    revocation_mode         TEXT NOT NULL DEFAULT 'immediate' CHECK (revocation_mode IN ('immediate', 'grace')),
    revocation_grace_days   INTEGER NOT NULL DEFAULT 0 CHECK (revocation_grace_days BETWEEN 0 AND 90),
    revocation_effective_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS operator_region_switches (
    operator_id TEXT NOT NULL REFERENCES operators(id),
    region      TEXT NOT NULL,
    enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    updated_by  TEXT NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (operator_id, region)
);

CREATE TABLE IF NOT EXISTS control_audit_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
