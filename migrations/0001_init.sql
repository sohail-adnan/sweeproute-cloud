-- SweepRoute Cloud Control Plane — PostgreSQL Schema (v1)
-- Zero custody: stores only public addresses, fee-tier policies, licenses, and audit logs.

CREATE TABLE IF NOT EXISTS operators (
    id                  UUID PRIMARY KEY,
    name                TEXT NOT NULL,
    operator_collector  TEXT NOT NULL UNIQUE, -- 0x EIP-55 address
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    policy_epoch        BIGINT NOT NULL DEFAULT 0 CHECK (policy_epoch >= 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS fee_policies (
    id                  UUID PRIMARY KEY,
    chain_id            BIGINT NOT NULL CHECK (chain_id IN (8453, 84532, 56, 97)),
    operator_collector  TEXT NOT NULL, -- 0x000...000 for direct merchant mode
    recipient           TEXT NOT NULL DEFAULT '0x0000000000000000000000000000000000000000',
    flat_fee_usd_micros INTEGER NOT NULL DEFAULT 1000000 CHECK (flat_fee_usd_micros BETWEEN 0 AND 1000000),
    platform_fee_bps    SMALLINT NOT NULL DEFAULT 100 CHECK (platform_fee_bps BETWEEN 0 AND 100),
    operator_fee_bps    SMALLINT NOT NULL DEFAULT 0 CHECK (operator_fee_bps BETWEEN 0 AND 1500),
    epoch               BIGINT NOT NULL DEFAULT 0,
    updated_by          TEXT NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (chain_id, operator_collector, recipient)
);

CREATE TABLE IF NOT EXISTS fee_policy_audit_log (
    id                  BIGSERIAL PRIMARY KEY,
    chain_id            BIGINT NOT NULL,
    operator_collector  TEXT NOT NULL,
    recipient           TEXT NOT NULL,
    old_flat_usd_micros INTEGER,
    new_flat_usd_micros INTEGER NOT NULL,
    old_platform_bps    SMALLINT,
    new_platform_bps    SMALLINT NOT NULL,
    old_operator_bps    SMALLINT,
    new_operator_bps    SMALLINT NOT NULL,
    actor               TEXT NOT NULL,
    reason              TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS factory_deployments (
    chain_id            BIGINT PRIMARY KEY,
    factory_address     TEXT NOT NULL,
    init_code_hash      TEXT NOT NULL,
    fee_policy_signer   TEXT NOT NULL,
    platform_collector  TEXT NOT NULL,
    deployed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS licensed_nodes (
    id                  UUID PRIMARY KEY,
    operator_id         UUID REFERENCES operators(id),
    public_key_ed25519  TEXT NOT NULL UNIQUE,
    tier                TEXT NOT NULL CHECK (tier IN ('merchant', 'operator', 'enterprise')),
    expires_at          TIMESTAMPTZ,
    last_seen_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
