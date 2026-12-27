-- Grace revocation columns (shared-core signed config format).
ALTER TABLE licence_state ADD COLUMN revocation_mode TEXT NOT NULL DEFAULT 'immediate';
ALTER TABLE licence_state ADD COLUMN revocation_grace_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE licence_state ADD COLUMN revocation_effective_at INTEGER NOT NULL DEFAULT 0;
UPDATE licence_state SET revocation_effective_at = revoked_at WHERE revoked_at IS NOT NULL AND revocation_effective_at = 0;
