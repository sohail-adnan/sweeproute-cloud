-- Backfill effective time for revocations recorded before grace columns existed.
UPDATE licence_state SET revocation_effective_at = revoked_at WHERE revoked_at IS NOT NULL AND revocation_effective_at = 0;
