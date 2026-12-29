-- Pending admin actions (packet 3b). A named admin proposes a
-- signed-config publish or a licence revocation; a different
-- named admin approves, and approval executes the action through
-- the same verified path as the direct route. The payload is the
-- exact request body of the underlying action, shown to the
-- approver before approval. No credential values are stored:
-- payloads are signed configs (public) and revocation requests.
CREATE TABLE pending_actions (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('signed-config', 'licence-revoke')),
  payload_json TEXT NOT NULL,
  proposer TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'executed')),
  approver TEXT
);
