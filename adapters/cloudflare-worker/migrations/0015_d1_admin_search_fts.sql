-- U3: D1 FTS5 external-content index for the deployed admin control
-- audit stream. The shadow indexes fee_policy_audit_log.detail; the
-- deployed payment-plane table has no detail column, so its equivalent
-- control_audit_log (seq/actor/action/detail) is the indexed source.
CREATE VIRTUAL TABLE IF NOT EXISTS audit_search USING fts5(
  detail,
  content='control_audit_log',
  content_rowid='seq'
);
CREATE TRIGGER IF NOT EXISTS audit_search_ai AFTER INSERT ON control_audit_log BEGIN
  INSERT INTO audit_search(rowid, detail) VALUES (new.seq, new.detail);
END;
CREATE TRIGGER IF NOT EXISTS audit_search_ad AFTER DELETE ON control_audit_log BEGIN
  INSERT INTO audit_search(audit_search, rowid, detail)
  VALUES('delete', old.seq, old.detail);
END;
CREATE TRIGGER IF NOT EXISTS audit_search_au AFTER UPDATE ON control_audit_log BEGIN
  INSERT INTO audit_search(audit_search, rowid, detail)
  VALUES('delete', old.seq, old.detail);
  INSERT INTO audit_search(rowid, detail) VALUES (new.seq, new.detail);
END;
INSERT INTO audit_search(audit_search) VALUES('rebuild');
