-- Admin search index (packet 6). External-content FTS5 index
-- over the fee policy audit log detail text, so an admin can
-- search audit history by words in the detail. The index stores
-- no text of its own: rows live in fee_policy_audit_log and the
-- three standard external-content triggers keep the index in
-- step on insert, update, and delete. The closing rebuild
-- indexes every audit row written before this migration.
CREATE VIRTUAL TABLE audit_search USING fts5(
  detail,
  content='fee_policy_audit_log',
  content_rowid='seq'
);
CREATE TRIGGER audit_search_ai AFTER INSERT ON fee_policy_audit_log BEGIN
  INSERT INTO audit_search(rowid, detail) VALUES (new.seq, new.detail);
END;
CREATE TRIGGER audit_search_ad AFTER DELETE ON fee_policy_audit_log BEGIN
  INSERT INTO audit_search(audit_search, rowid, detail)
  VALUES('delete', old.seq, old.detail);
END;
CREATE TRIGGER audit_search_au AFTER UPDATE ON fee_policy_audit_log BEGIN
  INSERT INTO audit_search(audit_search, rowid, detail)
  VALUES('delete', old.seq, old.detail);
  INSERT INTO audit_search(rowid, detail) VALUES (new.seq, new.detail);
END;
INSERT INTO audit_search(audit_search) VALUES('rebuild');
