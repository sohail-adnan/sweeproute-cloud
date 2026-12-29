//! Admin search over the shadow audit log (packet 6).
//!
//! The search index is a D1 FTS5 external-content virtual table
//! over `fee_policy_audit_log.detail` (migration 0005), queried
//! by the Worker adapter. A Tantivy index was the first design,
//! but Tantivy does not compile for `wasm32-unknown-unknown`
//! (mmap and filesystem dependencies), so it is parked with the
//! compiler evidence recorded in the packet 6 pull request; the
//! FTS5 index behind this same query interface is what landed.
//!
//! This module owns only the pure parts: query validation and
//! the typed hit shape. User input is never spliced into FTS5
//! syntax: the whole input becomes one quoted phrase, with any
//! internal double quotes doubled, so operators such as `OR`,
//! `NEAR`, or a stray quote can only ever match literally.

use serde::{Deserialize, Serialize};

use crate::{Result, ShadowError};

/// Longest accepted admin search query, in characters.
pub const MAX_SEARCH_QUERY_CHARS: usize = 128;

/// One audit-log row matched by an admin search.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditSearchHit {
    pub seq: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

/// Validate a raw admin query and return the FTS5 `MATCH` phrase
/// for it: the trimmed input as a single double-quoted phrase
/// with internal double quotes doubled. Empty and overlong
/// queries are refused before any database call.
pub fn fts_match_phrase(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ShadowError::Invalid("search query is required".into()));
    }
    if trimmed.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(ShadowError::Invalid(format!(
            "search query exceeds {MAX_SEARCH_QUERY_CHARS} characters"
        )));
    }
    Ok(format!("\"{}\"", trimmed.replace('"', "\"\"")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_query_becomes_one_quoted_phrase() {
        assert_eq!(fts_match_phrase("policy").ok(), Some("\"policy\"".into()));
        assert_eq!(
            fts_match_phrase("  fee apply  ").ok(),
            Some("\"fee apply\"".into())
        );
    }

    #[test]
    fn empty_and_blank_queries_are_rejected() {
        assert!(fts_match_phrase("").is_err());
        assert!(fts_match_phrase("   ").is_err());
    }

    #[test]
    fn internal_quotes_are_doubled_so_syntax_cannot_escape() {
        assert_eq!(
            fts_match_phrase("a\" OR \"b").ok(),
            Some("\"a\"\" OR \"\"b\"".into())
        );
        assert_eq!(fts_match_phrase("\"").ok(), Some("\"\"\"\"".into()));
    }

    #[test]
    fn overlong_query_is_rejected_at_the_limit() {
        let at_limit = "x".repeat(MAX_SEARCH_QUERY_CHARS);
        assert!(fts_match_phrase(&at_limit).is_ok());
        let over_limit = "x".repeat(MAX_SEARCH_QUERY_CHARS + 1);
        assert!(fts_match_phrase(&over_limit).is_err());
    }

    #[test]
    fn migration_0005_builds_the_fts_index_and_triggers() {
        let migration = include_str!("../migrations/0005_search_fts.sql");
        assert!(migration.contains("CREATE VIRTUAL TABLE audit_search USING fts5("));
        assert!(migration.contains("content='fee_policy_audit_log'"));
        assert!(migration.contains("content_rowid='seq'"));
        for trigger in ["audit_search_ai", "audit_search_ad", "audit_search_au"] {
            assert!(migration.contains(trigger), "missing trigger {trigger}");
        }
        assert!(migration.contains("VALUES('rebuild')"));
    }
}
