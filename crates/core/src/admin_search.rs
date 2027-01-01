//! Portable admin audit-search query handling and response shape.

use serde::{Deserialize, Serialize};
use thiserror::Error;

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

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SearchQueryError {
    #[error("search query is required")]
    Empty,
    #[error("search query is too long")]
    TooLong,
}

/// Return the trimmed query as one quoted FTS5 phrase, preventing FTS
/// operators or embedded quotes from changing the caller's search.
pub fn fts_match_phrase(raw: &str) -> Result<String, SearchQueryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SearchQueryError::Empty);
    }
    if trimmed.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(SearchQueryError::TooLong);
    }
    Ok(format!("\"{}\"", trimmed.replace('"', "\"\"")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrases_quote_full_input_and_escape_quotes() {
        assert_eq!(
            fts_match_phrase("  fee apply  ").as_deref(),
            Ok("\"fee apply\"")
        );
        assert_eq!(
            fts_match_phrase("a\" OR \"b").as_deref(),
            Ok("\"a\"\" OR \"\"b\"")
        );
    }

    #[test]
    fn empty_and_overlong_queries_are_rejected() {
        assert_eq!(fts_match_phrase(" \t\n"), Err(SearchQueryError::Empty));
        assert_eq!(
            fts_match_phrase(&"x".repeat(MAX_SEARCH_QUERY_CHARS + 1)),
            Err(SearchQueryError::TooLong)
        );
        assert!(fts_match_phrase(&"x".repeat(MAX_SEARCH_QUERY_CHARS)).is_ok());
    }

    #[test]
    fn hit_serializes_with_shadow_wire_names() {
        let hit = AuditSearchHit {
            seq: 7,
            actor: "admin".into(),
            action: "key.issue".into(),
            detail: "key k1".into(),
        };
        assert_eq!(
            serde_json::to_value(hit).expect("hit serializes"),
            serde_json::json!({
                "seq": 7,
                "actor": "admin",
                "action": "key.issue",
                "detail": "key k1",
            })
        );
    }
}
