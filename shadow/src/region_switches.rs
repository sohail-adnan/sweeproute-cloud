//! Per-operator region switch storage logic (core CORE-16.E10,
//! cloud side). The admin API stores one decision per operator
//! and region in `operator_region_switches`; the signed config
//! that reaches an operator must carry exactly that stored map,
//! so a publish can never smuggle a switch change past the
//! audited API. This module holds the pure decisions only:
//! region-name validation against shared core, and the exact
//! stored-map versus config comparison. D1 access stays in the
//! Worker adapter, which passes in only the one operator's rows,
//! so one operator's switches can never affect another's.

use crate::{Result, ShadowError, SignedConfig, SignedConfigExt as _};
pub use sweeproute_core::signedconfig::{RailRegion, RegionSwitches};

/// Validates one stored or requested region wire name against
/// shared core's region registry. Unknown names are refused,
/// never ignored, on a money policy surface.
pub fn validate_region_name(name: &str) -> Result<RailRegion> {
    RailRegion::from_wire(name)
        .ok_or_else(|| ShadowError::Invalid(format!("unknown region '{name}'")))
}

/// Builds the core switch map from one operator's stored rows
/// (`region` wire name, `enabled`). A repeated region in storage
/// is an integrity error, not a last-write-wins merge.
pub fn stored_switches(rows: &[(String, bool)]) -> Result<RegionSwitches> {
    let mut switches = RegionSwitches::empty();
    for (name, enabled) in rows {
        let region = validate_region_name(name)?;
        if switches.cloud_value(region).is_some() {
            return Err(ShadowError::Invalid(format!(
                "duplicate stored region '{name}'"
            )));
        }
        switches = switches.with(region, *enabled);
    }
    Ok(switches)
}

/// Decides whether a wire config's region switches match one
/// operator's stored map exactly, compared as core masks through
/// the config's `to_signed` conversion. A config whose region
/// field fails conversion is refused (error), and any decided
/// region the other side does not hold, or any value difference,
/// is a mismatch (false). No stored rows means the config must
/// decide no regions.
pub fn region_switches_match(stored: &[(String, bool)], config: &SignedConfig) -> Result<bool> {
    let stored = stored_switches(stored)?;
    let decided = config.to_core()?.region_switches;
    Ok(stored == decided)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire_config(region_switches: serde_json::Value) -> SignedConfig {
        serde_json::from_value(serde_json::json!({
          "keyId":"platform-1","operatorId":"op-a","epoch":1,
          "issuedAt":500,"expiresAt":1000,"graceSecs":2592000,
          "revokedAt":0,"revocationMode":"immediate","revocationGraceDays":0,
          "revocationReasonCode":0,"revocationEffectiveAt":0,
          "revocationRequestedBy":"","revocationSecondApprover":"",
          "feePolicy":{"defaultTerms":{"flatMicros":1000000,"platformBps":100},
            "tiers":[],"operatorOverride":null,"merchantOverrides":[],
            "operatorMarkupBps":0,"operatorBpsCap":1500},
          "flags":127,"regionSwitches":region_switches,"signatureHex":""}))
        .unwrap()
    }

    fn rows(pairs: &[(&str, bool)]) -> Vec<(String, bool)> {
        pairs
            .iter()
            .map(|(name, enabled)| (name.to_string(), *enabled))
            .collect()
    }

    #[test]
    fn test_region_switch_name_validation_uses_core_registry() {
        assert_eq!(validate_region_name("upi").unwrap(), RailRegion::Upi);
        assert_eq!(validate_region_name("gulf").unwrap(), RailRegion::Gulf);
        assert_eq!(validate_region_name("qris").unwrap(), RailRegion::Qris);
        assert!(validate_region_name("atlantis").is_err());
        assert!(validate_region_name("UPI").is_err());
        assert!(validate_region_name("").is_err());
    }

    #[test]
    fn test_region_switches_match_when_stored_map_equals_config() {
        let stored = rows(&[("upi", true), ("gulf", false)]);
        let config = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true},
            {"region": "gulf", "enabled": false}
        ]));
        assert_eq!(region_switches_match(&stored, &config), Ok(true));
    }

    #[test]
    fn test_region_switches_mismatch_on_value_difference() {
        let stored = rows(&[("upi", true)]);
        let config = wire_config(serde_json::json!([
            {"region": "upi", "enabled": false}
        ]));
        assert_eq!(region_switches_match(&stored, &config), Ok(false));
    }

    #[test]
    fn test_region_switches_mismatch_when_config_decides_unstored_region() {
        let stored = rows(&[("upi", true)]);
        let config = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true},
            {"region": "spei", "enabled": true}
        ]));
        assert_eq!(region_switches_match(&stored, &config), Ok(false));
    }

    #[test]
    fn test_region_switches_mismatch_when_config_omits_stored_region() {
        let stored = rows(&[("upi", true), ("gulf", false)]);
        let config = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true}
        ]));
        assert_eq!(region_switches_match(&stored, &config), Ok(false));
    }

    #[test]
    fn test_region_switches_match_when_both_empty() {
        let config = wire_config(serde_json::json!([]));
        assert_eq!(region_switches_match(&[], &config), Ok(true));
    }

    #[test]
    fn test_region_switches_refuse_config_with_unknown_region() {
        let config = wire_config(serde_json::json!([
            {"region": "atlantis", "enabled": true}
        ]));
        assert!(region_switches_match(&[], &config).is_err());
    }

    #[test]
    fn test_region_switches_matching_is_per_operator_by_construction() {
        // The matcher only ever receives one operator's rows: the
        // same config matches operator A's stored map and fails
        // operator B's different stored map, and B's rows never
        // change A's decision.
        let config = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true}
        ]));
        let operator_a = rows(&[("upi", true)]);
        let operator_b = rows(&[("upi", false), ("gulf", true)]);
        assert_eq!(region_switches_match(&operator_a, &config), Ok(true));
        assert_eq!(region_switches_match(&operator_b, &config), Ok(false));
        // Re-checking A after consulting B gives the same answer.
        assert_eq!(region_switches_match(&operator_a, &config), Ok(true));
    }

    #[test]
    fn test_stored_switches_refuses_duplicate_and_unknown_regions() {
        let dup = rows(&[("upi", true), ("upi", false)]);
        assert!(matches!(
            stored_switches(&dup),
            Err(ShadowError::Invalid(_))
        ));
        let unknown = rows(&[("atlantis", true)]);
        assert!(matches!(
            stored_switches(&unknown),
            Err(ShadowError::Invalid(_))
        ));
    }

    #[test]
    fn test_region_switches_clearing_returns_operator_to_undecided() {
        let config_both = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true},
            {"region": "gulf", "enabled": false}
        ]));
        let config_upi_only = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true}
        ]));
        let config_empty = wire_config(serde_json::json!([]));

        // Before clearing: both regions decided.
        let both = rows(&[("upi", true), ("gulf", false)]);
        assert_eq!(region_switches_match(&both, &config_both), Ok(true));

        // After clearing "gulf": "gulf" is undecided again, so a config
        // that still names "gulf" is refused while one naming only "upi" matches.
        let upi_only = rows(&[("upi", true)]);
        assert_eq!(region_switches_match(&upi_only, &config_both), Ok(false));
        assert_eq!(region_switches_match(&upi_only, &config_upi_only), Ok(true));
        assert_eq!(region_switches_match(&upi_only, &config_empty), Ok(false));

        // After clearing "upi": operator is fully undecided; only empty matches.
        assert_eq!(region_switches_match(&[], &config_upi_only), Ok(false));
        assert_eq!(region_switches_match(&[], &config_empty), Ok(true));
    }

    #[test]
    fn test_region_switches_signed_config_verify_and_match_end_to_end() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let public = signing.verifying_key().to_bytes();
        let mut config = wire_config(serde_json::json!([
            {"region": "upi", "enabled": true},
            {"region": "spei", "enabled": false}
        ]));
        config.signature_hex = hex::encode(signing.sign(&config.canonical_bytes()).to_bytes());
        assert!(config.verify("platform-1", &public, 0).is_ok());

        let exact = rows(&[("upi", true), ("spei", false)]);
        assert_eq!(region_switches_match(&exact, &config), Ok(true));
        let wrong_value = rows(&[("upi", true), ("spei", true)]);
        assert_eq!(region_switches_match(&wrong_value, &config), Ok(false));
        assert_eq!(region_switches_match(&[], &config), Ok(false));
    }
}
