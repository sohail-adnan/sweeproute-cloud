//! Constant-time secret comparisons, redacted secrets, and HMAC verification
//! (issue #33, C14.E1). The HMAC-SHA256 and constant-time primitives are
//! shared core's (`webhook::sign_webhook` / `webhook::ct_eq`, CORE-4, built
//! on `subtle`); this module adds only the cloud-side strict header parsing
//! and `secrecy::SecretString` / `zeroize::Zeroizing` wrapping, so no
//! money/security primitive is reimplemented in cloud (C12.E5/C13.E1).

use secrecy::ExposeSecret;

/// Re-exported so adapters wrap secrets without taking a direct dependency.
pub use secrecy::SecretString;
use zeroize::Zeroizing;

/// Constant-time byte-slice equality delegated to shared core `ct_eq`
/// (`subtle::ConstantTimeEq`).
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    sweeproute_shared_core::webhook::ct_eq(a.as_bytes(), b.as_bytes())
}

/// Constant-time match of a presented token against a wrapped secret.
/// An empty configured secret never matches (fail closed), including an
/// empty presented token.
pub fn constant_time_eq_secret(presented: &str, expected: &SecretString) -> bool {
    let expected = expected.expose_secret();
    !expected.is_empty() && constant_time_eq_str(presented, expected)
}

/// Computes `t=<timestamp>,v1=<hex>` HMAC-SHA256 via shared core
/// `sign_webhook`, from a redacted `SecretString` with zeroized
/// intermediate key bytes.
pub fn sign_webhook_hmac_secret(secret: &SecretString, timestamp: u64, body: &str) -> String {
    let key = Zeroizing::new(secret.expose_secret().as_bytes().to_vec());
    sweeproute_shared_core::webhook::sign_webhook(&key, timestamp, body.as_bytes())
}

/// Verifies an `X-SweepRoute-Signature` header (`t=<ts>,v1=<hex>`) in constant time
/// via shared core `ct_eq`, rejecting tampered bodies, wrong secrets, malformed
/// headers, and timestamps outside `tolerance_secs`.
/// This stateless check does not prevent replay within the timestamp window;
/// callers must atomically deduplicate the signed payload's `eventId`.
pub fn verify_webhook_hmac(
    secret: &SecretString,
    header: &str,
    body: &str,
    now_ts: u64,
    tolerance_secs: u64,
) -> bool {
    if secret.expose_secret().is_empty() {
        return false;
    }
    let mut ts_opt: Option<u64> = None;
    let mut sig_opt: Option<&str> = None;
    for part in header.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            return false;
        };
        match k {
            // Duplicate or unknown fields are malformed, never last-wins.
            "t" if ts_opt.is_none() => {
                // Canonical decimal only: no sign, no leading zeros, so the
                // signed timestamp string cannot be re-spelled.
                if v.is_empty()
                    || !v.bytes().all(|b| b.is_ascii_digit())
                    || (v.len() > 1 && v.starts_with('0'))
                {
                    return false;
                }
                ts_opt = v.parse().ok();
                if ts_opt.is_none() {
                    return false;
                }
            }
            "v1" if sig_opt.is_none() => sig_opt = Some(v),
            _ => return false,
        }
    }
    let (Some(ts), Some(sig)) = (ts_opt, sig_opt) else {
        return false;
    };
    if sig.len() != 64
        || !sig
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return false;
    }
    if ts.abs_diff(now_ts) > tolerance_secs {
        return false;
    }
    let expected = sign_webhook_hmac_secret(secret, ts, body);
    let Some(expected_sig) = expected.split(",v1=").nth(1) else {
        return false;
    };
    constant_time_eq_str(expected_sig, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cloud_subtle_secrecy_and_hmac_verify() {
        assert!(constant_time_eq_str("token-a", "token-a"));
        assert!(!constant_time_eq_str("token-a", "token-b"));
        assert!(!constant_time_eq_str("token", "token-longer"));

        let secret = SecretString::from("whsec_super_secret_cloud_99".to_string());
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("whsec_super_secret_cloud_99"));
        assert!(dbg.contains("Secret"));

        let body = r#"{"event":"payment.complete","id":"evt_1"}"#;
        let ts = 1_700_000_000u64;
        let hdr = sign_webhook_hmac_secret(&secret, ts, body);
        assert!(hdr.starts_with("t=1700000000,v1="));
        assert!(verify_webhook_hmac(&secret, &hdr, body, ts + 30, 300));
        let known_answer_secret = SecretString::from("whsec_test_key".to_string());
        let known_answer_body = r#"{"event":"payment.confirmed"}"#;
        assert_eq!(
            sign_webhook_hmac_secret(&known_answer_secret, 1_700_000_000, known_answer_body),
            "t=1700000000,v1=17f23e5bebbba3ab6ae8aad7961b8444476f6aa5351481046448072a5a63e0a0"
        );
        // Wrong secret, tampered body, stale timestamp, malformed header all rejected.
        let wrong = SecretString::from("whsec_wrong".to_string());
        assert!(!verify_webhook_hmac(&wrong, &hdr, body, ts + 30, 300));
        assert!(!verify_webhook_hmac(
            &secret,
            &hdr,
            r#"{"tampered":true}"#,
            ts + 30,
            300
        ));
        assert!(!verify_webhook_hmac(&secret, &hdr, body, ts + 301, 300));
        assert!(!verify_webhook_hmac(&secret, "malformed", body, ts, 300));
        let empty_secret = SecretString::from(String::new());
        let empty_secret_hdr = sign_webhook_hmac_secret(&empty_secret, ts, body);
        assert!(!verify_webhook_hmac(
            &empty_secret,
            &empty_secret_hdr,
            body,
            ts,
            300
        ));
        assert!(constant_time_eq_secret(
            "token-a",
            &SecretString::from("token-a".to_string())
        ));
        assert!(!constant_time_eq_secret(
            "",
            &SecretString::from(String::new())
        ));
        assert!(!constant_time_eq_secret(
            "token-a",
            &SecretString::from(String::new())
        ));
        // Duplicate/unknown/re-spelled header fields never verify.
        for bad_hdr in [
            format!("{hdr},t={ts}"),
            format!("{hdr},v0=abc"),
            hdr.replacen("t=", "t=0", 1),
            hdr.to_uppercase().replacen("T=", "t=", 1),
        ] {
            assert!(
                !verify_webhook_hmac(&secret, &bad_hdr, body, ts + 30, 300),
                "expected reject for {bad_hdr}"
            );
        }
    }

    #[test]
    fn bearer_auth_fails_closed_on_empty_or_wrong_token() {
        let configured = SecretString::from("expected-token-value".to_string());
        let empty = SecretString::from(String::new());
        assert!(constant_time_eq_secret("expected-token-value", &configured));
        assert!(!constant_time_eq_secret("", &configured));
        assert!(!constant_time_eq_secret("wrong-token", &configured));
        assert!(!constant_time_eq_secret("expected-token-value", &empty));
        assert!(!constant_time_eq_secret("", &empty));
    }
}
