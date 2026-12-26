//! Constant-time secret comparisons, redacted secrets, and HMAC verification
//! using native `subtle`, `secrecy`, and `zeroize` crates (issue #33, C12.E1).

use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Constant-time byte-slice equality delegated directly to `subtle::ConstantTimeEq`.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Computes `t=<timestamp>,v1=<hex>` HMAC-SHA256 using a redacted `SecretString`
/// with zeroized intermediate key bytes.
pub fn sign_webhook_hmac_secret(secret: &SecretString, timestamp: u64, body: &str) -> String {
    let key = Zeroizing::new(secret.expose_secret().as_bytes().to_vec());
    let Ok(mut mac) = HmacSha256::new_from_slice(&key) else {
        return String::new();
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    let tag = Zeroizing::new(mac.finalize().into_bytes().to_vec());
    format!("t={timestamp},v1={}", hex::encode(&*tag))
}

/// Verifies an `X-SweepRoute-Signature` header (`t=<ts>,v1=<hex>`) in constant time
/// using `subtle::ConstantTimeEq`, rejecting tampered bodies, wrong secrets, malformed
/// headers, and timestamps outside `tolerance_secs`.
pub fn verify_webhook_hmac(
    secret: &SecretString,
    header: &str,
    body: &str,
    now_ts: u64,
    tolerance_secs: u64,
) -> bool {
    let mut ts_opt: Option<u64> = None;
    let mut sig_opt: Option<&str> = None;
    for part in header.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            return false;
        };
        match k {
            "t" => ts_opt = v.parse().ok(),
            "v1" => sig_opt = Some(v),
            _ => {}
        }
    }
    let (Some(ts), Some(sig)) = (ts_opt, sig_opt) else {
        return false;
    };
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
    }
}
