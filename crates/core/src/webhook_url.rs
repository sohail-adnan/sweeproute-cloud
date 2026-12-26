//! Webhook SSRF policy: shared core's validator, re-exported (C12.E1).
//!
//! The implementation that used to live here was adopted whole into
//! `sweeproute-core` (`ssrf` module, clause CORE-3) and is now consumed,
//! not duplicated. The vector test below stays as cloud's regression
//! set: every blocked/allowed case must behave exactly as before.
//!
//! Residual limitation (unchanged): Cloudflare Workers' managed `Fetch`
//! resolves DNS inside the platform runtime and does not expose
//! socket-level IP pinning; the Worker sender validates the URL here
//! and refuses redirects, but cannot pin the resolved IP.

pub use sweeproute_shared_core::ssrf::{
    is_safe_ip, normalize_webhook_host, validate_resolved_ips, validate_webhook_url,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cloud_webhook_ssrf_blocks_special_ranges_and_http() {
        for bad in [
            "http://merchant.example.com/hook",
            "https://user:pass@merchant.example.com/hook",
            "https://localhost/hook",
            "https://localhost./hook",
            "https://sub.localhost./hook",
            "https://metadata.google.internal./computeMetadata/v1/",
            "https://127.0.0.1/hook",
            "https://127.1/hook",
            "https://127.0.1/hook",
            "https://0177.0.0.1/hook",
            "https://0x7f.0.0.1/hook",
            "https://0x7f000001/hook",
            "https://2130706433/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/hook",
            "https://100.64.0.1/hook",
            "https://192.0.2.1/hook",
            "https://198.18.0.1/hook",
            "https://224.0.0.1/hook",
            "https://[::1]/hook",
            "https://[::127.0.0.1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[64:ff9b::7f00:1]/hook",
            "https://[64:ff9b:1::10.0.0.1]/hook",
            "https://[2002:7f00:1::]/hook",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/hook",
            "https://[fe80::1]/hook",
            "https://[fc00::1]/hook",
            "https://[2001:db8::1]/hook",
            "https://[100::1]/hook",
            // Trailing-dot quads reach the domain branch, not Host::Ipv4.
            "https://127.0.0.1./hook",
            "https://10.0.0.1./hook",
            "https://169.254.169.254./latest/meta-data",
            // Single-label / reserved-TLD internal names.
            "https://metadata/hook",
            "https://intranet/hook",
            "https://instance-data/hook",
            "https://host.corp/hook",
            "https://host.lan/hook",
            "https://host.home.arpa/hook",
            "https://host.onion/hook",
            "https://under_score.example.com/hook",
            // Embedding forms rejected even with a public embedded IPv4.
            "https://[::ffff:93.184.216.34]/hook",
            "https://[::93.184.216.34]/hook",
            "https://[64:ff9b::5db8:d822]/hook",
            "https://[2002:5db8:d822::]/hook",
            // Special-purpose ranges inside / outside global unicast.
            "https://[2001:2::1]/hook",
            "https://[2001:20::1]/hook",
            "https://[3fff::1]/hook",
            "https://[5f00::1]/hook",
            "https://192.88.99.1/hook",
            // Extra obfuscations: hex/shorthand metadata, full IPv6 embedding.
            "https://0xa9fea9fe/latest/meta-data",
            "https://2852039166/latest/meta-data",
            "https://0251.0376.0251.0376/latest/meta-data",
            "https://0x7f.1/hook",
            "https://0177.1/hook",
            "https://[0:0:0:0:0:ffff:127.0.0.1]/hook",
            "https://[::ffff:7f00:1]/hook",
            "https://[64:ff9b::a9fe:a9fe]/latest/meta-data",
        ] {
            assert!(
                validate_webhook_url(bad).is_err(),
                "expected block for {bad}"
            );
        }
        // Valid public HTTPS URLs (including trailing dot domain, path containing "localhost", public IPv4 & IPv6)
        assert!(
            validate_webhook_url("https://merchant.example.com/webhooks/localhost-test").is_ok()
        );
        assert!(validate_webhook_url("https://merchant.example.com./hook").is_ok());
        assert!(validate_webhook_url("https://93.184.216.34/webhook").is_ok());
        assert!(validate_webhook_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook").is_ok());
        assert!(validate_webhook_url("https://[2001:4860:4860::8888]/hook").is_ok());
        assert!(is_safe_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_safe_ip("::ffff:93.184.216.34".parse().unwrap()));
    }
}
