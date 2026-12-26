//! Strict webhook URL & IP SSRF validator powered by the `url` crate (Refs node #6, cloud #58).
//!
//! Blocks HTTPS bypasses: trailing-dot hosts, userinfo credentials, obfuscated/shorthand/hex/octal
//! IPv4 forms, loopback, RFC1918, link-local/metadata, CGNAT (`100.64.0.0/10`), multicast,
//! documentation, benchmarking, reserved, IPv4-mapped (`::ffff:*`), IPv4-compatible (`::/96`),
//! NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001:0000::/32`).
//!
//! Residual limitation (documented honestly in CONTRACTS.md): Cloudflare Workers' managed `Fetch`
//! API resolves DNS inside the platform runtime and does not expose socket-level IP pinning;
//! socket-level DNS-rebinding pinning is enforced in `sweeproute-node` (PR #119).

use std::net::{IpAddr, Ipv4Addr};
use url::{Host, Url};

/// Returns true iff `ip` is a globally routable unicast address and does not embed a blocked IPv4.
pub fn is_safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_safe_ipv4(v4),
        IpAddr::V6(v6) => {
            // Embedding forms are rejected outright, even for a public embedded
            // IPv4: the fetcher, not this validator, would decide how (or
            // whether) to unwrap them, so a public-embedded form is still a
            // parser-differential risk. Use the plain IPv4/IPv6 form instead.
            if v6.to_ipv4_mapped().is_some() || v6.to_ipv4().is_some() {
                return false;
            }
            let s = v6.segments();
            // NAT64 well-known prefix (64:ff9b::/96) and local-use (64:ff9b:1::/48)
            let is_nat64 = (s[0] == 0x0064
                && s[1] == 0xff9b
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001);
            // 6to4 (2002::/16) — always block embedding prefix
            let is_6to4 = s[0] == 0x2002;
            // Teredo (2001:0000::/32) — always block embedding prefix
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
            // ULA (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), doc (2001:db8::/32)
            let is_ula = (s[0] & 0xfe00) == 0xfc00;
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            let is_site_local = (s[0] & 0xffc0) == 0xfec0;
            let is_doc_v6 = s[0] == 0x2001 && s[1] == 0x0db8;
            // Discard-only prefix (100::/64)
            let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
            // Only global unicast 2000::/3 is a plausible public webhook host.
            // This alone excludes NAT64/ULA/link-local/discard/SRv6 (5f00::/16).
            let is_global_unicast = (s[0] & 0xe000) == 0x2000;
            // IANA special-purpose 2001::/23 (Teredo, benchmarking 2001:2::/48,
            // AMT, AS112, ORCHID) and documentation 3fff::/20 sit inside
            // 2000::/3, so they need explicit exclusion.
            let is_ietf_special = s[0] == 0x2001 && s[1] < 0x0200;
            let is_doc_3fff = s[0] == 0x3fff && s[1] < 0x1000;

            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_nat64
                && !is_6to4
                && !is_teredo
                && !is_ula
                && !is_link_local
                && !is_site_local
                && !is_doc_v6
                && !is_discard
                && is_global_unicast
                && !is_ietf_special
                && !is_doc_3fff
        }
    }
}

fn is_safe_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_this_net = o[0] == 0;
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_doc_v4 = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    // Deprecated 6to4 relay anycast 192.88.99.0/24 embeds an IPv4 in transit.
    let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
    let is_reserved = o[0] >= 240;

    !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_unspecified()
        && !v4.is_broadcast()
        && !v4.is_multicast()
        && !is_this_net
        && !is_cgnat
        && !is_ietf_proto
        && !is_doc_v4
        && !is_benchmark
        && !is_6to4_relay
        && !is_reserved
}

fn looks_like_obfuscated_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    // Single-token decimal/hex/octal or shorthand 2/3-label numeric host (e.g. 127.1, 0177.0.0.1, 0x7f.1)
    let all_numeric_ish = parts.iter().all(|p| {
        if p.is_empty() {
            return false;
        }
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
        }
        p.chars().all(|c| c.is_ascii_digit())
    });
    // A canonical dotted quad is parsed by `url` as Host::Ipv4 and never
    // reaches here. Any all-numeric domain form is therefore an obfuscation
    // the fetcher might unwrap differently: shorthand (127.1), hex/octal
    // labels, or a single integer. Reject all of them.
    all_numeric_ish
}

const BLOCKED_TLDS: [&str; 16] = [
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "home",
    "lan",
    "private",
    "arpa",
    "onion",
    "invalid",
    "test",
    "example",
    "alt",
    "home.arpa",
];

/// Validates an outbound webhook URL using the `url` crate (no hand-rolled URL parser).
pub fn validate_webhook_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("invalid webhook URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("webhook URL must use https://".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook URL must not contain userinfo credentials".to_string());
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            if !is_safe_ipv4(v4) {
                return Err(format!("blocked non-global webhook IPv4: {v4}"));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if !is_safe_ip(IpAddr::V6(v6)) {
                return Err(format!("blocked non-global webhook IPv6: {v6}"));
            }
        }
        Some(Host::Domain(dom)) => {
            // Normalize trailing dot (e.g. "localhost." / "metadata.google.internal.")
            let host = dom.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                return Err("webhook URL missing host".to_string());
            }
            let tld = host.rsplit('.').next().unwrap_or("");
            // Single-label hosts (metadata, intranet, instance-data) resolve
            // only via search domains / internal DNS: never a public webhook.
            // Reserved/internal TLDs likewise never name a public host.
            if !host.contains('.')
                || BLOCKED_TLDS.contains(&tld)
                || host.ends_with(".home.arpa")
                || host.contains('_')
                || host.split('.').any(str::is_empty)
                || tld.chars().all(|c| c.is_ascii_digit())
            {
                return Err(format!("blocked internal webhook host: {host}"));
            }
            if looks_like_obfuscated_ipv4(&host) {
                return Err(format!("blocked shorthand/hex/octal IPv4 host: {host}"));
            }
        }
        None => return Err("webhook URL missing host".to_string()),
    }
    Ok(parsed)
}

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
