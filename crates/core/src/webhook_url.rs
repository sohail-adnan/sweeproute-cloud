//! Strict webhook URL & IP SSRF validator shared by cloud adapters (replaces substring check, Refs node #6).
//! Zero external dependencies (uses `std::net::IpAddr` only).

use std::net::IpAddr;

/// Returns true iff `ip` is a globally routable unicast address.
/// Blocks loopback, RFC1918 private, link-local/metadata, CGNAT (`100.64.0.0/10`),
/// IPv4-mapped IPv6 (`::ffff:*`), IPv6 link-local (`fe80::/10`), unique-local (`fc00::/7`),
/// site-local (`fec0::/10`), multicast, documentation, benchmarking, and reserved ranges.
pub fn is_safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_this_net = o[0] == 0;
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_doc_v4 = (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113);
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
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
                && !is_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_safe_ip(IpAddr::V4(mapped_v4));
            }
            let s = v6.segments();
            let is_ula = (s[0] & 0xfe00) == 0xfc00;
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            let is_site_local = (s[0] & 0xffc0) == 0xfec0;
            let is_doc_v6 = s[0] == 0x2001 && s[1] == 0x0db8;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
                && !is_site_local
                && !is_doc_v6
        }
    }
}

/// Validates an outbound webhook URL without fragile substring checks.
/// Requires HTTPS, rejects URL userinfo credentials, blocks local/internal hostnames,
/// and rejects any special/private/IPv4-mapped/CGNAT/link-local IP literal.
pub fn validate_webhook_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "webhook URL must use https://".to_string())?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("webhook URL missing host".to_string());
    }
    if authority.contains('@') {
        return Err("webhook URL must not contain userinfo credentials".to_string());
    }
    let host_raw = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| "invalid IPv6 bracket host".to_string())?;
        &authority[1..close]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() {
        return Err("webhook URL missing host".to_string());
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata.google.internal"
    {
        return Err(format!("blocked internal webhook host: {host}"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_safe_ip(ip) {
            return Err(format!("blocked non-global webhook IP: {ip}"));
        }
    }
    // Reject obfuscated decimal/hex/octal single-token IPv4 forms (e.g. 2130706433 or 0x7f000001).
    if host.chars().all(|c| c.is_ascii_digit())
        || (host.starts_with("0x") && host[2..].chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(format!("blocked numeric/obfuscated webhook host: {host}"));
    }
    Ok(())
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
            "https://sub.localhost/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/hook",
            "https://100.64.0.1/hook",
            "https://192.0.2.1/hook",
            "https://198.18.0.1/hook",
            "https://224.0.0.1/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[fe80::1]/hook",
            "https://[fc00::1]/hook",
            "https://[2001:db8::1]/hook",
            "https://2130706433/hook",
            "https://0x7f000001/hook",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "expected block for {bad}");
        }
        // Valid public HTTPS webhook containing word "localhost" in PATH (must NOT false-positive like substring check!)
        assert!(validate_webhook_url("https://merchant.example.com/webhooks/localhost-test").is_ok());
        assert!(validate_webhook_url("https://93.184.216.34/webhook").is_ok());
    }
}
