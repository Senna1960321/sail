//! Self-loop and SSRF target guards for inbound fallback / handshake dials.

#![cfg_attr(not(feature = "inbound-shadowtls"), allow(dead_code))]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{anyhow, Result};

/// Static configuration check: rejects a fallback or handshake target only
/// when it targets the **same non-zero port** as `listen` AND its IP literal
/// (or `localhost`) overlaps that inbound's bound local address.
///
/// External hosts on the same port (for example REALITY listening on `:443`
/// while dialing `www.example.com:443` or `1.1.1.1:443`), cross-inbound
/// chains (`:443` -> `127.0.0.1:8080`), and split-IP reverse proxies
/// (`203.0.113.10:443` -> `127.0.0.1:443`) are intentionally permitted.
pub(crate) fn check_not_self_listen(
    listen: Option<SocketAddr>,
    field: &str,
    server: &str,
    port: u16,
) -> Result<()> {
    let Some(listen_addr) = listen else {
        return Ok(());
    };
    if listen_addr.port() == 0 || listen_addr.port() != port {
        return Ok(());
    }
    let host = server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let listen_ip = listen_addr.ip().to_canonical();
    let overlaps = if host.eq_ignore_ascii_case("localhost") {
        listen_ip.is_loopback() || listen_ip.is_unspecified()
    } else if let Ok(target_ip) = host.parse::<IpAddr>() {
        ip_overlaps_self_listen(listen_ip, target_ip)
    } else {
        false
    };
    if overlaps {
        return Err(anyhow!(
            "{}: target {}:{} points back to this inbound's own listener {}",
            field,
            server,
            port,
            listen_addr
        ));
    }
    Ok(())
}

/// Whether `target_ip` is guaranteed to hit an inbound bound to `listen_ip`
/// on the same port.
fn ip_overlaps_self_listen(listen_ip: IpAddr, target_ip: IpAddr) -> bool {
    let l = listen_ip.to_canonical();
    let t = target_ip.to_canonical();
    if l == t {
        return true;
    }
    match l {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            t.is_ipv4() && (t.is_loopback() || t.is_unspecified())
        }
        // Dual-stack `[::]` listeners accept both IPv6 and IPv4 connections.
        IpAddr::V6(v6) if v6.is_unspecified() => t.is_loopback() || t.is_unspecified(),
        _ => false,
    }
}

/// Runtime pre-dial check: returns `true` if dialing `target` would connect
/// back to the inbound that accepted the current connection (`local_addr` /
/// `listen`).
pub(crate) fn is_self_target_addr(
    target: SocketAddr,
    local_addr: SocketAddr,
    listen: Option<SocketAddr>,
) -> bool {
    if local_addr.port() != 0
        && target.port() == local_addr.port()
        && target.ip().to_canonical() == local_addr.ip().to_canonical()
    {
        return true;
    }
    if let Some(listen_addr) = listen {
        if listen_addr.port() != 0
            && target.port() == listen_addr.port()
            && ip_overlaps_self_listen(listen_addr.ip(), target.ip())
        {
            return true;
        }
    }
    false
}

/// Validates a dynamic `wildcard_sni` hostname before DNS resolution:
/// rejects IP literals, single-label names, `localhost`, `.local`, `.internal`,
/// `.arpa`, and malformed DNS labels.
pub(crate) fn is_valid_public_sni(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed != name || name.len() > 253 {
        return false;
    }
    if name
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
    {
        return false;
    }
    let host = name.strip_suffix('.').unwrap_or(name);
    if host.is_empty() || !host.contains('.') {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".arpa")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    // RFC 1123 / ICANN: top-level domain cannot be all numeric (also blocks
    // decimal/octal IPv4 forms like `127.0.0.1` or `0x7f.0.0.1`).
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `ip` is a globally routable public unicast IP address (used ONLY
/// for dynamic `wildcard_sni` dials, never for administrator-configured static
/// `handshake` / `by_name` targets).
pub(crate) fn is_public_global_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if o[0] == 0 // 0.0.0.0/8 ("this network")
        || v4.is_loopback() // 127.0.0.0/8
        || v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_link_local() // 169.254.0.0/16
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol assignments)
        || v4.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 (benchmarking)
        || v4.is_multicast() // 224.0.0.0/4
        || v4.is_broadcast() // 255.255.255.255
        || o[0] >= 240
    // 240.0.0.0/4 (reserved)
    {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    if v6.is_unspecified() // ::
        || v6.is_loopback() // ::1
        || v6.is_multicast() // ff00::/8
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 (Unique Local)
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 (Link-Local)
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 (Documentation)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 (Discard-Only)
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0)
    // 2001:2::/48 (Benchmarking)
    {
        return false;
    }
    // RFC 6052 / 8215 NAT64 prefixes (`64:ff9b::/96` and `64:ff9b:1::/48`):
    // validate the embedded IPv4 destination in the low 32 bits.
    if s[0] == 0x0064
        && s[1] == 0xff9b
        && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 1)
    {
        let embedded = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_public_ipv4(embedded);
    }
    // Global Unicast space is `2000::/3`.
    (s[0] & 0xe000) == 0x2000
}

/// Validates a resolved `addr` before dialing a fallback or handshake target.
pub(crate) fn check_resolved_target(
    addr: SocketAddr,
    local_addr: SocketAddr,
    listen: Option<SocketAddr>,
    public_only: bool,
) -> io::Result<()> {
    let mapped = crate::net::nat64::map(addr);
    if is_self_target_addr(addr, local_addr, listen)
        || is_self_target_addr(mapped, local_addr, listen)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing self-loop target {}", addr),
        ));
    }
    if public_only && !is_public_global_ip(addr.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-public wildcard target {}", addr),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_self_listen_checks_only_same_inbound_overlap() {
        let lo_443: Option<SocketAddr> = Some("127.0.0.1:443".parse().unwrap());
        let any4_443: Option<SocketAddr> = Some("0.0.0.0:443".parse().unwrap());
        let any6_443: Option<SocketAddr> = Some("[::]:443".parse().unwrap());
        let pub_443: Option<SocketAddr> = Some("203.0.113.10:443".parse().unwrap());

        // Self-loops are rejected.
        assert!(check_not_self_listen(lo_443, "fallback", "127.0.0.1", 443).is_err());
        assert!(check_not_self_listen(lo_443, "fallback", "localhost", 443).is_err());
        assert!(check_not_self_listen(any4_443, "fallback", "127.0.0.1", 443).is_err());
        assert!(check_not_self_listen(any4_443, "fallback", "localhost", 443).is_err());
        assert!(check_not_self_listen(any6_443, "fallback", "127.0.0.1", 443).is_err());
        assert!(check_not_self_listen(any6_443, "fallback", "::1", 443).is_err());
        assert!(check_not_self_listen(any6_443, "fallback", "[::1]", 443).is_err());
        assert!(check_not_self_listen(pub_443, "fallback", "203.0.113.10", 443).is_err());

        // Cross-port fallback, external sites on :443, and split-IP nginx on 127.0.0.1:443 are allowed.
        assert!(check_not_self_listen(any6_443, "fallback", "127.0.0.1", 8080).is_ok());
        assert!(check_not_self_listen(any6_443, "handshake", "www.microsoft.com", 443).is_ok());
        assert!(check_not_self_listen(any6_443, "handshake", "1.1.1.1", 443).is_ok());
        assert!(check_not_self_listen(pub_443, "fallback", "127.0.0.1", 443).is_ok());
        assert!(check_not_self_listen(pub_443, "fallback", "localhost", 443).is_ok());
    }

    #[test]
    fn runtime_target_and_wildcard_sni_guards() {
        let local: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let any6: Option<SocketAddr> = Some("[::]:443".parse().unwrap());

        assert!(is_self_target_addr(
            "203.0.113.10:443".parse().unwrap(),
            local,
            any6
        ));
        assert!(is_self_target_addr(
            "[::ffff:203.0.113.10]:443".parse().unwrap(),
            local,
            any6
        ));
        assert!(is_self_target_addr(
            "127.0.0.1:443".parse().unwrap(),
            local,
            any6
        ));
        assert!(!is_self_target_addr(
            "1.1.1.1:443".parse().unwrap(),
            local,
            any6
        ));
        assert!(!is_self_target_addr(
            "127.0.0.1:8080".parse().unwrap(),
            local,
            any6
        ));

        assert!(is_valid_public_sni("www.apple.com"));
        assert!(!is_valid_public_sni("localhost"));
        assert!(!is_valid_public_sni("foo.localhost"));
        assert!(!is_valid_public_sni("printer.local"));
        assert!(!is_valid_public_sni("127.0.0.1"));
        assert!(!is_valid_public_sni("[::1]"));
        assert!(!is_valid_public_sni("intranet"));

        for blocked in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "224.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::7f00:1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_global_ip(ip), "{} must be blocked", blocked);
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_global_ip(ip), "{} must be allowed", allowed);
        }
    }
}
