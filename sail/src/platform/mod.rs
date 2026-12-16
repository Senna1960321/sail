//! Operating-system integration: routes, interfaces and forwarding that the
//! host needs set up around the core.

// Linux only; its encoder builds everywhere under test so it is tested on
// any host.
#[cfg(any(target_os = "linux", test))]
pub(crate) mod nft;

// auto_redirect's routing, Linux only; its commands are tested on macOS too.
#[cfg(all(
    feature = "inbound-tun",
    any(target_os = "linux", all(test, target_os = "macos"))
))]
pub(crate) mod policy_route;

#[cfg(all(
    target_os = "linux",
    any(feature = "inbound-redirect", feature = "inbound-tun")
))]
pub(crate) mod original_dst;

#[cfg(all(
    feature = "inbound-tun",
    any(target_os = "linux", target_os = "macos", target_os = "windows", test)
))]
pub(crate) mod ip_ranges;

// auto_route's rules without auto_redirect; built everywhere under test.
#[cfg(all(
    feature = "inbound-tun",
    any(target_os = "linux", target_os = "macos", target_os = "windows", test)
))]
pub(crate) mod auto_route;

// What auto_route set up, checked: macOS's and Windows'; everywhere under
// test.
#[cfg(all(
    feature = "inbound-tun",
    any(target_os = "macos", target_os = "windows", test)
))]
pub(crate) mod integrity;

#[cfg(target_os = "linux")]
pub(crate) mod addr_monitor;

// Who opened a socket, on Linux: sock_diag and /proc.
#[cfg(target_os = "linux")]
pub(crate) mod owner_linux;

// Who opened a socket, on macOS: the kernel's socket list and libproc.
#[cfg(target_os = "macos")]
pub(crate) mod owner_macos;

#[cfg(all(target_os = "linux", feature = "inbound-tun"))]
pub(crate) mod openwrt;
#[cfg(target_os = "macos")]
pub(crate) mod route_socket;
#[cfg(all(target_os = "macos", feature = "inbound-tun"))]
pub(crate) mod sc_dns;
#[cfg(all(target_os = "macos", feature = "inbound-tun"))]
pub(crate) mod utun;

// Linux only, like nft, whose netlink framing it uses.
#[cfg(any(all(target_os = "linux", feature = "inbound-tun"), test))]
pub(crate) mod nfqueue;

// Routes, rules, links and addresses over netlink, Linux only; its encoder
// builds everywhere under test, like nft's, whose framing it uses.
#[cfg(any(target_os = "linux", test))]
pub(crate) mod rtnetlink;

// The nftables ruleset of the TUN's auto_redirect; built everywhere under
// test, like nft.
#[cfg(any(target_os = "linux", test))]
pub(crate) mod auto_redirect;

#[cfg(target_os = "windows")]
pub(crate) mod windows;

// What a killed instance left, swept before the next starts.
pub(crate) mod sweep;

pub(crate) mod sleep;

// The network the host is on, as the system tells it.
pub(crate) mod network;

#[cfg(any(
    all(target_os = "linux", feature = "inbound-tun"),
    not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
))]
use anyhow::{anyhow, Result};

/// Runs a command that reads the system, and returns what it printed.
#[cfg(all(target_os = "linux", feature = "inbound-tun"))]
fn output(cmd: &mut std::process::Command) -> Result<String> {
    let out = cmd
        .output()
        .map_err(|e| anyhow!("cannot run {:?}: {}", cmd.get_program(), e))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{:?} failed: {}: {}",
            cmd,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The name of the interface the system's default route goes through,
/// for `auto_detect_interface`.
/// On macOS, the IPv4 default route's in the routing table: asking where
/// 1.1.1.1 goes would answer the TUN once it routes.
#[cfg(target_os = "macos")]
pub fn detect_default_interface() -> std::io::Result<String> {
    route_socket::default_interface()
}

/// On Windows, the IPv4 default route's with the lowest metric through an
/// interface up, connected and not virtual, as sing-tun picks it.
#[cfg(target_os = "windows")]
pub use windows::detect_default_interface;

/// On Linux, the main table's default route with the lowest metric, IPv4's
/// first: asking where 1.1.1.1 goes would answer the TUN once it routes.
#[cfg(target_os = "linux")]
pub fn detect_default_interface() -> std::io::Result<String> {
    let netlink = rtnetlink::Netlink::open()?;
    for family in [rtnetlink::Family::V4, rtnetlink::Family::V6] {
        if let Some(route) = netlink.default_routes(family)?.first() {
            return netlink.link_name(route.oif);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no default route in the main table",
    ))
}

/// The addresses of the system's default interface, IPv4's and IPv6's,
/// which send through it: for `route.auto_detect_interface`, where it is
/// not followed as it changes (`net::interface`); there is none here.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn default_interface() -> Result<(Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>)> {
    Err(anyhow!(
        "route.auto_detect_interface: not supported on this platform"
    ))
}

/// Whether `name` is a safe Unix network interface name: 1..=15 ASCII bytes
/// (`< IFNAMSIZ`), starting with `[A-Za-z0-9_]` (forbidding leading `-` or `.`)
/// followed by `[A-Za-z0-9_.-]*`.
#[cfg_attr(
    not(any(feature = "inbound-tun", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn valid_unix_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if !(1..=15).contains(&bytes.len()) {
        return false;
    }
    if !matches!(bytes[0], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

/// Whether `name` is a safe Windows adapter alias: 1..=63 ASCII bytes, first
/// and last in `[A-Za-z0-9_]`, middle in `[A-Za-z0-9 _.-]`. Preserves uppercase
/// and internal spaces (such as `"SAIL"` and `"Sail Tunnel"`) while excluding
/// quotes, shell metacharacters, slashes, and control characters.
#[cfg_attr(
    not(any(all(target_os = "windows", feature = "inbound-tun"), test)),
    allow(dead_code)
)]
pub(crate) fn valid_windows_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if !(1..=63).contains(&bytes.len()) {
        return false;
    }
    let end_ok = |b: u8| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_');
    if !end_ok(bytes[0]) || !end_ok(*bytes.last().expect("nonempty")) {
        return false;
    }
    if bytes.len() > 2 {
        bytes[1..bytes.len() - 1].iter().all(|b| {
            matches!(
                b,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b' ' | b'_' | b'.' | b'-'
            )
        })
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{valid_unix_interface_name, valid_windows_interface_name};

    #[test]
    fn unix_interface_names_follow_whitelist() {
        for ok in [
            "sail0",
            "utun233",
            "tun7",
            "if1",
            "sailns-e2e",
            "br-lan",
            "eth0.10",
            "lo",
            "docker0",
            "_tun0",
            "a23456789012345",
        ] {
            assert!(valid_unix_interface_name(ok), "expected valid: {ok}");
        }
        for bad in [
            "",
            "-h",
            "--help",
            ".hidden",
            "..",
            "../dev/mem",
            "tun/0",
            "tun 0",
            "tun0\"counter",
            "tun0;id",
            "a234567890123456",
            "tun\0",
        ] {
            assert!(!valid_unix_interface_name(bad), "expected invalid: {bad:?}");
        }
    }

    #[test]
    fn windows_interface_names_allow_uppercase_and_spaces_but_block_injection() {
        for ok in [
            "SAIL",
            "Sail Tunnel",
            "Clash Meta",
            "Wintun_0",
            "A",
            "Adapter-1.2",
        ] {
            assert!(valid_windows_interface_name(ok), "expected valid: {ok}");
        }
        for bad in [
            "",
            " SAIL",
            "SAIL ",
            "-SAIL",
            "SAIL-",
            "SAIL' | iex",
            "SAIL\" & calc",
            "SAIL$env:PATH",
            "SAIL`n",
            "SAIL;whoami",
            "SAIL%PATH%",
            "SAIL\\sub",
            "SAIL/sub",
            &"A".repeat(64),
        ] {
            assert!(
                !valid_windows_interface_name(bad),
                "expected invalid: {bad:?}"
            );
        }
    }
}
