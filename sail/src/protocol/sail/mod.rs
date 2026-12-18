//! Sail/1: sail's own protocol (sail#60). Streams over one TLS connection,
//! authenticated once by the session's prelude, which is bound to that TLS
//! session, with amux's frames and a few of its own (`codec`): windows,
//! half-close, a stream reset alone, settings, going away, and alerts. A
//! connection that does not open with a valid prelude goes to the
//! inbound's fallback, a web server, with the bytes read of it.
//!
//! All integers are big-endian.
//!
//! - Prelude, client to server, once: `version u8 = 1 | key_id [8] |
//!   tag [16] | digest [8] | ext_len u16 | ext | pad_len u16 | pad`.
//!   `key_id` is the first 8 bytes of `SHA-256("sail/1 key id" || token)`,
//!   which a server looks the user up by. `tag` is the first 16 bytes of
//!   `HMAC-SHA256(token, "sail/1 auth" || exporter)`, `exporter` the 32
//!   bytes of keying material the TLS session exports for
//!   `EXPORTER-sail/1 auth` with an empty context: a prelude captured from
//!   one session cannot be replayed or relayed into another. `digest` names
//!   the padding scheme the client holds; a server with another sends it
//!   in its SETTINGS. `ext` is `key u8 | len u16 | value` entries, unknown
//!   keys ignored; none are defined.
//! - The server's first frame is SETTINGS (`codec`), which confirm to the
//!   client that it authenticated. The client does not wait for them.
//! - Fixed by the protocol: every stream's window starts at 256 KiB each
//!   way (`muxcore::INITIAL_WINDOW`), and a sender past it is a
//!   flow-control error. Stream ids are `u16`, the client's, from 1,
//!   strictly increasing and never reused; 0 is reserved. A client whose
//!   next id would pass `0xFFFF` opens its next streams on another
//!   session, and a server takes a stream opened at or below the last as
//!   a protocol error. Streams past the server's `max_streams` are refused
//!   alone, with the status `Busy`.
//! - A stream begins, client to server, with `network u8 (1 TCP, 2 UDP) |
//!   atyp u8 (1 IPv4, 2 domain, 3 IPv6) | alen u8 (domain only) | addr |
//!   port u16`, its data right after: the client does not wait. A UDP
//!   stream is to `sp.v2.udp-over-tcp.arpa` and carries sing-box's UDP
//!   over TCP, version 2 (`transport::uot`): its request, then packets,
//!   each naming its address.
//! - The server's first byte on a stream is its status: 0 connected, its
//!   data after; else why not (`Status`), and the stream is reset.

// Each end uses its own part of these.
#![cfg_attr(
    not(all(feature = "inbound-sail", feature = "outbound-sail")),
    allow(dead_code)
)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::session::SocksAddr;

pub(crate) mod codec;
#[cfg(feature = "outbound-sail")]
mod dials;
#[cfg(feature = "inbound-sail")]
pub mod inbound;
#[cfg(feature = "outbound-sail")]
pub mod outbound;
#[cfg(test)]
mod parking_tests;

/// The prelude's version.
pub(crate) const VERSION: u8 = 1;
/// The label of the TLS keying material a prelude's tag is bound to.
pub(crate) const EXPORTER_LABEL: &str = "EXPORTER-sail/1 auth";
/// A key id's length, and a tag's.
pub(crate) const KEY_ID: usize = 8;
pub(crate) const TAG: usize = 16;
/// What of a prelude authenticates it: version, key id, tag.
pub(crate) const PRELUDE_AUTH: usize = 1 + KEY_ID + TAG;
/// The prelude before its extensions: the above, digest, ext_len.
pub(crate) const PRELUDE_HEAD: usize = PRELUDE_AUTH + 8 + 2;

const KEY_ID_CONTEXT: &[u8] = b"sail/1 key id";
const TAG_CONTEXT: &[u8] = b"sail/1 auth";

/// A stream's network.
pub(crate) const NETWORK_TCP: u8 = 1;
pub(crate) const NETWORK_UDP: u8 = 2;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;

/// Why a server did not connect a stream: its first byte, after which the
/// stream is reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Status {
    Connected = 0,
    /// The server's rules refused it.
    Refused = 1,
    /// Not something the server does: a network and destination that do
    /// not agree.
    Unsupported = 2,
    /// The server's outbound failed to connect.
    UpstreamFailed = 3,
    TimedOut = 4,
    /// The server is out of room for it.
    Busy = 5,
}

impl Status {
    /// The status a server's failure to connect gives.
    pub(crate) fn of(e: &io::Error) -> Status {
        match e.kind() {
            io::ErrorKind::PermissionDenied => Status::Refused,
            io::ErrorKind::Unsupported => Status::Unsupported,
            io::ErrorKind::TimedOut => Status::TimedOut,
            io::ErrorKind::OutOfMemory | io::ErrorKind::WouldBlock => Status::Busy,
            _ => Status::UpstreamFailed,
        }
    }

    /// The error a client gives for a status other than `Connected`.
    pub(crate) fn error(byte: u8) -> io::Error {
        let (kind, why) = match byte {
            1 => (
                io::ErrorKind::PermissionDenied,
                "refused by the server's rules",
            ),
            2 => (io::ErrorKind::Unsupported, "not supported by the server"),
            3 => (
                io::ErrorKind::ConnectionRefused,
                "the server failed to connect",
            ),
            4 => (io::ErrorKind::TimedOut, "the server timed out connecting"),
            5 => (io::ErrorKind::ConnectionRefused, "the server is busy"),
            _ => (io::ErrorKind::InvalidData, "an unknown status"),
        };
        io::Error::new(kind, format!("sail: {} ({})", why, byte))
    }
}

/// A credential: 32 random bytes as canonical unpadded base64url (43
/// characters). Errors never repeat the text.
pub(crate) fn token(text: &str) -> anyhow::Result<[u8; 32]> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    anyhow::ensure!(
        text.len() == 43,
        "a sail token is 32 random bytes as unpadded base64url (43 characters)"
    );
    let bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("a sail token is not base64url"))?;
    anyhow::ensure!(
        URL_SAFE_NO_PAD.encode(bytes) == text,
        "a sail token is not in canonical base64url"
    );
    Ok(bytes)
}

/// The id a server looks the user of `token` up by.
pub(crate) fn key_id(token: &[u8; 32]) -> [u8; KEY_ID] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(KEY_ID_CONTEXT);
    hash.update(token);
    hash.finalize()[..KEY_ID]
        .try_into()
        .expect("KEY_ID of 32 bytes")
}

/// The tag that proves `token` on the TLS session `exporter` is the
/// keying material of.
pub(crate) fn auth_tag(token: &[u8; 32], exporter: &[u8; 32]) -> [u8; TAG] {
    use hmac::{Hmac, Mac};
    let mut mac =
        <Hmac<sha2::Sha256> as Mac>::new_from_slice(token).expect("HMAC takes any key size");
    mac.update(TAG_CONTEXT);
    mac.update(exporter);
    mac.finalize().into_bytes()[..TAG]
        .try_into()
        .expect("TAG of 32 bytes")
}

/// The prelude for `token` on the TLS session whose keying material is
/// `exporter`, its padding `pad` random bytes long and no extensions.
pub(crate) fn prelude(
    token: &[u8; 32],
    exporter: &[u8; 32],
    digest: &[u8; 8],
    pad: usize,
) -> Vec<u8> {
    let pad = pad.min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(PRELUDE_HEAD + 2 + pad);
    buf.push(VERSION);
    buf.extend_from_slice(&key_id(token));
    buf.extend_from_slice(&auth_tag(token, exporter));
    buf.extend_from_slice(digest);
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&(pad as u16).to_be_bytes());
    let mut padding = vec![0u8; pad];
    rand::Rng::fill(&mut rand::thread_rng(), &mut padding[..]);
    buf.extend_from_slice(&padding);
    buf
}

/// What the head of a prelude says.
pub(crate) struct Head {
    pub version: u8,
    pub key_id: [u8; KEY_ID],
    pub tag: [u8; TAG],
    pub digest: [u8; 8],
    pub ext: usize,
}

impl Head {
    pub(crate) fn parse(head: &[u8; PRELUDE_HEAD]) -> Head {
        Head {
            version: head[0],
            key_id: head[1..9].try_into().expect("8 bytes"),
            tag: head[9..PRELUDE_AUTH].try_into().expect("16 bytes"),
            digest: head[PRELUDE_AUTH..PRELUDE_AUTH + 8]
                .try_into()
                .expect("8 bytes"),
            ext: u16::from_be_bytes([head[PRELUDE_HEAD - 2], head[PRELUDE_HEAD - 1]]).into(),
        }
    }
}

/// A stream's header for `network` and `destination`.
pub(crate) fn stream_header(network: u8, destination: &SocksAddr) -> io::Result<Vec<u8>> {
    let mut buf = vec![network];
    match destination {
        SocksAddr::Ip(SocketAddr::V4(a)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&a.ip().octets());
        }
        SocksAddr::Ip(SocketAddr::V6(a)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&a.ip().octets());
        }
        SocksAddr::Domain(name, _) => {
            let name = name.as_bytes();
            if name.is_empty() || name.len() > u8::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sail: a domain of 1 to 255 bytes",
                ));
            }
            buf.push(ATYP_DOMAIN);
            buf.push(name.len() as u8);
            buf.extend_from_slice(name);
        }
    }
    buf.extend_from_slice(&destination.port().to_be_bytes());
    Ok(buf)
}

/// Reads a stream's header: its network and destination.
pub(crate) async fn read_stream_header<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(u8, SocksAddr)> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidData, format!("sail: {}", why));
    let mut head = [0u8; 2];
    r.read_exact(&mut head).await?;
    let [network, atyp] = head;
    if network != NETWORK_TCP && network != NETWORK_UDP {
        return Err(invalid("an unknown network"));
    }
    let ip = match atyp {
        ATYP_IPV4 => {
            let mut a = [0u8; 4];
            r.read_exact(&mut a).await?;
            Some(IpAddr::V4(Ipv4Addr::from(a)))
        }
        ATYP_IPV6 => {
            let mut a = [0u8; 16];
            r.read_exact(&mut a).await?;
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        ATYP_DOMAIN => None,
        _ => return Err(invalid("an unknown address type")),
    };
    let name = match ip {
        Some(_) => None,
        None => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                return Err(invalid("an empty domain"));
            }
            let mut name = vec![0u8; len];
            r.read_exact(&mut name).await?;
            Some(String::from_utf8(name).map_err(|_| invalid("a domain not in UTF-8"))?)
        }
    };
    let port = r.read_u16().await?;
    // UoT's magic address has port 0, which no TCP destination has.
    if port == 0 && network != NETWORK_UDP {
        return Err(invalid("port 0"));
    }
    Ok((
        network,
        match (ip, name) {
            (Some(ip), _) => SocksAddr::Ip(SocketAddr::new(ip, port)),
            (None, Some(name)) => SocksAddr::Domain(name, port),
            (None, None) => unreachable!("an address or a domain"),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_canonical_base64url_and_errors_keep_it_out() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let bytes = random_token();
        let text = URL_SAFE_NO_PAD.encode(bytes);
        assert_eq!(token(&text).unwrap(), bytes);
        // The last character carries two unused bits: set, it is not
        // canonical.
        let mut loose = text.clone();
        let last = text.as_bytes()[42];
        let flipped = URL_SAFE_NO_PAD
            .encode([0u8; 32])
            .bytes()
            .chain(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                    .iter()
                    .copied(),
            )
            .find(|c| {
                let mut t = text.clone().into_bytes();
                t[42] = *c;
                *c != last && URL_SAFE_NO_PAD.decode(&t).is_ok_and(|b| b == bytes)
            });
        if let Some(c) = flipped {
            loose.replace_range(42.., std::str::from_utf8(&[c]).unwrap());
        }
        for bad in [text.clone() + "=", "short".into(), "!".repeat(43), loose] {
            if bad == text {
                continue;
            }
            let error = token(&bad).unwrap_err().to_string();
            assert!(!error.contains(&bad), "{}", error);
        }
    }

    fn random_token() -> [u8; 32] {
        rand::random()
    }

    /// The prelude and stream headers, byte for byte: the key id and tag
    /// as SHA-256 and HMAC-SHA256 make them, outside this module's code.
    #[test]
    fn literal_prelude_and_headers() {
        use hmac::{Hmac, Mac};
        use sha2::{Digest, Sha256};
        let token = random_token();
        let exporter: [u8; 32] = rand::random();
        let p = prelude(&token, &exporter, &[0x22; 8], 3);
        assert_eq!(p.len(), PRELUDE_HEAD + 2 + 3);
        assert_eq!(p[0], 1);
        let id = Sha256::digest([&b"sail/1 key id"[..], &token].concat());
        assert_eq!(&p[1..9], &id[..8]);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&token).unwrap();
        mac.update(&[&b"sail/1 auth"[..], &exporter].concat());
        assert_eq!(&p[9..25], &mac.finalize().into_bytes()[..16]);
        assert_eq!(&p[25..33], [0x22; 8]);
        // No extensions, then three bytes of padding.
        assert_eq!(&p[33..37], [0, 0, 0, 3]);
        let head = Head::parse(p[..PRELUDE_HEAD].try_into().unwrap());
        assert_eq!(
            (head.version, head.key_id, head.tag, head.digest, head.ext),
            (1, key_id(&token), auth_tag(&token, &exporter), [0x22; 8], 0)
        );
        // Another TLS session, another tag; another token, another id.
        assert_ne!(auth_tag(&token, &rand::random()), head.tag);
        assert_ne!(key_id(&random_token()), head.key_id);

        let v4: SocksAddr = "127.0.0.1:443".parse::<SocketAddr>().unwrap().into();
        assert_eq!(stream_header(1, &v4).unwrap(), [1, 1, 127, 0, 0, 1, 1, 187]);
        let v6: SocksAddr = "[2001:db8::1]:8443".parse::<SocketAddr>().unwrap().into();
        let mut want = vec![1, 3, 0x20, 0x01, 0x0d, 0xb8];
        want.extend_from_slice(&[0; 11]);
        want.extend_from_slice(&[1, 0x20, 0xfb]);
        assert_eq!(stream_header(1, &v6).unwrap(), want);
        let name = SocksAddr::Domain("example.test".into(), 53);
        let mut want = vec![2, 2, 12];
        want.extend_from_slice(b"example.test");
        want.extend_from_slice(&[0, 53]);
        assert_eq!(stream_header(2, &name).unwrap(), want);
    }

    #[tokio::test]
    async fn headers_read_back_and_bad_ones_fail() {
        for (network, addr) in [
            (
                1,
                SocksAddr::from("10.0.0.1:80".parse::<SocketAddr>().unwrap()),
            ),
            (
                1,
                SocksAddr::from("[::1]:22".parse::<SocketAddr>().unwrap()),
            ),
            (2, SocksAddr::Domain("a.example".into(), 443)),
        ] {
            let bytes = stream_header(network, &addr).unwrap();
            let (n, a) = read_stream_header(&mut &bytes[..]).await.unwrap();
            assert_eq!((n, a), (network, addr));
        }
        // UDP's magic address, with its port 0.
        let magic = crate::transport::uot::magic_destination();
        let bytes = stream_header(NETWORK_UDP, &magic).unwrap();
        assert_eq!(
            read_stream_header(&mut &bytes[..]).await.unwrap(),
            (NETWORK_UDP, magic)
        );
        for bad in [
            &[3u8, 1, 1, 1, 1, 1, 0, 80][..],
            &[1, 9, 1, 1, 1, 1, 0, 80],
            &[1, 2, 0, 0, 80],
            &[1, 1, 1, 1, 1, 1, 0, 0],
            &[1, 2, 5, b'a'],
        ] {
            assert!(
                read_stream_header(&mut &bad[..]).await.is_err(),
                "{:?}",
                bad
            );
        }
    }

    #[test]
    fn statuses_round_trip_through_errors() {
        for (kind, status) in [
            (io::ErrorKind::PermissionDenied, Status::Refused),
            (io::ErrorKind::Unsupported, Status::Unsupported),
            (io::ErrorKind::TimedOut, Status::TimedOut),
            (io::ErrorKind::ConnectionRefused, Status::UpstreamFailed),
        ] {
            assert_eq!(Status::of(&kind.into()), status);
            assert_eq!(Status::error(status as u8).kind(), kind);
        }
        assert_eq!(Status::error(9).kind(), io::ErrorKind::InvalidData);
    }

    /// Sail/1 stays opt-in behind `inbound-sail` and `outbound-sail` while
    /// experimental (sail#60), out of `default` and `all-endpoints`.
    #[test]
    fn sail_features_remain_opt_in() {
        let manifest = include_str!("../../../Cargo.toml");
        let features_section = manifest
            .split("\n[dependencies]")
            .next()
            .expect("features section before dependencies");
        for group in ["default = [", "all-endpoints = ["] {
            let body = features_section
                .split(group)
                .nth(1)
                .and_then(|rest| rest.split(']').next())
                .expect(group);
            assert!(
                !body.contains("\"inbound-sail\""),
                "{group} enables inbound-sail"
            );
            assert!(
                !body.contains("\"outbound-sail\""),
                "{group} enables outbound-sail"
            );
        }
    }
}
