//! Pure, bounded-by-the-caller parser entry points for cargo-fuzz.
//!
//! This module exists only with the `fuzzing` feature and deliberately does
//! not perform file, network, or runtime I/O.

use crate::config::rule_set::{ClashBehavior, RuleSetFormat};
use crate::sniff::{DatagramSniff, Protocols};

/// Parse a source-format sing-box rule-set.
pub fn rule_set_source(data: &[u8]) {
    let _ = std::hint::black_box(crate::app::router::rule_set::RuleSet::read(
        data,
        RuleSetFormat::Source,
        None,
        &Default::default(),
    ));
}

/// Parse a binary sing-box rule-set (`.srs`).
pub fn rule_set_binary(data: &[u8]) {
    let _ = std::hint::black_box(crate::app::router::rule_set::RuleSet::read(
        data,
        RuleSetFormat::Binary,
        None,
        &Default::default(),
    ));
}

/// Parse Mihomo's binary rule-set (`.mrs`), of domains and of IP ranges.
pub fn rule_set_mrs(data: &[u8]) {
    for behavior in [ClashBehavior::Domain, ClashBehavior::Ipcidr] {
        let _ = std::hint::black_box(crate::app::router::rule_set::RuleSet::read(
            data,
            RuleSetFormat::Mrs,
            Some(behavior),
            &Default::default(),
        ));
    }
}

/// Exercise both DNS-over-datagram and DNS-over-stream framing parsers.
pub fn dns_message(data: &[u8]) {
    let _ = std::hint::black_box(crate::sniff::dns::query(data));
    let _ = std::hint::black_box(crate::sniff::dns::stream_query(data));
}

/// Exercise all stream and datagram traffic sniffers.
pub fn sniff(data: &[u8]) {
    let _ = std::hint::black_box(crate::sniff::sniff_stream(Protocols::ALL, data));
    let mut datagram = DatagramSniff::new(Protocols::ALL);
    let _ = std::hint::black_box(datagram.feed(data));
    let _ = std::hint::black_box(datagram.settle());
}

/// Read DHCP lease files, which the neighbor table takes from other
/// programs: the content as each format the file's name can select, then
/// a lookup by a host name read from it.
pub fn dhcp_leases(data: &[u8]) {
    use crate::net::neighbor::lease;
    for name in [
        "/var/db/dhcpd_leases",
        "/var/lib/kea/kea-leases4.csv",
        "/var/lib/kea/kea-leases6.csv",
        "/var/lib/dhcp/dhcpd.leases",
        "/tmp/dhcp.leases",
    ] {
        let mut leases = lease::Leases::default();
        // At time 0 no lease has expired, so every line is read through.
        lease::parse_lease_file(name, data, 0, &mut leases);
        if let Some(hostname) = leases.ip_to_hostname.values().next() {
            let _ = std::hint::black_box(lease::addresses_by_hostname(
                hostname,
                &leases.ip_to_hostname,
                &leases.mac_to_hostname,
                &leases.ip_to_mac,
                &leases.ip_to_mac,
            ));
        }
    }
}

/// Exercise synchronous TUIC and XUDP inbound wire decoders.
pub fn inbound_protocol(data: &[u8]) {
    crate::protocol::tuic::fuzz_decode(data);
    let _ = std::hint::black_box(crate::protocol::vmess::xudp::parse_addr_port(data));
}

/// A Linux TUN's virtio-net header of one packet, written with offload.
#[cfg(all(target_os = "linux", feature = "inbound-tun"))]
pub fn tun_vnet_header(data: &[u8]) {
    crate::protocol::tun::fuzz_vnet_header(data);
}

/// A Linux TUN's batch of TCP segments, coalesced flow by flow.
#[cfg(all(target_os = "linux", feature = "inbound-tun"))]
pub fn tun_coalesce(data: &[u8]) {
    crate::protocol::tun::fuzz_coalesce(data);
}

/// AnyTLS: a pushed padding scheme, and a session's frames at each end.
#[cfg(any(feature = "inbound-anytls", feature = "outbound-anytls"))]
pub fn anytls(data: &[u8]) {
    crate::protocol::anytls::fuzz(data);
}

/// Hysteria2: the authentication's HTTP/3, TCP requests and responses, UDP
/// messages and their fragments, and salamander.
#[cfg(any(feature = "inbound-hysteria2", feature = "outbound-hysteria2"))]
pub fn hysteria2(data: &[u8]) {
    crate::protocol::hysteria2::fuzz(data);
}

/// TUIC: addresses, commands, packets and their fragments.
#[cfg(any(feature = "inbound-tuic", feature = "outbound-tuic"))]
pub fn tuic(data: &[u8]) {
    crate::protocol::tuic::fuzz(data);
}

/// ShadowTLS v3: the handshake's records and the HMAC-framed data.
#[cfg(any(feature = "inbound-shadowtls", feature = "outbound-shadowtls"))]
pub fn shadowtls(data: &[u8]) {
    crate::protocol::shadowtls::fuzz(data);
}

/// VLESS: the request, the response header, UDP packets, and vision.
#[cfg(any(feature = "inbound-vless", feature = "outbound-vless"))]
pub fn vless(data: &[u8]) {
    crate::protocol::vless::fuzz(data);
}

/// sing-mux: the requests a connection and its streams open with, a
/// stream's status, and smux's and yamux's frames at each end.
#[cfg(feature = "mux")]
pub fn mux_frames(data: &[u8]) {
    crate::transport::mux::fuzz::frames(data);
}

/// sing-mux: a whole session against a peer, a server's or a client's, on
/// paused time: the session core every multiplexer shares.
#[cfg(feature = "mux")]
pub fn mux_session(data: &[u8]) {
    crate::transport::mux::fuzz::session(data);
}

/// What a host pushes and answers through the C ABI, read without an
/// instance: the network it is on (`sail_set_network_state`), and who
/// opened a connection (the platform's `find_connection_owner`).
pub fn host_json(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = std::hint::black_box(crate::net::network::NetworkState::from_json(text));
    }
    let _ = std::hint::black_box(serde_json::from_slice::<
        crate::runtime::platform::ConnectionOwner,
    >(data));
}

/// Sail/1: tokens, session prelude headers, stream destination headers,
/// status bytes, and frame decoding for both client and server roles.
#[cfg(any(feature = "inbound-sail", feature = "outbound-sail"))]
pub fn sail(data: &[u8]) {
    use std::sync::{Arc, RwLock};

    use bytes::BytesMut;
    use futures::FutureExt;

    use crate::protocol::anytls::padding::PaddingScheme;
    use crate::protocol::sail::codec::{Role, Sail};
    use crate::protocol::sail::{read_stream_header, token, Head, Status, PRELUDE_HEAD};
    use crate::transport::muxcore::Codec;

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = std::hint::black_box(token(text));
    }
    if let Some(raw_head) = data.get(..PRELUDE_HEAD) {
        let head: &[u8; PRELUDE_HEAD] = raw_head.try_into().expect("PRELUDE_HEAD bytes");
        let parsed = Head::parse(head);
        let _ = std::hint::black_box((
            parsed.version,
            parsed.key_id,
            parsed.tag,
            parsed.digest,
            parsed.ext,
        ));
    }
    let _ = std::hint::black_box(read_stream_header(&mut &data[..]).now_or_never());
    if let Some(&b) = data.first() {
        let _ = std::hint::black_box(Status::error(b));
    }

    let scheme = Arc::new(PaddingScheme::default());
    for role in [
        Role::server(scheme.clone(), false),
        Role::Client(Arc::new(RwLock::new(scheme))),
    ] {
        let codec = Sail { role };
        let mut decoder = codec.decoder(false);
        let mut buf = BytesMut::from(data);
        while let Ok(Some(ev)) = decoder.decode(&mut buf) {
            let _ = std::hint::black_box(ev);
        }
    }
}

/// REALITY: key/short-id parsing, ClientHello record scanning and session-ID
/// decryption, and ServerHello/flight reply shaping.
#[cfg(any(feature = "inbound-reality", feature = "outbound-reality"))]
pub fn reality(data: &[u8]) {
    crate::transport::reality::fuzz(data);
}

/// WireGuard: wire message parsers and the sans-IO device state machine.
#[cfg(feature = "wireguard")]
pub fn wireguard(data: &[u8]) {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Instant;

    use crate::protocol::wireguard::messages::{CookieReply, DataHeader, Initiation, Response};
    use crate::protocol::wireguard::{crypto, Device, DeviceConfig, PeerConfig};

    let _ = std::hint::black_box(Initiation::parse(data));
    let _ = std::hint::black_box(Response::parse(data));
    let _ = std::hint::black_box(CookieReply::parse(data));
    let _ = std::hint::black_box(DataHeader::parse(data));

    let Some((keys, packet)) = data.split_first_chunk::<64>() else {
        return;
    };
    let local_key: [u8; 32] = keys[..32].try_into().expect("32 bytes");
    let peer_secret: [u8; 32] = keys[32..].try_into().expect("32 bytes");
    let now = Instant::now();
    let mut device = Device::new(DeviceConfig::new(local_key), now);
    let peer_pub = crypto::public_key(&peer_secret);
    let mut peer = PeerConfig::new(peer_pub);
    peer.endpoint = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820));
    peer.allowed_ips = vec![
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    ];
    if device.add_peer(peer).is_ok() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820);
        let _ = std::hint::black_box(device.handle_incoming(now, src, packet));
        while let Some(tx) = device.poll_transmit() {
            let _ = std::hint::black_box(tx);
        }
        let _ = std::hint::black_box(device.encapsulate(now, packet));
    }
}

/// VMess: AEAD request authentication, response header opening, chunked body
/// stream decoding (masking, global padding, AEAD/none), and XUDP frames.
#[cfg(any(feature = "inbound-vmess", feature = "outbound-vmess"))]
pub fn vmess(data: &[u8]) {
    use futures::FutureExt;
    use tokio::io::AsyncReadExt;

    use crate::common::secret::Secret;
    use crate::protocol::vmess::body::{Security, VmessStream};
    use crate::protocol::vmess::header::{
        open_response, Authenticator, ReplayFilter, RequestHeader, User, COMMAND_TCP,
        OPTION_CHUNK_MASKING, OPTION_CHUNK_STREAM, OPTION_GLOBAL_PADDING, SECURITY_AES128_GCM,
        SECURITY_CHACHA20_POLY1305, SECURITY_NONE,
    };
    use crate::protocol::vmess::xudp;

    let _ = std::hint::black_box(xudp::parse_addr_port(data));
    let _ = std::hint::black_box(xudp::read_addr_port(&mut &data[..]).now_or_never());
    let _ = std::hint::black_box(xudp::read_metadata(&mut &data[..]).now_or_never());

    let Some((seed, payload)) = data.split_first_chunk::<49>() else {
        return;
    };
    let user_id: [u8; 16] = seed[..16].try_into().expect("16 bytes");
    let body_iv: [u8; 16] = seed[16..32].try_into().expect("16 bytes");
    let body_key: [u8; 16] = seed[32..48].try_into().expect("16 bytes");
    let response_auth = seed[48];

    let auth = Authenticator::with_replay(
        vec![User::new(&user_id, ())],
        std::sync::Arc::new(ReplayFilter::default()),
    );
    let _ = std::hint::black_box(auth.read_request(&mut &payload[..]).now_or_never());

    for (option, security) in [
        (OPTION_CHUNK_STREAM, SECURITY_AES128_GCM),
        (
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING,
            SECURITY_CHACHA20_POLY1305,
        ),
        (OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING, SECURITY_NONE),
    ] {
        let req = RequestHeader {
            body_iv,
            body_key: Secret(body_key),
            response_auth,
            option,
            security,
            command: COMMAND_TCP,
            address: None,
        };
        let _ = std::hint::black_box(open_response(&req, payload));
        if Security::from_wire(security).is_ok() {
            if let Ok(mut stream) = VmessStream::server(payload, &req, false) {
                let mut out = [0u8; 256];
                let _ = std::hint::black_box(stream.read(&mut out).now_or_never());
            }
        }
    }
}

/// quiccore: RFC 6066 `server_name` extension payload parser.
#[cfg(feature = "quiccore")]
pub fn quiccore_sni(data: &[u8]) {
    let _ = std::hint::black_box(crate::quiccore::parse_sni_extension(data));
}
