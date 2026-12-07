//! What the TUIC client and server share on top of `transport::quic`.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde_derive::Deserialize;
use tracing::trace;

use super::frag::fragment;
use super::proto::{encode_heartbeat, encode_packet, PacketHeader, TOKEN_LEN};
use crate::session::SocksAddr;
use crate::transport::quic::Side;

pub use crate::transport::quic::CongestionControl;

/// Which way UDP packets travel.
#[derive(Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UdpRelayMode {
    /// QUIC datagrams, fragmented to fit.
    #[default]
    Native,
    /// One unidirectional stream per packet.
    Quic,
}

/// How long an unfinished packet waits for the rest of its fragments: as
/// sing-quic's defragger ages one out, 10 s.
pub const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Unfinished packets one association keeps at once. Judgment: sing-quic
/// keeps any number, until they age out.
pub const MAX_PENDING_PACKETS: usize = 8;
/// Packets waiting in one association for the relay to take them.
pub const ASSOCIATION_QUEUE: usize = 64;
/// How long a command on a unidirectional stream may take to arrive.
pub const UNI_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// The heartbeat interval when none is configured, as in sing-box.
pub const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(10);
/// The ALPN offered and accepted when none is configured.
pub const DEFAULT_ALPN: &[&str] = &["h3"];

/// The transport parameters of a TUIC connection.
pub fn transport_config(
    congestion: CongestionControl,
    tuning: &crate::runtime::options::Quic,
    side: Side,
) -> quinn::TransportConfig {
    let mut config = crate::transport::quic::transport_config(tuning, side, congestion.factory());
    // In `quic` relay mode every UDP packet is a stream of its own. A
    // client takes `max_concurrent_streams` of them at once; quinn sets
    // aside room for every stream it allows, so not sing-box's 1<<60. A
    // server, until the client authenticates, `STREAMS_BEFORE_AUTH` of
    // either kind, then more as they are used (`StreamLimit`).
    match side {
        Side::Client => {
            config
                .max_concurrent_uni_streams(quinn::VarInt::from_u32(tuning.max_concurrent_streams));
        }
        Side::Server => {
            let before = quinn::VarInt::from_u32(crate::transport::quic::STREAMS_BEFORE_AUTH);
            config
                .max_concurrent_bidi_streams(before)
                .max_concurrent_uni_streams(before);
        }
    }
    // TUIC keeps a connection alive with heartbeats while it relays, and
    // lets it go idle otherwise.
    config.keep_alive_interval(None);
    // Hysteria2's windows: quinn's 1.25 MB a stream held a download of
    // four streams to about half sing-box's at 150 and 300 ms (whose
    // quic-go grows a stream's to 6 MiB).
    crate::transport::quic::proxy_windows(&mut config, tuning);
    config
}

pub fn parse_uuid(kind: &str, tag: &str, field: &str, uuid: &str) -> Result<[u8; 16]> {
    uuid::Uuid::parse_str(uuid)
        .map(|u| *u.as_bytes())
        .map_err(|e| anyhow!("[{}] {}: {}: invalid UUID: {}", tag, kind, field, e))
}

/// The `Authenticate` token: TLS keying material exported with the UUID
/// as label and the password as context.
pub fn token(
    conn: &quinn::Connection,
    uuid: &[u8; 16],
    password: &[u8],
) -> io::Result<[u8; TOKEN_LEN]> {
    let mut token = [0u8; TOKEN_LEN];
    conn.export_keying_material(&mut token, uuid, password)
        .map_err(|_| io::Error::other("tuic: export keying material failed"))?;
    Ok(token)
}

/// Compares tokens in time independent of where they differ.
#[cfg_attr(not(feature = "inbound-tuic"), allow(dead_code))]
pub fn tokens_equal(a: &[u8], b: &[u8]) -> bool {
    crate::common::secret::constant_time_eq(a, b)
}

/// Relays running on a connection. Heartbeats are sent only while there
/// are any.
#[derive(Clone, Default)]
pub struct Activity(Arc<AtomicUsize>);

impl Activity {
    pub fn start(&self) -> ActiveGuard {
        self.0.fetch_add(1, Ordering::Relaxed);
        ActiveGuard(self.0.clone())
    }

    pub fn is_active(&self) -> bool {
        self.0.load(Ordering::Relaxed) > 0
    }
}

/// One relay, counted while it lives.
pub struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Sends `Heartbeat` every `interval` while `activity` says something is
/// relayed, until the connection closes.
pub async fn heartbeat(conn: quinn::Connection, activity: Activity, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = conn.closed() => return,
        }
        if activity.is_active() {
            if let Err(e) = conn.send_datagram(encode_heartbeat()) {
                trace!("tuic heartbeat failed: {}", e);
                return;
            }
        }
    }
}

/// Sends one UDP packet on `conn` the way `mode` says.
pub async fn send_packet(
    conn: &quinn::Connection,
    mode: UdpRelayMode,
    assoc_id: u16,
    pkt_id: u16,
    addr: &SocksAddr,
    payload: &[u8],
) -> io::Result<()> {
    match mode {
        UdpRelayMode::Native => {
            let max = conn
                .max_datagram_size()
                .ok_or_else(|| io::Error::other("tuic: the peer does not take QUIC datagrams"))?;
            for datagram in fragment(assoc_id, pkt_id, addr, payload, max)? {
                conn.send_datagram(datagram).map_err(io::Error::other)?;
            }
            Ok(())
        }
        UdpRelayMode::Quic => {
            let header = PacketHeader {
                assoc_id,
                pkt_id,
                frag_total: 1,
                frag_id: 0,
                addr: Some(addr.clone()),
            };
            let wire = encode_packet(&header, payload)?;
            let mut send = conn.open_uni().await.map_err(io::Error::other)?;
            send.write_all(&wire).await?;
            send.finish().map_err(io::Error::other)?;
            Ok(())
        }
    }
}

/// A bidirectional stream, relaying one TCP connection, counted while it
/// lives.
#[cfg(feature = "inbound-tuic")]
pub type QuicStream = crate::transport::quic::QuicStream<ActiveGuard>;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Modes {
        congestion_control: CongestionControl,
        udp_relay_mode: UdpRelayMode,
    }

    #[test]
    fn modes_are_named_as_in_sing_box() {
        let parse = |cc: &str, mode: &str| {
            serde_json::from_str::<Modes>(&format!(
                r#"{{"congestion_control": "{}", "udp_relay_mode": "{}"}}"#,
                cc, mode
            ))
        };
        let m = parse("new_reno", "quic").unwrap();
        assert_eq!(m.congestion_control, CongestionControl::NewReno);
        assert_eq!(m.udp_relay_mode, UdpRelayMode::Quic);
        assert!(parse("bbr", "native").is_ok());
        assert!(parse("cubic", "native").is_ok());
        assert!(parse("reno", "native").is_err());
        assert!(parse("bbr", "tcp").is_err());
    }

    #[test]
    fn tokens_compare() {
        assert!(tokens_equal(b"abc", b"abc"));
        assert!(!tokens_equal(b"abc", b"abd"));
        assert!(!tokens_equal(b"abc", b"ab"));
    }

    #[test]
    fn activity_counts_guards() {
        let a = Activity::default();
        assert!(!a.is_active());
        let g = a.start();
        let h = a.start();
        drop(g);
        assert!(a.is_active());
        drop(h);
        assert!(!a.is_active());
    }

    /// A connection's windows are Hysteria2's, as each profile sets them.
    #[test]
    fn windows_are_hysteria2s() {
        use crate::runtime::options::{Profile, RuntimeOptions};
        let windows = |config: &quinn::TransportConfig| {
            let shown = format!("{:?}", config);
            ["stream_receive_window", "receive_window", "send_window"].map(|name| {
                let start = shown.find(&format!(" {}: ", name)).expect(name) + name.len() + 3;
                shown[start..].split([',', ' ']).next().unwrap().to_string()
            })
        };
        for profile in [Profile::Desktop, Profile::Mobile, Profile::Router] {
            let tuning = &RuntimeOptions::profile(profile).quic;
            let mut expected = quinn::TransportConfig::default();
            crate::transport::quic::proxy_windows(&mut expected, tuning);
            for side in [Side::Client, Side::Server] {
                let config = transport_config(CongestionControl::Cubic, tuning, side);
                assert_eq!(windows(&config), windows(&expected));
            }
        }
    }
}
