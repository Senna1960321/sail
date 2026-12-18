//! The Sail/1 outbound.
//!
//! Its sessions outlive the streams on them, so its blocks (dial fields,
//! `detour`, `tls`) make its connections: a new session's connection is
//! dialled through the `Connector` they make, its prelude written, and its
//! streams opened at once. A stream does not wait for the server: its
//! header and data go right away, and its first read takes the server's
//! status, failing with it where the server could not connect.
//!
//! Sessions are kept and shared by streams, up to `STREAMS_PER_SESSION` at
//! once each, and closed once they have had none for the profile's carrier
//! idle timeout. Streams that find no session with room wait for one being
//! dialled that has room for them, or dial one: as many sessions are
//! dialled at once as the waiting streams need, a burst of streams on a
//! cold pool sharing them rather than each dialling its own. A dial that
//! fails fails every stream waiting for it; none dials again for itself.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_derive::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::adapter::outbound::HandlerBuilder;
use crate::adapter::registry::{OutboundContext, OutboundFactory, OutboundRegistry};
use crate::adapter::*;
use crate::common::secret::Secret;
use crate::protocol::anytls::session::PaddingCell;
use crate::session::{ConnectionState, Session, SocksAddr};
use crate::transport::idle::{self, Idle};
use crate::transport::layers::{Blocks, Connector};
use crate::transport::muxcore::{self, Tuning};
use crate::transport::tls::KeyingMaterial;
use crate::transport::uot;

use super::codec::{self, Role, Sail};
use super::dials::Dials;
use super::{prelude, stream_header, Status, EXPORTER_LABEL, NETWORK_TCP, NETWORK_UDP};

/// The streams one session carries at once; a stream past them opens a new
/// session. Measured in sail#60's third phase across 1, 8, 32 and 128: 8
/// keeps 86 to 90% of 32's memory, descriptor and idle-wakeup savings while
/// opening four times as many TCP connections on heavy bursts under an
/// unprivileged client's socket buffer cap (1.7x download and 3.4x upload
/// over 32 streams at 150 ms RTT).
const STREAMS_PER_SESSION: usize = 8;

/// How long a session's dial may take, connection, TLS and prelude
/// together, before the streams waiting for it fail. Judgment: sing-box's
/// TCP connect timeout is 5 s, and a TLS handshake over a slow mobile link
/// takes several round trips more.
const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The shared blocks that make its connections.
const CONNECTION_BLOCKS: Blocks = Blocks {
    dial: true,
    detour: true,
    tls: true,
    ..Blocks::NONE
};

pub(crate) fn register(registry: &mut OutboundRegistry) {
    registry.register(
        "sail",
        OutboundFactory::standalone(build)
            .with_blocks(CONNECTION_BLOCKS)
            // A browser's, unless `tls.alpn` says otherwise: the server
            // answers what does not authenticate as a web server would.
            .with_alpn(|_| &["h2", "http/1.1"])
            .over_connector(),
    );
}

/// Sail/1, sail's own protocol: experimental (sail#60), its wire format
/// not yet stable. Built only with the `outbound-sail` feature, which no
/// default build turns on.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SailOutboundOptions {
    /// May be left out, with `server_port`, by an outbound with a
    /// `detour` that dials its own server.
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    server_port: Option<u16>,
    /// The user's token: 32 random bytes as unpadded base64url (43
    /// characters). Sail/1 is experimental (sail#60): its wire format is
    /// not yet stable, and it is built only with the `outbound-sail`
    /// feature, which no default build turns on.
    token: Secret<String>,
}

fn build(ctx: &mut OutboundContext<'_>) -> Result<AnyOutboundHandler> {
    let tag = ctx.tag;
    let connector = ctx.connector()?;
    if !connector.tls() {
        return Err(anyhow!("[{}] outbound: tls: sail needs it enabled", tag));
    }
    if connector.tls_insecure_without_pins() {
        return Err(anyhow!(
            "[{}] outbound: tls.insecure: sail refuses insecure TLS without certificate_sha256 or certificate_public_key_sha256",
            tag
        ));
    }
    let options: SailOutboundOptions = ctx.options()?;
    let token =
        super::token(&options.token).map_err(|e| anyhow!("[{}] outbound: token: {}", tag, e))?;
    let (server, server_port) = ctx.server(options.server, options.server_port)?;
    let client = Arc::new(Client {
        server: SocksAddr::try_from((&server, server_port))?,
        token: Secret(token),
        connector,
        padding: Arc::new(RwLock::new(Arc::new(codec::default_scheme()))),
        // Windows bound what a stream holds: one nobody reads is kept.
        tuning: Tuning::from(&ctx.env.options).parking(),
        tag: tag.into(),
        label: format!("outbound={}", tag),
        events: ctx.env.events.clone(),
        sessions: Mutex::new(Vec::new()),
        dials: Arc::new(Dials::new(STREAMS_PER_SESSION, DIAL_TIMEOUT)),
        check: Mutex::new(None),
    });
    ctx.env.outbound_carriers.register(
        tag.to_owned(),
        Arc::downgrade(&client) as Weak<dyn crate::app::outbound::carriers::OutboundCarrierSource>,
    );
    let stream: AnyOutboundStreamHandler = Arc::new(StreamHandler { client });
    Ok(HandlerBuilder::default()
        .tag(tag.to_owned())
        .stream_handler(stream.clone())
        .datagram_handler(uot::datagram_handler(stream))
        .build())
}

/// A session, and since when it has had no streams.
struct Pooled {
    /// The pool's handle: dropped, the session takes no more streams and
    /// ends with its last.
    session: Arc<muxcore::Session>,
    idle: Idle,
}

pub(crate) struct Client {
    server: SocksAddr,
    token: Secret<[u8; 32]>,
    connector: Connector,
    /// The scheme the sessions pad with, which the server may replace.
    padding: PaddingCell,
    tuning: Tuning,
    tag: Arc<str>,
    label: String,
    events: crate::control::events::EventHub,
    sessions: Mutex<Vec<Pooled>>,
    /// Sessions being dialled, which streams wait for: their lock is taken
    /// before `sessions`' where both are.
    dials: Arc<Dials<Arc<muxcore::Session>>>,
    /// The idle check, started with the first session.
    check: Mutex<Option<idle::Check>>,
}

impl Client {
    /// Drops the sessions that take no more streams, and closes those that
    /// have had none for the idle timeout.
    fn check(&self, now: tokio::time::Instant) {
        let timeout = self.tuning.idle_timeout;
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain_mut(|p| {
            if !p.session.is_reusable() {
                return false;
            }
            if p.idle.expired(p.session.num_streams(), now, timeout) {
                p.session.close();
                return false;
            }
            true
        });
    }

    /// A session with room for another stream, if one is kept.
    fn kept(&self) -> Option<Arc<muxcore::Session>> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let found = sessions
            .iter()
            .find(|p| {
                p.session.is_reusable()
                    && p.session.num_streams() < STREAMS_PER_SESSION.min(p.session.stream_limit())
            })
            .map(|p| p.session.clone());
        if let Some(ref session) = found {
            tracing::debug!(
                event = "sail_outbound_session_reuse",
                label = %self.label,
                active_streams = session.num_streams(),
            );
        }
        found
    }

    /// A session for one more stream: a kept one with room, or one being
    /// dialled with room, or a new one dialled for it and the streams that
    /// come while it is (`dials`).
    async fn session(self: &Arc<Self>, sess: &Session) -> io::Result<Arc<muxcore::Session>> {
        let client = self.clone();
        let sess = sess.clone();
        match self
            .dials
            .get(
                || self.kept(),
                move || async move { client.dial(&sess).await },
            )
            .await
        {
            Ok(session) => Ok(session),
            Err(e) => {
                if e.kind() == io::ErrorKind::TimedOut
                    && e.to_string().starts_with("sail: no session in ")
                {
                    self.events.carrier_degraded(
                        &self.tag,
                        crate::control::events::DegradeSignal::DialTimeout,
                    );
                }
                Err(e)
            }
        }
    }

    /// A new session, kept for the streams after this one.
    async fn dial(self: &Arc<Self>, sess: &Session) -> io::Result<Arc<muxcore::Session>> {
        let started = std::time::Instant::now();
        let mut sess = sess.clone();
        sess.destination = self.server.clone();
        sess.forget_sniffed();
        sess.state = ConnectionState::default();
        sess.state.get::<KeyingMaterial>().request(EXPORTER_LABEL);
        let mut conn = match self.connector.connect(&sess).await {
            Ok(conn) => conn,
            Err(e) => {
                let cause = if e.kind() == io::ErrorKind::TimedOut {
                    self.events.carrier_degraded(
                        &self.tag,
                        crate::control::events::DegradeSignal::DialTimeout,
                    );
                    "timeout"
                } else {
                    "reset"
                };
                tracing::info!(
                    event = "sail_outbound_dial",
                    label = %self.label,
                    outcome = cause,
                    dial_ms = started.elapsed().as_millis() as u64,
                    detail = %e,
                );
                return Err(e);
            }
        };
        let exporter = sess
            .state
            .get::<KeyingMaterial>()
            .get(EXPORTER_LABEL)
            .ok_or_else(|| io::Error::other("sail: missing TLS keying material"))?;
        let scheme = self
            .padding
            .read()
            .map(|s| s.clone())
            .unwrap_or_else(|e| e.into_inner().clone());
        // The prelude goes out with the stream's first frames: nothing
        // waits for the server.
        if let Err(e) = conn
            .write_all(&prelude(
                &self.token,
                &exporter,
                &codec::digest(&scheme),
                scheme.auth_padding(),
            ))
            .await
        {
            tracing::info!(
                event = "sail_outbound_dial",
                label = %self.label,
                outcome = "reset",
                dial_ms = started.elapsed().as_millis() as u64,
                detail = %e,
            );
            return Err(e);
        }
        tracing::info!(
            event = "sail_outbound_dial",
            label = %self.label,
            outcome = "ok",
            dial_ms = started.elapsed().as_millis() as u64,
        );
        let codec = Arc::new(Sail {
            role: Role::Client(self.padding.clone()),
        });
        let (session, _) =
            muxcore::Session::new(conn, codec, false, self.tuning, self.label.as_str());
        session.set_degrade_reporter(self.tag.clone(), self.events.clone());
        let session = Arc::new(session);
        let mut check = self.check.lock().unwrap_or_else(|e| e.into_inner());
        if check.is_none() && !self.tuning.idle_timeout.is_zero() {
            *check = Some(idle::spawn_check(
                "sail idle check",
                Arc::downgrade(self) as Weak<Client>,
                self.tuning.idle_timeout,
                |client: &Client, now| client.check(now),
            ));
        }
        drop(check);
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Pooled {
                session: session.clone(),
                idle: Idle::default(),
            });
        Ok(session)
    }

    /// A stream to `sess.destination`, its header written.
    pub(crate) async fn open(self: &Arc<Self>, sess: &Session) -> io::Result<ClientStream> {
        // UDP comes as UoT version 2 to its magic address
        // (`uot::datagram_handler`), which the network says.
        let network = match uot::version(&sess.destination) {
            Some(2) => NETWORK_UDP,
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "sail: UDP over TCP version 1",
                ))
            }
            None => NETWORK_TCP,
        };
        let header = stream_header(network, &sess.destination)?;
        let stream = if sess.new_conn_once {
            let mut stream = self.dial(sess).await?.open().await?;
            stream.write_all(&header).await?;
            stream
        } else {
            let first = match self.session(sess).await?.open().await {
                Ok(mut stream) => match stream.write_all(&header).await {
                    Ok(()) => Ok(stream),
                    Err(e) if muxcore::is_unprocessed(&e) => Err(e),
                    Err(e) => return Err(e),
                },
                Err(e) => Err(e),
            };
            match first {
                Ok(stream) => stream,
                // Gone since it was found or dialled, or the server sent
                // GOAWAY before processing this stream: open on another.
                Err(_) => {
                    let mut stream = self.session(sess).await?.open().await?;
                    stream.write_all(&header).await?;
                    stream
                }
            }
        };
        Ok(ClientStream {
            inner: stream,
            status: false,
        })
    }
}

impl crate::app::outbound::carriers::OutboundCarrierSource for Client {
    fn snapshot_carriers(
        &self,
        out: &mut Vec<crate::app::outbound::carriers::OutboundCarrierInfo>,
    ) {
        let sessions: Vec<Arc<muxcore::Session>> = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.retain(|p| !p.session.is_closed());
            sessions.iter().map(|p| p.session.clone()).collect()
        };
        for session in sessions {
            let Some(snap) = session.snapshot() else {
                continue;
            };
            out.push(crate::app::outbound::carriers::OutboundCarrierInfo {
                outbound: self.tag.to_string(),
                protocol: "sail",
                age: snap.age,
                streams: snap.streams,
                idle_for: snap.idle_for,
                last_recv_ago: snap.last_recv_ago,
                srtt: snap.srtt,
                min_rtt: snap.min_rtt,
                ping_unanswered_for: snap.ping_unanswered_for,
                queued_send_bytes: snap.queued_send_bytes,
                blocked_writers: snap.blocked_writers,
                received_total: snap.received_total,
            });
        }
    }
}

struct StreamHandler {
    client: Arc<Client>,
}

#[async_trait]
impl OutboundStreamHandler for StreamHandler {
    fn connect_addr(&self) -> OutboundConnect {
        OutboundConnect::Unknown
    }

    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        _lhs: Option<&mut AnyStream>,
        _stream: Option<AnyStream>,
    ) -> io::Result<AnyStream> {
        Ok(Box::new(self.client.open(sess).await?))
    }
}

/// A client's stream: its first read takes the server's status.
pub(crate) struct ClientStream {
    inner: muxcore::Stream,
    /// Whether the status has been read.
    status: bool,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.status {
            let mut byte = [0u8; 1];
            let mut status = ReadBuf::new(&mut byte);
            futures::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut status))?;
            if status.filled().is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sail: the stream ended before the server's status",
                )));
            }
            if byte[0] != Status::Connected as u8 {
                return Poll::Ready(Err(Status::error(byte[0])));
            }
            self.status = true;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    fn random_token() -> String {
        let bytes: [u8; 32] = rand::random();
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn insecure_tls_without_pins_is_refused() {
        let token = random_token();
        let build_one = |tls: serde_json::Value| {
            let outbound: crate::config::Outbound = serde_json::from_value(serde_json::json!({
                "type": "sail",
                "tag": "sail-out",
                "server": "127.0.0.1",
                "server_port": 443,
                "token": token,
                "tls": tls
            }))
            .unwrap();
            let dial = crate::net::DialDefaults::default();
            let env = crate::runtime::RuntimeEnv::default();
            let dns = crate::app::dns::DnsClient::new(
                &crate::config::Dns::default(),
                Arc::new(dial.clone()),
                &env,
            )
            .unwrap()
            .into_shared();
            crate::app::outbound::manager::OutboundManager::new(&[outbound], &dial, &env, dns)
                .map(|_| ())
        };

        // insecure: true with no pins must fail.
        let err = build_one(serde_json::json!({
            "enabled": true,
            "server_name": "localhost",
            "insecure": true
        }))
        .unwrap_err();
        assert!(err.to_string().contains("insecure"), "{}", err);

        // insecure: true with a certificate_sha256 pin is accepted.
        let pin = base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 32]>());
        let ok = build_one(serde_json::json!({
            "enabled": true,
            "server_name": "localhost",
            "insecure": true,
            "certificate_sha256": [pin]
        }));
        assert!(ok.is_ok(), "pinned TLS should succeed: {:?}", ok.err());
    }
}
