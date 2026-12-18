//! The Sail/1 inbound.
//!
//! One TLS connection is one session, and every stream on it a connection
//! of its own to route, handed back as `InboundTransport::Incoming`.
//!
//! The prelude's head is read within `fallback::HEADER_TIMEOUT` when there
//! is a fallback, and no further than its `PRELUDE_HEAD` bytes before the
//! user is authenticated: a first byte other than `VERSION` goes to the
//! fallback at once without waiting for more bytes or the timeout. Short
//! of the head, past the time, with an unknown `key_id`, or with a wrong
//! TLS-bound `tag`, the connection goes to the fallback with the bytes
//! read of it. Nothing is written before then. The extensions and padding
//! after the head are bounded by the handshake deadline.
//!
//! Users are looked up by `key_id` and verified in constant time against
//! `HMAC-SHA256(token, "sail/1 auth" || exporter)` where `exporter` is the
//! 32-byte keying material exported from this connection's TLS session.
//!
//! Because a Sail/1 client shares one TCP connection across up to eight
//! concurrent streams, run a Sail/1 server with BBR
//! (`--set relay.tcp_congestion=bbr` or `net.ipv4.tcp_congestion_control = bbr`
//! on Linux) so packet loss does not collapse a shared CUBIC window (sail#60).

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use futures::stream::Stream as FuturesStream;
use serde_derive::Deserialize;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::debug;

use crate::adapter::inbound::Handler;
use crate::adapter::registry::{parse_options, InboundContext, InboundFactory, InboundRegistry};
use crate::adapter::reply::{Reply, ReplyStream};
use crate::adapter::*;
use crate::common::secret::Secret;
use crate::protocol::anytls::padding::PaddingScheme;
use crate::protocol::fallback::{Fallback, FallbackServer, HEADER_TIMEOUT};
use crate::session::{Network, Session as ProxySession, StreamId};
use crate::transport::layers::{self, Blocks, InboundBlocks, Listable};
use crate::transport::muxcore::{self, Tuning};
use crate::transport::tls::KeyingMaterial;
use crate::transport::uot;

use super::codec::{self, Role, Sail};
use super::{
    auth_tag, key_id, read_stream_header, Head, Status, EXPORTER_LABEL, KEY_ID, NETWORK_TCP,
    NETWORK_UDP, PRELUDE_HEAD, VERSION,
};

/// Streams handshaken and waiting for the listener to take them.
const INCOMING_QUEUE: usize = 64;
/// The most users an inbound takes.
const MAX_USERS: usize = 4096;

/// Sail/1 is meant to look like TLS: the inbound insists on it.
const CONNECTION_BLOCKS: Blocks = Blocks {
    tls: true,
    ..Blocks::NONE
};

pub(crate) fn register(registry: &mut InboundRegistry) {
    registry.register("sail", InboundFactory::standalone(build));
}

/// Sail/1, sail's own protocol: experimental (sail#60), its wire format
/// not yet stable. Built only with the `inbound-sail` feature, which no
/// default build turns on.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SailInboundOptions {
    /// Who may connect, by token. Because one TCP connection carries up to
    /// eight concurrent streams, run a Sail/1 server with BBR
    /// (`--set relay.tcp_congestion=bbr` or
    /// `net.ipv4.tcp_congestion_control = bbr` on Linux) so packet loss does
    /// not collapse a shared CUBIC window. Sail/1 is experimental (sail#60):
    /// its wire format is not yet stable, and it is built only with the
    /// `inbound-sail` feature, which no default build turns on.
    users: Vec<SailUser>,
    /// The padding scheme, as lines, AnyTLS's syntax. Unset, the default.
    #[serde(default)]
    padding_scheme: Option<Listable>,
    #[serde(default)]
    fallback: Option<FallbackServer>,
    #[serde(default)]
    fallback_for_alpn: HashMap<String, FallbackServer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SailUser {
    /// Who the user is to routing (`auth_user`), statistics and logs.
    #[serde(default)]
    name: Option<String>,
    /// 32 random bytes as unpadded base64url (43 characters), each user's
    /// own.
    token: Secret<String>,
}

fn build(ctx: &InboundContext<'_>) -> Result<AnyInboundHandler> {
    let tag = ctx.tag;
    let (protocol, blocks) = CONNECTION_BLOCKS.split(ctx.options);
    let blocks = InboundBlocks::parse(tag, &blocks)?;
    if !blocks.tls.as_ref().is_some_and(|t| t.enabled) {
        return Err(anyhow!("[{}] inbound: tls: sail needs it enabled", tag));
    }
    let options: SailInboundOptions = parse_options("inbound", tag, &protocol)?;
    if options.users.len() > MAX_USERS {
        return Err(anyhow!("[{}] inbound: users: at most {}", tag, MAX_USERS));
    }
    let (padding, digest) = match options.padding_scheme {
        Some(scheme) => {
            let parsed = PaddingScheme::parse_strict(&scheme.joined())
                .map_err(|e| anyhow!("[{}] inbound: padding_scheme: {}", tag, e))?;
            if parsed.raw().len() > codec::MAX_SCHEME_TEXT {
                return Err(anyhow!(
                    "[{}] inbound: padding_scheme: at most {} bytes",
                    tag,
                    codec::MAX_SCHEME_TEXT
                ));
            }
            let digest = codec::digest(&parsed);
            (parsed, digest)
        }
        None => (codec::default_scheme(), codec::DEFAULT_DIGEST),
    };
    let has_h2_alpn = blocks
        .tls
        .as_ref()
        .and_then(|t| t.alpn.as_ref())
        .is_some_and(|alpn| alpn.clone().into_vec().iter().any(|p| p == "h2"));
    let has_h2_fallback = options.fallback_for_alpn.contains_key("h2");
    if has_h2_alpn || has_h2_fallback {
        tracing::warn!(
            "[{}] inbound: sail recommends http/1.1-only ALPN; negotiating h2 or configuring an h2 fallback may expose fallback timing differences",
            tag
        );
    }
    let fallback = Fallback::new_for_listen(
        tag,
        ctx.listen,
        options.fallback,
        options.fallback_for_alpn,
        ctx.dial.default_dialer(),
        ctx.env.options.relay.clone(),
    )?;
    if fallback.is_none() {
        return Err(anyhow!(
            "[{}] inbound: fallback: sail requires fallback or fallback_for_alpn",
            tag
        ));
    }
    let mut users = HashMap::new();
    let mut budgets_by_name: HashMap<String, Arc<muxcore::UserBudget>> = HashMap::new();
    for (i, user) in options.users.into_iter().enumerate() {
        let token = super::token(&user.token)
            .map_err(|e| anyhow!("[{}] inbound: users[{}].token: {}", tag, i, e))?;
        let id = key_id(&token);
        let bound = match &ctx.env.admission {
            Some(admission) => admission.bind_credential(
                &ctx.env.users,
                "sail",
                tag,
                user.name.as_deref(),
                &user.token,
            )?,
            None => ctx.env.users.bind_named(user.name.as_deref()),
        };
        let budget = match user.name.as_deref() {
            Some(name) => budgets_by_name
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(muxcore::UserBudget::default()))
                .clone(),
            None => Arc::new(muxcore::UserBudget::default()),
        };
        if users
            .insert(
                id,
                UserEntry {
                    token: Secret(token),
                    user: bound,
                    budget,
                },
            )
            .is_some()
        {
            return Err(anyhow!(
                "[{}] inbound: users: two tokens share a key_id",
                tag
            ));
        }
    }
    let stream = Arc::new(StreamHandler {
        users,
        digest,
        padding: Arc::new(padding),
        handshake_timeout: ctx.env.options.inbound.handshake_timeout,
        fallback,
        // Windows bound what a stream holds: one nobody reads is kept.
        tuning: Tuning::from(&ctx.env.options).parking(),
        carriers: ctx.env.inbound_carriers.clone(),
    });
    let core: AnyInboundHandler = Arc::new(Handler::new(tag.to_owned(), Some(stream), None));
    let layered = layers::inbound(core, &blocks, ctx)?;
    Ok(Arc::new(ExporterInbound::new(layered)))
}

struct UserEntry {
    token: Secret<[u8; 32]>,
    user: Option<crate::user::UserRef>,
    budget: Arc<muxcore::UserBudget>,
}

/// Requests Sail/1's TLS keying material on each connection before the TLS
/// layer beneath runs its handshake.
struct ExporterInbound {
    inner: AnyInboundHandler,
    stream: AnyInboundStreamHandler,
}

impl ExporterInbound {
    fn new(inner: AnyInboundHandler) -> Self {
        let stream: AnyInboundStreamHandler = Arc::new(ExporterStream(inner.clone()));
        ExporterInbound { inner, stream }
    }
}

impl Tag for ExporterInbound {
    fn tag(&self) -> &String {
        self.inner.tag()
    }
}

impl BaseHandler for ExporterInbound {}

impl InboundHandler for ExporterInbound {
    fn stream(&self) -> io::Result<&AnyInboundStreamHandler> {
        Ok(&self.stream)
    }

    fn datagram(&self) -> io::Result<&AnyInboundDatagramHandler> {
        self.inner.datagram()
    }

    fn prepare_listener(&self, socket: socket2::SockRef<'_>, network: Network) -> io::Result<()> {
        self.inner.prepare_listener(socket, network)
    }

    fn accepted(&self, socket: socket2::SockRef<'_>, sess: &mut ProxySession) -> io::Result<()> {
        self.inner.accepted(socket, sess)
    }
}

struct ExporterStream(AnyInboundHandler);

#[async_trait]
impl InboundStreamHandler for ExporterStream {
    async fn handle<'a>(
        &'a self,
        sess: ProxySession,
        stream: AnyStream,
    ) -> io::Result<AnyInboundTransport> {
        sess.state.get::<KeyingMaterial>().request(EXPORTER_LABEL);
        self.0.stream()?.handle(sess, stream).await
    }
}

pub struct StreamHandler {
    /// Users by `key_id(token)`.
    users: HashMap<[u8; KEY_ID], UserEntry>,
    padding: Arc<PaddingScheme>,
    digest: [u8; 8],
    /// How long a stream has to name its destination, and a user to send
    /// the prelude's extensions and padding.
    handshake_timeout: Duration,
    fallback: Option<Fallback>,
    tuning: Tuning,
    carriers: Arc<crate::app::inbound::carriers::InboundCarriers>,
}

#[async_trait]
impl InboundStreamHandler for StreamHandler {
    async fn handle<'a>(
        &'a self,
        mut sess: ProxySession,
        mut stream: AnyStream,
    ) -> io::Result<AnyInboundTransport> {
        let started = Instant::now();
        // The head, and no more: what is read here is what the fallback is
        // given if it is not a user's. A first byte other than VERSION goes
        // to the fallback at once without waiting for more bytes or the
        // header timeout.
        let mut head = [0u8; PRELUDE_HEAD];
        let mut read = 0;
        let reading = async {
            while read < PRELUDE_HEAD {
                let n = stream.read(&mut head[read..]).await?;
                if n == 0 {
                    return Ok(false);
                }
                read += n;
                if head[0] != VERSION {
                    return Ok(false);
                }
            }
            Ok::<_, io::Error>(true)
        };
        let mut timed_out = false;
        let complete = match self.fallback {
            // A peer that sends part of a head and waits is not a client.
            Some(_) => match timeout(HEADER_TIMEOUT, reading).await {
                Ok(Ok(done)) => done,
                Ok(Err(e)) => {
                    tracing::debug!(
                        event = "sail_inbound_handshake",
                        inbound = %sess.inbound_tag,
                        outcome = "io_error",
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        detail = %e,
                    );
                    return Err(e);
                }
                Err(_) => {
                    timed_out = true;
                    false
                }
            },
            None => match timeout(self.handshake_timeout, reading).await {
                Ok(Ok(done)) => done,
                Ok(Err(e)) => {
                    tracing::debug!(
                        event = "sail_inbound_handshake",
                        inbound = %sess.inbound_tag,
                        outcome = "io_error",
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        detail = %e,
                    );
                    return Err(e);
                }
                Err(_) => {
                    timed_out = true;
                    false
                }
            },
        };
        let found = match complete {
            false => {
                if timed_out {
                    Err(("timeout", "sail: prelude header timeout"))
                } else if read > 0 && head[0] != VERSION {
                    Err(("fallback", "sail: another version"))
                } else {
                    Err(("fallback", "sail: not a Sail/1 prelude"))
                }
            }
            true => {
                let exporter = sess
                    .state
                    .get::<KeyingMaterial>()
                    .get(EXPORTER_LABEL)
                    .ok_or_else(|| io::Error::other("sail: missing TLS keying material"))?;
                let parsed = Head::parse(&head);
                match self.users.get(&parsed.key_id) {
                    _ if parsed.version != VERSION => Err(("fallback", "sail: another version")),
                    Some(entry)
                        if bool::from(auth_tag(&entry.token, &exporter).ct_eq(&parsed.tag))
                            && !crate::user::shut_out_on(&entry.user, &sess.inbound_tag) =>
                    {
                        Ok((parsed, entry.user.clone(), entry.budget.clone()))
                    }
                    Some(_) => Err(("auth_failed", "sail: authentication failed")),
                    None => Err(("auth_failed", "sail: unknown key_id")),
                }
            }
        };
        let (parsed, user, user_budget) = match found {
            Ok(found) => found,
            Err((outcome, why)) => {
                let final_outcome = if self.fallback.is_some() && outcome != "timeout" {
                    if outcome == "auth_failed" {
                        "auth_failed"
                    } else {
                        "fallback"
                    }
                } else {
                    outcome
                };
                tracing::debug!(
                    event = "sail_inbound_handshake",
                    inbound = %sess.inbound_tag,
                    outcome = final_outcome,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    detail = why,
                );
                return Err(match &self.fallback {
                    Some(fallback) => fallback.relay(&sess, stream, head[..read].to_vec(), why),
                    None => io::Error::new(io::ErrorKind::PermissionDenied, why),
                });
            }
        };
        let tail = async {
            if parsed.ext > 0 {
                let mut ext = vec![0u8; parsed.ext];
                stream.read_exact(&mut ext).await?;
                let mut rest = &ext[..];
                while !rest.is_empty() {
                    if rest.len() < 3 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sail: prelude extension cut short",
                        ));
                    }
                    let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
                    rest = &rest[3..];
                    if rest.len() < len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sail: prelude extension cut short",
                        ));
                    }
                    rest = &rest[len..];
                }
            }
            let pad_len = stream.read_u16().await? as usize;
            if pad_len > 0 {
                let mut padding = vec![0u8; pad_len];
                stream.read_exact(&mut padding).await?;
            }
            Ok::<_, io::Error>(())
        };
        match timeout(self.handshake_timeout, tail).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::debug!(
                    event = "sail_inbound_handshake",
                    inbound = %sess.inbound_tag,
                    outcome = "io_error",
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    detail = %e,
                );
                return Err(e);
            }
            Err(_) => {
                tracing::debug!(
                    event = "sail_inbound_handshake",
                    inbound = %sess.inbound_tag,
                    outcome = "timeout",
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    detail = "sail: prelude tail",
                );
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "sail: prelude tail",
                ));
            }
        }
        sess.user = user;
        tracing::info!(
            event = "sail_inbound_handshake",
            inbound = %sess.inbound_tag,
            outcome = "ok",
            elapsed_ms = started.elapsed().as_millis() as u64,
            user = crate::user::name(&sess.user).unwrap_or("-"),
        );
        let label = format!(
            "inbound={} user={}",
            sess.inbound_tag,
            crate::user::name(&sess.user).unwrap_or("-")
        );
        // SETTINGS is sent automatically as the session's first frame via
        // `Codec::preface`, shaped by the padder; it carries the server's
        // padding scheme only when the client's digest differs.
        let codec = Arc::new(Sail {
            role: Role::server(self.padding.clone(), parsed.digest != self.digest),
        });
        let (session, accepted) = muxcore::Session::new(stream, codec, true, self.tuning, label);
        session.set_user_budget(user_budget);
        let mut accepted = accepted.unwrap_or_else(|| mpsc::unbounded_channel().1);
        let carrier = sess.user.as_ref().map(|user| {
            let close = session.closer();
            user.carry(&sess.inbound_tag, close)
        });
        let registered = self.carriers.register(
            &sess.inbound_tag,
            "sail",
            crate::user::name(&sess.user),
            sess.source,
            session.downgrade(),
        );
        let (tx, rx) = mpsc::channel(INCOMING_QUEUE);
        let handshake_timeout = self.handshake_timeout;
        crate::runtime::scope::spawn("sail inbound session", async move {
            while let Some(stream) = accepted.recv().await {
                crate::runtime::scope::spawn(
                    "sail inbound stream",
                    accept(stream, sess.clone(), tx.clone(), handshake_timeout),
                );
            }
        });
        Ok(InboundTransport::Incoming(Box::new(Incoming {
            rx,
            _session: session,
            _carrier: carrier,
            _registered: registered,
        })))
    }
}

/// Reads what a new stream asks for, and passes it on to be routed, its
/// status to be written once the dispatcher knows.
async fn accept(
    stream: muxcore::Stream,
    mut sess: ProxySession,
    tx: mpsc::Sender<AnyBaseInboundTransport>,
    handshake_timeout: Duration,
) {
    let id = stream.id();
    let mut stream = ServerStream::new(stream);
    let header = match timeout(handshake_timeout, read_stream_header(&mut stream)).await {
        Ok(Ok(header)) => header,
        Ok(Err(e)) => {
            debug!("sail stream {}: {}", id, e);
            return;
        }
        Err(_) => {
            debug!("sail stream {}: no header in time", id);
            return;
        }
    };
    let (network, destination) = header;
    // UDP is UoT version 2 to its magic address, served where every
    // inbound's is (`app::inbound::magic`); the network says which, and
    // the two must agree.
    let udp = uot::version(&destination) == Some(2);
    if (network == NETWORK_UDP) != udp
        || (network == NETWORK_TCP && uot::version(&destination).is_some())
    {
        debug!("sail stream {}: network {} to {}", id, network, destination);
        stream.fail(Status::Unsupported);
        return;
    }
    sess.stream_id = Some(StreamId::U64(id.into()));
    sess.destination = destination;
    let reply = Reply::new(vec![Status::Connected as u8], |e| vec![Status::of(e) as u8]);
    sess.reply = Some(reply.clone());
    let _ = tx
        .send(AnyBaseInboundTransport::Stream(
            Box::new(ReplyStream::new(stream, reply)),
            Box::new(sess),
        ))
        .await;
}

/// A server's stream. A failure status, the first byte written, goes out
/// ahead of the reset the stream's drop sends, and the stream is not
/// finished: the client sees the status, then the reset.
struct ServerStream {
    inner: muxcore::Stream,
    first: bool,
    failed: bool,
}

impl ServerStream {
    fn new(inner: muxcore::Stream) -> Self {
        ServerStream {
            inner,
            first: true,
            failed: false,
        }
    }

    /// Answers `status`, which is not `Connected`; the drop that follows
    /// resets the stream.
    fn fail(&mut self, status: Status) {
        self.first = false;
        self.failed = true;
        let _ = self
            .inner
            .send_control(codec::data_frame(self.inner.id(), &[status as u8]));
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.first && !buf.is_empty() {
            self.first = false;
            // The reply writes its status alone: a failure's goes as a
            // control frame, so that the reset cannot overtake it.
            if buf[0] != Status::Connected as u8 {
                let status = buf[0];
                self.failed = true;
                let id = self.inner.id();
                self.inner.send_control(codec::data_frame(id, &[status]))?;
                return Poll::Ready(Ok(1));
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// After a failure, not a FIN: the drop resets the stream.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The streams of one session, as they are opened.
struct Incoming {
    rx: mpsc::Receiver<AnyBaseInboundTransport>,
    /// Kept for as long as streams may come.
    _session: muxcore::Session,
    _carrier: Option<crate::user::Carrier>,
    _registered: crate::app::inbound::carriers::CarrierGuard,
}

impl FuturesStream for Incoming {
    type Item = AnyBaseInboundTransport;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;
    use std::time::Instant;

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use crate::protocol::anytls::session::PaddingCell;
    use crate::transport::muxcore::{self, Alert, Codec};

    fn random_token() -> ([u8; 32], String) {
        let bytes: [u8; 32] = rand::random();
        let text = URL_SAFE_NO_PAD.encode(bytes);
        (bytes, text)
    }

    fn make_handler(
        users: HashMap<[u8; KEY_ID], UserEntry>,
        fallback: Option<Fallback>,
    ) -> StreamHandler {
        StreamHandler {
            users,
            padding: Arc::new(codec::default_scheme()),
            digest: codec::DEFAULT_DIGEST,
            handshake_timeout: Duration::from_secs(2),
            fallback,
            tuning: Tuning::default().parking(),
            carriers: Default::default(),
        }
    }

    fn session_with_exporter(exporter: [u8; 32]) -> ProxySession {
        let sess = ProxySession::default();
        sess.state
            .get::<KeyingMaterial>()
            .set(EXPORTER_LABEL, exporter);
        sess
    }

    #[tokio::test]
    async fn non_v1_first_byte_goes_to_fallback_immediately() {
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_port = fb_listener.local_addr().unwrap().port();
        let fb_task = tokio::spawn(async move {
            let (mut conn, _) = fb_listener.accept().await.unwrap();
            let mut got = [0u8; 1];
            conn.read_exact(&mut got).await.unwrap();
            conn.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await
                .unwrap();
            got[0]
        });

        let fallback = Fallback::new_for_listen(
            "sail-test",
            None,
            Some(
                serde_json::from_value(serde_json::json!({
                    "server": "127.0.0.1",
                    "server_port": fb_port,
                }))
                .unwrap(),
            ),
            HashMap::new(),
            crate::net::InstanceDial::default().default_dialer(),
            Default::default(),
        )
        .unwrap();
        let handler = make_handler(HashMap::new(), fallback);

        let (mut client, server) = tokio::io::duplex(4096);
        // Send a single non-0x01 byte and keep the connection open: the
        // server must relay to fallback at once without waiting for
        // HEADER_TIMEOUT (2s).
        client.write_all(b"G").await.unwrap();
        let start = Instant::now();
        let err = handler
            .handle(session_with_exporter(rand::random()), Box::new(server))
            .await
            .err()
            .expect("non-v1 must fall back");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "fallback waited too long: {:?}",
            start.elapsed()
        );
        assert!(err.to_string().contains("another version"), "{}", err);

        let mut reply = [0u8; 28];
        timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"HTTP/1.1 400 Bad Request\r\n\r\n");
        assert_eq!(fb_task.await.unwrap(), b'G');
    }

    #[tokio::test]
    async fn wrong_tag_and_cross_session_replay_are_rejected() {
        let (tok, _) = random_token();
        let mut users = HashMap::new();
        users.insert(
            key_id(&tok),
            UserEntry {
                token: Secret(tok),
                user: Some(crate::user::UserRef::unbound("alice")),
                budget: Arc::new(muxcore::UserBudget::default()),
            },
        );
        let handler = make_handler(users, None);

        let exporter_a: [u8; 32] = rand::random();
        let exporter_b: [u8; 32] = rand::random();
        let valid_for_a = super::super::prelude(&tok, &exporter_a, &codec::DEFAULT_DIGEST, 8);

        // Replay session A's prelude into session B (different TLS exporter).
        let (mut c1, s1) = tokio::io::duplex(4096);
        c1.write_all(&valid_for_a).await.unwrap();
        let err = handler
            .handle(session_with_exporter(exporter_b), Box::new(s1))
            .await
            .err()
            .expect("replayed prelude must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Tampered tag on the same TLS session.
        let mut bad_tag = valid_for_a.clone();
        bad_tag[10] ^= 0xff;
        let (mut c2, s2) = tokio::io::duplex(4096);
        c2.write_all(&bad_tag).await.unwrap();
        let err = handler
            .handle(session_with_exporter(exporter_a), Box::new(s2))
            .await
            .err()
            .expect("wrong tag must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Unknown key_id.
        let (other_tok, _) = random_token();
        let other_prelude =
            super::super::prelude(&other_tok, &exporter_a, &codec::DEFAULT_DIGEST, 4);
        let (mut c3, s3) = tokio::io::duplex(4096);
        c3.write_all(&other_prelude).await.unwrap();
        let err = handler
            .handle(session_with_exporter(exporter_a), Box::new(s3))
            .await
            .err()
            .expect("unknown key_id must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Valid prelude with unknown prelude extension entry is accepted.
        let mut with_ext = Vec::new();
        with_ext.push(VERSION);
        with_ext.extend_from_slice(&key_id(&tok));
        with_ext.extend_from_slice(&auth_tag(&tok, &exporter_a));
        with_ext.extend_from_slice(&codec::DEFAULT_DIGEST);
        // One unknown extension entry: key=0x7f, len=3, value=[1,2,3].
        with_ext.extend_from_slice(&6u16.to_be_bytes());
        with_ext.extend_from_slice(&[0x7f, 0, 3, 1, 2, 3]);
        // Zero-length padding.
        with_ext.extend_from_slice(&0u16.to_be_bytes());
        let (mut c4, s4) = tokio::io::duplex(4096);
        c4.write_all(&with_ext).await.unwrap();
        let ok = handler
            .handle(session_with_exporter(exporter_a), Box::new(s4))
            .await;
        assert!(ok.is_ok(), "valid prelude with unknown ext should succeed");
    }

    #[test]
    fn duplicate_key_id_is_refused_by_config() {
        let (_, tok_text) = random_token();
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let inbound: crate::config::Inbound = serde_json::from_value(serde_json::json!({
            "type": "sail",
            "tag": "dup",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "users": [
                { "name": "alice", "token": tok_text },
                { "name": "bob", "token": tok_text }
            ],
            "fallback": { "server": "127.0.0.1", "server_port": 9 },
            "tls": {
                "enabled": true,
                "certificate": cert.pem(),
                "key": key_pair.serialize_pem()
            }
        }))
        .unwrap();
        let err = crate::adapter::registry::build_inbounds(
            &crate::include::INBOUNDS,
            &[inbound],
            crate::include::LISTENER_INBOUNDS,
            &Default::default(),
            &Default::default(),
            &mut HashMap::new(),
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .err()
        .expect("duplicate key_id must fail");
        assert!(err.to_string().contains("key_id"), "{}", err);
    }

    #[test]
    fn missing_fallback_is_refused_by_config() {
        let (_, tok_text) = random_token();
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let inbound: crate::config::Inbound = serde_json::from_value(serde_json::json!({
            "type": "sail",
            "tag": "no-fb",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "users": [{ "name": "alice", "token": tok_text }],
            "tls": {
                "enabled": true,
                "certificate": cert.pem(),
                "key": key_pair.serialize_pem()
            }
        }))
        .unwrap();
        let err = crate::adapter::registry::build_inbounds(
            &crate::include::INBOUNDS,
            &[inbound],
            crate::include::LISTENER_INBOUNDS,
            &Default::default(),
            &Default::default(),
            &mut HashMap::new(),
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .err()
        .expect("missing fallback must fail");
        assert!(err.to_string().contains("fallback"), "{}", err);
    }

    #[tokio::test]
    async fn per_user_inbox_cap_parked_cap_and_park_expiry() {
        use crate::runtime::transfer_budget::TransferBudget;
        use crate::transport::muxcore::{UserBudget, INITIAL_WINDOW};

        // 1. Per-user inbox cap resets the offending stream alone and releases its budget.
        let (c_io, s_io) = tokio::io::duplex(256 * 1024);
        let (c_codec, _) = client_codec();
        let (client, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c");
        let (server, accept) =
            muxcore::Session::new(s_io, server_codec(false), true, Tuning::default(), "s");
        let user_budget = Arc::new(UserBudget::new(4096, u64::from(INITIAL_WINDOW)));
        server.set_user_budget(user_budget.clone());
        let mut accept = accept.unwrap();

        let mut s1 = client.open().await.unwrap();
        s1.write_all(&vec![0xaa; 8192]).await.unwrap();
        let mut srv1 = timeout(Duration::from_secs(2), accept.recv())
            .await
            .unwrap()
            .unwrap();
        let mut tmp = [0u8; 64];
        let res = timeout(Duration::from_secs(2), async {
            loop {
                match srv1.read(&mut tmp).await {
                    Ok(0) => return Ok::<_, io::Error>(()),
                    Ok(_) => continue,
                    Err(e) => return Err(e),
                }
            }
        })
        .await
        .unwrap();
        assert!(res.is_err(), "stream exceeding user inbox cap should reset");
        drop(srv1);
        drop(s1);
        timeout(Duration::from_secs(2), async {
            while user_budget.inbox_held() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("user inbox budget must return to zero");
        assert!(!server.is_closed());

        // 2. Per-user parked cap bounds parked windows and max_park_duration reclaims them.
        let global_budget: &'static TransferBudget = Box::leak(Box::new(TransferBudget::limited(
            4 * u64::from(INITIAL_WINDOW),
        )));
        let tuning = Tuning {
            stall_timeout: Duration::from_secs(1),
            max_park_duration: Some(Duration::from_secs(2)),
            ping_timeout: Some(Duration::from_secs(10)),
            ..Tuning::default().parking()
        };
        let (c_io, s_io) = tokio::io::duplex(1 << 20);
        let (c_codec, _) = client_codec();
        let (client2, _) = muxcore::Session::new(c_io, c_codec, false, tuning, "c2");
        let (server2, accept2) =
            muxcore::Session::new(s_io, server_codec(false), true, tuning, "s2");
        let user_park_budget = Arc::new(UserBudget::new(
            4 * u64::from(INITIAL_WINDOW),
            u64::from(INITIAL_WINDOW),
        ));
        server2.park_against(global_budget);
        server2.set_user_budget(user_park_budget.clone());
        let mut accept2 = accept2.unwrap();

        let mut c_streams = Vec::new();
        let mut s_streams = Vec::new();
        for _ in 0..2 {
            let mut cs = client2.open().await.unwrap();
            cs.write_all(&vec![0x55; 1024]).await.unwrap();
            let ss = timeout(Duration::from_secs(2), accept2.recv())
                .await
                .unwrap()
                .unwrap();
            c_streams.push(cs);
            s_streams.push(ss);
        }

        // After stall_timeout (1s), only 1 stream fits in the per-user parked cap.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(user_park_budget.parked_held(), u64::from(INITIAL_WINDOW));
        assert_eq!(global_budget.held(), u64::from(INITIAL_WINDOW));

        // After max_park_duration (2s), the parked stream expires and releases both budgets.
        timeout(Duration::from_secs(4), async {
            while user_park_budget.parked_held() != 0 || global_budget.held() != 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("parked stream must expire after max_park_duration");
        drop(s_streams);
        drop(c_streams);
    }

    fn client_codec() -> (Arc<Sail>, PaddingCell) {
        let cell: PaddingCell = Arc::new(RwLock::new(Arc::new(codec::default_scheme())));
        (
            Arc::new(Sail {
                role: Role::Client(cell.clone()),
            }),
            cell,
        )
    }

    fn server_codec(send_scheme: bool) -> Arc<Sail> {
        Arc::new(Sail {
            role: Role::server(Arc::new(codec::default_scheme()), send_scheme),
        })
    }

    #[tokio::test]
    async fn settings_confirmation_and_unconfirmed_close() {
        // Server closes before sending SETTINGS -> client reports
        // "authentication not confirmed".
        let (c_io, s_io) = tokio::io::duplex(4096);
        let (c_codec, _) = client_codec();
        let (client, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c");
        drop(s_io);
        let mut s = client.open().await.unwrap();
        let mut buf = [0u8; 1];
        let err = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("authentication not confirmed"),
            "{}",
            err
        );
        assert!(!client.confirmed());

        // Real server sends SETTINGS via preface -> client confirms and
        // records server's max_streams.
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let (c_codec, _) = client_codec();
        let (client, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c");
        let (_server, _acc) =
            muxcore::Session::new(s_io, server_codec(false), true, Tuning::default(), "s");
        timeout(Duration::from_secs(2), async {
            while !client.confirmed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("client should confirm via SETTINGS");
        assert_eq!(client.stream_limit(), usize::from(codec::MAX_STREAMS));
    }

    #[tokio::test]
    async fn goaway_keeps_old_streams_and_marks_unprocessed_above_last_id() {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let (c_codec, _) = client_codec();
        let (client, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c");
        let (server, accept) =
            muxcore::Session::new(s_io, server_codec(false), true, Tuning::default(), "s");
        let mut accept = accept.unwrap();

        // Stream 1 is accepted by the server.
        let mut s1 = client.open().await.unwrap();
        s1.write_all(b"ping").await.unwrap();
        let mut srv1 = timeout(Duration::from_secs(2), accept.recv())
            .await
            .unwrap()
            .unwrap();
        let mut got = [0u8; 4];
        srv1.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");

        // Server sends GOAWAY(last_id=1). Existing stream 1 keeps working,
        // while client marks session non-reusable.
        server.go_away(Alert::ShuttingDown);
        timeout(Duration::from_secs(2), async {
            while client.is_reusable() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("client should retire on GOAWAY");

        srv1.write_all(b"pong").await.unwrap();
        let mut reply = [0u8; 4];
        s1.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        // Inject a synthetic GOAWAY(last_id=1) while client has stream 2 open:
        // stream 2 must fail with Unprocessed.
        let (c_io, mut raw_server) = tokio::io::duplex(64 * 1024);
        let (c_codec, _) = client_codec();
        let (client2, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c2");
        raw_server
            .write_all(&codec::settings_frame(codec::MAX_STREAMS, None))
            .await
            .unwrap();
        let _s1 = client2.open().await.unwrap();
        let mut s2 = client2.open().await.unwrap();
        raw_server
            .write_all(&codec::go_away_frame(1, Alert::ShuttingDown))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        let err = timeout(Duration::from_secs(2), s2.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            muxcore::is_unprocessed(&err),
            "expected Unprocessed, got {err}"
        );
    }

    #[tokio::test]
    async fn alert_closes_session_with_reason() {
        let (c_io, mut raw_server) = tokio::io::duplex(64 * 1024);
        let (c_codec, _) = client_codec();
        let (client, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c");
        raw_server
            .write_all(&codec::settings_frame(codec::MAX_STREAMS, None))
            .await
            .unwrap();
        let mut s = client.open().await.unwrap();
        raw_server
            .write_all(&codec::alert_frame(Alert::ShuttingDown, "draining"))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        let err = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("shutting down") && err.to_string().contains("draining"),
            "{}",
            err
        );
    }

    #[tokio::test]
    async fn stream_id_exhaustion_retires_session() {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let (c_codec, _) = client_codec();
        let (client, _) = muxcore::Session::new(c_io, c_codec, false, Tuning::default(), "c");
        let (_server, accept) =
            muxcore::Session::new(s_io, server_codec(false), true, Tuning::default(), "s");
        let mut accept = accept.unwrap();

        client.skip_ids_to(u16::MAX as u32);
        let mut last = client.open().await.unwrap();
        assert_eq!(last.id(), u16::MAX as u32);
        // Session retired after handing out 0xFFFF.
        assert!(!client.is_reusable());
        let err = client.open().await.err().expect("stream ids exhausted");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // The last stream itself still works cleanly.
        last.write_all(b"ok").await.unwrap();
        let mut srv = timeout(Duration::from_secs(2), accept.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv.id(), u16::MAX as u32);
        let mut got = [0u8; 2];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
    }

    #[tokio::test]
    async fn data_after_fin_resets_only_that_stream() {
        let (mut raw_client, s_io) = tokio::io::duplex(64 * 1024);
        let s_codec = server_codec(false);
        let (_server, accept) =
            muxcore::Session::new(s_io, s_codec.clone(), true, Tuning::default(), "s");
        let mut accept = accept.unwrap();

        // Open stream 1, send data, FIN, then illegal DATA after FIN.
        raw_client.write_all(&s_codec.open(1, b"hi")).await.unwrap();
        raw_client.write_all(&s_codec.fin(1)).await.unwrap();
        raw_client
            .write_all(&s_codec.data(1, b"after-fin"))
            .await
            .unwrap();
        // Open stream 2 on the same session: it must still work.
        raw_client.write_all(&s_codec.open(2, b"ok")).await.unwrap();

        let _srv1 = timeout(Duration::from_secs(2), accept.recv())
            .await
            .unwrap()
            .unwrap();
        let mut srv2 = timeout(Duration::from_secs(2), accept.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv2.id(), 2);
        let mut got = [0u8; 2];
        srv2.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");

        // Verify the server sent RST(1) on the wire without closing the session.
        let mut buf = vec![0u8; 4096];
        let n = timeout(Duration::from_secs(2), raw_client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let mut decoder = client_codec().0.decoder(false);
        let mut raw = bytes::BytesMut::from(&buf[..n]);
        let mut events = Vec::new();
        while let Some(ev) = decoder.decode(&mut raw).unwrap() {
            events.push(ev);
        }
        assert!(
            events.contains(&muxcore::Event::Reset(1)),
            "expected Reset(1), got {:?}",
            events
        );
    }

    #[tokio::test]
    async fn stream_over_max_streams_is_refused_with_busy_status_alone() {
        let (mut raw_client, s_io) = tokio::io::duplex(256 * 1024);
        let s_codec = server_codec(false);
        let (server, accept) =
            muxcore::Session::new(s_io, s_codec.clone(), true, Tuning::default(), "s");
        let mut accept = accept.unwrap();

        // Open MAX_STREAMS concurrent streams and hold them open.
        let mut held = Vec::with_capacity(usize::from(codec::MAX_STREAMS));
        for id in 1..=u32::from(codec::MAX_STREAMS) {
            raw_client.write_all(&s_codec.open(id, b"")).await.unwrap();
        }
        for _ in 0..codec::MAX_STREAMS {
            held.push(
                timeout(Duration::from_secs(5), accept.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }

        // Stream MAX_STREAMS + 1 must be refused alone with Status::Busy + RST,
        // without closing the session.
        let overflow_id = u32::from(codec::MAX_STREAMS) + 1;
        raw_client
            .write_all(&s_codec.open(overflow_id, b""))
            .await
            .unwrap();

        let mut decoder = client_codec().0.decoder(false);
        let mut raw = bytes::BytesMut::new();
        let mut got_busy = false;
        let mut got_reset = false;
        timeout(Duration::from_secs(3), async {
            let mut tmp = [0u8; 4096];
            while !(got_busy && got_reset) {
                let n = raw_client.read(&mut tmp).await.unwrap();
                assert!(n > 0, "session closed unexpectedly");
                raw.extend_from_slice(&tmp[..n]);
                while let Some(ev) = decoder.decode(&mut raw).unwrap() {
                    if ev
                        == muxcore::Event::Data(
                            overflow_id,
                            bytes::Bytes::copy_from_slice(&[Status::Busy as u8]),
                        )
                    {
                        got_busy = true;
                    }
                    if ev == muxcore::Event::Reset(overflow_id) {
                        got_reset = true;
                    }
                }
            }
        })
        .await
        .expect("overflow stream should receive Status::Busy and RST");
        assert!(!server.is_closed());
        drop(held);
    }
}
