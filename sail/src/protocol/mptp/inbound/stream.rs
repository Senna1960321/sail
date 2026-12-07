use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use crate::protocol::mptp::mptp_conn::{
    protocol::{Address, HandshakeRequest, CMD_UDP},
    stream::MAX_SUB_CONNECTIONS,
    MptpDatagram, MptpStream,
};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, Sender};
use uuid::Uuid;

use crate::{
    adapter::{AnyInboundTransport, AnyStream, InboundStreamHandler, InboundTransport},
    session::{DatagramSource, Session, SocksAddr, StreamId},
};

/// Maximum buffered bytes while parsing an MPTP handshake header (the longest
/// valid `HandshakeRequest` is 277 bytes).
const MAX_HANDSHAKE_BYTES: usize = 512;

struct SubPermit(Arc<AtomicUsize>);

impl Drop for SubPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PrefixedStream<S> {
    stream: S,
    prefix: BytesMut,
    _permit: SubPermit,
}

impl<S> PrefixedStream<S> {
    fn new(stream: S, prefix: BytesMut, permit: SubPermit) -> Self {
        Self {
            stream,
            prefix,
            _permit: permit,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let len = std::cmp::min(buf.remaining(), self.prefix.len());
            buf.put_slice(&self.prefix[..len]);
            self.prefix.advance(len);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct SessionEntry<S> {
    tx: Sender<(S, Option<Uuid>)>,
    active_subs: Arc<AtomicUsize>,
}

impl<S> Clone for SessionEntry<S> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            active_subs: self.active_subs.clone(),
        }
    }
}

/// The live sessions by connection ID, each with where its sub-connections go.
type Sessions<S> = Arc<RwLock<HashMap<Uuid, SessionEntry<S>>>>;

struct TrackedMptpStream<S> {
    inner: MptpStream<S>,
    cid: Uuid,
    sessions: Sessions<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TrackedMptpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TrackedMptpStream<S> {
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

impl<S> Drop for TrackedMptpStream<S> {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.sessions.write() {
            sessions.remove(&self.cid);
            tracing::debug!("MPTP session {} removed", self.cid);
        }
    }
}

pub struct Handler {
    sessions: Sessions<PrefixedStream<AnyStream>>,
}

impl Default for Handler {
    fn default() -> Self {
        Self::new()
    }
}

impl Handler {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        mut sess: Session,
        mut stream: AnyStream,
    ) -> io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound stream");
        let mut buf = BytesMut::with_capacity(MAX_HANDSHAKE_BYTES + 1);

        // Read handshake bounded to MAX_HANDSHAKE_BYTES + 1 so an uncompleted
        // header over 512 bytes is rejected immediately as InvalidData.
        loop {
            let limit = (MAX_HANDSHAKE_BYTES + 1).saturating_sub(buf.len());
            if limit == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MPTP handshake header exceeds 512 bytes",
                ));
            }
            let n = (&mut stream).take(limit as u64).read_buf(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during handshake",
                ));
            }

            // Try to decode
            let mut buf_copy = buf.clone();
            match HandshakeRequest::decode(&mut buf_copy) {
                Ok(Some(req)) => {
                    let consumed = buf.len() - buf_copy.len();
                    buf.advance(consumed);

                    let remaining = buf; // This is the prefix for the stream

                    let mut sessions = self
                        .sessions
                        .write()
                        .map_err(|_| io::Error::other("Lock poisoned"))?;

                    if let Some(entry) = sessions.get(&req.cid).cloned() {
                        drop(sessions);
                        if entry
                            .active_subs
                            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                (cur < MAX_SUB_CONNECTIONS).then_some(cur + 1)
                            })
                            .is_err()
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "MPTP session sub-connection limit exceeded",
                            ));
                        }
                        let permit = SubPermit(entry.active_subs.clone());
                        let prefixed_stream = PrefixedStream::new(stream, remaining, permit);
                        tracing::debug!("Joining existing MPTP session: {}", req.cid);
                        match entry.tx.try_send((prefixed_stream, Some(req.cid))) {
                            Ok(()) => return Ok(InboundTransport::Empty),
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    "MPTP session sub-connection queue full",
                                ));
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                tracing::warn!("MPTP session {} channel closed", req.cid);
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionAborted,
                                    "Session closed",
                                ));
                            }
                        }
                    }

                    tracing::info!("New MPTP session: {}", req.cid);
                    let (tx, rx) = mpsc::channel(MAX_SUB_CONNECTIONS);
                    let active_subs = Arc::new(AtomicUsize::new(1));
                    sessions.insert(
                        req.cid,
                        SessionEntry {
                            tx: tx.clone(),
                            active_subs: active_subs.clone(),
                        },
                    );
                    drop(sessions);

                    let permit = SubPermit(active_subs);
                    let prefixed_stream = PrefixedStream::new(stream, remaining, permit);
                    let _ = tx.try_send((prefixed_stream, Some(req.cid)));

                    let mptp_stream = MptpStream::new_with_receiver(rx);
                    let tracked_stream = TrackedMptpStream {
                        inner: mptp_stream,
                        cid: req.cid,
                        sessions: self.sessions.clone(),
                    };

                    match req.dst_addr {
                        Address::Ipv4(ip) => {
                            sess.destination = SocksAddr::from((ip, req.dst_port));
                        }
                        Address::Ipv6(ip) => {
                            sess.destination = SocksAddr::from((ip, req.dst_port));
                        }
                        Address::Domain(domain) => {
                            sess.destination = SocksAddr::try_from((domain, req.dst_port))
                                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                        }
                    }

                    if req.cmd == CMD_UDP {
                        let stream_id = StreamId::Uuid(req.cid);
                        let dgram_src = DatagramSource::new(sess.source, Some(stream_id));
                        let mptp_datagram =
                            MptpDatagram::new_with_source(tracked_stream, dgram_src);
                        return Ok(InboundTransport::Datagram(
                            Box::new(mptp_datagram),
                            Some(sess),
                        ));
                    }

                    return Ok(InboundTransport::Stream(Box::new(tracked_stream), sess));
                }
                Ok(None) => {
                    if buf.len() > MAX_HANDSHAKE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "MPTP handshake header exceeds 512 bytes",
                        ));
                    }
                    continue;
                }
                Err(e) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::mptp::mptp_conn::protocol::{CMD_CONNECT, VER};
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn rejects_oversize_incomplete_handshake_and_caps_sub_connections_at_16() {
        let handler = Handler::new();

        // 1. >512B malformed/oversize handshake payload -> `InvalidData`
        let (mut bad_client, bad_server) = tokio::io::duplex(2048);
        let raw = vec![0x99u8; 600];
        bad_client.write_all(&raw).await.unwrap();
        let err = match handler
            .handle(Session::default(), Box::new(bad_server))
            .await
        {
            Ok(_) => panic!("expected InvalidData"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Single session accepts up to 16 sub-connections and rejects the 17th.
        let cid = Uuid::new_v4();
        let make_handshake = || {
            let req = HandshakeRequest {
                ver: VER,
                cid,
                cmd: CMD_CONNECT,
                dst_addr: Address::Ipv4("127.0.0.1".parse().unwrap()),
                dst_port: 80,
            };
            let mut b = BytesMut::new();
            req.encode(&mut b);
            b.freeze()
        };
        let hs = make_handshake();
        let mut client_ends = Vec::new();
        let mut primary = None;
        for i in 0..MAX_SUB_CONNECTIONS {
            let (mut c, s) = tokio::io::duplex(1024);
            c.write_all(&hs).await.unwrap();
            client_ends.push(c);
            let res = handler
                .handle(Session::default(), Box::new(s))
                .await
                .unwrap();
            if i == 0 {
                match res {
                    InboundTransport::Stream(st, _) => primary = Some(st),
                    _ => panic!("expected primary stream"),
                }
            } else {
                assert!(matches!(res, InboundTransport::Empty));
            }
        }
        let (mut c17, s17) = tokio::io::duplex(1024);
        c17.write_all(&hs).await.unwrap();
        let err17 = match handler.handle(Session::default(), Box::new(s17)).await {
            Ok(_) => panic!("17th sub-connection must be rejected"),
            Err(e) => e,
        };
        assert_eq!(err17.kind(), io::ErrorKind::ConnectionRefused);
        drop((primary, client_ends));
    }
}
