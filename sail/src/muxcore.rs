//! Streams over one connection, for a host that runs links of its own:
//! sail's stream multiplexer, the one its yamux, smux, amux and AnyTLS are
//! built on (feature `muxcore`).
//!
//! A [`Session`] runs over any `AsyncRead + AsyncWrite`: a client opens
//! streams on it, a server accepts them ([`Incoming`]). Active streams share
//! each write batch by deficit round-robin so a heavy stream does not hold
//! short ones behind its backlog, and lock-free session gauges
//! ([`Session::queued_send_bytes`], [`Session::blocked_writers`],
//! [`Session::unacked_streams`]) report congestion on the connection
//! without locking the session. A stream reset or dropped early is reset
//! alone and its session goes on; no more than [`MAX_UNACKED`] streams the
//! peer has not acknowledged are open at once, as hashicorp/yamux takes
//! them; every buffer is bounded. docs/embed.md says what holds.
//!
//! What only grows here, as in `sail::embed`: the types (`non_exhaustive`)
//! and the functions. A break raises the minor version before 1.0, and is
//! in the release notes.
//!
//! ```
//! use sail::muxcore::{Config, Protocol, Session};
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> std::io::Result<()> {
//! let (near, far) = tokio::io::duplex(64 << 10);
//!
//! // The server echoes each stream it accepts.
//! let (_server, mut incoming) = Session::server(far, Config::new(Protocol::Yamux));
//! tokio::spawn(async move {
//!     while let Some(mut stream) = incoming.accept().await {
//!         tokio::spawn(async move {
//!             let mut data = Vec::new();
//!             stream.read_to_end(&mut data).await?;
//!             stream.write_all(&data).await?;
//!             stream.shutdown().await
//!         });
//!     }
//! });
//!
//! let client = Session::client(near, Config::new(Protocol::Yamux).label("node-2"));
//! let mut stream = client.open().await?;
//! stream.write_all(b"ping").await?;
//! stream.shutdown().await?;
//! let mut echoed = Vec::new();
//! stream.read_to_end(&mut echoed).await?;
//! assert_eq!(echoed, b"ping");
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::runtime::options::{Profile, RuntimeOptions};
use crate::transport::muxcore::{yamux::Yamux, Codec, Tuning};

pub use crate::transport::muxcore::{Session, Stream, INITIAL_WINDOW, MAX_STREAMS, MAX_UNACKED};

/// The protocol a session speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// yamux, as hashicorp/yamux speaks it: windows of `INITIAL_WINDOW`
    /// that grow as a stream is read, half-close, and streams acknowledged
    /// as the peer accepts them.
    Yamux,
}

impl Protocol {
    fn codec(self) -> Arc<dyn Codec> {
        match self {
            Protocol::Yamux => Arc::new(Yamux),
        }
    }
}

/// How a session runs: `Config::new(protocol)`, then its setters.
#[derive(Debug, Clone)]
pub struct Config {
    protocol: Protocol,
    tuning: Tuning,
    label: Arc<str>,
}

impl Config {
    /// `protocol` as sail's desktop profile runs it: windows that grow to
    /// 16 MiB, streams reset after 60 s with data nothing reads.
    pub fn new(protocol: Protocol) -> Self {
        Config {
            protocol,
            tuning: Tuning::from(&RuntimeOptions::profile(Profile::Desktop)),
            label: Arc::from("host"),
        }
    }

    /// The largest a stream's receive window grows to: what one stream
    /// may hold unread, and how fast it goes over a long link. No less
    /// than `INITIAL_WINDOW`.
    pub fn window_max(mut self, bytes: u32) -> Self {
        self.tuning.window_max = bytes.max(INITIAL_WINDOW);
        self
    }

    /// A stream whose received data nothing reads for this long is reset,
    /// alone, so that it holds up neither the session nor its memory. No
    /// less than a second.
    pub fn stall_timeout(mut self, timeout: Duration) -> Self {
        self.tuning.stall_timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Who the session serves, in sail's logs: `host` by default.
    pub fn label(mut self, label: &str) -> Self {
        self.label = Arc::from(label);
        self
    }
}

/// The streams a server's peer opens, in the order it opens them.
pub struct Incoming(mpsc::UnboundedReceiver<Stream>);

impl Incoming {
    /// The next stream the peer opens; `None` once the session has ended
    /// or its `Session` was dropped.
    pub async fn accept(&mut self) -> Option<Stream> {
        self.0.recv().await
    }
}

impl Session {
    /// A client's session over `conn`, which opens streams. Its task runs
    /// on the current tokio runtime, the host's, until the connection ends,
    /// `close()`, or the last of its streams is done once it is dropped.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime with I/O and timers enabled.
    pub fn client<S>(conn: S, config: Config) -> Session
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        Self::host(conn, config, false).0
    }

    /// A server's session over `conn`, and the streams its peer opens. Its
    /// task runs as a client's does.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime with I/O and timers enabled.
    pub fn server<S>(conn: S, config: Config) -> (Session, Incoming)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (session, accept) = Self::host(conn, config, true);
        let accept = accept.expect("a server's session gets the streams its peer opens");
        (session, Incoming(accept))
    }

    fn host<S>(
        conn: S,
        config: Config,
        server: bool,
    ) -> (Session, Option<mpsc::UnboundedReceiver<Stream>>)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (session, accept, driver) = Self::start(
            conn,
            config.protocol.codec(),
            server,
            config.tuning,
            config.label,
        );
        // The host's session, not an instance's: no instance's stop is to
        // end it.
        #[allow(clippy::disallowed_methods)]
        tokio::spawn(driver);
        (session, accept)
    }
}

/// Process-wide multiplex transport counters, including AnyTLS. These are
/// monitoring snapshots; they never participate in routing or admission.
pub use crate::transport::muxcore::stats::{snapshot as stats, Snapshot as Stats};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_server_accepts_what_a_client_opens_until_the_client_goes() {
        let (near, far) = tokio::io::duplex(64 << 10);
        let (_server, mut incoming) = Session::server(far, Config::new(Protocol::Yamux));
        let client = Session::client(near, Config::new(Protocol::Yamux));
        let mut opened = client.open().await.unwrap();
        opened.write_all(b"one").await.unwrap();
        let mut accepted = incoming.accept().await.unwrap();
        let mut got = [0u8; 3];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"one");
        drop(opened);
        drop(accepted);
        client.close();
        assert!(incoming.accept().await.is_none());
    }

    #[test]
    fn a_config_keeps_windows_and_stalls_within_bounds() {
        let config = Config::new(Protocol::Yamux)
            .window_max(1)
            .stall_timeout(Duration::ZERO);
        assert_eq!(config.tuning.window_max, INITIAL_WINDOW);
        assert_eq!(config.tuning.stall_timeout, Duration::from_secs(1));
    }

    struct Gate {
        open: bool,
        pending_writes: usize,
        waker: Option<std::task::Waker>,
    }

    /// A connection whose write side returns `Poll::Pending` while its gate
    /// is closed, waking the writer once opened.
    struct GatedConn {
        io: tokio::io::DuplexStream,
        gate: Arc<std::sync::Mutex<Gate>>,
    }

    impl AsyncRead for GatedConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for GatedConn {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            {
                let mut g = self.gate.lock().unwrap();
                if !g.open {
                    g.pending_writes += 1;
                    g.waker = Some(cx.waker().clone());
                    return std::task::Poll::Pending;
                }
            }
            std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    async fn wait_until(cond: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !cond() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("condition was not met in time");
    }

    #[tokio::test]
    async fn backpressure_gauges_track_inflight_batches_blocked_writers_and_cleanup() {
        // 1. Stream-level window exhaustion on an unblocked link is not
        //    session send-buffer congestion.
        let (near, far) = tokio::io::duplex(512 << 10);
        let (_server, mut incoming) = Session::server(far, Config::new(Protocol::Yamux));
        let client = Session::client(near, Config::new(Protocol::Yamux));
        let mut s_win = client.open().await.unwrap();
        s_win
            .write_all(&vec![1u8; INITIAL_WINDOW as usize])
            .await
            .unwrap();
        let _accepted_unread = incoming.accept().await.unwrap();
        wait_until(|| client.unacked_streams() == 0 && client.queued_send_bytes() == 0).await;
        let win_blocked = tokio::spawn(async move {
            let _ = s_win.write(&[2u8; 1024]).await;
            s_win
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(client.queued_send_bytes(), 0);
        assert_eq!(
            client.blocked_writers(),
            0,
            "a stream waiting on its peer's window must not count as session send backpressure"
        );
        win_blocked.abort();
        client.close();

        // 2. Paused underlying `AsyncWrite`: in-flight batch, blocked
        //    writers, unacked opens, early stream drop, and full drain.
        let (near, far) = tokio::io::duplex(2 << 20);
        let gate = Arc::new(std::sync::Mutex::new(Gate {
            open: false,
            pending_writes: 0,
            waker: None,
        }));
        let gated = GatedConn {
            io: near,
            gate: gate.clone(),
        };
        let (_server, mut incoming) = Session::server(far, Config::new(Protocol::Yamux));
        let drain_server = tokio::spawn(async move {
            while let Some(mut stream) = incoming.accept().await {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                });
            }
        });
        let client = Session::client(gated, Config::new(Protocol::Yamux));
        wait_until(|| gate.lock().unwrap().pending_writes > 0).await;
        // Initial control ping alone does not count as stream send backlog.
        assert_eq!(client.queued_send_bytes(), 0);
        assert_eq!(client.blocked_writers(), 0);
        assert_eq!(client.unacked_streams(), 0);

        // Open a second gated session after initial ping flushed so the very
        // first stream batch itself sits in-flight inside `write_all`.
        client.close();
        drain_server.abort();

        let (near, far) = tokio::io::duplex(2 << 20);
        let gate = Arc::new(std::sync::Mutex::new(Gate {
            open: true,
            pending_writes: 0,
            waker: None,
        }));
        let gated = GatedConn {
            io: near,
            gate: gate.clone(),
        };
        let (_server, mut incoming) = Session::server(far, Config::new(Protocol::Yamux));
        let drain_server = tokio::spawn(async move {
            while let Some(mut stream) = incoming.accept().await {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                });
            }
        });
        let client = Session::client(gated, Config::new(Protocol::Yamux));
        // Let the initial ping settle, then freeze the link.
        let mut warm = client.open().await.unwrap();
        warm.write_all(b"ok").await.unwrap();
        wait_until(|| client.unacked_streams() == 0 && client.queued_send_bytes() == 0).await;
        drop(warm);
        wait_until(|| client.queued_send_bytes() == 0).await;
        {
            let mut g = gate.lock().unwrap();
            g.open = false;
            g.pending_writes = 0;
        }

        // Single 32 KiB write: `write_loop` drains the memory queue into its
        // local batch and blocks in `GatedConn::poll_write`, yet
        // `queued_send_bytes()` still reports the in-flight batch.
        let mut s1 = client.open().await.unwrap();
        s1.write_all(&vec![3u8; 32 << 10]).await.unwrap();
        wait_until(|| gate.lock().unwrap().pending_writes > 0).await;
        let inflight = client.queued_send_bytes();
        assert!(
            inflight > (32 << 10),
            "in-flight write batch must stay counted in queued_send_bytes (got {})",
            inflight
        );
        assert_eq!(client.unacked_streams(), 1);
        assert_eq!(client.blocked_writers(), 0);

        // Fill past `OUT_SOFT_LIMIT` (1 MiB) across streams so writers block
        // on session send-buffer backpressure while still holding send window.
        s1.write_all(&vec![3u8; 224 << 10]).await.unwrap();
        let mut fillers = Vec::new();
        for _ in 0..3 {
            let mut s = client.open().await.unwrap();
            s.write_all(&vec![4u8; 256 << 10]).await.unwrap();
            fillers.push(s);
        }
        let s5 = client.open().await.unwrap();
        let s6 = client.open().await.unwrap();
        assert_eq!(client.unacked_streams(), 6);
        let w5 = tokio::spawn(async move {
            let mut s = s5;
            // First 32 KiB enters the ring; the second hits `OUT_SOFT_LIMIT`.
            s.write_all(&vec![5u8; 64 << 10]).await.unwrap();
            s
        });
        let w6 = tokio::spawn(async move {
            let mut s = s6;
            s.write_all(&vec![6u8; 64 << 10]).await.unwrap();
            s
        });
        wait_until(|| client.blocked_writers() == 2).await;
        let peak_queued = client.queued_send_bytes();
        assert!(peak_queued >= (1 << 20), "queued={}", peak_queued);

        // Aborting `w6` drops `s6` before its `SYN` ever left the queue:
        // blocked_writers, unacked_streams and its unsent bytes drop at once
        // even while the underlying connection is still `Poll::Pending`.
        w6.abort();
        let _ = w6.await;
        assert_eq!(client.blocked_writers(), 1);
        assert_eq!(client.unacked_streams(), 5);
        assert!(client.queued_send_bytes() < peak_queued);

        // Unpause the underlying connection: everything drains and zeroes cleanly.
        {
            let mut g = gate.lock().unwrap();
            g.open = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
        let s5 = w5.await.unwrap();
        drop((s1, fillers, s5));
        wait_until(|| {
            client.queued_send_bytes() == 0
                && client.blocked_writers() == 0
                && client.unacked_streams() == 0
                && client.num_streams() == 0
        })
        .await;
        client.close();
        drain_server.abort();

        // 3. Explicit `Session::close()` while blocked zeroes every gauge immediately.
        let (near, _far) = tokio::io::duplex(64 << 10);
        let gate = Arc::new(std::sync::Mutex::new(Gate {
            open: false,
            pending_writes: 0,
            waker: None,
        }));
        let client = Session::client(
            GatedConn {
                io: near,
                gate: gate.clone(),
            },
            Config::new(Protocol::Yamux),
        );
        let mut live = Vec::new();
        for _ in 0..4 {
            let mut s = client.open().await.unwrap();
            s.write_all(&vec![9u8; 256 << 10]).await.unwrap();
            live.push(s);
        }
        let blocked = client.open().await.unwrap();
        let blocked_task = tokio::spawn(async move {
            let mut s = blocked;
            let _ = s.write_all(&vec![9u8; 64 << 10]).await;
            s
        });
        wait_until(|| client.blocked_writers() == 1).await;
        assert!(client.queued_send_bytes() > (1 << 20));
        assert_eq!(client.unacked_streams(), 5);
        client.close();
        assert!(client.is_closed());
        assert_eq!(client.queued_send_bytes(), 0);
        assert_eq!(client.blocked_writers(), 0);
        assert_eq!(client.unacked_streams(), 0);
        let _ = blocked_task.await;
        drop(live);
    }
}
