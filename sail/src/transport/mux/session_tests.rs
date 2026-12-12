//! smux and yamux sessions against each other, over a pipe.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::transport::muxcore::yamux::Yamux;
use crate::transport::muxcore::{Codec, Session, Tuning, MAX_UNACKED};

use super::smux::Smux;

#[derive(Clone, Copy)]
enum Flavor {
    Smux,
    Yamux,
}

impl Flavor {
    fn codec(self) -> Arc<dyn Codec> {
        match self {
            Flavor::Smux => Arc::new(Smux),
            Flavor::Yamux => Arc::new(Yamux),
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// Streams echo on the server; each client stream sends `size` bytes
/// and reads them back.
async fn echo(flavor: Flavor, streams: usize, size: usize) {
    let (a, b) = tokio::io::duplex(64 << 10);
    let (client, _) = Session::new(a, flavor.codec(), false, Tuning::default(), "test");
    let (_server, accept) = Session::new(b, flavor.codec(), true, Tuning::default(), "test");
    let mut accept = accept.unwrap();
    tokio::spawn(async move {
        while let Some(stream) = accept.recv().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
                // smux cannot half-close: keep the stream until the
                // client is done with it.
                tokio::time::sleep(Duration::from_millis(500)).await;
            });
        }
    });
    let mut tasks = Vec::new();
    for i in 0..streams {
        let stream = client.open().await.unwrap();
        tasks.push(tokio::spawn(async move {
            let data: Vec<u8> = (0..size).map(|j| (i + j) as u8).collect();
            let (mut r, mut w) = tokio::io::split(stream);
            let expected = data.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&data).await.unwrap();
                w
            });
            let mut got = vec![0u8; size];
            r.read_exact(&mut got).await.unwrap();
            assert!(got == expected, "stream {} garbled", i);
            drop(writer.await.unwrap());
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[test]
fn smux_streams_carry_data_both_ways() {
    runtime().block_on(echo(Flavor::Smux, 16, 300 << 10));
}

#[test]
fn yamux_streams_carry_more_than_a_window() {
    runtime().block_on(echo(Flavor::Yamux, 16, 1 << 20));
}

#[test]
fn yamux_half_close_and_reset() {
    runtime().block_on(async {
        let (a, b) = tokio::io::duplex(64 << 10);
        let (client, _) = Session::new(a, Flavor::Yamux.codec(), false, Tuning::default(), "test");
        let (_server, accept) =
            Session::new(b, Flavor::Yamux.codec(), true, Tuning::default(), "test");
        let mut accept = accept.unwrap();
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut served = accept.recv().await.unwrap();
        let mut got = Vec::new();
        served.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping");
        // Still writable after the client finished.
        served.write_all(b"pong").await.unwrap();
        served.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"pong");
        // Dropped before the peer finished: reset.
        let stream = client.open().await.unwrap();
        let mut served = accept.recv().await.unwrap();
        drop(stream);
        let err = served.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(client.num_streams(), 1);
    });
}

/// smux cannot half-close: a stream shut down is over both ways, and the
/// peer reads its end, as sing-box closes a connection that cannot
/// half-close. Left open, a relay would wait on a peer that never hears
/// the end.
#[test]
fn smux_shutdown_ends_the_stream() {
    runtime().block_on(async {
        let (a, b) = tokio::io::duplex(64 << 10);
        let (client, _) = Session::new(a, Flavor::Smux.codec(), false, Tuning::default(), "test");
        let (_server, accept) =
            Session::new(b, Flavor::Smux.codec(), true, Tuning::default(), "test");
        let mut accept = accept.unwrap();
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut served = accept.recv().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), served.read_to_end(&mut got))
            .await
            .expect("the peer never heard the end")
            .unwrap();
        assert_eq!(got, b"ping");
        let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0u8; 4]))
            .await
            .expect("still open the other way")
            .unwrap();
        assert_eq!(n, 0);
    });
}

#[test]
fn a_closed_connection_fails_the_streams() {
    runtime().block_on(async {
        let (a, b) = tokio::io::duplex(64 << 10);
        let (client, _) = Session::new(a, Flavor::Smux.codec(), false, Tuning::default(), "test");
        let mut stream = client.open().await.unwrap();
        drop(b);
        let err = stream.read(&mut [0u8; 4]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(client.is_closed());
        assert!(client.open().await.is_err());
    });
}

/// Without half-close, a client's stream dropped before the peer finished
/// it retires its session: what the peer sent it is still on its way,
/// ahead of what a new stream would get. The session takes no new streams,
/// the others go on, and it ends with the last. A stream the peer ended
/// leaves it reusable, and so does any stream on a server's session.
#[test]
fn an_abrupt_end_retires_a_smux_session() {
    runtime().block_on(async {
        let flavor = Flavor::Smux;
        let (a, b) = tokio::io::duplex(64 << 10);
        let (client, _) = Session::new(a, flavor.codec(), false, Tuning::default(), "test");
        let (server, accept) = Session::new(b, flavor.codec(), true, Tuning::default(), "test");
        let mut accept = accept.unwrap();
        // Finished by the peer before it is dropped on the server, while
        // the client has not finished.
        let mut ended = client.open().await.unwrap();
        ended.write_all(b"x").await.unwrap();
        let mut served = accept.recv().await.unwrap();
        served.write_all(b"bye").await.unwrap();
        drop(served);
        let mut got = Vec::new();
        let _ = ended.read_to_end(&mut got).await;
        assert_eq!(got, b"bye");
        drop(ended);
        assert!(
            client.is_reusable(),
            "a stream the peer ended retired the session"
        );
        assert!(
            server.is_reusable(),
            "a server's stream retired its session"
        );
        // Two streams, and one dropped while the peer still sends.
        let mut kept = client.open().await.unwrap();
        kept.write_all(b"k").await.unwrap();
        let mut kept_served = accept.recv().await.unwrap();
        let mut cut = client.open().await.unwrap();
        cut.write_all(b"c").await.unwrap();
        let mut cut_served = accept.recv().await.unwrap();
        cut_served.write_all(b"more").await.unwrap();
        let mut first = [0u8; 4];
        cut.read_exact(&mut first).await.unwrap();
        drop(cut);
        assert!(
            !client.is_reusable(),
            "a stream cut short left the session reusable"
        );
        assert!(!client.is_closed(), "the session ended with a stream open");
        assert!(
            client.open().await.is_err(),
            "a retired session took a new stream"
        );
        kept_served.write_all(b"on").await.unwrap();
        let mut on = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), kept.read_exact(&mut on))
            .await
            .expect("the other stream stopped")
            .unwrap();
        assert_eq!(&on, b"on");
        drop(kept);
        assert!(
            client.is_closed(),
            "a retired session outlived its last stream"
        );
    });
}

/// With half-close, a client's stream dropped while the peer still sends
/// is reset, alone: what the peer sent meanwhile is dropped, and the
/// session goes on, the next stream on it as any other. A stream the peer
/// reset leaves it reusable too.
#[test]
fn a_reset_stream_keeps_a_yamux_session() {
    runtime().block_on(async {
        let (a, b) = tokio::io::duplex(64 << 10);
        let (client, _) = Session::new(a, Flavor::Yamux.codec(), false, Tuning::default(), "test");
        let (_server, accept) =
            Session::new(b, Flavor::Yamux.codec(), true, Tuning::default(), "test");
        let mut accept = accept.unwrap();
        // Reset by the peer.
        let mut ended = client.open().await.unwrap();
        ended.write_all(b"x").await.unwrap();
        drop(accept.recv().await.unwrap());
        let _ = ended.read_to_end(&mut Vec::new()).await;
        drop(ended);
        assert!(
            client.is_reusable(),
            "a stream the peer reset retired the session"
        );
        // Dropped mid-transfer.
        let mut cut = client.open().await.unwrap();
        cut.write_all(b"c").await.unwrap();
        let mut cut_served = accept.recv().await.unwrap();
        let sender = tokio::spawn(async move {
            let chunk = vec![7u8; 16 << 10];
            while cut_served.write_all(&chunk).await.is_ok() {}
        });
        let mut first = [0u8; 4];
        cut.read_exact(&mut first).await.unwrap();
        drop(cut);
        tokio::time::timeout(Duration::from_secs(5), sender)
            .await
            .expect("the peer's stream was not reset")
            .unwrap();
        assert!(client.is_reusable(), "a reset stream retired the session");
        let mut next = client.open().await.unwrap();
        next.write_all(b"next").await.unwrap();
        next.shutdown().await.unwrap();
        let mut served = accept.recv().await.unwrap();
        let mut got = Vec::new();
        served.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"next");
        served.write_all(b"done").await.unwrap();
        served.shutdown().await.unwrap();
        let mut back = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), next.read_to_end(&mut back))
            .await
            .expect("the next stream stopped")
            .unwrap();
        assert_eq!(back, b"done");
        drop(next);
        drop(served);
        assert!(client.is_reusable());
        assert!(!client.is_closed());
    });
}

/// A yamux client opens no more than `MAX_UNACKED` streams the peer has
/// not acknowledged: the next open waits until one of them is, or is gone.
#[test]
fn a_yamux_open_waits_while_256_streams_are_unacknowledged() {
    use tokio::time::timeout;
    runtime().block_on(async {
        let yamux = Flavor::Yamux.codec();
        let (a, b) = tokio::io::duplex(64 << 10);
        let (client, _) = Session::new(a, yamux.clone(), false, Tuning::default(), "test");
        let (mut r, mut peer) = tokio::io::split(b);
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
        });
        let mut streams = Vec::new();
        for _ in 0..MAX_UNACKED {
            let stream = timeout(Duration::from_secs(1), client.open())
                .await
                .expect("an open waited with room");
            streams.push(stream.unwrap());
        }
        let next = client.open();
        tokio::pin!(next);
        assert!(
            timeout(Duration::from_millis(200), next.as_mut())
                .await
                .is_err(),
            "an open past 256 unacknowledged went ahead"
        );
        peer.write_all(&yamux.ack(streams[0].id()).unwrap())
            .await
            .unwrap();
        let _next = timeout(Duration::from_secs(5), next)
            .await
            .expect("an acknowledgement let no open go")
            .unwrap();
        let after = client.open();
        tokio::pin!(after);
        assert!(
            timeout(Duration::from_millis(200), after.as_mut())
                .await
                .is_err(),
            "an acknowledged stream left room twice"
        );
        drop(streams.pop());
        timeout(Duration::from_secs(5), after)
            .await
            .expect("a stream gone let no open go")
            .unwrap();
    });
}

/// A client session over a pipe whose peer writes raw smux frames, and
/// the peer's end to write them on.
async fn raw_smux_peer() -> (Session, tokio::io::WriteHalf<tokio::io::DuplexStream>) {
    let (a, b) = tokio::io::duplex(64 << 10);
    let (client, _) = Session::new(a, Flavor::Smux.codec(), false, Tuning::default(), "test");
    let (mut r, w) = tokio::io::split(b);
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut r, &mut tokio::io::sink()).await;
    });
    (client, w)
}

/// Waits up to five seconds for `done`.
async fn until(done: impl Fn() -> bool) -> bool {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

/// Without half-close the peer never answers this end's FIN: a client's
/// stream shut down and dropped leaves its session reusable, unless data
/// still came after the FIN, or comes once the stream is gone.
#[test]
fn smux_data_past_a_fin_retires_the_session() {
    runtime().block_on(async {
        let smux = Flavor::Smux.codec();
        // Nothing after the FIN.
        let (client, _peer) = raw_smux_peer().await;
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        assert!(
            client.is_reusable(),
            "a stream shut down retired its session"
        );
        // Data after the FIN, while the stream is held.
        let (client, mut peer) = raw_smux_peer().await;
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.shutdown().await.unwrap();
        peer.write_all(&smux.data(stream.id(), b"late"))
            .await
            .unwrap();
        assert!(
            until(|| client.received() >= 4).await,
            "the data never came"
        );
        drop(stream);
        assert!(
            !client.is_reusable(),
            "data past the FIN left the session reusable"
        );
        // Data once the stream is gone: the session, without streams, ends.
        let (client, mut peer) = raw_smux_peer().await;
        let mut stream = client.open().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.shutdown().await.unwrap();
        let id = stream.id();
        drop(stream);
        assert!(client.is_reusable());
        peer.write_all(&smux.data(id, b"late")).await.unwrap();
        assert!(
            until(|| client.is_closed()).await,
            "data for a stream gone left the session open"
        );
    });
}

/// A client and a server session over a pipe, and a stream between them:
/// the client's end, and the server's.
async fn pair(
    flavor: Flavor,
    tuning: Tuning,
) -> (
    Session,
    Session,
    crate::transport::muxcore::Stream,
    crate::transport::muxcore::Stream,
) {
    let (a, b) = tokio::io::duplex(64 << 10);
    let (client, _) = Session::new(a, flavor.codec(), false, tuning, "test");
    let (server, accept) = Session::new(b, flavor.codec(), true, tuning, "test");
    let mut accept = accept.unwrap();
    let mut stream = client.open().await.unwrap();
    // smux opens a stream the peer sees only once it is written to.
    stream.write_all(b"x").await.unwrap();
    let mut served = accept.recv().await.unwrap();
    let mut first = [0u8; 1];
    served.read_exact(&mut first).await.unwrap();
    (client, server, stream, served)
}

/// Writes on `stream` for as long as it takes, and says when writing
/// failed.
fn flood(
    mut stream: crate::transport::muxcore::Stream,
) -> tokio::task::JoinHandle<(tokio::time::Instant, io::Error)> {
    tokio::spawn(async move {
        let chunk = vec![7u8; 16 << 10];
        loop {
            if let Err(e) = stream.write_all(&chunk).await {
                return (tokio::time::Instant::now(), e);
            }
        }
    })
}

/// A stream read a little every 10 s for two minutes is never taken to
/// have stalled, with a window or without.
#[tokio::test(start_paused = true)]
async fn a_slow_but_steady_reader_is_never_reset() {
    for flavor in [Flavor::Smux, Flavor::Yamux] {
        let (_client, _server, stream, mut served) = pair(flavor, Tuning::default()).await;
        let writer = flood(stream);
        let start = tokio::time::Instant::now();
        let mut buf = [0u8; 1024];
        while start.elapsed() < Duration::from_secs(120) {
            tokio::time::sleep(Duration::from_secs(10)).await;
            served.read_exact(&mut buf).await.unwrap();
            assert!(buf.iter().all(|b| *b == 7));
        }
        assert!(!writer.is_finished());
        writer.abort();
    }
}

/// A stream nothing reads is reset once its data has waited the stall
/// timeout, and its peer told.
#[tokio::test(start_paused = true)]
async fn a_stuck_stream_is_reset_after_the_stall_timeout() {
    for flavor in [Flavor::Smux, Flavor::Yamux] {
        let (_client, _server, stream, mut served) = pair(flavor, Tuning::default()).await;
        let start = tokio::time::Instant::now();
        let writer = flood(stream);
        tokio::time::sleep(Duration::from_secs(55)).await;
        assert!(!writer.is_finished());
        let (failed, e) = writer.await.unwrap();
        let after = failed - start;
        assert!(
            after >= Duration::from_secs(60) && after <= Duration::from_secs(66),
            "reset after {:?}",
            after
        );
        let kind = match flavor {
            // No reset in smux: its FIN ends the stream both ways.
            Flavor::Smux => io::ErrorKind::BrokenPipe,
            Flavor::Yamux => io::ErrorKind::ConnectionReset,
        };
        assert_eq!(e.kind(), kind);
        let err = served.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}

/// A thousand streams opened at once, before the server takes any, are
/// all accepted and served.
#[test]
fn a_burst_of_a_thousand_streams_is_all_accepted() {
    for flavor in [Flavor::Smux, Flavor::Yamux] {
        runtime().block_on(async {
            let (a, b) = tokio::io::duplex(64 << 10);
            let (client, _) = Session::new(a, flavor.codec(), false, Tuning::default(), "test");
            let (_server, accept) =
                Session::new(b, flavor.codec(), true, Tuning::default(), "test");
            let mut accept = accept.unwrap();
            let mut clients = Vec::new();
            for i in 0..1000u32 {
                let mut stream = client.open().await.unwrap();
                clients.push(tokio::spawn(async move {
                    stream.write_all(&i.to_be_bytes()).await?;
                    let mut echo = [0u8; 4];
                    stream.read_exact(&mut echo).await?;
                    assert_eq!(u32::from_be_bytes(echo), i);
                    Ok::<_, io::Error>(stream)
                }));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            tokio::spawn(async move {
                while let Some(mut stream) = accept.recv().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4];
                        stream.read_exact(&mut buf).await?;
                        stream.write_all(&buf).await?;
                        std::future::pending::<()>().await;
                        Ok::<_, io::Error>(())
                    });
                }
            });
            let mut served = 0;
            for task in clients {
                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("a stream of the burst was not served")
                    .unwrap()
                    .unwrap();
                served += 1;
            }
            assert_eq!(served, 1000);
        });
    }
}

/// A session whose handle is dropped carries its streams on until they
/// end, then ends.
#[test]
fn a_dropped_session_keeps_its_streams_until_they_end() {
    for flavor in [Flavor::Smux, Flavor::Yamux] {
        runtime().block_on(async {
            let (a, b) = tokio::io::duplex(64 << 10);
            let (client, _) = Session::new(a, flavor.codec(), false, Tuning::default(), "test");
            let (_server, accept) =
                Session::new(b, flavor.codec(), true, Tuning::default(), "test");
            let mut accept = accept.unwrap();
            let mut stream = client.open().await.unwrap();
            stream.write_all(b"x").await.unwrap();
            let mut served = accept.recv().await.unwrap();
            drop(client);
            // The stream goes on both ways.
            let data = vec![3u8; 1 << 20];
            let expected = data.clone();
            let (mut r, mut w) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                w.write_all(&data).await.unwrap();
                w
            });
            let mut got = vec![0u8; 1 + (1 << 20)];
            served.read_exact(&mut got).await.unwrap();
            assert_eq!(&got[1..], &expected[..]);
            served.write_all(b"done").await.unwrap();
            let mut done = [0u8; 4];
            r.read_exact(&mut done).await.unwrap();
            assert_eq!(&done, b"done");
            // Once it ends, so does the session: the server takes no more.
            drop(r.unsplit(writer.await.unwrap()));
            let next = tokio::time::timeout(Duration::from_secs(5), accept.recv())
                .await
                .expect("the session outlived its last stream");
            assert!(next.is_none());
        });
    }
}

/// A stream whose window is read faster than a round trip lets it in has
/// it doubled, up to the largest allowed; one read slower keeps it.
#[test]
fn windows_grow_while_read_fast() {
    for (rtt, grown) in [
        (Duration::from_secs(1), 2 << 20),
        (Duration::from_nanos(1), 256 << 10),
    ] {
        runtime().block_on(async {
            let tuning = Tuning {
                window_max: 2 << 20,
                ..Tuning::default()
            };
            let (_client, _server, stream, mut served) = pair(Flavor::Yamux, tuning).await;
            served.pin_rtt(rtt);
            let writer = flood(stream);
            let mut buf = vec![0u8; 64 << 10];
            for _ in 0..(16 << 20) / buf.len() {
                served.read_exact(&mut buf).await.unwrap();
            }
            assert_eq!(served.window(), grown, "with a round trip of {:?}", rtt);
            writer.abort();
        });
    }
}

/// Sends `len` bytes on `stream`, then keeps it open, idle.
fn send(
    mut stream: crate::transport::muxcore::Stream,
    len: usize,
) -> tokio::task::JoinHandle<crate::transport::muxcore::Stream> {
    tokio::spawn(async move {
        let chunk = vec![7u8; 16 << 10];
        for _ in 0..len / chunk.len() {
            stream.write_all(&chunk).await.unwrap();
        }
        stream
    })
}

/// A download on a new stream: the server sends 16 MiB and the client
/// reads it all, fast enough for its window to grow. Both ends are kept.
async fn download(
    client: &Session,
    accept: &mut tokio::sync::mpsc::UnboundedReceiver<crate::transport::muxcore::Stream>,
) -> (
    crate::transport::muxcore::Stream,
    crate::transport::muxcore::Stream,
) {
    let mut stream = client.open().await.unwrap();
    stream.write_all(b"x").await.unwrap();
    stream.pin_rtt(Duration::from_secs(1));
    let served = accept.recv().await.unwrap();
    let sender = send(served, 16 << 20);
    let mut buf = vec![0u8; 64 << 10];
    for _ in 0..(16 << 20) / buf.len() {
        stream.read_exact(&mut buf).await.unwrap();
    }
    (stream, sender.await.unwrap())
}

/// Windows that grew on streams now idle go back to the session's growth
/// budget once another stream needs it: a keep-alive connection that once
/// downloaded fast does not keep the next download at a small window.
#[tokio::test(start_paused = true)]
async fn idle_streams_give_their_grown_windows_back() {
    const MAX: u32 = 2 << 20;
    let tuning = Tuning {
        window_max: MAX,
        ..Tuning::default()
    };
    let (a, b) = tokio::io::duplex(64 << 10);
    let (client, _) = Session::new(a, Flavor::Yamux.codec(), false, tuning, "test");
    let (_server, accept) = Session::new(b, Flavor::Yamux.codec(), true, tuning, "test");
    let mut accept = accept.unwrap();
    // As many as the budget lets grow all the way, then left idle.
    let mut idle = Vec::new();
    for _ in 0..4 {
        let (stream, served) = download(&client, &mut accept).await;
        assert_eq!(stream.window(), MAX);
        idle.push((stream, served));
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    let (stream, _served) = download(&client, &mut accept).await;
    assert_eq!(stream.window(), MAX, "the budget went to idle streams");
    // A stream whose window was taken back still reads all it is sent,
    // its peer held to what it was granted.
    let taken = idle
        .iter()
        .position(|(stream, _)| stream.window() == 256 << 10)
        .expect("no idle stream gave its window back");
    let (mut stream, served) = idle.swap_remove(taken);
    let sender = send(served, 16 << 20);
    let mut buf = vec![0u8; 64 << 10];
    for _ in 0..(16 << 20) / buf.len() {
        stream.read_exact(&mut buf).await.unwrap();
    }
    sender.await.unwrap();
}

/// A connection read from a pipe, which takes what is written to it a
/// byte every `every`, or, without, never.
struct Stuck {
    read: tokio::io::DuplexStream,
    every: Option<Duration>,
    next: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl tokio::io::AsyncRead for Stuck {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Stuck {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::future::Future;
        let Some(every) = self.every else {
            return std::task::Poll::Pending;
        };
        std::task::ready!(self.next.as_mut().poll(cx));
        let next = tokio::time::Instant::now() + every;
        self.next.as_mut().reset(next);
        std::task::Poll::Ready(Ok(buf.len().min(1)))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A smux client session over a `Stuck` connection taking a byte every
/// `every`, or nothing, with a stream that has written to it; when
/// `fill`, the peer has sent the stream more than its inbox holds, which
/// nothing reads, and the session stops reading.
async fn stuck_session(
    every: Option<Duration>,
    fill: bool,
    tuning: Tuning,
) -> (Session, crate::transport::muxcore::Stream) {
    let smux = Flavor::Smux.codec();
    let (read, mut peer) = tokio::io::duplex(256 << 10);
    let conn = Stuck {
        read,
        every,
        next: Box::pin(tokio::time::sleep(Duration::ZERO)),
    };
    let (client, _) = Session::new(conn, smux.clone(), false, tuning, "test");
    let mut stream = client.open().await.unwrap();
    stream.write_all(&[1u8; 32 << 10]).await.unwrap();
    if fill {
        let chunk = vec![2u8; 8 << 10];
        for _ in 0..(2 * tuning.inbox) / chunk.len() {
            peer.write_all(&smux.data(stream.id(), &chunk))
                .await
                .unwrap();
        }
        // The reader stops once the inbox is full, before all of it.
        let full = tuning.inbox as u64;
        assert!(
            until(|| client.received() >= full).await,
            "the data never came"
        );
    }
    // The peer stays: its end gone, the session would read the end.
    tokio::spawn(async move {
        let _peer = peer;
        std::future::pending::<()>().await;
    });
    (client, stream)
}

fn small_inbox() -> Tuning {
    Tuning {
        inbox: 16 << 10,
        ..Tuning::default()
    }
}

/// A connection that takes nothing written to it while the session has
/// stopped reading it, for a full inbox, ends the session after the write
/// stall timeout, though the stall timer resets the stream and reading
/// starts again: neither end reading, a TCP connection may never move
/// again.
#[tokio::test(start_paused = true)]
async fn a_connection_that_takes_nothing_while_not_read_ends_the_session() {
    let tuning = small_inbox();
    let start = tokio::time::Instant::now();
    let (client, _stream) = stuck_session(None, true, tuning).await;
    tokio::time::sleep_until(start + tuning.write_stall - Duration::from_secs(10)).await;
    assert!(!client.is_closed(), "ended before the write stall timeout");
    tokio::time::sleep_until(start + tuning.write_stall + Duration::from_secs(10)).await;
    assert!(
        client.is_closed(),
        "still open past the write stall timeout"
    );
    let Err(err) = client.open().await else {
        panic!("a stream opened on the session ended");
    };
    assert!(err.to_string().contains("write timed out"), "{}", err);
}

/// A session goes on with a connection that takes nothing while its
/// reader does not stop, or that takes what it is given slowly while the
/// reader has stopped.
#[tokio::test(start_paused = true)]
async fn a_slow_connection_or_one_still_read_keeps_the_session() {
    let tuning = small_inbox();
    let (unpaused, _a) = stuck_session(None, false, tuning).await;
    // Paused throughout: the stream is never reset for stalling.
    let paused = Tuning {
        stall_timeout: Duration::from_secs(3600),
        ..tuning
    };
    let slow = Some(tuning.write_stall / 3);
    let (slowly, _b) = stuck_session(slow, true, paused).await;
    tokio::time::sleep(tuning.write_stall * 3).await;
    assert!(!unpaused.is_closed(), "ended while still reading");
    assert!(!slowly.is_closed(), "ended while writes moved");
}

struct BatchState {
    open: bool,
    permits: usize,
    waiting: bool,
    writes: usize,
    capture: Option<bytes::BytesMut>,
    waker: Option<std::task::Waker>,
}

/// A connection whose write side lets one `poll_write` through per granted
/// permit while `open` is `false`, so tests step outbound batches
/// deterministically without wall-clock sleeps.
struct BatchPipe {
    io: tokio::io::DuplexStream,
    state: Arc<std::sync::Mutex<BatchState>>,
}

impl BatchPipe {
    fn pair(
        buf: usize,
        open: bool,
    ) -> (
        Self,
        tokio::io::DuplexStream,
        Arc<std::sync::Mutex<BatchState>>,
    ) {
        let (a, b) = tokio::io::duplex(buf);
        let state = Arc::new(std::sync::Mutex::new(BatchState {
            open,
            permits: 0,
            waiting: false,
            writes: 0,
            capture: None,
            waker: None,
        }));
        (
            BatchPipe {
                io: a,
                state: state.clone(),
            },
            b,
            state,
        )
    }
}

impl tokio::io::AsyncRead for BatchPipe {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for BatchPipe {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let allowed = {
            let s = self.state.lock().unwrap();
            s.open || s.permits > 0
        };
        if !allowed {
            let mut s = self.state.lock().unwrap();
            s.waiting = true;
            s.waker = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        let res = std::pin::Pin::new(&mut self.io).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = res {
            if n == 0 {
                return res;
            }
            let mut s = self.state.lock().unwrap();
            if let Some(capture) = &mut s.capture {
                capture.extend_from_slice(&buf[..n]);
            }
            if !s.open && s.permits > 0 {
                s.permits -= 1;
            }
            s.waiting = false;
            s.writes += 1;
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn grant_permits(state: &std::sync::Mutex<BatchState>, n: usize) {
    let waker = {
        let mut s = state.lock().unwrap();
        s.permits += n;
        s.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }
}

fn open_gate(state: &std::sync::Mutex<BatchState>) {
    let waker = {
        let mut s = state.lock().unwrap();
        s.open = true;
        s.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }
}

async fn yield_until(cond: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !cond() {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("condition timed out");
}

/// A short interactive stream opened while a bulk stream has saturated its
/// outbound queue crosses the bulk backlog in the very next write batch.
#[test]
fn a_short_stream_crosses_a_saturated_bulk_stream_in_the_next_batch() {
    runtime().block_on(async {
        let tuning = Tuning {
            window_max: 4 << 20,
            ..Tuning::default()
        };
        let (pipe, b, gate) = BatchPipe::pair(4 << 20, true);
        let (client, _) = Session::new(pipe, Flavor::Yamux.codec(), false, tuning, "test");
        let (_server, accept) = Session::new(b, Flavor::Yamux.codec(), true, tuning, "test");
        let mut accept = accept.unwrap();

        // Warm the bulk stream's window to 4 MiB so send_window does not
        // stop it before the session's outbound queue soft limit.
        let mut bulk = client.open().await.unwrap();
        bulk.write_all(b"w").await.unwrap();
        let mut bulk_served = accept.recv().await.unwrap();
        bulk_served.pin_rtt(Duration::from_secs(1));
        let mut one = [0u8; 1];
        bulk_served.read_exact(&mut one).await.unwrap();
        let warm_bytes = 4 << 20;
        let warm_writer = tokio::spawn(async move {
            let chunk = vec![1u8; 32 << 10];
            for _ in 0..(warm_bytes / chunk.len()) {
                bulk.write_all(&chunk).await.unwrap();
            }
            bulk
        });
        let mut sink_buf = vec![0u8; 64 << 10];
        let mut read_warm = 0;
        while read_warm < warm_bytes {
            let n = bulk_served.read(&mut sink_buf).await.unwrap();
            read_warm += n;
        }
        let mut bulk = warm_writer.await.unwrap();
        assert_eq!(bulk_served.window(), 4 << 20);
        yield_until(|| client.queued_send_bytes() == 0).await;

        // Freeze the underlying writer and saturate the bulk stream's queue.
        {
            let mut g = gate.lock().unwrap();
            g.open = false;
            g.permits = 0;
            g.waiting = false;
        }
        let payload_len = 1 << 20;
        let bulk_writer = tokio::spawn(async move {
            let chunk = vec![7u8; 32 << 10];
            for _ in 0..(payload_len / chunk.len()) {
                bulk.write_all(&chunk).await.unwrap();
            }
            bulk
        });
        yield_until(|| client.blocked_writers() == 1 && gate.lock().unwrap().waiting).await;
        assert!(client.queued_send_bytes() >= (512 << 10));

        // Open a late short stream and enqueue its request without waiting on
        // the frozen underlying connection.
        let mut short = client.open().await.unwrap();
        tokio::time::timeout(Duration::from_millis(200), short.write_all(b"ping"))
            .await
            .expect("short stream blocked on bulk backlog")
            .unwrap();

        // Permit 1 flushes the batch assembled before `short` existed;
        // permit 2 flushes the very next batch, carrying `short`'s SYN+DATA
        // ahead of the bulk stream's remaining ~500 KiB backlog.
        grant_permits(&gate, 2);
        let mut short_served = tokio::time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("short stream did not arrive in the next batch")
            .unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), short_served.read_exact(&mut got))
            .await
            .expect("short stream request did not arrive in the next batch")
            .unwrap();
        assert_eq!(&got, b"ping");
        assert!(
            client.queued_send_bytes() >= (400 << 10),
            "bulk backlog had already drained rather than being bypassed"
        );
        short_served.write_all(b"pong").await.unwrap();
        short_served.shutdown().await.unwrap();
        let mut pong = Vec::new();
        short.read_to_end(&mut pong).await.unwrap();
        assert_eq!(pong, b"pong");
        short.shutdown().await.unwrap();
        drop((short, short_served));

        // Release the gate and verify the bulk stream still delivers every byte.
        open_gate(&gate);
        let bulk_reader = tokio::spawn(async move {
            let mut received = 0;
            let mut buf = vec![0u8; 64 << 10];
            while received < payload_len {
                let cap = (payload_len - received).min(buf.len());
                let n = bulk_served.read(&mut buf[..cap]).await.unwrap();
                assert!(buf[..n].iter().all(|&b| b == 7));
                received += n;
            }
            bulk_served
        });
        let bulk = bulk_writer.await.unwrap();
        let bulk_served = bulk_reader.await.unwrap();
        drop((bulk, bulk_served));
        yield_until(|| {
            client.queued_send_bytes() == 0
                && client.blocked_writers() == 0
                && client.unacked_streams() == 0
        })
        .await;
    });
}

/// Concurrent saturated streams with 32 KiB, 8 KiB and 2 KiB write sizes
/// share link bandwidth by bytes rather than by frame count.
#[test]
fn concurrent_bulk_streams_share_bandwidth_by_bytes_across_frame_sizes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    runtime().block_on(async {
        let tuning = Tuning {
            window_max: 4 << 20,
            ..Tuning::default()
        };
        let (pipe, b, gate) = BatchPipe::pair(4 << 20, true);
        let (client, _) = Session::new(pipe, Flavor::Yamux.codec(), false, tuning, "test");
        let (_server, accept) = Session::new(b, Flavor::Yamux.codec(), true, tuning, "test");
        let mut accept = accept.unwrap();

        let chunk_sizes = [32 << 10, 8 << 10, 2 << 10];
        let mut client_streams = Vec::new();
        let mut counts = Vec::new();
        let mut server_readers = Vec::new();

        for (idx, _) in chunk_sizes.iter().enumerate() {
            let mut s = client.open().await.unwrap();
            s.write_all(&[idx as u8]).await.unwrap();
            let mut served = accept.recv().await.unwrap();
            served.pin_rtt(Duration::from_secs(1));
            let mut tag = [0u8; 1];
            served.read_exact(&mut tag).await.unwrap();
            assert_eq!(tag[0], idx as u8);
            // Grow each stream's window to 4 MiB before measuring fairness.
            let warm = 4 << 20;
            let writer = tokio::spawn(async move {
                let buf = vec![idx as u8; 32 << 10];
                for _ in 0..(warm / buf.len()) {
                    s.write_all(&buf).await.unwrap();
                }
                s
            });
            let mut rbuf = vec![0u8; 64 << 10];
            let mut got = 0;
            while got < warm {
                got += served.read(&mut rbuf).await.unwrap();
            }
            let s = writer.await.unwrap();
            assert_eq!(served.window(), 4 << 20);
            let counter = Arc::new(AtomicUsize::new(0));
            let counter_clone = counter.clone();
            server_readers.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 64 << 10];
                while let Ok(n) = served.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    counter_clone.fetch_add(n, Ordering::Relaxed);
                }
            }));
            counts.push(counter);
            client_streams.push(s);
        }
        yield_until(|| client.queued_send_bytes() == 0).await;

        {
            let mut g = gate.lock().unwrap();
            g.open = false;
            g.permits = 0;
            g.capture = Some(bytes::BytesMut::new());
            g.waiting = false;
        }
        // Two writers can fill the session cap before the third gets a
        // turn. Give each stream a backlog in its own frame size first,
        // leaving space under the 1 MiB cap for frame headers.
        for (s, &chunk_len) in client_streams.iter_mut().zip(&chunk_sizes) {
            let chunk = vec![0xabu8; chunk_len];
            for _ in 0..(256 << 10) / chunk_len {
                s.write_all(&chunk).await.unwrap();
            }
        }
        let mut writers = Vec::new();
        for (mut s, &chunk_len) in client_streams.into_iter().zip(&chunk_sizes) {
            writers.push(tokio::spawn(async move {
                let chunk = vec![0xabu8; chunk_len];
                while s.write_all(&chunk).await.is_ok() {}
            }));
        }
        // Wait for the producers to refill their queues between batches.
        let backlogged = || client.blocked_writers() == chunk_sizes.len();
        yield_until(|| backlogged() && gate.lock().unwrap().waiting).await;

        // Step 36 batches (~1.5-2 MiB) one by one.
        for _ in 0..36 {
            let before = gate.lock().unwrap().writes;
            grant_permits(&gate, 1);
            yield_until(|| {
                let g = gate.lock().unwrap();
                g.writes > before && g.waiting && backlogged()
            })
            .await;
        }
        // Count only payload that crossed the gate. A lower bound alone
        // lets a lagging reader appear to have received less bandwidth.
        let mut sent = gate.lock().unwrap().capture.take().unwrap();
        let mut decoder = Yamux.decoder(true);
        let mut payload = 0;
        while let Some(event) = decoder.decode(&mut sent).unwrap() {
            if let crate::transport::muxcore::Event::Data(_, data) = event {
                payload += data.len();
            }
        }
        assert!(payload >= 36 * (30 << 10));
        yield_until(|| {
            counts
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .sum::<usize>()
                == payload
        })
        .await;

        let samples: Vec<usize> = counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        let min = *samples.iter().min().unwrap();
        let max = *samples.iter().max().unwrap();
        assert!(
            min * 5 >= max * 4,
            "unfair byte distribution across chunk sizes {:?}: {:?}",
            chunk_sizes,
            samples
        );

        for w in writers {
            w.abort();
        }
        open_gate(&gate);
        yield_until(|| client.queued_send_bytes() == 0 && client.blocked_writers() == 0).await;
        client.close();
        for r in server_readers {
            let _ = r.await;
        }
    });
}

/// Writers blocked on session send-buffer backpressure wake in FIFO order,
/// and a cancelled write future never strands writers queued behind it.
#[test]
fn blocked_writers_wake_in_fifo_order_without_losing_cancelled_waits() {
    runtime().block_on(async {
        let (pipe, b, gate) = BatchPipe::pair(4 << 20, false);
        let (client, _) =
            Session::new(pipe, Flavor::Smux.codec(), false, Tuning::default(), "test");
        let (_server, accept) =
            Session::new(b, Flavor::Smux.codec(), true, Tuning::default(), "test");
        let mut accept = accept.unwrap();
        let drain = tokio::spawn(async move {
            while let Some(mut s) = accept.recv().await {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                });
            }
        });

        // Fill `OUT_SOFT_LIMIT` (1 MiB) across two bulk streams.
        let mut f1 = client.open().await.unwrap();
        let mut f2 = client.open().await.unwrap();
        f1.write_all(&vec![1u8; 512 << 10]).await.unwrap();
        f2.write_all(&vec![2u8; 512 << 10]).await.unwrap();

        let mut a = client.open().await.unwrap();
        let mut b_stream = client.open().await.unwrap();
        let mut c = client.open().await.unwrap();
        let b_id = b_stream.id();
        let c_id = c.id();
        // Each new stream places its first frame into the DRR ring.
        a.write_all(b"first-a").await.unwrap();
        b_stream.write_all(b"first-b").await.unwrap();
        c.write_all(b"first-c").await.unwrap();

        // Poll second writes in deterministic order `a`, `b`, `c`: all three
        // block in the deduplicated FIFO wait queue.
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let task_a = tokio::spawn(async move {
            let chunk = vec![0xaau8; 16 << 10];
            tokio::select! {
                _ = a.write_all(&chunk) => {}
                _ = cancel_rx => {}
            }
            a
        });
        yield_until(|| client.blocked_writers() == 1).await;

        let order_b = order.clone();
        let task_b = tokio::spawn(async move {
            b_stream.write_all(&vec![0xbbu8; 32 << 10]).await.unwrap();
            order_b.lock().unwrap().push(b_id);
            b_stream
        });
        yield_until(|| client.blocked_writers() == 2).await;

        let order_c = order.clone();
        let task_c = tokio::spawn(async move {
            c.write_all(&vec![0xccu8; 32 << 10]).await.unwrap();
            order_c.lock().unwrap().push(c_id);
            c
        });
        yield_until(|| client.blocked_writers() == 3).await;

        // Cancel `a`'s write wait while keeping `a` itself open.
        let _ = cancel_tx.send(());
        let _kept_a = task_a.await.unwrap();

        // Drain enough batches to dip below `OUT_SOFT_LIMIT` one batch at a
        // time so `b` wakes ahead of `c`, and neither stalls behind `a`.
        while order.lock().unwrap().len() < 2 {
            let before = gate.lock().unwrap().writes;
            grant_permits(&gate, 1);
            yield_until(|| {
                gate.lock().unwrap().writes > before || order.lock().unwrap().len() == 2
            })
            .await;
        }
        let s_b = task_b.await.unwrap();
        let s_c = task_c.await.unwrap();
        assert_eq!(*order.lock().unwrap(), vec![b_id, c_id]);
        assert_eq!(client.blocked_writers(), 0);

        open_gate(&gate);
        drop((f1, f2, _kept_a, s_b, s_c));
        yield_until(|| client.queued_send_bytes() == 0 && client.blocked_writers() == 0).await;
        client.close();
        drain.abort();
    });
}

/// A peer's `RST` purges unsent queued data of that stream at once, updates
/// `queued_send_bytes()` and `unacked_streams()`, and wakes writers blocked
/// on `OUT_SOFT_LIMIT` even while the underlying connection cannot write.
#[test]
fn peer_reset_purges_unsent_frames_and_wakes_blocked_writers() {
    runtime().block_on(async {
        let yamux = Flavor::Yamux.codec();
        let (pipe, b, _gate) = BatchPipe::pair(256 << 10, false);
        let (client, _) = Session::new(pipe, yamux.clone(), false, Tuning::default(), "test");
        let (mut peer_r, mut peer_w) = tokio::io::split(b);
        let sink = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut peer_r, &mut tokio::io::sink()).await;
        });

        let mut s1 = client.open().await.unwrap();
        let mut s2 = client.open().await.unwrap();
        let mut s3 = client.open().await.unwrap();
        let mut s4 = client.open().await.unwrap();
        for s in [&mut s1, &mut s2, &mut s3, &mut s4] {
            s.write_all(&vec![4u8; 256 << 10]).await.unwrap();
        }
        let s5 = client.open().await.unwrap();
        assert_eq!(client.unacked_streams(), 5);
        let blocked_s5 = tokio::spawn(async move {
            let mut s5 = s5;
            s5.write_all(&vec![5u8; 64 << 10]).await.unwrap();
            s5
        });
        yield_until(|| client.blocked_writers() == 1).await;
        let queued_before = client.queued_send_bytes();
        assert!(queued_before > (1 << 20));

        // Reset s2, s3 and s4 from the peer while `BatchPipe` is still frozen.
        for id in [s2.id(), s3.id(), s4.id()] {
            peer_w.write_all(&yamux.reset(id)).await.unwrap();
        }
        let s5 = tokio::time::timeout(Duration::from_secs(2), blocked_s5)
            .await
            .expect("peer reset did not free buffer room for blocked writer")
            .unwrap();
        assert_eq!(client.blocked_writers(), 0);
        assert_eq!(client.unacked_streams(), 2);
        assert!(
            client.queued_send_bytes() + (650 << 10) < queued_before,
            "unsent frames of reset streams were not purged: before={} now={}",
            queued_before,
            client.queued_send_bytes()
        );

        drop((s1, s2, s3, s4, s5));
        client.close();
        sink.abort();
    });
}
