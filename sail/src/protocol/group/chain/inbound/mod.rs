use std::{future::Future, io, pin::Pin, time::Duration};

use futures::stream::{FuturesUnordered, Stream};
use futures::{
    future::BoxFuture,
    task::{Context, Poll},
};
use tokio::time::{sleep_until, Instant, Sleep};
use tracing::debug;

use crate::adapter::*;

mod datagram;
mod fold;
mod stream;

use fold::{fold, Folded};

pub use datagram::Handler as DatagramHandler;
pub use stream::Handler as StreamHandler;

enum State {
    Running,
    Closed,
}

/// How the streams of a multiplexed transport are taken in.
#[derive(Debug, Clone, Copy)]
pub struct Accept {
    /// Streams handshaking at once.
    pub concurrency: usize,
    /// How long a stream has to finish the handshakes of the actors after
    /// the multiplexer.
    pub handshake_timeout: Duration,
}

impl From<&crate::runtime::options::Inbound> for Accept {
    fn from(inbound: &crate::runtime::options::Inbound) -> Self {
        Accept {
            concurrency: inbound.multiplex_accept_concurrency,
            handshake_timeout: inbound.handshake_timeout,
        }
    }
}

pub struct Incoming {
    incoming: Option<AnyIncomingTransport>,
    actors: Vec<AnyInboundHandler>,
    accept: Accept,
    pending: FuturesUnordered<BoxFuture<'static, io::Result<AnyBaseInboundTransport>>>,
    state: State,
    /// True once at least one stream has completed the post-carrier `actors`
    /// authentication chain (or when there are no post-carrier actors).
    authenticated: bool,
    first_auth_deadline: Option<Instant>,
    first_auth_timer: Option<Pin<Box<Sleep>>>,
}

impl Incoming {
    pub fn new(
        incoming: AnyIncomingTransport,
        actors: Vec<AnyInboundHandler>,
        accept: Accept,
    ) -> Self {
        let authenticated = actors.is_empty();
        let first_auth_deadline =
            (!authenticated).then(|| Instant::now() + accept.handshake_timeout);
        Incoming {
            incoming: Some(incoming),
            actors,
            accept,
            pending: FuturesUnordered::new(),
            state: State::Running,
            authenticated,
            first_auth_deadline,
            first_auth_timer: None,
        }
    }
}

/// Runs the actors that had not run when a multiplexed transport appeared,
/// once for every transport it yields.
async fn run_actors(
    transport: AnyBaseInboundTransport,
    actors: Vec<AnyInboundHandler>,
    handshake_timeout: Duration,
) -> io::Result<AnyBaseInboundTransport> {
    match fold(transport, &actors, Some(handshake_timeout)).await? {
        Folded::Done(transport) => Ok(transport),
        // Neither shape of chain unwraps one of these inside another, and a
        // silent failure here would look like a connection that never arrived.
        Folded::Incoming(..) => Err(io::Error::other(
            "a multiplexed transport inside another one is not supported",
        )),
    }
}

impl Stream for Incoming {
    type Item = AnyBaseInboundTransport;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let max_concurrency = self.accept.concurrency.max(1);
        let handshake_timeout = self.accept.handshake_timeout;

        loop {
            while matches!(self.state, State::Running) && self.pending.len() < max_concurrency {
                let Some(incoming) = self.incoming.as_mut() else {
                    self.state = State::Closed;
                    break;
                };
                match Stream::poll_next(Pin::new(incoming), cx) {
                    Poll::Ready(Some(transport)) => {
                        let actors = self.actors.clone();
                        self.pending.push(Box::pin(run_actors(
                            transport,
                            actors,
                            handshake_timeout,
                        )));
                    }
                    Poll::Ready(None) => {
                        self.state = State::Closed;
                        self.incoming = None;
                        break;
                    }
                    Poll::Pending => break,
                }
            }

            match Stream::poll_next(Pin::new(&mut self.pending), cx) {
                Poll::Ready(Some(Ok(transport))) => {
                    if !self.authenticated {
                        self.authenticated = true;
                        self.first_auth_deadline = None;
                        self.first_auth_timer = None;
                    }
                    return Poll::Ready(Some(transport));
                }
                Poll::Ready(Some(Err(e))) => {
                    debug!("chain inbound incoming error: {}", e);
                    continue;
                }
                Poll::Ready(None) if matches!(self.state, State::Closed) => {
                    return Poll::Ready(None);
                }
                Poll::Ready(None) | Poll::Pending => {
                    if matches!(self.state, State::Closed) && self.pending.is_empty() {
                        return Poll::Ready(None);
                    }
                    if !self.authenticated {
                        if let Some(deadline) = self.first_auth_deadline {
                            let timer = self
                                .first_auth_timer
                                .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
                            if timer.as_mut().poll(cx).is_ready() {
                                debug!(
                                    "chain inbound closed unauthenticated multiplexed carrier after {:?}",
                                    handshake_timeout
                                );
                                self.state = State::Closed;
                                self.first_auth_deadline = None;
                                self.first_auth_timer = None;
                                self.pending.clear();
                                self.incoming = None;
                                return Poll::Ready(None);
                            }
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use futures::StreamExt;
    use tokio::io::duplex;
    use tokio::time::timeout;

    use crate::adapter::inbound::Handler as InboundHandlerImpl;
    use crate::session::{Session, StreamId};

    use super::*;

    struct DelayByStreamIdHandler;

    #[async_trait]
    impl InboundStreamHandler for DelayByStreamIdHandler {
        async fn handle<'a>(
            &'a self,
            sess: Session,
            stream: AnyStream,
        ) -> io::Result<AnyInboundTransport> {
            let delay = match sess.stream_id {
                Some(StreamId::U64(1)) => Duration::from_millis(200),
                Some(StreamId::U64(2)) => Duration::from_millis(10),
                _ => Duration::from_millis(0),
            };
            tokio::time::sleep(delay).await;
            Ok(InboundTransport::Stream(stream, sess))
        }
    }

    #[tokio::test]
    async fn incoming_does_not_block_fast_streams_behind_slow_ones() {
        let actor: AnyInboundHandler = Arc::new(InboundHandlerImpl::new(
            "mock".to_string(),
            Some(Arc::new(DelayByStreamIdHandler)),
            None,
        ));
        let actors = vec![actor];

        let (stream1, _) = duplex(64);
        let (stream2, _) = duplex(64);

        let sess1 = Session {
            stream_id: Some(StreamId::U64(1)),
            ..Default::default()
        };
        let sess2 = Session {
            stream_id: Some(StreamId::U64(2)),
            ..Default::default()
        };

        let incoming = futures::stream::iter(vec![
            AnyBaseInboundTransport::Stream(Box::new(stream1), Box::new(sess1)),
            AnyBaseInboundTransport::Stream(Box::new(stream2), Box::new(sess2)),
        ]);
        let mut incoming = Incoming::new(
            Box::new(incoming),
            actors,
            Accept::from(&crate::runtime::RuntimeOptions::default().inbound),
        );

        let first = timeout(Duration::from_millis(100), incoming.next())
            .await
            .expect("fast stream should not be blocked")
            .expect("stream should be yielded");

        match first {
            AnyBaseInboundTransport::Stream(_, sess) => {
                assert_eq!(sess.stream_id, Some(StreamId::U64(2)));
            }
            _ => panic!("expected stream transport"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn incoming_closes_carrier_if_no_stream_authenticates_before_timeout_and_keeps_authenticated(
    ) {
        let actor: AnyInboundHandler = Arc::new(InboundHandlerImpl::new(
            "mock".to_string(),
            Some(Arc::new(DelayByStreamIdHandler)),
            None,
        ));
        let accept = Accept {
            concurrency: 4,
            handshake_timeout: Duration::from_secs(5),
        };

        // 1. A carrier that never opens an authenticated stream ends at `handshake_timeout`
        //    and drops its inner stream immediately.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<AnyBaseInboundTransport>();
        let idle_stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut unauthed =
            Incoming::new(Box::new(Box::pin(idle_stream)), vec![actor.clone()], accept);
        let polled = tokio::spawn(async move { unauthed.next().await });
        tokio::task::yield_now().await;
        assert!(!tx.is_closed());
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(polled.await.unwrap().is_none());
        assert!(
            tx.is_closed(),
            "underlying carrier must be dropped on pre-auth timeout"
        );

        // 2. Once the first stream authenticates, the carrier survives arbitrarily long idle periods.
        let (tx2, rx2) = tokio::sync::mpsc::unbounded_channel::<AnyBaseInboundTransport>();
        let live_stream = futures::stream::unfold(rx2, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut authed = Incoming::new(Box::new(Box::pin(live_stream)), vec![actor], accept);
        let (s1, _) = duplex(64);
        tx2.send(AnyBaseInboundTransport::Stream(
            Box::new(s1),
            Box::new(Session {
                stream_id: Some(StreamId::U64(3)),
                ..Default::default()
            }),
        ))
        .unwrap();
        assert!(authed.next().await.is_some());

        let wait_second = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(120)).await;
            let (s2, _) = duplex(64);
            tx2.send(AnyBaseInboundTransport::Stream(
                Box::new(s2),
                Box::new(Session {
                    stream_id: Some(StreamId::U64(4)),
                    ..Default::default()
                }),
            ))
            .unwrap();
            tx2
        });
        let second = authed.next().await;
        assert!(
            second.is_some(),
            "authenticated carrier must not be killed by first-auth deadline"
        );
        let _ = wait_second.await;
    }
}
