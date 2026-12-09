use std::{io, pin::Pin};

use async_trait::async_trait;
use futures::stream::Stream;
use futures::{
    ready,
    task::{Context, Poll},
};

use crate::transport::muxcore::Tuning;
use crate::{adapter::*, session::Session, session::StreamId};

use super::MuxAcceptor;
use super::MuxSession;

pub struct Incoming {
    sess: Session,
    acceptor: MuxAcceptor,
}

impl Incoming {
    pub fn new(sess: Session, conn: Box<dyn ProxyStream>, tuning: Tuning) -> Self {
        let label = format!("inbound={}", sess.inbound_tag);
        Incoming {
            acceptor: MuxSession::acceptor(conn, tuning, &label),
            sess,
        }
    }
}

impl Stream for Incoming {
    type Item = AnyBaseInboundTransport;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(
            ready!(Pin::new(&mut self.acceptor).poll_next(cx)).map(|stream| {
                let mut sess = self.sess.clone();
                sess.stream_id = Some(StreamId::U64(stream.id().into()));
                AnyBaseInboundTransport::Stream(Box::new(stream), Box::new(sess))
            }),
        )
    }
}

pub struct Handler {
    pub actors: Vec<AnyInboundHandler>,
    pub tuning: Tuning,
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        mut sess: Session,
        mut stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound stream");
        for a in self.actors.iter() {
            match a.stream()?.handle(sess, stream).await? {
                InboundTransport::Stream(new_stream, new_sess) => {
                    stream = new_stream;
                    sess = new_sess;
                }
                _ => {
                    return Err(io::Error::other("invalid amux transport"));
                }
            }
        }
        Ok(InboundTransport::Incoming(Box::new(Incoming::new(
            sess,
            stream,
            self.tuning,
        ))))
    }
}
