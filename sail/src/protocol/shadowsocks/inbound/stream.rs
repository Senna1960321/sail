use std::sync::Arc;

use async_trait::async_trait;

use crate::{
    adapter::*,
    common::replay::ReplayCache,
    session::{Session, SocksAddr, SocksAddrWireType},
};

use super::shadow::ShadowedStream;

pub struct Handler {
    pub cipher: String,
    pub password: String,
}

pub(super) struct ReloadableStream(pub(super) super::HotResource<super::LegacyResources>);

#[async_trait]
impl InboundStreamHandler for ReloadableStream {
    async fn handle<'a>(
        &'a self,
        sess: Session,
        stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        let generation = self.0.load();
        handle_with_salts(
            sess,
            stream,
            &generation.cipher,
            &generation.password,
            Some(generation.salts.clone()),
        )
        .await
    }
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        sess: Session,
        stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        handle_with_salts(sess, stream, &self.cipher, &self.password, None).await
    }
}

pub(super) async fn handle_with_salts(
    mut sess: Session,
    stream: AnyStream,
    cipher: &str,
    password: &str,
    salts: Option<Arc<ReplayCache>>,
) -> std::io::Result<AnyInboundTransport> {
    tracing::trace!("handling inbound stream");
    let mut stream = ShadowedStream::with_replay(stream, cipher, password, None, salts)?;
    let destination = match SocksAddr::read_from(&mut stream, SocksAddrWireType::PortLast).await {
        Ok(destination) => destination,
        // A request that does not open is read on, not closed at.
        Err(e) => return Err(super::refuse(stream.into_inner(), e).await),
    };
    sess.destination = destination;
    Ok(InboundTransport::Stream(Box::new(stream), sess))
}
