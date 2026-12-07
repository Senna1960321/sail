use std::io;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use bytes::BufMut;
use bytes::BytesMut;
use tokio::io::AsyncWriteExt;

use super::shadow::ShadowedStream;
use crate::{
    adapter::*,
    common::crypto::{aead::AeadCipher, SizedCipher},
    net::*,
    session::*,
};

pub struct Handler {
    pub address: String,
    pub port: u16,
    pub dialer: crate::net::Dialer,
    pub cipher: String,
    pub password: String,
    pub prefix: Option<Box<[u8]>>,
}

impl Handler {
    pub fn new(
        address: String,
        port: u16,
        cipher: String,
        password: String,
        prefix: Option<String>,
        dialer: Dialer,
    ) -> Result<Self> {
        let aead = AeadCipher::new(&cipher)?;
        let max_prefix = aead.key_len() / 2;
        let prefix = match prefix.as_deref() {
            None => None,
            Some(raw) => {
                let decoded: Vec<u8> = percent_encoding::percent_decode_str(raw).collect();
                if decoded.len() > max_prefix {
                    return Err(anyhow!(
                        "prefix length ({}) exceeds half of cipher salt length ({})",
                        decoded.len(),
                        max_prefix
                    ));
                }
                Some(decoded.into_boxed_slice())
            }
        };
        Ok(Self {
            address,
            port,
            dialer,
            cipher,
            password,
            prefix,
        })
    }
}

#[async_trait]
impl OutboundStreamHandler for Handler {
    fn connect_addr(&self) -> OutboundConnect {
        OutboundConnect::Proxy(
            Network::Tcp,
            self.address.clone(),
            self.port,
            self.dialer.clone(),
        )
    }

    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        lhs: Option<&mut AnyStream>,
        stream: Option<AnyStream>,
    ) -> io::Result<AnyStream> {
        tracing::trace!("handling outbound stream");
        let stream = stream.ok_or_else(|| io::Error::other("invalid input"))?;
        let mut stream = ShadowedStream::new(
            stream,
            &self.cipher,
            &self.password,
            self.prefix.as_ref().cloned(),
        )?;
        let mut buf = BytesMut::new();
        sess.destination
            .write_buf(&mut buf, SocksAddrWireType::PortLast);

        let payload = peek_tcp_one_off(lhs).await;
        buf.put_slice(&payload);
        stream.write_all(&buf).await?;

        Ok(Box::new(stream))
    }
}
