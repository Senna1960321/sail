use std::cmp::min;
use std::convert::TryFrom;
use std::io;
use std::sync::Arc;

use async_ffi::{BorrowingFfiFuture, FutureExt};
use async_trait::async_trait;
use bytes::BufMut;
use bytes::BytesMut;
use sail::{
    adapter::*,
    app::outbound::plugin::{
        ExternalOutboundDatagramHandler, ExternalOutboundStreamHandler, PluginConnect,
        PluginRegistrar, PluginSpec,
    },
    protocol::shadowsocks::shadow::{self, ShadowedDatagram, ShadowedStream},
    session::{Network, Session, SocksAddr, SocksAddrWireType},
};
use tokio::io::AsyncWriteExt;

#[no_mangle]
pub static plugin_spec: PluginSpec = PluginSpec { add_handler_fn };

#[no_mangle]
pub fn add_handler_fn(registrar: &mut dyn PluginRegistrar, tag: &str, args: &str) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut parts = args.splitn(4, ';');
        let (Some(address), Some(port), Some(cipher), Some(password)) = (
            parts.next().filter(|s| !s.is_empty()).map(str::to_string),
            parts.next().and_then(|p| p.parse::<u16>().ok()),
            parts.next().filter(|s| !s.is_empty()).map(str::to_string),
            parts.next().map(str::to_string),
        ) else {
            return;
        };
        registrar.add_handler(
            tag,
            Arc::new(TcpHandler {
                address: address.clone(),
                port,
                cipher: cipher.clone(),
                password: password.clone(),
            }),
            Arc::new(UdpHandler {
                address,
                port,
                cipher,
                password,
            }),
        );
    }));
}

pub struct TcpHandler {
    pub address: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
}

impl ExternalOutboundStreamHandler for TcpHandler {
    fn connect_addr(&self) -> Option<PluginConnect> {
        Some(PluginConnect::Proxy(
            Network::Tcp,
            self.address.clone(),
            self.port,
        ))
    }

    fn handle<'a>(
        &'a self,
        sess: &'a Session,
        stream: Option<AnyStream>,
    ) -> BorrowingFfiFuture<'a, io::Result<AnyStream>> {
        async move {
            let stream = stream.ok_or_else(|| io::Error::other("no stream to the server"))?;
            let mut stream = ShadowedStream::new(stream, &self.cipher, &self.password, None)?;
            let mut buf = BytesMut::new();
            sess.destination
                .write_buf(&mut buf, SocksAddrWireType::PortLast);
            stream.write_all(&buf).await?;
            Ok(Box::new(stream) as Box<dyn ProxyStream>)
        }
        .into_ffi()
    }

    /// The header and the client's first data in one write, as the
    /// built-in outbound sends them: one chunk on the wire.
    fn handle_first<'a>(
        &'a self,
        sess: &'a Session,
        first: Vec<u8>,
        stream: Option<AnyStream>,
    ) -> BorrowingFfiFuture<'a, io::Result<AnyStream>> {
        async move {
            let stream = stream.ok_or_else(|| io::Error::other("no stream to the server"))?;
            let mut stream = ShadowedStream::new(stream, &self.cipher, &self.password, None)?;
            let mut buf = BytesMut::new();
            sess.destination
                .write_buf(&mut buf, SocksAddrWireType::PortLast);
            buf.put_slice(&first);
            stream.write_all(&buf).await?;
            Ok(Box::new(stream) as Box<dyn ProxyStream>)
        }
        .into_ffi()
    }
}

pub struct UdpHandler {
    pub address: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
}

impl ExternalOutboundDatagramHandler for UdpHandler {
    fn connect_addr(&self) -> Option<PluginConnect> {
        if !self.address.is_empty() && self.port != 0 {
            Some(PluginConnect::Proxy(
                Network::Udp,
                self.address.clone(),
                self.port,
            ))
        } else {
            None
        }
    }

    fn transport_type(&self) -> DatagramTransportType {
        DatagramTransportType::Unreliable
    }

    fn handle<'a>(
        &'a self,
        sess: &'a Session,
        transport: Option<AnyOutboundTransport>,
    ) -> BorrowingFfiFuture<'a, io::Result<AnyOutboundDatagram>> {
        async move {
            let server_addr = SocksAddr::try_from((&self.address, self.port))?;

            let socket = if let Some(AnyOutboundTransport::Datagram(socket)) = transport {
                socket
            } else {
                return Err(io::Error::other("invalid input"));
            };

            let dgram = ShadowedDatagram::new(&self.cipher, &self.password)?;

            let destination = match &sess.destination {
                SocksAddr::Domain(domain, port) => {
                    Some(SocksAddr::Domain(domain.to_owned(), port.to_owned()))
                }
                _ => None,
            };

            Ok(Box::new(Datagram {
                dgram,
                socket,
                destination,
                server_addr,
            }) as Box<dyn OutboundDatagram>)
        }
        .into_ffi()
    }
}

pub struct Datagram {
    pub dgram: ShadowedDatagram,
    pub socket: Box<dyn OutboundDatagram>,
    pub destination: Option<SocksAddr>,
    pub server_addr: SocksAddr,
}

impl OutboundDatagram for Datagram {
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn OutboundDatagramRecvHalf>,
        Box<dyn OutboundDatagramSendHalf>,
    ) {
        let dgram = Arc::new(self.dgram);
        let (r, s) = self.socket.split();
        (
            Box::new(DatagramRecvHalf(dgram.clone(), r, self.destination)),
            Box::new(DatagramSendHalf {
                dgram,
                send_half: s,
                server_addr: self.server_addr,
            }),
        )
    }
}

pub struct DatagramRecvHalf(
    Arc<ShadowedDatagram>,
    Box<dyn OutboundDatagramRecvHalf>,
    Option<SocksAddr>,
);

#[async_trait]
impl OutboundDatagramRecvHalf for DatagramRecvHalf {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        let mut buf2 = BytesMut::new();
        buf2.resize(2 * 1024, 0);
        let (n, _) = self.1.recv_from(&mut buf2).await?;
        buf2.resize(n, 0);
        let plaintext = self.0.decrypt(buf2).map_err(|_| shadow::crypto_err())?;
        let src_addr = SocksAddr::try_from((&plaintext[..], SocksAddrWireType::PortLast))?;
        let payload_len = plaintext.len() - src_addr.size();
        let to_write = min(payload_len, buf.len());
        if to_write < payload_len {
            println!("truncated udp packet, please report this issue");
        }
        buf[..to_write].copy_from_slice(&plaintext[src_addr.size()..src_addr.size() + to_write]);
        if let Some(dest) = &self.2 {
            // must be a domain destination
            Ok((to_write, dest.clone()))
        } else {
            Ok((to_write, src_addr))
        }
    }
}

pub struct DatagramSendHalf {
    dgram: Arc<ShadowedDatagram>,
    send_half: Box<dyn OutboundDatagramSendHalf>,
    server_addr: SocksAddr,
}

#[async_trait]
impl OutboundDatagramSendHalf for DatagramSendHalf {
    async fn send_to(&mut self, buf: &[u8], target: &SocksAddr) -> io::Result<usize> {
        let mut buf2 = BytesMut::new();
        target.write_buf(&mut buf2, SocksAddrWireType::PortLast);
        buf2.put_slice(buf);

        let ciphertext = self.dgram.encrypt(buf2).map_err(|_| shadow::crypto_err())?;
        match self.send_half.send_to(&ciphertext, &self.server_addr).await {
            Ok(_) => Ok(buf.len()),
            Err(err) => Err(err),
        }
    }

    async fn close(&mut self) -> io::Result<()> {
        self.send_half.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// The header and the client's first data leave as one AEAD chunk, as
    /// the built-in outbound sends them, and read back as sent.
    #[tokio::test]
    async fn the_header_and_the_first_data_are_one_chunk() {
        let handler = TcpHandler {
            address: String::new(),
            port: 0,
            cipher: "aes-128-gcm".into(),
            password: "password".into(),
        };
        let sess = Session {
            destination: SocksAddr::try_from(("example.com", 443)).unwrap(),
            ..Default::default()
        };
        let (out, mut wire) = tokio::io::duplex(4096);
        let stream = handler
            .handle_first(&sess, b"hello".to_vec(), Some(Box::new(out)))
            .await
            .unwrap();
        drop(stream);
        let mut raw = Vec::new();
        wire.read_to_end(&mut raw).await.unwrap();

        let mut header = BytesMut::new();
        sess.destination
            .write_buf(&mut header, SocksAddrWireType::PortLast);
        let plain = header.len() + b"hello".len();
        // The salt, then one chunk: its sealed length, its sealed payload.
        assert_eq!(raw.len(), 16 + (2 + 16) + (plain + 16));

        let (feed, theirs) = tokio::io::duplex(4096);
        let mut server = ShadowedStream::new(theirs, "aes-128-gcm", "password", None).unwrap();
        let mut feed = feed;
        tokio::io::AsyncWriteExt::write_all(&mut feed, &raw)
            .await
            .unwrap();
        drop(feed);
        let mut read = Vec::new();
        server.read_to_end(&mut read).await.unwrap();
        assert_eq!(&read[..header.len()], &header[..]);
        assert_eq!(&read[header.len()..], b"hello");
    }

    #[test]
    fn malformed_plugin_args_do_not_panic() {
        struct Count(usize);
        impl PluginRegistrar for Count {
            fn add_handler(
                &mut self,
                _tag: &str,
                _stream: sail::app::outbound::plugin::AnyExternalOutboundStreamHandler,
                _datagram: sail::app::outbound::plugin::AnyExternalOutboundDatagramHandler,
            ) {
                self.0 += 1;
            }
        }
        let mut reg = Count(0);
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1;notaport;aes-128-gcm;pw",
            ";8388;aes-128-gcm;pw",
        ] {
            add_handler_fn(&mut reg, "ss", bad);
        }
        assert_eq!(reg.0, 0);
        add_handler_fn(
            &mut reg,
            "ss",
            "127.0.0.1;8388;aes-128-gcm;pw;with;semicolons",
        );
        assert_eq!(reg.0, 1);
    }
}
