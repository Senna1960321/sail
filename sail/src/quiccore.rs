//! QUIC sessions and streams over UDP, for a host that runs links of its own:
//! mutually authenticated by 32-byte pre-shared keys with zero-downtime key
//! rotation, BBR congestion control, transient socket-error backoff and
//! per-stream stall protection (feature `quiccore`).
//!
//! Symmetrical to [`sail::muxcore`](crate::muxcore): a [`Session`] opens and
//! accepts bidirectional [`Stream`]s (`AsyncRead + AsyncWrite + Unpin + Send +
//! 'static`), reports lock-free send-backpressure and stream gauges alongside
//! QUIC path RTT and congestion window, and runs on the host's tokio runtime
//! so stopping an embedded [`Instance`](crate::embed::Instance) never ends it.
//!
//! What only grows here, as in `sail::embed` and `sail::muxcore`: the types
//! (`non_exhaustive`) and the functions. A break raises the minor version
//! before 1.0, and is in the release notes.
//!
//! ```
//! use std::net::Ipv4Addr;
//! use sail::quiccore::{Config, Endpoint, Psk};
//! use tokio::io::{AsyncReadExt, AsyncWriteExt};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> std::io::Result<()> {
//! let key = Psk::new([7u8; 32]);
//! let server = Endpoint::bind_server(
//!     (Ipv4Addr::LOCALHOST, 0).into(),
//!     std::slice::from_ref(&key),
//!     Config::new(),
//! )?;
//! let addr = server.local_addr()?;
//!
//! tokio::spawn(async move {
//!     if let Some(connecting) = server.accept().await {
//!         let session = connecting.accept().await?;
//!         while let Some(mut stream) = session.accept().await {
//!             tokio::spawn(async move {
//!                 let mut data = Vec::new();
//!                 stream.read_to_end(&mut data).await?;
//!                 stream.write_all(&data).await?;
//!                 stream.shutdown().await
//!             });
//!         }
//!     }
//!     Ok::<_, std::io::Error>(())
//! });
//!
//! let client = Endpoint::bind_client(
//!     (Ipv4Addr::LOCALHOST, 0).into(),
//!     &[key],
//!     Config::new().label("peer-a"),
//! )?;
//! let session = client.connect(addr).await?;
//! let mut stream = session.open().await?;
//! stream.write_all(b"ping").await?;
//! stream.shutdown().await?;
//! let mut echoed = Vec::new();
//! stream.read_to_end(&mut echoed).await?;
//! assert_eq!(echoed, b"ping");
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use btls::asn1::Asn1Time;
use btls::bn::BigNum;
use btls::hash::MessageDigest;
use btls::pkey::{PKey, Private};
use btls::ssl::{
    ExtensionType, NameType, SelectCertError, SslAlert, SslOptions, SslSignatureAlgorithm,
    SslVerifyError, SslVerifyMode,
};
use btls::x509::{X509Builder, X509NameBuilder, X509};
use bytes::Bytes;
use hkdf::Hkdf;
use quinn_btls::QuicSslContext;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::runtime::options::UdpBuffers;
use crate::transport::muxcore::stall::{Guarded, Stallable, STALL_TIMEOUT};
use crate::transport::muxcore::stats::{self, Counters};
use crate::transport::quic::{wrap_socket, RecvBackoff};
use crate::transport::tls::{configure_quic, configure_quic_server, guarded};

/// Process-wide multiplex transport counters, shared with [`crate::muxcore`].
/// `quiccore` sessions and streams report under the `"quiccore"` key.
pub use crate::transport::muxcore::stats::{snapshot as stats, Snapshot as Stats};

/// Length in bytes of a [`Psk`].
pub const PSK_LEN: usize = 32;

/// Default concurrent bidirectional stream limit per session.
pub const MAX_STREAMS: u32 = 1024;

/// Default per-stream receive window ceiling (16 MiB).
pub const DEFAULT_STREAM_WINDOW: u64 = 16 << 20;

/// Default connection receive window ceiling (64 MiB).
pub const DEFAULT_RECEIVE_WINDOW: u64 = 64 << 20;

/// Default connection send window ceiling (64 MiB).
pub const DEFAULT_SEND_WINDOW: u64 = 64 << 20;

/// Default ALPN identifier offered and accepted on `quiccore` links.
pub const DEFAULT_ALPN: &[u8] = b"sail-quiccore/1";

const INITIAL_STREAM_WINDOW: u64 = 512 << 10;
const INITIAL_RECEIVE_WINDOW: u64 = 768 << 10;
const INITIAL_SEND_WINDOW: u64 = 1 << 20;
const MIN_WINDOW: u64 = 64 << 10;
const DEFAULT_UDP_BUFFER: usize = 7 << 20;
const HKDF_SALT: &[u8] = b"sail-quiccore-v1";
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PROTOCOL_NAME: &str = "quiccore";

/// A 32-byte pre-shared key authenticating both ends of a [`Session`].
#[derive(Clone, PartialEq, Eq)]
pub struct Psk([u8; PSK_LEN]);

impl Psk {
    /// Wraps 32 raw secret bytes.
    pub const fn new(bytes: [u8; PSK_LEN]) -> Self {
        Self(bytes)
    }
}

impl From<[u8; PSK_LEN]> for Psk {
    fn from(bytes: [u8; PSK_LEN]) -> Self {
        Self::new(bytes)
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Psk(..)")
    }
}

/// How an [`Endpoint`] and its [`Session`]s run: `Config::new()`, then its
/// setters.
#[derive(Debug, Clone)]
pub struct Config {
    max_streams: u32,
    stream_window: u64,
    receive_window: u64,
    send_window: u64,
    keep_alive: Option<Duration>,
    idle_timeout: Duration,
    handshake_timeout: Duration,
    initial_rtt: Duration,
    packet_threshold: u32,
    stall_timeout: Duration,
    udp_buffers: UdpBuffers,
    alpn: Vec<u8>,
    label: Arc<str>,
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    /// BBR congestion control, adaptive flow-control windows up to 16 MiB per
    /// stream and 64 MiB per session, 15 s keep-alives, 60 s idle and stall
    /// timeouts, and 7 MiB UDP receive and send buffer requests.
    pub fn new() -> Self {
        Self {
            max_streams: MAX_STREAMS,
            stream_window: DEFAULT_STREAM_WINDOW,
            receive_window: DEFAULT_RECEIVE_WINDOW,
            send_window: DEFAULT_SEND_WINDOW,
            keep_alive: Some(Duration::from_secs(15)),
            idle_timeout: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(10),
            initial_rtt: Duration::from_millis(100),
            packet_threshold: 3,
            stall_timeout: STALL_TIMEOUT,
            udp_buffers: UdpBuffers {
                receive: DEFAULT_UDP_BUFFER,
                send: DEFAULT_UDP_BUFFER,
                receive_batch: 0,
            },
            alpn: DEFAULT_ALPN.to_vec(),
            label: Arc::from("host"),
        }
    }

    /// Concurrent bidirectional streams allowed per session; at least 1.
    pub fn max_streams(mut self, count: u32) -> Self {
        self.max_streams = count.max(1);
        self
    }

    /// Maximum receive window of one stream, in bytes; at least 64 KiB.
    pub fn stream_window(mut self, bytes: u64) -> Self {
        self.stream_window = bytes.max(MIN_WINDOW);
        if self.receive_window < self.stream_window {
            self.receive_window = self.stream_window;
        }
        self
    }

    /// Maximum connection-wide receive window, in bytes; at least
    /// `stream_window`.
    pub fn receive_window(mut self, bytes: u64) -> Self {
        self.receive_window = bytes.max(self.stream_window);
        self
    }

    /// Maximum connection-wide send window, in bytes; at least 64 KiB.
    pub fn send_window(mut self, bytes: u64) -> Self {
        self.send_window = bytes.max(MIN_WINDOW);
        self
    }

    /// Interval between QUIC keep-alive frames; `None` or zero sends none.
    pub fn keep_alive(mut self, interval: Option<Duration>) -> Self {
        self.keep_alive = interval.filter(|d| !d.is_zero());
        self
    }

    /// Maximum inactivity before a session times out; at least 1 s.
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Maximum duration a handshake may take before failing; at least 1 s.
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Initial RTT estimate before the first sample arrives; at least 1 ms.
    pub fn initial_rtt(mut self, rtt: Duration) -> Self {
        self.initial_rtt = rtt.max(Duration::from_millis(1));
        self
    }

    /// Minimum packet-number reordering threshold before packet-threshold loss
    /// detection triggers; at least 3 (RFC 9002).
    pub fn packet_threshold(mut self, packets: u32) -> Self {
        self.packet_threshold = packets.max(3);
        self
    }

    /// A stream whose received data nothing reads for this long is reset,
    /// alone, returning its window to the session; at least 1 s.
    pub fn stall_timeout(mut self, timeout: Duration) -> Self {
        self.stall_timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Kernel UDP receive and send buffer sizes (`SO_RCVBUF` / `SO_SNDBUF`)
    /// requested on the underlying socket; `0` or a socket that already holds
    /// at least as much leaves what it has.
    pub fn udp_buffers(mut self, receive: usize, send: usize) -> Self {
        self.udp_buffers.receive = receive;
        self.udp_buffers.send = send;
        self
    }

    /// ALPN token offered and required during the TLS 1.3 handshake; ignored
    /// if empty.
    pub fn alpn(mut self, alpn: &[u8]) -> Self {
        if !alpn.is_empty() {
            self.alpn = alpn.to_vec();
        }
        self
    }

    /// Who the session serves in sail's logs: `host` by default.
    pub fn label(mut self, label: &str) -> Self {
        self.label = Arc::from(label);
        self
    }

    fn transport_config(&self) -> quinn::TransportConfig {
        let to_varint = |n: u64| quinn::VarInt::from_u64(n).unwrap_or(quinn::VarInt::MAX);
        let stream_init = INITIAL_STREAM_WINDOW.min(self.stream_window);
        let recv_init = INITIAL_RECEIVE_WINDOW
            .min(self.receive_window)
            .max(stream_init);
        let send_init = INITIAL_SEND_WINDOW.min(self.send_window);

        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(self.max_streams))
            .max_concurrent_uni_streams(0u32.into())
            .max_idle_timeout(quinn::IdleTimeout::try_from(self.idle_timeout).ok())
            .keep_alive_interval(self.keep_alive)
            .initial_rtt(self.initial_rtt)
            .packet_threshold(self.packet_threshold)
            .send_fairness(true)
            .stream_receive_window(to_varint(stream_init))
            .receive_window(to_varint(recv_init))
            .send_window(send_init)
            .window_tuning(Some(
                quinn::WindowTuning::new(
                    to_varint(self.stream_window),
                    to_varint(self.receive_window),
                    self.send_window,
                )
                .budget(Arc::new(ProcessBudget))
                .credit_on_receipt(true),
            ))
            .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport
    }
}

/// Delegates QUIC window growth to the process's [`TransferBudget`](crate::runtime::transfer_budget::TransferBudget).
struct ProcessBudget;

impl quinn::WindowBudget for ProcessBudget {
    fn try_grow(&self, bytes: u64) -> bool {
        crate::runtime::transfer_budget::global().try_grow(bytes)
    }

    fn release(&self, bytes: u64) {
        crate::runtime::transfer_budget::global().release(bytes)
    }
}

/// Cryptographic material derived deterministically from one [`Psk`].
struct DerivedKey {
    psk: Psk,
    sni: String,
    server_cert: X509,
    server_pkey: PKey<Private>,
    client_cert_der: Arc<[u8]>,
    client_crypto: Arc<quinn_btls::ClientConfig>,
}

struct KeyRing {
    entries: Vec<Arc<DerivedKey>>,
}

impl KeyRing {
    fn build(keys: &[Psk], alpn: &[u8], previous: Option<&KeyRing>) -> io::Result<Arc<Self>> {
        if keys.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quiccore: at least one pre-shared key is required",
            ));
        }
        let mut entries = Vec::with_capacity(keys.len());
        for psk in keys {
            if let Some(existing) =
                previous.and_then(|ring| ring.entries.iter().find(|entry| &entry.psk == psk))
            {
                entries.push(existing.clone());
                continue;
            }
            entries.push(Arc::new(derive_key(psk, alpn)?));
        }
        Ok(Arc::new(Self { entries }))
    }

    fn by_sni(&self, sni: &str) -> Option<&Arc<DerivedKey>> {
        self.entries.iter().find(|entry| entry.sni == sni)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn crypto_err(context: &str, err: impl fmt::Display) -> io::Error {
    io::Error::other(format!("quiccore {context}: {err}"))
}

fn derive_cert_pair(
    hkdf: &Hkdf<Sha256>,
    key_info: &[u8],
    serial_info: &[u8],
    cn: &str,
) -> io::Result<(X509, PKey<Private>, Arc<[u8]>)> {
    let mut seed = [0u8; 32];
    hkdf.expand(key_info, &mut seed)
        .map_err(|e| crypto_err("hkdf expand", e))?;
    let mut pkcs8 = [0u8; 48];
    pkcs8[..16].copy_from_slice(&PKCS8_ED25519_PREFIX);
    pkcs8[16..].copy_from_slice(&seed);
    seed.fill(0);
    let pkey = PKey::private_key_from_pkcs8(&pkcs8);
    pkcs8.fill(0);
    let pkey = pkey.map_err(|e| crypto_err("ed25519 key", e))?;

    let mut serial_bytes = [0u8; 16];
    hkdf.expand(serial_info, &mut serial_bytes)
        .map_err(|e| crypto_err("hkdf serial", e))?;
    serial_bytes[0] &= 0x7f;
    serial_bytes[0] |= 0x01;

    let mut builder = X509Builder::new().map_err(|e| crypto_err("x509 builder", e))?;
    builder
        .set_version(2)
        .map_err(|e| crypto_err("x509 version", e))?;
    let serial = BigNum::from_slice(&serial_bytes)
        .and_then(|bn| bn.to_asn1_integer())
        .map_err(|e| crypto_err("x509 serial", e))?;
    builder
        .set_serial_number(&serial)
        .map_err(|e| crypto_err("x509 set serial", e))?;

    let mut subject = X509NameBuilder::new().map_err(|e| crypto_err("x509 name", e))?;
    subject
        .append_entry_by_text("CN", cn)
        .map_err(|e| crypto_err("x509 cn", e))?;
    let subject = subject.build();
    builder
        .set_subject_name(&subject)
        .map_err(|e| crypto_err("x509 subject", e))?;
    builder
        .set_issuer_name(&subject)
        .map_err(|e| crypto_err("x509 issuer", e))?;

    let not_before =
        Asn1Time::from_str("19700101000000Z").map_err(|e| crypto_err("x509 not_before", e))?;
    let not_after =
        Asn1Time::from_str("99991231235959Z").map_err(|e| crypto_err("x509 not_after", e))?;
    builder
        .set_not_before(&not_before)
        .map_err(|e| crypto_err("x509 set not_before", e))?;
    builder
        .set_not_after(&not_after)
        .map_err(|e| crypto_err("x509 set not_after", e))?;
    builder
        .set_pubkey(&pkey)
        .map_err(|e| crypto_err("x509 pubkey", e))?;

    // SAFETY: BoringSSL `X509_sign` requires a null `EVP_MD` pointer for
    // PureEdDSA (Ed25519) keys.
    let null_md = unsafe { MessageDigest::from_ptr(std::ptr::null()) };
    builder
        .sign(&pkey, null_md)
        .map_err(|e| crypto_err("x509 sign", e))?;
    let cert = builder.build();
    let der: Arc<[u8]> = cert.to_der().map_err(|e| crypto_err("x509 der", e))?.into();
    Ok((cert, pkey, der))
}

fn derive_key(psk: &Psk, alpn: &[u8]) -> io::Result<DerivedKey> {
    let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), &psk.0);
    let mut tag = [0u8; 16];
    hkdf.expand(b"key-tag", &mut tag)
        .map_err(|e| crypto_err("hkdf key-tag", e))?;
    let sni = format!("{}.quiccore.invalid", hex_encode(&tag));

    let (server_cert, server_pkey, server_cert_der) =
        derive_cert_pair(&hkdf, b"server-ed25519", b"server-serial", &sni)?;
    let (client_cert, client_pkey, client_cert_der) = derive_cert_pair(
        &hkdf,
        b"client-ed25519",
        b"client-serial",
        "quiccore-client",
    )?;

    let mut client_crypto =
        quinn_btls::ClientConfig::new().map_err(|e| crypto_err("client tls config", e))?;
    client_crypto.ctx_mut().enable_early_data(false);
    client_crypto
        .ctx_mut()
        .set_certificate(client_cert)
        .map_err(|e| crypto_err("client cert", e))?;
    client_crypto
        .ctx_mut()
        .set_private_key(client_pkey)
        .map_err(|e| crypto_err("client key", e))?;
    client_crypto
        .ctx_mut()
        .check_private_key()
        .map_err(|e| crypto_err("client key check", e))?;
    let alpns = [alpn.to_vec()];
    client_crypto
        .set_alpn(&alpns)
        .map_err(|e| crypto_err("client alpn", e))?;

    let expected_server = server_cert_der;
    configure_quic(&mut client_crypto, move |builder| {
        builder.set_options(SslOptions::NO_TICKET);
        builder.set_verify_algorithm_prefs(&[SslSignatureAlgorithm::ED25519])?;
        let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
        builder.set_custom_verify_callback(mode, move |ssl| {
            guarded(
                || Err(SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR)),
                || {
                    let Some(leaf) = ssl.peer_certificate() else {
                        return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REQUIRED));
                    };
                    let Ok(der) = leaf.to_der() else {
                        return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
                    };
                    if der.len() == expected_server.len()
                        && btls::memcmp::eq(&der, &expected_server)
                    {
                        Ok(())
                    } else {
                        Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
                    }
                },
            )
        });
        Ok::<_, btls::error::ErrorStack>(())
    })
    .map_err(|e| crypto_err("client verify setup", e))?;

    Ok(DerivedKey {
        psk: psk.clone(),
        sni,
        server_cert,
        server_pkey,
        client_cert_der,
        client_crypto: Arc::new(client_crypto),
    })
}

/// Parses the RFC 6066 `host_name` from a `ClientHello` `server_name`
/// extension payload.
pub(crate) fn parse_sni_extension(mut ext: &[u8]) -> Option<&str> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    ext = &ext[2..];
    if ext.is_empty() || ext.len() != list_len {
        return None;
    }
    while !ext.is_empty() {
        if ext.len() < 3 {
            return None;
        }
        let name_type = ext[0];
        let name_len = u16::from_be_bytes([ext[1], ext[2]]) as usize;
        ext = &ext[3..];
        if ext.len() < name_len {
            return None;
        }
        let name = &ext[..name_len];
        ext = &ext[name_len..];
        if name_type == 0 {
            return std::str::from_utf8(name).ok();
        }
    }
    None
}

fn build_server_config(
    keys: &Arc<ArcSwap<KeyRing>>,
    config: &Config,
    transport: Arc<quinn::TransportConfig>,
) -> io::Result<quinn::ServerConfig> {
    let initial = keys.load();
    let first = initial
        .entries
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no pre-shared keys"))?;

    let mut crypto =
        quinn_btls::ServerConfig::new().map_err(|e| crypto_err("server tls config", e))?;
    crypto.ctx_mut().enable_early_data(false);
    crypto
        .ctx_mut()
        .set_certificate(first.server_cert.clone())
        .map_err(|e| crypto_err("server default cert", e))?;
    crypto
        .ctx_mut()
        .set_private_key(first.server_pkey.clone())
        .map_err(|e| crypto_err("server default key", e))?;
    let alpns = [config.alpn.clone()];
    crypto
        .set_alpn(&alpns)
        .map_err(|e| crypto_err("server alpn", e))?;

    let select_keys = keys.clone();
    let verify_keys = keys.clone();
    configure_quic_server(&mut crypto, move |builder| {
        builder.set_options(SslOptions::NO_TICKET);
        builder.set_verify_algorithm_prefs(&[SslSignatureAlgorithm::ED25519])?;
        builder.set_session_id_context(b"sail-quiccore-v1")?;

        builder.set_select_certificate_callback(move |mut client_hello| {
            guarded(
                || Err(SelectCertError::ERROR),
                || {
                    let sni = client_hello
                        .get_extension(ExtensionType::SERVER_NAME)
                        .and_then(parse_sni_extension)
                        .ok_or(SelectCertError::ERROR)?;
                    let ring = select_keys.load();
                    let matched = ring.by_sni(sni).ok_or(SelectCertError::ERROR)?;
                    let server_cert = matched.server_cert.clone();
                    let server_pkey = matched.server_pkey.clone();
                    let ssl = client_hello.ssl_mut();
                    ssl.set_certificate(&server_cert)
                        .map_err(|_| SelectCertError::ERROR)?;
                    ssl.set_private_key(&server_pkey)
                        .map_err(|_| SelectCertError::ERROR)?;
                    Ok(())
                },
            )
        });

        let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
        builder.set_custom_verify_callback(mode, move |ssl| {
            guarded(
                || Err(SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR)),
                || {
                    let Some(sni) = ssl.servername(NameType::HOST_NAME) else {
                        return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
                    };
                    let Some(leaf) = ssl.peer_certificate() else {
                        return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REQUIRED));
                    };
                    let Ok(der) = leaf.to_der() else {
                        return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
                    };
                    let ring = verify_keys.load();
                    let Some(matched) = ring.by_sni(sni) else {
                        return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
                    };
                    if der.len() == matched.client_cert_der.len()
                        && btls::memcmp::eq(&der, &matched.client_cert_der)
                    {
                        Ok(())
                    } else {
                        Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
                    }
                },
            )
        });
        Ok::<_, btls::error::ErrorStack>(())
    })
    .map_err(|e| crypto_err("server verify setup", e))?;

    let mut server = quinn_btls::helpers::server_config(Arc::new(crypto))
        .map_err(|e| crypto_err("quinn server config", e))?;
    server.transport_config(transport);
    Ok(server)
}

/// Whether `err` is a TLS handshake cryptographic rejection (RFC 9000
/// `CRYPTO_ERROR`, `0x0100..=0x01ff`), indicating a key mismatch rather than
/// a network timeout or socket failure.
fn is_crypto_rejection(err: &quinn::ConnectionError) -> bool {
    let is_crypto_code = |code: quinn::TransportErrorCode| {
        let raw = u64::from(code);
        (0x0100..=0x01ff).contains(&raw)
    };
    match err {
        quinn::ConnectionError::ConnectionClosed(close) => is_crypto_code(close.error_code),
        quinn::ConnectionError::TransportError(err) => is_crypto_code(err.code),
        _ => false,
    }
}

/// A QUIC endpoint over one UDP socket, dialling or accepting [`Session`]s.
///
/// Cheap to clone; all clones share the underlying UDP socket, active key
/// ring, and connection state.
#[derive(Clone)]
pub struct Endpoint {
    endpoint: quinn::Endpoint,
    keys: Arc<ArcSwap<KeyRing>>,
    transport: Arc<quinn::TransportConfig>,
    tokens: Arc<dyn quinn::TokenStore>,
    config: Config,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("local_addr", &self.endpoint.local_addr().ok())
            .field("open_connections", &self.endpoint.open_connections())
            .finish()
    }
}

impl Endpoint {
    /// Creates a client endpoint on `socket`, authenticating peers with
    /// `keys` (primary key first).
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime with I/O and timers enabled.
    pub fn client(socket: UdpSocket, keys: &[Psk], config: Config) -> io::Result<Self> {
        Self::new(socket, keys, config, false)
    }

    /// Binds a UDP socket at `addr` and creates a client endpoint.
    pub fn bind_client(addr: SocketAddr, keys: &[Psk], config: Config) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        Self::client(socket, keys, config)
    }

    /// Creates a server endpoint on `socket` that accepts sessions
    /// authenticated by any key in `keys` and can also [`Self::connect`]
    /// outbound sessions.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime with I/O and timers enabled.
    pub fn server(socket: UdpSocket, keys: &[Psk], config: Config) -> io::Result<Self> {
        Self::new(socket, keys, config, true)
    }

    /// Binds a UDP socket at `addr` and creates a server endpoint.
    pub fn bind_server(addr: SocketAddr, keys: &[Psk], config: Config) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        Self::server(socket, keys, config)
    }

    fn new(socket: UdpSocket, keys: &[Psk], config: Config, serve: bool) -> io::Result<Self> {
        let ring = KeyRing::build(keys, &config.alpn, None)?;
        let keys = Arc::new(ArcSwap::from(ring));
        let transport = Arc::new(config.transport_config());
        let server_config = if serve {
            Some(build_server_config(&keys, &config, transport.clone())?)
        } else {
            None
        };
        let wrapped = wrap_socket(socket, config.udp_buffers)?;
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn_btls::helpers::default_endpoint_config(),
            server_config,
            Arc::new(RecvBackoff::new(wrapped)),
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            keys,
            transport,
            tokens: Arc::new(quinn::TokenMemoryCache::default()),
            config,
        })
    }

    /// Atomically replaces the active pre-shared key set without interrupting
    /// established [`Session`]s or rebinding the UDP socket.
    ///
    /// Outbound [`Self::connect`] calls use `keys[0]` first and fall back
    /// through `keys[1..]` only if the peer rejects the handshake with a TLS
    /// cryptographic alert; inbound handshakes accept any key in `keys` and
    /// reject keys removed from it immediately.
    pub fn set_keys(&self, keys: &[Psk]) -> io::Result<()> {
        let current = self.keys.load();
        let next = KeyRing::build(keys, &self.config.alpn, Some(&current))?;
        self.keys.store(next);
        Ok(())
    }

    /// Local socket address this endpoint is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Currently open QUIC connections on this endpoint.
    pub fn open_connections(&self) -> usize {
        self.endpoint.open_connections()
    }

    /// Accepts the next incoming handshake on a server endpoint; returns
    /// `None` once [`Self::close`] has been called or on a client-only
    /// endpoint.
    pub async fn accept(&self) -> Option<Connecting> {
        let incoming = self.endpoint.accept().await?;
        Some(Connecting {
            incoming,
            handshake_timeout: self.config.handshake_timeout,
            stall_timeout: self.config.stall_timeout,
            label: self.config.label.clone(),
        })
    }

    /// Dials `addr` and completes the mutually authenticated 1-RTT QUIC
    /// handshake within `Config::handshake_timeout`.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Session> {
        let ring = self.keys.load_full();
        let deadline = Instant::now() + self.config.handshake_timeout;
        let mut last_err = None;

        for (idx, entry) in ring.entries.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "quiccore handshake to {addr} timed out after {:?}",
                        self.config.handshake_timeout
                    ),
                ));
            }

            let mut client_cfg = quinn::ClientConfig::new(entry.client_crypto.clone());
            client_cfg
                .transport_config(self.transport.clone())
                .token_store(self.tokens.clone());

            let connecting = self
                .endpoint
                .connect_with(client_cfg, addr, &entry.sni)
                .map_err(|e| io::Error::other(format!("quiccore connect {addr}: {e}")))?;

            match tokio::time::timeout(remaining, connecting).await {
                Ok(Ok(conn)) => {
                    return Ok(Session::new(
                        conn,
                        self.config.stall_timeout,
                        self.config.label.clone(),
                    ));
                }
                Ok(Err(err)) => {
                    let rejected = is_crypto_rejection(&err);
                    last_err = Some((err, rejected));
                    if !rejected || idx + 1 == ring.entries.len() {
                        break;
                    }
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "quiccore handshake to {addr} timed out after {:?}",
                            self.config.handshake_timeout
                        ),
                    ));
                }
            }
        }

        match last_err {
            Some((err, true)) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("quiccore handshake rejected by {addr}: {err}"),
            )),
            Some((err, false)) => Err(io::Error::from(err)),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quiccore: no pre-shared key configured",
            )),
        }
    }

    /// Immediately closes all connections on this endpoint and stops accepting
    /// new ones.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"closed");
    }

    /// Waits for all connections on this endpoint to close cleanly.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

/// An incoming QUIC connection whose TLS 1.3 handshake is in progress.
pub struct Connecting {
    incoming: quinn::Incoming,
    handshake_timeout: Duration,
    stall_timeout: Duration,
    label: Arc<str>,
}

impl fmt::Debug for Connecting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connecting")
            .field("remote_address", &self.incoming.remote_address())
            .finish()
    }
}

impl Connecting {
    /// The peer's UDP source address.
    pub fn remote_address(&self) -> SocketAddr {
        self.incoming.remote_address()
    }

    /// Completes the mutually authenticated handshake within
    /// `Config::handshake_timeout`.
    pub async fn accept(self) -> io::Result<Session> {
        let connecting = self.incoming.accept().map_err(io::Error::from)?;
        let conn = match tokio::time::timeout(self.handshake_timeout, connecting).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) if is_crypto_rejection(&err) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("quiccore peer authentication failed: {err}"),
                ));
            }
            Ok(Err(err)) => return Err(io::Error::from(err)),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "quiccore handshake not done within {:?}",
                        self.handshake_timeout
                    ),
                ));
            }
        };
        Ok(Session::new(conn, self.stall_timeout, self.label))
    }
}

struct SessionShared {
    conn: quinn::Connection,
    stall_timeout: Duration,
    label: Arc<str>,
    counters: Arc<Counters>,
    open_streams: AtomicUsize,
    queued_send_bytes: AtomicUsize,
    blocked_writers: AtomicUsize,
    closed: AtomicBool,
    retired: AtomicBool,
    counted_closed: AtomicBool,
    ever_opened: AtomicBool,
}

impl SessionShared {
    fn note_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if !self.counted_closed.swap(true, Ordering::Relaxed) {
            self.counters.session_closed();
        }
    }

    fn close_now(&self, reason: &'static [u8]) {
        self.conn.close(0u32.into(), reason);
        self.note_closed();
    }

    fn register_stream(
        self: &Arc<Self>,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> Stream {
        let id = send.id().index();
        self.open_streams.fetch_add(1, Ordering::SeqCst);
        let reused = self.ever_opened.swap(true, Ordering::Relaxed);
        self.counters.stream_opened(reused);
        let halves = Halves {
            send,
            recv,
            shared: self.clone(),
            writer_blocked: false,
            blocked_bytes: 0,
        };
        Stream {
            id,
            io: Guarded::new_host(
                halves,
                PROTOCOL_NAME,
                self.stall_timeout,
                self.label.clone(),
            ),
        }
    }

    fn release_writer(&self, writer_blocked: &mut bool, blocked_bytes: &mut usize) {
        if *blocked_bytes > 0 {
            self.queued_send_bytes
                .fetch_sub(*blocked_bytes, Ordering::Relaxed);
            *blocked_bytes = 0;
        }
        if *writer_blocked {
            self.blocked_writers.fetch_sub(1, Ordering::Relaxed);
            *writer_blocked = false;
        }
    }
}

impl Drop for SessionShared {
    fn drop(&mut self) {
        self.close_now(b"retired");
    }
}

/// One mutually authenticated QUIC session carrying multiplexed bidirectional
/// [`Stream`]s and optional unreliable datagrams.
///
/// Dropping a `Session` stops accepting new streams from the peer while
/// letting already-open [`Stream`]s finish; once the last stream drops, the
/// underlying QUIC connection closes. Calling [`Self::close`] aborts the
/// connection and all streams on it immediately.
pub struct Session {
    shared: Arc<SessionShared>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("remote_address", &self.remote_address())
            .field("num_streams", &self.num_streams())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl Session {
    fn new(conn: quinn::Connection, stall_timeout: Duration, label: Arc<str>) -> Self {
        let counters = stats::counters(PROTOCOL_NAME);
        counters.session_opened();
        let closed_now = conn.close_reason().is_some();
        let shared = Arc::new(SessionShared {
            conn: conn.clone(),
            stall_timeout,
            label,
            counters,
            open_streams: AtomicUsize::new(0),
            queued_send_bytes: AtomicUsize::new(0),
            blocked_writers: AtomicUsize::new(0),
            closed: AtomicBool::new(closed_now),
            retired: AtomicBool::new(false),
            counted_closed: AtomicBool::new(false),
            ever_opened: AtomicBool::new(false),
        });
        if closed_now {
            shared.note_closed();
        } else {
            let weak = Arc::downgrade(&shared);
            // Host session lifecycle watcher: runs on the host's runtime so
            // stopping an embedded instance never aborts the link.
            #[allow(clippy::disallowed_methods)]
            tokio::spawn(async move {
                let _ = conn.closed().await;
                if let Some(shared) = weak.upgrade() {
                    shared.note_closed();
                }
            });
        }
        Self { shared }
    }

    /// Opens a new bidirectional stream on the session.
    pub async fn open(&self) -> io::Result<Stream> {
        if self.is_closed() || self.shared.retired.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "quiccore session is closed",
            ));
        }
        match self.shared.conn.open_bi().await {
            Ok((send, recv)) => Ok(self.shared.register_stream(send, recv)),
            Err(err) => {
                self.shared.note_closed();
                Err(io::Error::from(err))
            }
        }
    }

    /// Accepts the next bidirectional stream opened by the peer; returns
    /// `None` once the session has closed or retired.
    pub async fn accept(&self) -> Option<Stream> {
        if self.is_closed() || self.shared.retired.load(Ordering::Relaxed) {
            return None;
        }
        match self.shared.conn.accept_bi().await {
            Ok((send, recv)) => {
                if self.shared.retired.load(Ordering::Relaxed) {
                    let mut send = send;
                    let mut recv = recv;
                    let _ = recv.stop(0u32.into());
                    let _ = send.reset(0u32.into());
                    return None;
                }
                Some(self.shared.register_stream(send, recv))
            }
            Err(_) => {
                self.shared.note_closed();
                None
            }
        }
    }

    /// The peer's UDP socket address.
    pub fn remote_address(&self) -> SocketAddr {
        self.shared.conn.remote_address()
    }

    /// Whether the session has ended, read without locking the session.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Relaxed)
    }

    /// Ends the session and every stream on it at once.
    pub fn close(&self) {
        self.shared.close_now(b"closed");
    }

    /// Bidirectional streams currently open on this session, read without
    /// locking the session.
    pub fn num_streams(&self) -> usize {
        self.shared.open_streams.load(Ordering::Relaxed)
    }

    /// Outbound bytes currently held at stream writers waiting on send-window
    /// or flow-control capacity, read without locking the session; zero once
    /// the session closes.
    pub fn queued_send_bytes(&self) -> usize {
        if self.is_closed() {
            return 0;
        }
        self.shared.queued_send_bytes.load(Ordering::Relaxed)
    }

    /// Streams currently waiting in `poll_write` on send capacity, read
    /// without locking the session; zero once the session closes.
    pub fn blocked_writers(&self) -> usize {
        if self.is_closed() {
            return 0;
        }
        self.shared.blocked_writers.load(Ordering::Relaxed)
    }

    /// Current smoothed round-trip time estimate of the QUIC path.
    pub fn rtt(&self) -> Duration {
        self.shared.conn.rtt()
    }

    /// Minimum round-trip time observed on the QUIC path.
    pub fn min_rtt(&self) -> Duration {
        self.shared.conn.min_rtt()
    }

    /// Current congestion window of the QUIC path, in bytes.
    pub fn cwnd(&self) -> u64 {
        self.shared.conn.stats().path.cwnd
    }

    /// Largest payload size accepted by [`Self::send_datagram`], or `None` if
    /// the peer disabled QUIC datagrams.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.shared.conn.max_datagram_size()
    }

    /// Sends an unreliable QUIC datagram over the session.
    pub fn send_datagram(&self, data: Bytes) -> io::Result<()> {
        self.shared
            .conn
            .send_datagram(data)
            .map_err(|e| io::Error::other(format!("quiccore send_datagram: {e}")))
    }

    /// Receives the next unreliable QUIC datagram from the peer.
    pub async fn recv_datagram(&self) -> io::Result<Bytes> {
        match self.shared.conn.read_datagram().await {
            Ok(data) => Ok(data),
            Err(err) => {
                self.shared.note_closed();
                Err(io::Error::from(err))
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.retired.store(true, Ordering::SeqCst);
        self.shared.conn.set_max_concurrent_bi_streams(0u32.into());
        if self.shared.open_streams.load(Ordering::SeqCst) == 0 {
            self.shared.close_now(b"retired");
        }
    }
}

/// One bidirectional stream on a [`Session`].
///
/// `shutdown()` finishes the write half cleanly (`FIN`) while leaving the read
/// half open until the peer's `FIN`. Dropping a stream stops its read half
/// (`STOP_SENDING`) and finishes any unwritten direction; calling
/// [`Self::reset`] aborts both halves immediately (`STOP_SENDING` +
/// `RESET_STREAM`).
pub struct Stream {
    id: u64,
    io: Guarded<Halves>,
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream").field("id", &self.id).finish()
    }
}

impl Stream {
    /// Stream index on its [`Session`].
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Aborts both directions of this stream immediately (`STOP_SENDING` and
    /// `RESET_STREAM`), leaving its [`Session`] and sibling streams running.
    pub fn reset(&mut self) {
        self.io.with(Stallable::reset);
    }
}

struct Halves {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    shared: Arc<SessionShared>,
    writer_blocked: bool,
    blocked_bytes: usize,
}

impl Stallable for Halves {
    fn id(&mut self) -> u64 {
        self.send.id().index()
    }

    fn buffered(&mut self) -> Option<usize> {
        self.recv.buffered_bytes()
    }

    fn reset(&mut self) {
        self.shared
            .release_writer(&mut self.writer_blocked, &mut self.blocked_bytes);
        let _ = self.recv.stop(0u32.into());
        let _ = self.send.reset(0u32.into());
    }
}

impl Drop for Halves {
    fn drop(&mut self) {
        self.shared
            .release_writer(&mut self.writer_blocked, &mut self.blocked_bytes);
        self.shared.counters.stream_closed();
        let prev = self.shared.open_streams.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.shared.retired.load(Ordering::SeqCst) {
            self.shared.close_now(b"retired");
        }
    }
}

impl AsyncRead for Halves {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Halves {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
        {
            Poll::Pending => {
                if !this.shared.closed.load(Ordering::Relaxed) {
                    if this.blocked_bytes != buf.len() {
                        if this.blocked_bytes > 0 {
                            this.shared
                                .queued_send_bytes
                                .fetch_sub(this.blocked_bytes, Ordering::Relaxed);
                        }
                        this.shared
                            .queued_send_bytes
                            .fetch_add(buf.len(), Ordering::Relaxed);
                        this.blocked_bytes = buf.len();
                    }
                    if !this.writer_blocked {
                        this.writer_blocked = true;
                        this.shared.blocked_writers.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Poll::Pending
            }
            ready => {
                this.shared
                    .release_writer(&mut this.writer_blocked, &mut this.blocked_bytes);
                ready
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.shared
            .release_writer(&mut this.writer_blocked, &mut this.blocked_bytes);
        Pin::new(&mut this.send).poll_shutdown(cx)
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn localhost() -> SocketAddr {
        (Ipv4Addr::LOCALHOST, 0).into()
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

    #[test]
    fn config_clamps_bounds_and_psk_redacts_debug() {
        let key = Psk::from([0x42; PSK_LEN]);
        assert_eq!(format!("{key:?}"), "Psk(..)");

        let defaults = Config::new();
        assert_eq!(
            defaults.udp_buffers,
            UdpBuffers {
                receive: 7 << 20,
                send: 7 << 20,
                receive_batch: 0,
            }
        );

        let zero_buffers = Config::new().udp_buffers(0, 0);
        assert_eq!(
            zero_buffers.udp_buffers,
            UdpBuffers {
                receive: 0,
                send: 0,
                receive_batch: 0,
            }
        );

        let cfg = Config::new()
            .max_streams(0)
            .stream_window(1)
            .receive_window(1)
            .send_window(1)
            .keep_alive(Some(Duration::ZERO))
            .idle_timeout(Duration::ZERO)
            .handshake_timeout(Duration::ZERO)
            .initial_rtt(Duration::ZERO)
            .packet_threshold(1)
            .stall_timeout(Duration::ZERO)
            .alpn(b"");
        assert_eq!(cfg.max_streams, 1);
        assert_eq!(cfg.stream_window, MIN_WINDOW);
        assert_eq!(cfg.receive_window, MIN_WINDOW);
        assert_eq!(cfg.send_window, MIN_WINDOW);
        assert_eq!(cfg.keep_alive, None);
        assert_eq!(cfg.idle_timeout, Duration::from_secs(1));
        assert_eq!(cfg.handshake_timeout, Duration::from_secs(1));
        assert_eq!(cfg.initial_rtt, Duration::from_millis(1));
        assert_eq!(cfg.packet_threshold, 3);
        assert_eq!(cfg.stall_timeout, Duration::from_secs(1));
        assert_eq!(cfg.alpn, DEFAULT_ALPN);
    }

    #[test]
    fn key_derivation_is_deterministic_and_role_separated() {
        let k1 = derive_key(&Psk::new([11u8; 32]), DEFAULT_ALPN).unwrap();
        let k2 = derive_key(&Psk::new([11u8; 32]), DEFAULT_ALPN).unwrap();
        let k_other = derive_key(&Psk::new([12u8; 32]), DEFAULT_ALPN).unwrap();

        assert_eq!(k1.sni, k2.sni);
        assert_eq!(
            k1.server_cert.to_der().unwrap(),
            k2.server_cert.to_der().unwrap()
        );
        assert_eq!(k1.client_cert_der, k2.client_cert_der);
        assert_ne!(
            k1.server_cert.to_der().unwrap().as_slice(),
            k1.client_cert_der.as_ref(),
            "server and client certificates must be domain-separated"
        );
        assert_ne!(k1.sni, k_other.sni);
        assert!(KeyRing::build(&[], DEFAULT_ALPN, None).is_err());
    }

    #[tokio::test]
    async fn bidirectional_concurrent_streams_and_graceful_retire() {
        let key = Psk::new([21u8; 32]);
        let server =
            Endpoint::bind_server(localhost(), std::slice::from_ref(&key), Config::new()).unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().accept().await.unwrap();
            // Open a reverse stream from server to client as well.
            let mut reverse = session.open().await.unwrap();
            reverse.write_all(b"from-server").await.unwrap();
            reverse.shutdown().await.unwrap();

            let mut handles = Vec::new();
            while let Some(mut stream) = session.accept().await {
                handles.push(tokio::spawn(async move {
                    let mut buf = Vec::new();
                    stream.read_to_end(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.shutdown().await.unwrap();
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
        });

        let client =
            Endpoint::bind_client(localhost(), &[key], Config::new().label("peer-1")).unwrap();
        let session = client.connect(addr).await.unwrap();
        assert!(!session.is_closed());
        assert!(session.cwnd() > 0);
        assert!(session.rtt() > Duration::ZERO);

        let mut rev = session.accept().await.unwrap();
        let mut rev_data = Vec::new();
        rev.read_to_end(&mut rev_data).await.unwrap();
        assert_eq!(rev_data, b"from-server");
        drop(rev);

        let mut tasks = Vec::new();
        for i in 0..32u8 {
            let mut stream = session.open().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let payload = vec![i; 16 * 1024];
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut echoed = Vec::new();
                stream.read_to_end(&mut echoed).await.unwrap();
                assert_eq!(echoed, payload);
            }));
        }

        // Dropping `Session` retires it: open streams finish cleanly, and the
        // server sees `accept() -> None` once the last stream closes.
        drop(session);
        for t in tasks {
            t.await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server exited cleanly after session retired")
            .unwrap();
        client.close();
    }

    #[tokio::test]
    async fn zero_downtime_key_rotation_and_mutual_auth_rejection() {
        let k_old = Psk::new([0xaa; 32]);
        let k_new = Psk::new([0xbb; 32]);
        let k_bad = Psk::new([0xcc; 32]);

        let cfg = Config::new().handshake_timeout(Duration::from_secs(3));
        let server =
            Endpoint::bind_server(localhost(), std::slice::from_ref(&k_old), cfg.clone()).unwrap();
        let addr = server.local_addr().unwrap();

        let server_accepted = Arc::new(AtomicUsize::new(0));
        let server_denied = Arc::new(AtomicUsize::new(0));
        let server_other_err = Arc::new(AtomicUsize::new(0));
        let accepted_c = server_accepted.clone();
        let denied_c = server_denied.clone();
        let other_err_c = server_other_err.clone();
        let accept_ep = server.clone();
        let accept_loop = tokio::spawn(async move {
            while let Some(connecting) = accept_ep.accept().await {
                let accepted_c = accepted_c.clone();
                let denied_c = denied_c.clone();
                let other_err_c = other_err_c.clone();
                tokio::spawn(async move {
                    match connecting.accept().await {
                        Ok(session) => {
                            accepted_c.fetch_add(1, Ordering::SeqCst);
                            while let Some(mut s) = session.accept().await {
                                tokio::spawn(async move {
                                    let mut b = Vec::new();
                                    if s.read_to_end(&mut b).await.is_ok() {
                                        let _ = s.write_all(&b).await;
                                        let _ = s.shutdown().await;
                                    }
                                });
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            denied_c.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => {
                            other_err_c.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        // 1. Wrong PSK is rejected immediately with PermissionDenied on both sides.
        let bad_client = Endpoint::bind_client(localhost(), &[k_bad], cfg.clone()).unwrap();
        let err = bad_client.connect(addr).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        bad_client.close();
        wait_until(|| server_denied.load(Ordering::SeqCst) == 1).await;
        assert_eq!(server_accepted.load(Ordering::SeqCst), 0);
        assert_eq!(server_other_err.load(Ordering::SeqCst), 0);

        // 2. Unauthenticated TLS client (no client certificate) AND a client
        //    presenting a forged Ed25519 certificate for the exact derived SNI
        //    and ALPN are both rejected by the server with a TLS CRYPTO_ERROR.
        //    In QUIC 1-RTT TLS 1.3 (RFC 9001), the client finishes flight 2
        //    locally before the server verifies the client certificate, so
        //    rejection arrives either during `Connecting::await` or immediately
        //    after via `CONNECTION_CLOSE(CRYPTO_ERROR)`, while the server's own
        //    `Connecting::accept()` returns `PermissionDenied` and admits no
        //    session.
        {
            let derived = derive_key(&k_old, DEFAULT_ALPN).unwrap();
            let forged = derive_key(&Psk::new([0xdd; 32]), DEFAULT_ALPN).unwrap();
            for (idx, present_forged) in [false, true].into_iter().enumerate() {
                let mut raw_tls = if present_forged {
                    (*forged.client_crypto).clone()
                } else {
                    let mut tls = quinn_btls::ClientConfig::new().unwrap();
                    tls.set_alpn(&[DEFAULT_ALPN.to_vec()]).unwrap();
                    tls
                };
                raw_tls.verify_peer(false);
                configure_quic(&mut raw_tls, |builder| {
                    builder.set_verify_algorithm_prefs(&[SslSignatureAlgorithm::ED25519])
                })
                .unwrap();
                let raw_ep = Endpoint::new(
                    UdpSocket::bind(localhost()).unwrap(),
                    std::slice::from_ref(&k_old),
                    cfg.clone(),
                    false,
                )
                .unwrap()
                .endpoint;
                let close_err = match raw_ep
                    .connect_with(
                        quinn::ClientConfig::new(Arc::new(raw_tls)),
                        addr,
                        &derived.sni,
                    )
                    .unwrap()
                    .await
                {
                    Err(err) => err,
                    Ok(conn) => tokio::time::timeout(Duration::from_secs(2), conn.closed())
                        .await
                        .expect("server must close unauthenticated/forged client connection"),
                };
                assert!(
                    is_crypto_rejection(&close_err),
                    "client (forged_cert={present_forged}) must fail with CRYPTO_ERROR, got {close_err:?}"
                );
                wait_until(|| server_denied.load(Ordering::SeqCst) == 2 + idx).await;
                assert_eq!(server_accepted.load(Ordering::SeqCst), 0);
                assert_eq!(server_other_err.load(Ordering::SeqCst), 0);
                raw_ep.close(0u32.into(), b"done");
            }
        }

        // 3. Client rotates to `[k_new, k_old]` BEFORE server receives `k_new`:
        //    `connect` sees `CRYPTO_ERROR` on `k_new` and seamlessly falls back
        //    to `k_old`.
        let client =
            Endpoint::bind_client(localhost(), &[k_new.clone(), k_old.clone()], cfg.clone())
                .unwrap();
        let pre_session = client.connect(addr).await.unwrap();
        let mut s = pre_session.open().await.unwrap();
        s.write_all(b"fallback-ok").await.unwrap();
        s.shutdown().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"fallback-ok");
        drop(s);

        // 4. Server rotates to `[k_new, k_old]`: both `[k_old]` and `[k_new]`
        //    clients succeed on their primary key, while `pre_session` stays up.
        assert!(
            server.set_keys(&[]).is_err(),
            "empty keyset must be refused"
        );
        server.set_keys(&[k_new.clone(), k_old.clone()]).unwrap();

        let old_only =
            Endpoint::bind_client(localhost(), std::slice::from_ref(&k_old), cfg.clone()).unwrap();
        let old_sess = old_only.connect(addr).await.unwrap();
        let new_sess = client.connect(addr).await.unwrap();
        for sess in [&pre_session, &old_sess, &new_sess] {
            let mut st = sess.open().await.unwrap();
            st.write_all(b"live").await.unwrap();
            st.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            st.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"live");
        }

        // 5. Server revokes `k_old` (`set_keys(&[k_new])`): new connections
        //    with `k_old` fail immediately (no session-ticket bypass), while
        //    already-established `old_sess` keeps carrying streams.
        server.set_keys(std::slice::from_ref(&k_new)).unwrap();
        client.set_keys(std::slice::from_ref(&k_new)).unwrap();

        let revoked = old_only.connect(addr).await.unwrap_err();
        assert_eq!(revoked.kind(), io::ErrorKind::PermissionDenied, "{revoked}");

        let mut still_alive = old_sess.open().await.unwrap();
        still_alive.write_all(b"established").await.unwrap();
        still_alive.shutdown().await.unwrap();
        let mut got = Vec::new();
        still_alive.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"established");
        drop(still_alive);

        let fresh_new = client.connect(addr).await.unwrap();
        fresh_new.close();
        pre_session.close();
        old_sess.close();
        new_sess.close();
        old_only.close();
        client.close();
        server.close();
        accept_loop.abort();
    }

    #[tokio::test]
    async fn backpressure_gauges_and_stream_stall_reset_isolate_streams() {
        let key = Psk::new([0x55; 32]);
        let small_window = Config::new()
            .send_window(MIN_WINDOW)
            .stream_window(MIN_WINDOW)
            .receive_window(MIN_WINDOW)
            .stall_timeout(Duration::from_secs(1));

        let server = Endpoint::bind_server(
            localhost(),
            std::slice::from_ref(&key),
            small_window.clone(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();

        let (hold_tx, mut hold_rx) = tokio::sync::mpsc::unbounded_channel();
        let server_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().accept().await.unwrap();
            while let Some(stream) = session.accept().await {
                let _ = hold_tx.send(stream);
            }
            session
        });

        let client = Endpoint::bind_client(localhost(), &[key], small_window).unwrap();
        let session = client.connect(addr).await.unwrap();

        // 1. Exhaust the 64 KiB send window without reading on the server so a
        //    writer parks in `poll_write` and reports `blocked_writers` and
        //    `queued_send_bytes`.
        let mut s_blocked = session.open().await.unwrap();
        let blocked_writer = tokio::spawn(async move {
            let _ = s_blocked.write_all(&vec![7u8; 256 * 1024]).await;
            s_blocked
        });
        let held_unread = hold_rx.recv().await.unwrap();
        wait_until(|| session.blocked_writers() == 1 && session.queued_send_bytes() > 0).await;
        assert_eq!(session.num_streams(), 1);

        // Aborting the blocked writer task drops the stream and immediately
        // clears both backpressure gauges.
        blocked_writer.abort();
        let _ = blocked_writer.await;
        drop(held_unread);
        wait_until(|| {
            session.blocked_writers() == 0
                && session.queued_send_bytes() == 0
                && session.num_streams() == 0
        })
        .await;

        // 2. Stream stall timeout resets only the unread stream while a
        //    healthy sibling stream and the session keep working.
        let stalls_before = stats().get(PROTOCOL_NAME).map_or(0, |s| s.stalls);

        let mut sender_for_stall = session.open().await.unwrap();
        sender_for_stall.write_all(b"trigger-stall").await.unwrap();
        let mut stalled_reader = hold_rx.recv().await.unwrap();
        // Close `stalled_reader`'s send half so `sender_for_stall`'s read side
        // reaches EOF (`done = true`) and only `stalled_reader` holds unread data.
        stalled_reader.shutdown().await.unwrap();
        let mut eof = Vec::new();
        sender_for_stall.read_to_end(&mut eof).await.unwrap();
        assert!(eof.is_empty());

        let mut one = [0u8; 1];
        stalled_reader.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"t");

        let mut healthy_client = session.open().await.unwrap();
        healthy_client.write_all(b"ping").await.unwrap();
        let mut healthy_server = hold_rx.recv().await.unwrap();
        let echo_sibling = tokio::spawn(async move {
            let mut tmp = [0u8; 32];
            loop {
                let n = healthy_server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    healthy_server.shutdown().await.unwrap();
                    return;
                }
                healthy_server.write_all(&tmp[..n]).await.unwrap();
            }
        });
        let mut buf = [0u8; 4];
        healthy_client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // Keep `healthy_client` active while `stalled_reader` sits unread past
        // the 1 s stall timeout (`check_interval` = 250 ms).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while stats()
            .get(PROTOCOL_NAME)
            .is_none_or(|s| s.stalls <= stalls_before)
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for stalled stream reset"
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
            healthy_client.write_all(b"ping").await.unwrap();
            healthy_client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
        }

        let err = stalled_reader.read(&mut one).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Sibling stream and session remain healthy after the stall reset.
        healthy_client.write_all(b"pong").await.unwrap();
        healthy_client.shutdown().await.unwrap();
        let mut tail = Vec::new();
        healthy_client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"pong");
        echo_sibling.await.unwrap();
        assert!(!session.is_closed());

        drop((sender_for_stall, stalled_reader));
        session.close();
        assert!(session.is_closed());
        assert_eq!(session.blocked_writers(), 0);
        assert_eq!(session.queued_send_bytes(), 0);
        let server_session = server_task.await.unwrap();
        wait_until(|| server_session.is_closed()).await;
        client.close();
    }

    #[tokio::test]
    async fn unread_streams_do_not_starve_sibling_streams_before_stall_timeout() {
        let key = Psk::new([0x66; 32]);
        // Cap per-stream window at `INITIAL_STREAM_WINDOW` (512 KiB) while
        // allowing the connection receive window to grow up to 4 MiB on
        // receipt (`INITIAL_RECEIVE_WINDOW` is 768 KiB).
        let cfg = Config::new()
            .stream_window(INITIAL_STREAM_WINDOW)
            .receive_window(4 * 1024 * 1024)
            .stall_timeout(Duration::from_secs(60));

        let server =
            Endpoint::bind_server(localhost(), std::slice::from_ref(&key), cfg.clone()).unwrap();
        let addr = server.local_addr().unwrap();

        let (hold_tx, mut hold_rx) = tokio::sync::mpsc::unbounded_channel();
        let server_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().accept().await.unwrap();
            while let Some(stream) = session.accept().await {
                let _ = hold_tx.send(stream);
            }
            session
        });

        let client = Endpoint::bind_client(localhost(), &[key], cfg).unwrap();
        let session = client.connect(addr).await.unwrap();

        // Fill two unread streams' 512 KiB per-stream windows (1 MiB unread in
        // total, exceeding the 768 KiB initial connection receive window).
        let mut unread_writers = Vec::new();
        let mut held_unread = Vec::new();
        for fill in [0x11u8, 0x22u8] {
            let mut st = session.open().await.unwrap();
            unread_writers.push(tokio::spawn(async move {
                let _ = st.write_all(&vec![fill; 1024 * 1024]).await;
            }));
            held_unread.push(hold_rx.recv().await.unwrap());
        }
        wait_until(|| session.blocked_writers() == 2).await;

        // With `credit_on_receipt(true)` + `ProcessBudget`, a third sibling
        // stream transfers immediately without waiting for `stall_timeout`.
        let mut healthy_client = session.open().await.unwrap();
        let payload = vec![0x33u8; 128 * 1024];
        let payload_expected = payload.clone();
        let write_half = tokio::spawn(async move {
            healthy_client.write_all(&payload).await.unwrap();
            healthy_client.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            healthy_client.read_to_end(&mut echoed).await.unwrap();
            echoed
        });
        let mut healthy_server = tokio::time::timeout(Duration::from_secs(2), hold_rx.recv())
            .await
            .expect("healthy stream must arrive without connection flow-control deadlock")
            .unwrap();
        let echo_half = tokio::spawn(async move {
            let mut buf = Vec::new();
            healthy_server.read_to_end(&mut buf).await.unwrap();
            healthy_server.write_all(&buf).await.unwrap();
            healthy_server.shutdown().await.unwrap();
        });

        let echoed = tokio::time::timeout(Duration::from_secs(2), write_half)
            .await
            .expect("healthy sibling stream must complete without waiting for stall_timeout")
            .unwrap();
        echo_half.await.unwrap();
        assert_eq!(echoed, payload_expected);

        for w in unread_writers {
            w.abort();
        }
        drop(held_unread);
        session.close();
        let server_session = server_task.await.unwrap();
        wait_until(|| server_session.is_closed()).await;
        client.close();
    }

    #[tokio::test]
    async fn zero_buffered_stream_is_not_killed_while_unread_backlog_wakes_blocked_writer() {
        let key = Psk::new([0x77; 32]);
        let cfg = Config::new()
            .stream_window(64 * 1024)
            .receive_window(128 * 1024)
            .send_window(64 * 1024)
            .stall_timeout(Duration::from_millis(600));

        let server =
            Endpoint::bind_server(localhost(), std::slice::from_ref(&key), cfg.clone()).unwrap();
        let addr = server.local_addr().unwrap();
        let (srv_tx, mut srv_rx) = tokio::sync::mpsc::unbounded_channel();
        let server_task = tokio::spawn(async move {
            let session = server.accept().await.unwrap().accept().await.unwrap();
            while let Some(stream) = session.accept().await {
                let _ = srv_tx.send(stream);
            }
            session
        });

        let client = Endpoint::bind_client(localhost(), &[key], cfg).unwrap();
        let session = client.connect(addr).await.unwrap();

        // 1. Stream A reads its initial byte so `reading` becomes `false` and
        //    its receive buffer drains to `Some(0)`. It must NOT be reset past
        //    `stall_timeout`.
        let mut client_a = session.open().await.unwrap();
        client_a.write_all(b"a").await.unwrap();
        let mut server_a = srv_rx.recv().await.unwrap();
        let mut one = [0u8; 1];
        server_a.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"a");
        server_a.write_all(b"b").await.unwrap();
        client_a.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"b");

        tokio::time::sleep(Duration::from_millis(950)).await;
        client_a.write_all(b"c").await.unwrap();
        server_a.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"c");

        // 2. Stream B accumulates unread receive bytes on `server_b` while
        //    `server_b` is blocked in `write_all` (because `client_b` never
        //    reads either). When `stall_timeout` fires on `server_b`, its
        //    blocked writer wakes immediately and exits with an error.
        let mut client_b = session.open().await.unwrap();
        client_b.write_all(&[0x55; 4096]).await.unwrap();
        let mut server_b = srv_rx.recv().await.unwrap();
        server_b.read_exact(&mut one).await.unwrap();
        // `server_b` still has 4,095 unread bytes buffered, and now blocks on
        // writing a large payload that `client_b` never drains.
        let blocked_write =
            tokio::spawn(async move { server_b.write_all(&vec![0xAA; 2 * 1024 * 1024]).await });
        let write_res = tokio::time::timeout(Duration::from_secs(3), blocked_write)
            .await
            .expect("stalled stream with unread backlog must wake blocked writer")
            .unwrap();
        assert!(write_res.is_err(), "stalled stream write must fail");

        // Stream A on the same session remains healthy.
        client_a.write_all(b"d").await.unwrap();
        server_a.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"d");

        drop((client_a, server_a, client_b));
        session.close();
        let server_session = server_task.await.unwrap();
        wait_until(|| server_session.is_closed()).await;
        client.close();
    }
}
