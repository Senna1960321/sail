//! The REALITY server over BoringSSL, after Xray's.
//!
//! Every connection starts as a relay to the handshake server: it is
//! dialed first, and what the client sends is forwarded to it as it comes,
//! while the server reads the ClientHello out of it. Anything the handshake
//! server says in the meantime, anything that is not a ClientHello, and a
//! ClientHello that is not whole within `Timeouts::hello` or 64 KiB leave
//! the connection a relay for good, so a prober talks to the real site --
//! its timeouts, its alerts, its certificate.
//!
//! A client that opens the session ID -- sealed with AES-256-GCM under a
//! key from X25519 between its key share and our private key -- to a short
//! ID we know and a time close to ours is ours. Its ClientHello has reached
//! the handshake server too; the server reads that server's answer, which
//! must be a TLS 1.3 ServerHello and ChangeCipherSpec (if it is not TLS
//! 1.3, the client is relayed to it after all), and answers the client
//! itself: TLS 1.3 with a throwaway Ed25519 certificate whose signature is
//! an HMAC under that key, in the handshake server's cipher suite and key
//! exchange group, its encrypted flight re-framed into records of the
//! handshake server's lengths (see `shape`). The handshake server is hung
//! up on once the client's handshake is done; if it hangs up first, so do
//! we, as Xray does.
//!
//! Where this differs from Xray's server:
//! - The ServerHello is BoringSSL's own: the same length, cipher suite and
//!   group as the handshake server's, but not its random or its extension
//!   order.
//! - A NewSessionTicket the handshake server sends right after its Finished
//!   is not imitated: its record would take the first sequence number of
//!   the application traffic key, which BoringSSL uses itself. Nor are the
//!   post-handshake records Xray learns per site.
//! - When the handshake server's cipher suite is AES-128-GCM, BoringSSL
//!   takes the client's first TLS 1.3 suite; a client that lists another
//!   first is refused rather than served in a different one.
//! - A handshake server that answers in two or three encrypted records is
//!   imitated once it has been quiet for `Timeouts::quiet`; Xray waits for
//!   four.
//! - ClientHellos with only an X25519 share, not X25519MLKEM768, are
//!   served, as sing-box serves them; the latest Xray refuses them.
//! - No `min_client_ver` / `max_client_ver`, as sing-box has none; no
//!   PROXY protocol, no fallback rate limits and no ML-DSA-65 signature.
//! - The handshake server is dialled as sail's own sockets are: its dial
//!   fields over the instance's defaults, its name resolved by sail's DNS.
//!   It cannot `detour` through an outbound yet.
//!
//! Chrome's ClientHello, which REALITY clients imitate, does not offer
//! Ed25519 signatures, and BoringSSL signs only with what the client
//! offers. So for the time BoringSSL parses the ClientHello, the first
//! algorithm in its signature_algorithms is swapped for Ed25519, and put
//! back before the ClientHello enters the transcript: see
//! `select_certificate` and `restore_sigalgs`.

use std::collections::HashSet;
use std::ffi::CStr;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use btls::asn1::{Asn1Integer, Asn1Time};
use btls::bn::BigNum;
use btls::ex_data::Index;
use btls::hash::MessageDigest;
use btls::pkey::{Id, PKey, Private};
use btls::ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslVersion};
use btls::x509::{X509Builder, X509NameBuilder, X509};
use foreign_types::ForeignTypeRef;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::shape::{
    parse_reply, Reader, Reply, SecretSlot, Shaper, TargetFlight, MAX_FLIGHT, X25519,
    X25519_MLKEM768,
};
use super::{parse_key, parse_short_id};
use crate::adapter::*;
use crate::net::InboundDialer;
use crate::session::Session;
use crate::transport::tls::BoringConnection;
use crate::transport::tls_stream::TlsStream;
use crate::transport::vision::VisionState;

const MLKEM768_ENCAPSULATION_KEY: usize = 1184;
const SIGN_ED25519: [u8; 2] = [0x08, 0x07];

/// The most of a ClientHello we read before giving up on it.
const MAX_CLIENT_HELLO: usize = 64 * 1024;
/// The largest TLS plaintext record body.
const MAX_PLAINTEXT_RECORD: usize = 16384;

/// How long each step may take.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timeouts {
    /// For the whole ClientHello; a client slower than that is relayed, and
    /// the handshake server's own timeouts apply to it.
    pub hello: Duration,
    /// For the handshake server's answer to an authenticated client.
    pub reply: Duration,
    /// Silence after which fewer than four encrypted records from the
    /// handshake server are taken as its whole flight.
    pub quiet: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            hello: Duration::from_secs(10),
            reply: Duration::from_secs(10),
            quiet: Duration::from_millis(500),
        }
    }
}

pub struct Handler {
    server_names: HashSet<String>,
    private_key: [u8; 32],
    short_ids: HashSet<[u8; 8]>,
    max_time_difference: Option<Duration>,
    handshake: (String, u16),
    listen: Option<SocketAddr>,
    dialer: InboundDialer,
    /// How a client that is not ours is relayed to the handshake server.
    relay: crate::runtime::options::Relay,
    replay: Arc<crate::common::replay::ReplayCache>,
    pub(crate) timeouts: Timeouts,
    context: SslContext,
    key: PKey<Private>,
    public_key: [u8; 32],
    // The certificate, whose last 64 bytes -- the signature -- each
    // connection replaces.
    certificate: Vec<u8>,
}

/// The ClientHello bytes BoringSSL's signature_algorithms parse must see
/// differently, and where they were put in its buffer.
struct SigalgSwap {
    /// Of the first algorithm, from the start of the ClientHello body.
    offset: usize,
    original: [u8; 2],
    swapped_at: Mutex<Option<usize>>,
}

fn swap_index() -> Index<Ssl, SigalgSwap> {
    static INDEX: OnceLock<Index<Ssl, SigalgSwap>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("allocate an SSL ex_data index"))
}

fn secret_index() -> Index<Ssl, SecretSlot> {
    static INDEX: OnceLock<Index<Ssl, SecretSlot>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("allocate an SSL ex_data index"))
}

/// Runs before BoringSSL parses the ClientHello's extensions: puts Ed25519
/// in place of the first signature algorithm.
unsafe extern "C" fn select_certificate(
    client_hello: *const btls_sys::SSL_CLIENT_HELLO,
) -> btls_sys::ssl_select_cert_result_t {
    crate::transport::tls::guarded(
        || btls_sys::ssl_select_cert_result_t::ssl_select_cert_error,
        // SAFETY: as the body's.
        || unsafe { swap_sigalg(client_hello) },
    )
}

/// `select_certificate`'s body.
unsafe fn swap_sigalg(
    client_hello: *const btls_sys::SSL_CLIENT_HELLO,
) -> btls_sys::ssl_select_cert_result_t {
    // SAFETY: BoringSSL passes a valid SSL_CLIENT_HELLO whose body stays in
    // place, and writable, until the handshake next waits for IO; the
    // ClientHello is not hashed before `restore_sigalgs` runs.
    unsafe {
        let hello = &*client_hello;
        let ssl = btls::ssl::SslRef::from_ptr(hello.ssl);
        if let Some(swap) = ssl.ex_data(swap_index()) {
            if swap.offset + 2 <= hello.client_hello_len {
                let at = hello.client_hello.add(swap.offset) as *mut u8;
                let bytes = std::slice::from_raw_parts_mut(at, 2);
                if bytes == swap.original {
                    bytes.copy_from_slice(&SIGN_ED25519);
                    if let Ok(mut swapped) = swap.swapped_at.lock() {
                        *swapped = Some(at as usize);
                    }
                }
            }
        }
    }
    btls_sys::ssl_select_cert_result_t::ssl_select_cert_success
}

/// Runs after the extensions are parsed and before the ClientHello enters
/// the transcript: puts the swapped algorithm back.
unsafe extern "C" fn restore_sigalgs(
    ssl: *mut btls_sys::SSL,
    _arg: *mut std::os::raw::c_void,
) -> std::os::raw::c_int {
    crate::transport::tls::guarded(
        || 0,
        // SAFETY: as the body's.
        || unsafe { put_sigalg_back(ssl) },
    )
}

/// `restore_sigalgs`'s body.
unsafe fn put_sigalg_back(ssl: *mut btls_sys::SSL) -> std::os::raw::c_int {
    // SAFETY: as in `select_certificate`; `swapped_at` points into the same
    // ClientHello, which has not moved.
    unsafe {
        let ssl = btls::ssl::SslRef::from_ptr(ssl);
        if let Some(swap) = ssl.ex_data(swap_index()) {
            if let Some(at) = swap.swapped_at.lock().ok().and_then(|mut s| s.take()) {
                std::ptr::copy_nonoverlapping(swap.original.as_ptr(), at as *mut u8, 2);
            }
        }
    }
    1
}

/// BoringSSL's key log: keeps the server handshake traffic secret, which
/// the flight is re-framed under, and nothing else.
unsafe extern "C" fn keylog(ssl: *const btls_sys::SSL, line: *const std::os::raw::c_char) {
    // SAFETY: as the body's.
    crate::transport::tls::guarded(|| (), || unsafe { keep_secret(ssl, line) })
}

/// `keylog`'s body.
unsafe fn keep_secret(ssl: *const btls_sys::SSL, line: *const std::os::raw::c_char) {
    // SAFETY: BoringSSL passes a valid SSL and a NUL-terminated line for
    // the duration of the call.
    let (ssl, line) = unsafe {
        (
            btls::ssl::SslRef::from_ptr(ssl as *mut btls_sys::SSL),
            CStr::from_ptr(line).to_bytes(),
        )
    };
    let Some(rest) = line.strip_prefix(b"SERVER_HANDSHAKE_TRAFFIC_SECRET ") else {
        return;
    };
    let Some(slot) = ssl.ex_data(secret_index()) else {
        return;
    };
    let secret = rest
        .rsplit(|&b| b == b' ')
        .next()
        .and_then(|h| hex::decode(h).ok());
    if let (Some(secret), Ok(mut slot)) = (secret, slot.lock()) {
        *slot = Some(secret);
    }
}

impl Handler {
    /// `server_names` are the names clients may ask for, at least one;
    /// `private_key` is hex or base64url, each short ID up to 16 hex
    /// digits; `handshake` is the site REALITY imitates and relays to,
    /// dialed by `dialer` and relayed as `relay` says.
    pub fn new(
        server_names: Vec<String>,
        private_key: &str,
        short_ids: &[String],
        max_time_difference: Option<Duration>,
        handshake: (String, u16),
        dialer: InboundDialer,
        relay: crate::runtime::options::Relay,
    ) -> Result<Self> {
        if server_names.is_empty() || server_names.iter().any(String::is_empty) {
            return Err(anyhow!("server_name is required"));
        }
        let server_names: HashSet<String> = server_names.into_iter().collect();
        let short_ids = short_ids
            .iter()
            .map(|id| parse_short_id(id))
            .collect::<Result<HashSet<_>>>()?;
        if short_ids.is_empty() {
            return Err(anyhow!("short_id: at least one is required"));
        }

        let key = PKey::generate(Id::ED25519)?;
        let mut public_key = [0u8; 32];
        key.raw_public_key(&mut public_key)?;
        let certificate = throwaway_certificate(&key)?;

        let mut builder = SslContextBuilder::new(SslMethod::tls())?;
        builder.set_mode(SslMode::RELEASE_BUFFERS);
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        // Each connection narrows this to the handshake server's group.
        builder.set_curves_list("X25519MLKEM768:X25519")?;
        // SAFETY: the context is valid; the callbacks only touch what their
        // comments say.
        unsafe {
            // A resumed session would skip the session ID check.
            btls_sys::SSL_CTX_set_num_tickets(builder.as_ptr(), 0);
            btls_sys::SSL_CTX_set_select_certificate_cb(builder.as_ptr(), Some(select_certificate));
            btls_sys::SSL_CTX_set_cert_cb(
                builder.as_ptr(),
                Some(restore_sigalgs),
                std::ptr::null_mut(),
            );
            btls_sys::SSL_CTX_set_keylog_callback(builder.as_ptr(), Some(keylog));
        }
        Ok(Handler {
            server_names,
            private_key: parse_key("private_key", private_key)?,
            short_ids,
            max_time_difference,
            handshake,
            listen: None,
            dialer,
            relay,
            replay: Arc::new(crate::common::replay::ReplayCache::new()),
            timeouts: Timeouts::default(),
            context: builder.build(),
            key,
            public_key,
            certificate,
        })
    }

    pub(crate) fn with_replay(mut self, replay: Arc<crate::common::replay::ReplayCache>) -> Self {
        self.replay = replay;
        self
    }

    pub(crate) fn with_listen(mut self, listen: Option<SocketAddr>) -> Result<Self> {
        crate::net::target_guard::check_not_self_listen(
            listen,
            "handshake",
            &self.handshake.0,
            self.handshake.1,
        )?;
        self.listen = listen;
        Ok(self)
    }

    /// The key a client authenticated with, if it did.
    fn authenticate(&self, hello: &ClientHello<'_>) -> Option<[u8; 32]> {
        if !hello.tls13 || !self.server_names.contains(hello.server_name.as_deref()?) {
            return None;
        }
        let auth_key = open_session_id(&self.private_key, hello)?;
        let plain = &auth_key.1;
        let time = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as u64;
        let short_id: [u8; 8] = plain[8..16].try_into().ok()?;
        if !self.short_ids.contains(&short_id) {
            return None;
        }
        if let Some(max) = self.max_time_difference {
            let now = crate::clock::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_secs();
            if now.abs_diff(time) > max.as_secs() {
                return None;
            }
        }
        let session_id: [u8; 32] = hello
            .message
            .get(SESSION_ID..SESSION_ID + 32)?
            .try_into()
            .ok()?;
        let ttl = self.max_time_difference.map(|d| d.saturating_mul(2));
        if !self.replay.check_and_insert(session_id, ttl) {
            return None;
        }
        Some(auth_key.0)
    }

    /// The certificate for a client authenticated with `auth_key`.
    fn certificate_for(&self, auth_key: &[u8; 32]) -> io::Result<X509> {
        let mut der = self.certificate.clone();
        let mut mac =
            <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("HMAC takes any key size");
        mac.update(&self.public_key);
        let signature = mac.finalize().into_bytes();
        let at = der.len() - signature.len();
        der[at..].copy_from_slice(&signature);
        X509::from_der(&der).map_err(io::Error::other)
    }

    /// A TLS server for a client authenticated with `auth_key`, set to
    /// choose what the handshake server chose, and the slot its handshake
    /// traffic secret is put in.
    fn connection(
        &self,
        auth_key: &[u8; 32],
        hello: &ClientHello<'_>,
        target: &TargetFlight,
    ) -> io::Result<(BoringConnection, SecretSlot)> {
        let mut ssl = Ssl::new(&self.context).map_err(io::Error::other)?;
        let certificate = self.certificate_for(auth_key)?;
        ssl.set_certificate(&certificate)
            .map_err(io::Error::other)?;
        ssl.set_private_key(&self.key).map_err(io::Error::other)?;
        if let Some((offset, original)) = hello.sigalgs_to_swap {
            ssl.set_ex_data(
                swap_index(),
                SigalgSwap {
                    offset,
                    original,
                    swapped_at: Mutex::new(None),
                },
            );
        }
        let secret = SecretSlot::default();
        ssl.set_ex_data(secret_index(), secret.clone());
        let group = [target.group];
        // SAFETY: `ssl` is valid and `group` outlives the call. BoringSSL
        // has no TLS 1.3 cipher suite list; its choice is steered instead:
        // told it has AES hardware it takes the client's first suite, told
        // it has none ChaCha20 first, and under the CNSA policy AES-256-GCM
        // first. The `Shaper` checks what it chose.
        unsafe {
            if btls_sys::SSL_set1_group_ids(ssl.as_ptr(), group.as_ptr(), 1) != 1 {
                return Err(io::Error::other("set the key exchange group failed"));
            }
            match target.cipher_suite {
                0x1302 => {
                    btls_sys::SSL_set_compliance_policy(
                        ssl.as_ptr(),
                        btls_sys::ssl_compliance_policy_t::ssl_compliance_policy_cnsa_202407,
                    );
                }
                0x1303 => btls_sys::SSL_set_aes_hw_override(ssl.as_ptr(), 0),
                _ => btls_sys::SSL_set_aes_hw_override(ssl.as_ptr(), 1),
            }
        }
        Ok((BoringConnection::server(ssl)?, secret))
    }

    /// A TCP connection to the handshake server.
    async fn dial_target(&self, local_addr: SocketAddr) -> io::Result<TcpStream> {
        let (host, port) = (self.handshake.0.as_str(), self.handshake.1);
        let listen = self.listen;
        self.dialer
            .tcp_checked(host, port, move |addr| {
                crate::net::target_guard::check_resolved_target(addr, local_addr, listen, false)
            })
            .await
    }

    /// Relays the client to the handshake server until a whole ClientHello
    /// is in `raw`, which keeps every byte read.
    async fn read_opening(
        &self,
        stream: &mut AnyStream,
        target: &mut TcpStream,
        raw: &mut Vec<u8>,
    ) -> io::Result<Opening> {
        let deadline = Instant::now() + self.timeouts.hello;
        let mut buf = vec![0u8; 4096];
        let mut from_target = vec![0u8; 4096];
        let mut need = 0;
        loop {
            // Scanned only once enough has come for a step: a ClientHello a
            // byte at a time is not scanned once per byte.
            if raw.len() >= need {
                match scan_client_hello(raw) {
                    Scan::Hello(message) => return Ok(Opening::Hello(message)),
                    Scan::NotHello => return Ok(Opening::Relay(Vec::new())),
                    Scan::Incomplete(n) => need = n,
                }
            }
            tokio::select! {
                read = stream.read(&mut buf) => {
                    let n = read?;
                    if n == 0 {
                        return Ok(Opening::Relay(Vec::new()));
                    }
                    target.write_all(&buf[..n]).await?;
                    raw.extend_from_slice(&buf[..n]);
                }
                read = target.read(&mut from_target) => {
                    let n = read?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "reality: the handshake server hung up",
                        ));
                    }
                    return Ok(Opening::Relay(from_target[..n].to_vec()));
                }
                _ = tokio::time::sleep_until(deadline) => return Ok(Opening::Relay(Vec::new())),
            }
        }
    }

    /// Reads the handshake server's answer to an authenticated client's
    /// ClientHello into `saved`.
    async fn read_reply(&self, target: &mut TcpStream, saved: &mut Vec<u8>) -> io::Result<Reply> {
        let deadline = Instant::now() + self.timeouts.reply;
        let mut buf = vec![0u8; 4096];
        loop {
            match parse_reply(saved, false) {
                Reply::Incomplete => {}
                reply => return Ok(reply),
            }
            if saved.len() > MAX_FLIGHT {
                return Ok(Reply::Malformed);
            }
            let until = deadline.min(Instant::now() + self.timeouts.quiet);
            match tokio::time::timeout_at(until, target.read(&mut buf)).await {
                Ok(read) => {
                    let n = read?;
                    if n == 0 {
                        return Ok(parse_reply(saved, true));
                    }
                    saved.extend_from_slice(&buf[..n]);
                }
                Err(_) if Instant::now() >= deadline => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "reality: the handshake server did not answer in time",
                    ));
                }
                Err(_) => match parse_reply(saved, true) {
                    Reply::Incomplete => {}
                    reply => return Ok(reply),
                },
            }
        }
    }
}

/// How a connection opened.
enum Opening {
    /// With a whole ClientHello, the message.
    Hello(Vec<u8>),
    /// With something else: a relay to the handshake server from now on,
    /// with what that server has already said for the client.
    Relay(Vec<u8>),
}

/// A self-signed Ed25519 certificate with no names: its signature is
/// replaced for each connection anyway.
fn throwaway_certificate(key: &PKey<Private>) -> Result<Vec<u8>> {
    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    let serial: Asn1Integer = BigNum::from_u32(0)?.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    let name = X509NameBuilder::new()?.build();
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    let epoch = Asn1Time::from_unix(0)?;
    builder.set_not_before(&epoch)?;
    builder.set_not_after(&epoch)?;
    builder.set_pubkey(key)?;
    // SAFETY: a null digest is how Ed25519, which hashes by itself, signs.
    let no_digest = unsafe { MessageDigest::from_ptr(std::ptr::null()) };
    builder.sign(key, no_digest)?;
    let certificate = builder.build();
    let der = certificate.to_der()?;
    // The signature is the last thing in the DER.
    if !der.ends_with(certificate.signature().as_slice()) || certificate.signature().len() != 64 {
        return Err(anyhow!("unexpected certificate layout"));
    }
    Ok(der)
}

/// Opens the session ID: the key it was sealed with and the plaintext.
fn open_session_id(
    private_key: &[u8; 32],
    hello: &ClientHello<'_>,
) -> Option<([u8; 32], [u8; 32])> {
    let peer = hello.x25519?;
    let mut shared = [0u8; 32];
    // SAFETY: all three buffers are 32 bytes.
    if unsafe { btls_sys::X25519(shared.as_mut_ptr(), private_key.as_ptr(), peer.as_ptr()) } != 1 {
        return None;
    }
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&hello.random[..20]), &shared)
        .expand(b"REALITY", &mut key)
        .ok()?;
    let session_id: [u8; 32] = hello
        .message
        .get(SESSION_ID..SESSION_ID + 32)?
        .try_into()
        .ok()?;
    // The associated data is the ClientHello with its session ID zeroed.
    let mut aad = hello.message.to_vec();
    aad[SESSION_ID..SESSION_ID + 32].fill(0);
    let mut plain = session_id[..16].to_vec();
    let tag: [u8; 16] = session_id[16..].try_into().ok()?;
    Aes256Gcm::new(&key.into())
        .decrypt_in_place_detached(hello.random[20..].into(), &aad, &mut plain, (&tag).into())
        .ok()?;
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&plain);
    Some((key, out))
}

/// Where the session ID starts in a ClientHello message: after the
/// four-byte header, the version, the random and the session ID's length.
const SESSION_ID: usize = 4 + 2 + 32 + 1;

/// What the server needs of a ClientHello.
#[derive(Debug, Default)]
struct ClientHello<'a> {
    /// The handshake message, header included.
    message: &'a [u8],
    random: [u8; 32],
    server_name: Option<String>,
    /// The client's X25519 share: its own, or that in X25519MLKEM768.
    x25519: Option<[u8; 32]>,
    tls13: bool,
    /// Where the first signature algorithm is, from the start of the body,
    /// and what it is, unless Ed25519 is offered already.
    sigalgs_to_swap: Option<(usize, [u8; 2])>,
}

fn parse_client_hello(message: &[u8]) -> Option<ClientHello<'_>> {
    let mut hello = ClientHello {
        message,
        ..Default::default()
    };
    let mut r = Reader::new(message);
    if r.u8()? != 1 {
        return None;
    }
    r.take(3)?;
    r.u16()?; // legacy version
    hello.random = r.take(32)?.try_into().ok()?;
    if r.vec8()?.len() != 32 {
        return None;
    }
    r.vec16()?; // cipher suites
    r.vec8()?; // compression methods
    let extensions = r.vec16()?;
    let extensions_start = r.pos - extensions.len();
    let mut e = Reader::new(extensions);
    while e.pos < extensions.len() {
        let typ = e.u16()?;
        let data = e.vec16()?;
        let data_start = extensions_start + e.pos - data.len();
        let mut d = Reader::new(data);
        match typ {
            // server_name
            0 => {
                let mut list = Reader::new(d.vec16()?);
                if list.u8()? == 0 {
                    hello.server_name = String::from_utf8(list.vec16()?.to_vec()).ok();
                }
            }
            // signature_algorithms
            13 => {
                let list = d.vec16()?;
                if list.len() < 2 || list.len() % 2 != 0 {
                    return None;
                }
                if !list.chunks(2).any(|a| a == SIGN_ED25519) {
                    // After the list's two-byte length; the body starts
                    // after the four-byte header.
                    hello.sigalgs_to_swap = Some((data_start + 2 - 4, [list[0], list[1]]));
                }
            }
            // supported_versions
            43 => hello.tls13 = d.vec8()?.chunks(2).any(|v| v == [3, 4]),
            // key_share
            51 => {
                let mut shares = Reader::new(d.vec16()?);
                let mut mlkem = None;
                while shares.pos < shares.buf.len() {
                    let group = shares.u16()?;
                    let key = shares.vec16()?;
                    match group {
                        X25519 if key.len() == 32 && hello.x25519.is_none() => {
                            hello.x25519 = key.try_into().ok();
                        }
                        X25519_MLKEM768 if key.len() == MLKEM768_ENCAPSULATION_KEY + 32 => {
                            mlkem = key[MLKEM768_ENCAPSULATION_KEY..].try_into().ok();
                        }
                        _ => {}
                    }
                }
                // As a standalone X25519 share comes first for Xray too.
                hello.x25519 = hello.x25519.or(mlkem);
            }
            _ => {}
        }
    }
    Some(hello)
}

/// What the bytes a connection opened with are.
#[derive(Debug, PartialEq, Eq)]
enum Scan {
    /// A ClientHello, the message.
    Hello(Vec<u8>),
    /// Not a ClientHello, or one too large.
    NotHello,
    /// The start of one; nothing more can be told before there are this
    /// many bytes.
    Incomplete(usize),
}

/// Finds a ClientHello, which may span records, at the start of `raw`.
fn scan_client_hello(raw: &[u8]) -> Scan {
    let mut message = Vec::new();
    let mut pos = 0;
    loop {
        let Some(header) = raw.get(pos..pos + 5) else {
            // A first byte that cannot start a handshake record is enough.
            if raw.get(pos).is_some_and(|&b| b != 0x16) {
                return Scan::NotHello;
            }
            return Scan::Incomplete(pos + 5);
        };
        if header[0] != 0x16 {
            return Scan::NotHello;
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len == 0 || len > MAX_PLAINTEXT_RECORD || pos + 5 + len > MAX_CLIENT_HELLO + 5 {
            return Scan::NotHello;
        }
        let Some(body) = raw.get(pos + 5..pos + 5 + len) else {
            return Scan::Incomplete(pos + 5 + len);
        };
        message.extend_from_slice(body);
        pos += 5 + len;
        if message.len() >= 4 {
            let body = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
            if message[0] != 1 || body + 4 > MAX_CLIENT_HELLO {
                return Scan::NotHello;
            }
            if message.len() >= body + 4 {
                message.truncate(body + 4);
                return Scan::Hello(message);
            }
        }
    }
}

/// Exercises REALITY's ClientHello record scanner, extension parser and
/// session-ID decryption on pure in-memory bytes.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_inbound(data: &[u8]) {
    let Some((private_key, payload)) = data.split_first_chunk::<32>() else {
        let _ = std::hint::black_box(parse_client_hello(data));
        let _ = std::hint::black_box(scan_client_hello(data));
        return;
    };
    if let Some(hello) = parse_client_hello(payload) {
        let _ = std::hint::black_box(open_session_id(private_key, &hello));
    }
    if let Scan::Hello(msg) = scan_client_hello(payload) {
        if let Some(hello) = parse_client_hello(&msg) {
            let _ = std::hint::black_box(open_session_id(private_key, &hello));
        }
    }
}

/// A stream that first yields bytes already read from it.
struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Relays a connection that is not ours, or whose handshake server does
/// not speak TLS 1.3, to the handshake server: first what that server has
/// already said, then both ways, as `relay` says, until both sides are
/// done.
async fn relay(
    mut stream: AnyStream,
    mut target: TcpStream,
    to_client: Vec<u8>,
    relay: crate::runtime::options::Relay,
) {
    let result = async {
        stream.write_all(&to_client).await?;
        crate::net::relay::copy_with_options(&mut stream, &mut target, &relay).await
    }
    .await;
    if let Err(e) = result {
        tracing::debug!("reality: relay to the handshake server: {}", e);
    }
}

/// Returns once the handshake server hangs up; what it says is dropped.
async fn hung_up(target: &mut TcpStream) -> io::Error {
    let mut buf = [0u8; 1024];
    loop {
        match target.read(&mut buf).await {
            Ok(0) => {
                return io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "reality: the handshake server hung up first",
                )
            }
            Ok(_) => {}
            Err(e) => return e,
        }
    }
}

fn not_ours(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("reality: {}, relayed to the handshake server", what),
    )
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        sess: Session,
        mut stream: AnyStream,
    ) -> io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound stream");
        let mut target = self.dial_target(sess.local_addr).await.map_err(|e| {
            io::Error::other(format!(
                "reality: dial the handshake server {}:{}: {}",
                self.handshake.0, self.handshake.1, e
            ))
        })?;
        let mut raw = Vec::new();
        let message = match self
            .read_opening(&mut stream, &mut target, &mut raw)
            .await?
        {
            Opening::Hello(message) => message,
            Opening::Relay(to_client) => {
                // Relayed outside the handshake deadline: the site may take
                // as long as it takes.
                crate::runtime::scope::spawn(
                    "reality fallback relay",
                    relay(stream, target, to_client, self.relay.clone()),
                );
                return Err(not_ours("no ClientHello"));
            }
        };
        let hello = parse_client_hello(&message);
        let Some((auth_key, hello)) =
            hello.and_then(|hello| Some((self.authenticate(&hello)?, hello)))
        else {
            crate::runtime::scope::spawn(
                "reality fallback relay",
                relay(stream, target, Vec::new(), self.relay.clone()),
            );
            return Err(not_ours("not authenticated"));
        };

        // Ours: what the client sends from now on is not forwarded.
        let mut saved = Vec::new();
        let flight = match self.read_reply(&mut target, &mut saved).await? {
            Reply::Tls13(flight) => flight,
            Reply::NotTls13 => {
                crate::runtime::scope::spawn(
                    "reality fallback relay",
                    relay(stream, target, saved, self.relay.clone()),
                );
                return Err(not_ours("the handshake server does not answer in TLS 1.3"));
            }
            Reply::Malformed | Reply::Incomplete => {
                return Err(io::Error::other(
                    "reality: the handshake server's answer is not a TLS 1.3 flight",
                ))
            }
        };
        tracing::trace!("reality: imitating {:?}", flight);
        let (connection, secret) = self.connection(&auth_key, &hello, &flight)?;
        let stream = Prefixed {
            prefix: raw,
            pos: 0,
            inner: stream,
        };
        let stream = Shaper::new(stream, flight, secret);
        let mut stream = TlsStream::new(connection, stream, Some(VisionState::of(&sess)));
        tokio::select! {
            done = stream.handshake() => done
                .map_err(|e| io::Error::other(format!("reality handshake failed: {}", e)))?,
            e = hung_up(&mut target) => return Err(e),
        }
        drop(target);
        crate::transport::tls::exporter::export_requested(&sess.state, stream.conn().ssl())?;
        Ok(InboundTransport::Stream(Box::new(stream), sess))
    }
}

#[cfg(all(test, feature = "outbound-reality"))]
mod tests {
    use super::*;
    use crate::transport::reality::shape::fake;
    use crate::transport::tls::Fingerprint;
    use crate::transport::tls_stream::TlsConnection;
    use std::sync::Arc;

    fn keys() -> ([u8; 32], [u8; 32]) {
        let private = [3u8; 32];
        let mut public = [0u8; 32];
        // SAFETY: both are 32 bytes.
        unsafe { btls_sys::X25519_public_from_private(public.as_mut_ptr(), private.as_ptr()) };
        (private, public)
    }

    fn server_to(max_time_difference: Option<Duration>, port: u16) -> Handler {
        server_dialling(
            max_time_difference,
            port,
            crate::net::InstanceDial::default().default_dialer(),
        )
    }

    fn server_dialling(
        max_time_difference: Option<Duration>,
        port: u16,
        dialer: crate::net::InboundDialer,
    ) -> Handler {
        let (private, _) = keys();
        Handler::new(
            vec!["www.example.com".to_string()],
            &hex::encode(private),
            &["ab12".to_string()],
            max_time_difference,
            ("127.0.0.1".to_string(), port),
            dialer,
            crate::runtime::options::Relay::default(),
        )
        .unwrap()
    }

    /// The handshake server is dialled with the instance's dial defaults,
    /// whose host protects the socket.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_handshake_server_is_dialled_with_the_instance_defaults() {
        let (dial, protected) = crate::net::dial::recording::instance();
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = site.local_addr().unwrap().port();
        let server = server_dialling(None, port, dial.default_dialer());
        let (dialled, accepted) = tokio::join!(
            server.dial_target(SocketAddr::from(([0, 0, 0, 0], 0))),
            site.accept()
        );
        dialled.unwrap();
        accepted.unwrap();
        assert_eq!(protected.count(), 1);
    }

    fn server(max_time_difference: Option<Duration>) -> Handler {
        server_to(max_time_difference, 1)
    }

    fn client(fingerprint: Fingerprint, short_id: &str, server_name: &str) -> BoringConnection {
        let (_, public) = keys();
        crate::transport::reality::outbound::Handler::new(
            server_name.to_string(),
            &hex::encode(public),
            short_id,
            fingerprint,
        )
        .unwrap()
        .connection()
        .unwrap()
    }

    /// What `conn` has to write: its ClientHello records.
    fn written(conn: &mut BoringConnection) -> Vec<u8> {
        let mut wire = vec![];
        while conn.wants_write() {
            conn.write_tls(&mut wire).unwrap();
        }
        wire
    }

    // The ClientHello sail's REALITY client sends for `fingerprint`.
    fn client_hello(fingerprint: Fingerprint, short_id: &str, server_name: &str) -> Vec<u8> {
        let wire = written(&mut client(fingerprint, short_id, server_name));
        match scan_client_hello(&wire) {
            Scan::Hello(message) => message,
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn test_authenticates_our_client() {
        let server = server(Some(Duration::from_secs(60)));
        for fingerprint in [
            Fingerprint::Chrome,
            Fingerprint::Firefox,
            Fingerprint::Safari,
        ] {
            let hello = client_hello(fingerprint, "ab12", "www.example.com");
            let parsed = parse_client_hello(&hello).unwrap();
            assert!(parsed.tls13);
            assert!(server.authenticate(&parsed).is_some(), "{:?}", fingerprint);
            // Chrome and Safari do not offer Ed25519; the swap is set up.
            if fingerprint != Fingerprint::Firefox {
                let (offset, original) = parsed.sigalgs_to_swap.unwrap();
                assert_eq!(&hello[4 + offset..4 + offset + 2], &original);
            }
        }
    }

    #[test]
    fn test_refuses_others() {
        let server = server(None);
        let wrong_id = client_hello(Fingerprint::Chrome, "cd", "www.example.com");
        assert!(server
            .authenticate(&parse_client_hello(&wrong_id).unwrap())
            .is_none());
        let wrong_name = client_hello(Fingerprint::Chrome, "ab12", "other.example.com");
        assert!(server
            .authenticate(&parse_client_hello(&wrong_name).unwrap())
            .is_none());
        // Any change to the ClientHello breaks the seal.
        let mut tampered = client_hello(Fingerprint::Chrome, "ab12", "www.example.com");
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(server
            .authenticate(&parse_client_hello(&tampered).unwrap())
            .is_none());
    }

    #[test]
    fn test_parse_never_panics_on_truncation() {
        let hello = client_hello(Fingerprint::Chrome, "ab12", "www.example.com");
        for cut in 0..hello.len() {
            let _ = parse_client_hello(&hello[..cut]);
        }
    }

    #[test]
    fn test_corrupt_hellos_do_not_panic() {
        let server = server(None);
        let hello = client_hello(Fingerprint::Chrome, "ab12", "www.example.com");
        for i in 0..hello.len() {
            for byte in [0x00, 0x01, 0x20, 0x7f, 0xff] {
                let mut bad = hello.clone();
                bad[i] = byte;
                if let Some(parsed) = parse_client_hello(&bad) {
                    let _ = server.authenticate(&parsed);
                }
                let _ = scan_client_hello(&bad);
            }
        }
    }

    #[test]
    fn test_scan_client_hello() {
        let hello = client_hello(Fingerprint::Chrome, "ab12", "www.example.com");
        let mut wire = Vec::new();
        for chunk in hello.chunks(300) {
            wire.extend_from_slice(&[0x16, 3, 1, (chunk.len() >> 8) as u8, chunk.len() as u8]);
            wire.extend_from_slice(chunk);
        }
        wire.extend_from_slice(b"after");
        assert_eq!(scan_client_hello(&wire), Scan::Hello(hello.clone()));
        // Every prefix asks for more, never for fewer bytes than it has.
        for cut in 0..wire.len() - 5 {
            match scan_client_hello(&wire[..cut]) {
                Scan::Incomplete(need) => assert!(need > cut, "{}", cut),
                Scan::Hello(_) => assert!(cut >= wire.len() - 5 - 300),
                Scan::NotHello => panic!("{}", cut),
            }
        }
        // Not TLS: known at the first byte.
        assert_eq!(scan_client_hello(b"G"), Scan::NotHello);
        assert_eq!(scan_client_hello(b"GET / HTTP/1.1\r\n\r\n"), Scan::NotHello);
        // A ClientHello longer than we read.
        let mut huge = vec![0x16, 3, 1, 0x40, 0];
        huge.extend_from_slice(&[1, 0x01, 0, 0]);
        huge.resize(5 + 0x4000, 0);
        assert_eq!(scan_client_hello(&huge), Scan::NotHello);
    }

    #[test]
    fn test_certificate_carries_the_hmac() {
        let server = server(None);
        let key = [9u8; 32];
        let cert = server.certificate_for(&key).unwrap();
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key).unwrap();
        mac.update(&server.public_key);
        assert_eq!(
            cert.signature().as_slice(),
            &mac.finalize().into_bytes()[..]
        );
        assert_eq!(cert.public_key().unwrap().id(), Id::ED25519);
    }

    // -----------------------------------------------------------------
    // Over TCP, against a handshake server that answers with records of
    // chosen lengths.
    // -----------------------------------------------------------------

    /// A handshake server for one connection: once it has a whole
    /// ClientHello it sends `answer(session_id)`, then reads until the
    /// other side is gone. Returns its port and everything it received.
    async fn handshake_server(
        answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
    ) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            let mut answered = false;
            loop {
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return got;
                }
                got.extend_from_slice(&buf[..n]);
                if !answered {
                    if let Scan::Hello(message) = scan_client_hello(&got) {
                        answered = true;
                        let session_id = message[SESSION_ID..SESSION_ID + 32].to_vec();
                        let _ = tcp.write_all(&answer(&session_id)).await;
                    }
                }
            }
        });
        (port, task)
    }

    /// Runs `server` on one connection from a new listener; returns the
    /// port and whether its handshake completed.
    async fn serve(
        server: AnyInboundStreamHandler,
    ) -> (u16, tokio::task::JoinHandle<io::Result<()>>) {
        serve_reading(server, usize::MAX).await
    }

    /// As `serve`, but the server reads at most `most` bytes at a time.
    async fn serve_reading(
        server: AnyInboundStreamHandler,
        most: usize,
    ) -> (u16, tokio::task::JoinHandle<io::Result<()>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (inner, _) = listener.accept().await?;
            let tcp = Trickle { inner, most };
            match server.handle(Session::default(), Box::new(tcp)).await? {
                InboundTransport::Stream(mut stream, _) => {
                    // Echo one message back.
                    let mut buf = [0u8; 4];
                    stream.read_exact(&mut buf).await?;
                    stream.write_all(&buf).await?;
                    stream.flush().await?;
                    Ok(())
                }
                _ => Err(io::Error::other("not a stream")),
            }
        });
        (port, task)
    }

    /// A connection read at most `most` bytes at a time, however many have
    /// arrived: a ClientHello split across reads without timing it.
    struct Trickle {
        inner: TcpStream,
        most: usize,
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let mut part = vec![0u8; buf.remaining().min(this.most)];
            let mut part = ReadBuf::new(&mut part);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
            buf.put_slice(part.filled());
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Reads what a client stream receives, keeping a copy.
    struct Tap {
        inner: TcpStream,
        seen: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Tap {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let before = buf.filled().len();
            let r = Pin::new(&mut this.inner).poll_read(cx, buf);
            this.seen
                .lock()
                .unwrap()
                .extend_from_slice(&buf.filled()[before..]);
            r
        }
    }

    impl AsyncWrite for Tap {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// The lengths of the records in `wire`, headers included.
    fn record_lengths(wire: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 5 <= wire.len() {
            let len = 5 + u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            out.push(len);
            pos += len;
        }
        out
    }

    /// Connects to `port` as sail's REALITY client and completes the
    /// handshake. Returns the stream and what the server sent up to then.
    async fn connect(
        port: u16,
        fingerprint: Fingerprint,
    ) -> io::Result<(TlsStream<BoringConnection, Tap>, Vec<u8>)> {
        let mut conn = client(fingerprint, "ab12", "www.example.com");
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await?;
        tcp.write_all(&written(&mut conn)).await?;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut stream = TlsStream::new(
            conn,
            Tap {
                inner: tcp,
                seen: seen.clone(),
            },
            None,
        );
        tokio::time::timeout(Duration::from_secs(10), stream.handshake())
            .await
            .map_err(|_| io::Error::other("client handshake timed out"))??;
        let seen = seen.lock().unwrap().clone();
        Ok((stream, seen))
    }

    #[tokio::test]
    async fn test_flight_has_the_handshake_servers_shape() {
        // The server reads the ClientHello `most` bytes at a time. Slowing
        // the client down instead, a byte and a millisecond at a time, took
        // half of `Timeouts::hello` on an idle Mac, and all of it under
        // load: the client was then relayed to this fake handshake server,
        // whose records do not decrypt.
        for (most, fingerprint, suite, group, lengths) in [
            (1, Fingerprint::Chrome, 0x1301, X25519, vec![3000]),
            (
                7,
                Fingerprint::Chrome,
                0x1302,
                X25519_MLKEM768,
                vec![40, 2500, 300, 74],
            ),
            (
                usize::MAX,
                Fingerprint::Firefox,
                0x1303,
                X25519,
                vec![60, 1800, 290, 58],
            ),
        ] {
            let expected = lengths.clone();
            let (target_port, target) =
                handshake_server(move |sid| fake::reply(sid, suite, group, &lengths)).await;
            let (port, served) = serve_reading(Arc::new(server_to(None, target_port)), most).await;
            let (mut stream, seen) = connect(port, fingerprint).await.unwrap();
            let got = record_lengths(&seen);
            let server_hello = fake::server_hello(&[0; 32], suite, group).len();
            assert_eq!(got[0], server_hello, "{:#x}", suite);
            assert_eq!(got[1], 6);
            assert_eq!(&got[2..2 + expected.len()], &expected[..], "{:#x}", suite);
            let hello = &seen[5..got[0]];
            assert_eq!(
                crate::transport::reality::shape::parse_server_hello(hello),
                Some((suite, group))
            );

            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut echo = [0u8; 4];
            stream.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"ping");
            served.await.unwrap().unwrap();
            drop(stream);
            // The handshake server saw the ClientHello and nothing after.
            let received = target.await.unwrap();
            assert!(matches!(scan_client_hello(&received), Scan::Hello(_)));
            let whole = record_lengths(&received).iter().sum::<usize>();
            assert_eq!(whole, received.len());
        }
    }

    #[tokio::test]
    async fn test_not_tls13_relays_our_client() {
        let answer = |sid: &[u8]| {
            let mut reply = fake::reply(sid, 0x1301, X25519, &[3000]);
            // supported_versions says TLS 1.2.
            let at = reply
                .windows(6)
                .position(|w| w == [0, 43, 0, 2, 3, 4])
                .unwrap();
            reply[at + 5] = 3;
            reply
        };
        let expected = answer(&[7; 32]).len();
        let (target_port, _target) = handshake_server(answer).await;
        let (port, served) = serve(Arc::new(server_to(None, target_port))).await;
        let mut conn = client(Fingerprint::Chrome, "ab12", "www.example.com");
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tcp.write_all(&written(&mut conn)).await.unwrap();
        // What the handshake server said, as it said it.
        let mut got = vec![0u8; expected];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got[0], 0x16);
        assert!(served.await.unwrap().is_err());
    }

    /// A server built as an inbound's `tls` says, with `server_name` and
    /// `tls.reality.server_names` as given, relaying to `port`.
    fn configured(
        server_name: Option<&str>,
        server_names: Option<serde_json::Value>,
        port: u16,
    ) -> Result<AnyInboundStreamHandler> {
        let (private, _) = keys();
        let mut tls = serde_json::json!({
            "enabled": true,
            "reality": {
                "enabled": true,
                "handshake": { "server": "127.0.0.1", "server_port": port },
                "private_key": hex::encode(private),
                "short_id": ["ab12"],
            },
        });
        if let Some(name) = server_name {
            tls["server_name"] = serde_json::json!(name);
        }
        if let Some(names) = server_names {
            tls["reality"]["server_names"] = names;
        }
        let tls: crate::transport::layers::InboundTls = serde_json::from_value(tls)?;
        let handler = crate::transport::layers::tls_inbound(
            "in",
            &tls,
            Vec::new(),
            &crate::runtime::RuntimeEnv::default(),
            &Default::default(),
            &Default::default(),
        )?;
        Ok(handler.stream()?.clone())
    }

    /// Whether a client asking for `name` is served by `server_name` and
    /// `server_names`; one that is not is relayed to the handshake server,
    /// whose answer it reads as the site gave it.
    async fn served_as(
        server_name: Option<&str>,
        server_names: Option<serde_json::Value>,
        name: &str,
    ) -> bool {
        let answer = |sid: &[u8]| fake::reply(sid, 0x1301, X25519, &[3000]);
        let (target_port, target) = handshake_server(answer).await;
        let server = configured(server_name, server_names, target_port).unwrap();
        let (port, served) = serve(server).await;
        let mut conn = client(Fingerprint::Chrome, "ab12", name);
        let hello = written(&mut conn);
        let Scan::Hello(message) = scan_client_hello(&hello) else {
            panic!("no ClientHello");
        };
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tcp.write_all(&hello).await.unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut stream = TlsStream::new(
            conn,
            Tap {
                inner: tcp,
                seen: seen.clone(),
            },
            None,
        );
        let handshake = tokio::time::timeout(Duration::from_secs(10), stream.handshake())
            .await
            .unwrap();
        if handshake.is_ok() {
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut echo = [0u8; 4];
            stream.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"ping");
            served.await.unwrap().unwrap();
            return true;
        }
        // What the client read is the handshake server's answer to its
        // ClientHello, as that server sent it.
        let expected = answer(&message[SESSION_ID..SESSION_ID + 32]);
        let seen = seen.lock().unwrap().clone();
        assert!(!seen.is_empty() && expected.starts_with(&seen), "{}", name);
        assert!(served.await.unwrap().is_err(), "{}", name);
        drop(stream);
        // The handshake server got the ClientHello as the client sent it.
        assert!(target.await.unwrap().starts_with(&hello), "{}", name);
        false
    }

    /// The names clients may ask for are `tls.server_name` and those of the
    /// sail extension `tls.reality.server_names`; a client of ours asking
    /// for another is relayed to the handshake server, as any other client.
    #[tokio::test]
    async fn test_server_name_and_server_names_are_all_taken() {
        let names = || Some(serde_json::json!(["b.example", "c.example", "b.example"]));
        for (name, ours) in [
            ("a.example", true),
            ("b.example", true),
            ("c.example", true),
            ("d.example", false),
        ] {
            let served = served_as(Some("a.example"), names(), name).await;
            assert_eq!(served, ours, "{}", name);
        }
        // `server_names` alone is enough.
        let names = Some(serde_json::json!(["b.example"]));
        assert!(served_as(None, names.clone(), "b.example").await);
        assert!(!served_as(None, names, "a.example").await);
    }

    /// No name at all, or an empty one, is an error naming the field.
    #[test]
    fn test_server_names_mistakes_are_errors() {
        let error = |server_name, server_names| {
            configured(server_name, server_names, 1)
                .err()
                .unwrap()
                .to_string()
        };
        let none = "[in] inbound: tls.server_name: tls.reality needs it, or a name in \
                    tls.reality.server_names";
        assert_eq!(error(None, None), none);
        assert_eq!(error(None, Some(serde_json::json!([]))), none);
        let empty = Some(serde_json::json!(["b.example", ""]));
        assert_eq!(
            error(Some("a.example"), empty),
            "[in] inbound: tls.reality.server_names: a name is empty"
        );
        assert_eq!(
            error(Some(""), None),
            "[in] inbound: tls.reality: server_name is required"
        );
    }

    #[tokio::test]
    async fn test_slow_hello_is_relayed() {
        let (target_port, target) =
            handshake_server(|sid| fake::reply(sid, 0x1301, X25519, &[3000])).await;
        let mut server = server_to(None, target_port);
        server.timeouts.hello = Duration::from_millis(300);
        let (port, served) = serve(Arc::new(server)).await;
        let mut conn = client(Fingerprint::Chrome, "ab12", "www.example.com");
        let hello = written(&mut conn);
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // Half a ClientHello, then nothing for longer than the server waits.
        tcp.write_all(&hello[..hello.len() / 2]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(served.is_finished(), "still waiting for the ClientHello");
        assert!(served.await.unwrap().is_err());
        // From then on a relay: the rest reaches the handshake server, and
        // its answer, in full, the client -- though the client is ours.
        tcp.write_all(&hello[hello.len() / 2..]).await.unwrap();
        let expected = fake::reply(&[0; 32], 0x1301, X25519, &[3000]).len();
        let mut got = vec![0u8; expected];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        drop(tcp);
        assert_eq!(target.await.unwrap(), hello);
    }

    #[tokio::test]
    async fn test_handshake_server_speaking_first_is_relayed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(b"SSH-2.0-banner\r\n").await.unwrap();
            let mut buf = [0u8; 64];
            while matches!(tcp.read(&mut buf).await, Ok(n) if n > 0) {}
        });
        let (port, served) = serve(Arc::new(server_to(None, target_port))).await;
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tcp.write_all(&[0x16, 3, 1]).await.unwrap();
        let mut got = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"SSH-2.0-banner\r\n");
        assert!(served.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn test_quiet_handshake_server_with_fewer_records() {
        // Three encrypted records and no more: taken after the quiet time.
        let (target_port, _target) =
            handshake_server(|sid| fake::reply(sid, 0x1301, X25519, &[60, 2000, 400])).await;
        let mut server = server_to(None, target_port);
        server.timeouts.quiet = Duration::from_millis(100);
        let (port, _served) = serve(Arc::new(server)).await;
        let (_stream, seen) = connect(port, Fingerprint::Chrome).await.unwrap();
        assert_eq!(&record_lengths(&seen)[2..5], &[60, 2000, 400]);
    }

    #[tokio::test]
    async fn test_flight_too_small_to_hide_ours_fails() {
        let (target_port, _target) =
            handshake_server(|sid| fake::reply(sid, 0x1301, X25519, &[40, 60, 60, 40])).await;
        let (port, served) = serve(Arc::new(server_to(None, target_port))).await;
        assert!(connect(port, Fingerprint::Chrome).await.is_err());
        assert!(served.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn test_replayed_client_hello_is_relayed_to_handshake_server() {
        let answer = |sid: &[u8]| fake::reply(sid, 0x1301, X25519, &[3000]);
        let (target_port, _target1) = handshake_server(answer).await;
        let handler = Arc::new(server_to(None, target_port));

        // Capture a real authenticated ClientHello wire payload.
        let mut conn = client(Fingerprint::Chrome, "ab12", "www.example.com");
        let wire = written(&mut conn);
        let Scan::Hello(message) = scan_client_hello(&wire) else {
            panic!("no ClientHello");
        };

        // First connection with this ClientHello succeeds.
        let (port1, served1) = serve(handler.clone()).await;
        let mut tcp1 = TcpStream::connect(("127.0.0.1", port1)).await.unwrap();
        tcp1.write_all(&wire).await.unwrap();
        let mut stream1 = TlsStream::new(conn, tcp1, None);
        tokio::time::timeout(Duration::from_secs(10), stream1.handshake())
            .await
            .unwrap()
            .unwrap();
        stream1.write_all(b"ping").await.unwrap();
        stream1.flush().await.unwrap();
        let mut echo = [0u8; 4];
        stream1.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        served1.await.unwrap().unwrap();
        drop(stream1);

        // Replaying the exact same ClientHello is rejected and silently relayed
        // to the handshake server, whose raw flight reaches the client verbatim.
        let (target_port2, target2) = handshake_server(answer).await;
        let mut replay_handler = server_to(None, target_port2);
        replay_handler.replay = handler.replay.clone();
        let (port2, served2) = serve(Arc::new(replay_handler)).await;

        let mut tcp2 = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
        tcp2.write_all(&wire).await.unwrap();
        let expected = answer(&message[SESSION_ID..SESSION_ID + 32]);
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), tcp2.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, expected);
        assert!(served2.await.unwrap().is_err());
        drop(tcp2);
        assert!(target2.await.unwrap().starts_with(&wire));
    }

    #[test]
    fn test_self_loop_handshake_is_rejected() {
        let listen: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        assert!(server_to(None, 8443).with_listen(Some(listen)).is_err());
        let wildcard_listen: SocketAddr = "0.0.0.0:8443".parse().unwrap();
        assert!(server_to(None, 8443)
            .with_listen(Some(wildcard_listen))
            .is_err());
        // Different port or external IP on the same port is allowed statically.
        assert!(server_to(None, 9443).with_listen(Some(listen)).is_ok());
        let (private, _) = keys();
        let external = Handler::new(
            vec!["www.example.com".to_string()],
            &hex::encode(private),
            &["ab12".to_string()],
            None,
            ("1.1.1.1".to_string(), 8443),
            crate::net::InstanceDial::default().default_dialer(),
            crate::runtime::options::Relay::default(),
        )
        .unwrap();
        assert!(external.with_listen(Some(wildcard_listen)).is_ok());
    }
}
