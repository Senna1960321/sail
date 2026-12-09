use std::{cmp::min, io, pin::Pin, sync::Arc};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{
    ready,
    task::{Context, Poll},
};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::debug;

use crate::common::{
    crypto::{
        aead::{AeadCipher, AeadDecryptor, AeadEncryptor},
        Cipher, Decryptor, Encryptor, SizedCipher,
    },
    replay::ReplayCache,
};

use super::crypto::{hkdf_sha1, kdf, ShadowsocksNonceSequence};

/// Initial ciphertext requested from the inner stream; grows up to
/// `READ_AHEAD_MAX` on full reads and resets when idle.
const READ_AHEAD_MIN: usize = 4 * 1024;
/// Maximum ciphertext requested from the inner stream per read, so one syscall
/// can carry several chunks under sustained throughput.
const READ_AHEAD_MAX: usize = 64 * 1024;
/// Compact a large read buffer on `Pending` when only a small partial chunk is
/// buffered, releasing the 64 KiB backing allocation.
const READ_COMPACT_LEN: usize = 4 * 1024;
const READ_COMPACT_CAP: usize = 32 * 1024;
/// 0x3fff is the mandatory maximum payload size in ss spec.
const MAX_CHUNK: usize = 0x3fff;
/// Plaintext sealed per write call (3 full chunks = 49,149 B; <= 49,283 B
/// including AEAD overhead and salt so `write_buf` stays inside a 64 KiB slot).
const MAX_WRITE: usize = 3 * MAX_CHUNK;

// What the next ciphertext read is waiting for.
enum ReadState {
    Salt,
    Length,
    Data(usize),
}

enum WriteState {
    WaitingSalt,
    WaitingChunk,
    PendingChunk(usize),
}

pub struct ShadowedStream<T> {
    inner: T,
    cipher: AeadCipher,
    psk: Vec<u8>,
    enc: Option<AeadEncryptor<ShadowsocksNonceSequence>>,
    dec: Option<AeadDecryptor<ShadowsocksNonceSequence>>,
    // Ciphertext read from the inner stream but not yet decrypted.
    read_buf: BytesMut,
    // Adaptive read-ahead target (`READ_AHEAD_MIN..=READ_AHEAD_MAX`).
    read_ahead: usize,
    // Decrypted payload not yet handed to the caller.
    plain: BytesMut,
    write_buf: BytesMut,
    read_state: ReadState,
    write_state: WriteState,
    prefix: Option<Box<[u8]>>,
    replay: Option<Arc<ReplayCache>>,
    pending_salt: Option<[u8; 32]>,
}

impl<T> ShadowedStream<T> {
    /// The stream it was made on, as it is now.
    pub fn into_inner(self) -> T {
        self.inner
    }

    pub fn new(s: T, cipher: &str, password: &str, prefix: Option<Box<[u8]>>) -> io::Result<Self> {
        Self::with_replay(s, cipher, password, prefix, None)
    }

    pub(crate) fn with_replay(
        s: T,
        cipher: &str,
        password: &str,
        prefix: Option<Box<[u8]>>,
        replay: Option<Arc<ReplayCache>>,
    ) -> io::Result<Self> {
        let cipher = AeadCipher::new(cipher)
            .map_err(|e| io::Error::other(format!("create AEAD cipher failed: {}", e)))?;
        let psk = kdf(password, cipher.key_len())
            .map_err(|e| io::Error::other(format!("derive key failed: {}", e)))?;
        let max_prefix = cipher.key_len() / 2;
        if let Some(prefix) = prefix.as_ref() {
            if prefix.len() > max_prefix {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "prefix length exceeding half of cipher salt length: {} > {}",
                        prefix.len(),
                        max_prefix
                    ),
                ));
            }
        }
        Ok(ShadowedStream {
            inner: s,
            cipher,
            psk,
            enc: None,
            dec: None,

            read_buf: BytesMut::new(),
            read_ahead: READ_AHEAD_MIN,
            plain: BytesMut::new(),
            write_buf: BytesMut::new(),

            read_state: ReadState::Salt,
            write_state: WriteState::WaitingSalt,
            prefix,
            replay,
            pending_salt: None,
        })
    }
}

fn early_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "early eof")
}

impl<T> ShadowedStream<T>
where
    T: AsyncRead + Unpin,
{
    // Read until `read_buf` holds at least `need` bytes, taking whatever else
    // the inner stream has ready in the same reads.
    fn poll_fill(&mut self, cx: &mut Context, need: usize) -> Poll<io::Result<()>> {
        while self.read_buf.len() < need {
            let want = (need - self.read_buf.len()).max(self.read_ahead);
            self.read_buf.reserve(want);
            let spare = self.read_buf.spare_capacity_mut();
            let cap = spare.len().min(want);
            let mut buf = ReadBuf::uninit(&mut spare[..cap]);
            let ptr = buf.filled().as_ptr();
            match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => (),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Don't keep large read-ahead memory around while the
                    // connection is idle or only holds a small partial chunk.
                    if self.read_buf.is_empty() {
                        self.read_buf = BytesMut::new();
                        self.read_ahead = READ_AHEAD_MIN;
                    } else if self.read_buf.len() < READ_COMPACT_LEN
                        && self.read_buf.capacity() >= READ_COMPACT_CAP
                    {
                        let mut compact = BytesMut::with_capacity(self.read_buf.len());
                        compact.extend_from_slice(&self.read_buf);
                        self.read_buf = compact;
                        self.read_ahead = READ_AHEAD_MIN;
                    }
                    return Poll::Pending;
                }
            }
            assert_eq!(ptr, buf.filled().as_ptr());
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(early_eof()));
            }
            // SAFETY: the inner reader initialized `n` bytes of spare capacity.
            unsafe { self.read_buf.set_len(self.read_buf.len() + n) };
            if n == cap {
                self.read_ahead = (self.read_ahead * 2).min(READ_AHEAD_MAX);
            } else if n < self.read_ahead / 4 {
                self.read_ahead = (self.read_ahead / 2).max(READ_AHEAD_MIN);
            }
        }
        Poll::Ready(Ok(()))
    }
}

pub fn crypto_err() -> io::Error {
    io::Error::other("crypto error")
}

impl<T> AsyncRead for ShadowedStream<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let start = buf.filled().len();
        loop {
            // Hand out decrypted payload first.
            if !me.plain.is_empty() {
                let n = min(buf.remaining(), me.plain.len());
                buf.put_slice(&me.plain[..n]);
                me.plain.advance(n);
                if me.plain.is_empty() {
                    // Release the chunk's share of the read buffer.
                    me.plain = BytesMut::new();
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            let need = match me.read_state {
                ReadState::Salt => me.cipher.key_len(),
                ReadState::Length => 2 + me.cipher.tag_len(),
                ReadState::Data(n) => n + me.cipher.tag_len(),
            };
            if me.read_buf.len() < need {
                // Return what we already have rather than wait for more.
                if buf.filled().len() > start {
                    return Poll::Ready(Ok(()));
                }
                if let Err(e) = ready!(me.poll_fill(cx, need)) {
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        && matches!(me.read_state, ReadState::Length)
                    {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
            }

            match me.read_state {
                ReadState::Salt => {
                    // read salt and create decryptor
                    let salt = me.read_buf.split_to(need);
                    let mut salt_key = [0u8; 32];
                    let copy_len = salt.len().min(salt_key.len());
                    salt_key[..copy_len].copy_from_slice(&salt[..copy_len]);
                    me.pending_salt = Some(salt_key);
                    let key = hkdf_sha1(
                        &me.psk,
                        &salt,
                        String::from("ss-subkey").as_bytes().to_vec(),
                        me.cipher.key_len(),
                    )
                    .map_err(|_| crypto_err())?;
                    let nonce = super::crypto::ShadowsocksNonceSequence::new(me.cipher.nonce_len());
                    let dec = me.cipher.decryptor(&key, nonce).map_err(|_| crypto_err())?;
                    me.dec.replace(dec);
                    me.read_state = ReadState::Length;
                }
                ReadState::Length => {
                    // decipher payload length
                    let mut length = me.read_buf.split_to(need);
                    let dec = me.dec.as_mut().expect("the salt state sets the decryptor");
                    dec.decrypt(&mut length).map_err(|_| crypto_err())?;
                    if let Some(salt_key) = me.pending_salt.take() {
                        if let Some(replay) = me.replay.as_ref() {
                            if !replay.check_and_insert(salt_key, None) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "shadowsocks: replayed salt",
                                )));
                            }
                        }
                    }
                    let payload_len = u16::from_be_bytes([length[0], length[1]]) as usize;
                    if !(1..=MAX_CHUNK).contains(&payload_len) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("shadowsocks: invalid chunk length {}", payload_len),
                        )));
                    }
                    me.read_state = ReadState::Data(payload_len);
                }
                ReadState::Data(n) => {
                    // decipher payload
                    let mut payload = me.read_buf.split_to(need);
                    let dec = me.dec.as_mut().expect("the salt state sets the decryptor");
                    dec.decrypt(&mut payload).map_err(|_| crypto_err())?;
                    payload.truncate(n);
                    me.plain = payload;
                    me.read_state = ReadState::Length;
                }
            }
        }
    }
}

// Append one sealed chunk (encrypted length, then encrypted payload) to `out`.
fn seal_chunk(
    out: &mut BytesMut,
    enc: &mut AeadEncryptor<ShadowsocksNonceSequence>,
    data: &[u8],
) -> io::Result<()> {
    let mut sealed = out.split_off(out.len());
    sealed.put_slice(&(data.len() as u16).to_be_bytes());
    enc.encrypt(&mut sealed).map_err(|_| crypto_err())?;
    let mut payload = sealed.split_off(sealed.len());
    payload.put_slice(data);
    enc.encrypt(&mut payload).map_err(|_| crypto_err())?;
    sealed.unsplit(payload);
    out.unsplit(sealed);
    Ok(())
}

impl<T> AsyncWrite for ShadowedStream<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        use tokio_util::io::poll_write_buf;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match self.write_state {
                WriteState::WaitingSalt => {
                    // generate random salt and create encryptor
                    let salt_size = self.cipher.key_len();
                    self.write_buf.reserve(salt_size);
                    unsafe { self.write_buf.set_len(salt_size) };
                    let mut rng = StdRng::from_entropy();
                    if let Some(prefix) = self.prefix.as_ref().cloned() {
                        self.write_buf[..prefix.len()].copy_from_slice(&prefix);
                        rng.fill_bytes(&mut self.write_buf[prefix.len()..salt_size]);
                    } else {
                        rng.fill_bytes(&mut self.write_buf[..salt_size]);
                    }
                    let key = hkdf_sha1(
                        &self.psk,
                        &self.write_buf[..salt_size],
                        String::from("ss-subkey").as_bytes().to_vec(),
                        self.cipher.key_len(),
                    )
                    .map_err(|_| crypto_err())?;
                    let nonce =
                        super::crypto::ShadowsocksNonceSequence::new(self.cipher.nonce_len());
                    let enc = self
                        .cipher
                        .encryptor(&key, nonce)
                        .map_err(|_| crypto_err())?;

                    self.enc.replace(enc);

                    self.write_state = WriteState::WaitingChunk;
                }
                WriteState::WaitingChunk => {
                    // Seal up to MAX_WRITE bytes as a run of chunks so they go
                    // out in a single write.
                    let me = &mut *self;
                    let total = min(buf.len(), MAX_WRITE);
                    let chunks = total.div_ceil(MAX_CHUNK);
                    let overhead = 2 + 2 * me.cipher.tag_len();
                    me.write_buf.reserve(total + chunks * overhead);
                    let enc = me.enc.as_mut().expect("the salt state sets the encryptor");
                    for data in buf[..total].chunks(MAX_CHUNK) {
                        seal_chunk(&mut me.write_buf, enc, data)?;
                    }
                    me.write_state = WriteState::PendingChunk(total);
                }

                // consumed is the plaintext length we return to the caller once
                // all of its ciphertext is written.
                WriteState::PendingChunk(consumed) => {
                    let me = &mut *self;

                    // There would be trouble if the caller change the buf upon pending, but I
                    // believe that's not a usual use case.
                    while !me.write_buf.is_empty() {
                        let nw = ready!(poll_write_buf(
                            Pin::new(&mut me.inner),
                            cx,
                            &mut me.write_buf
                        ))?;
                        if nw == 0 {
                            return Err(early_eof()).into();
                        }
                    }
                    me.write_state = WriteState::WaitingChunk;
                    return Poll::Ready(Ok(consumed));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        // The relay flushes when its reader goes idle; drop the write buffer
        // then so idle connections don't keep it.
        if self.write_buf.is_empty() && matches!(self.write_state, WriteState::WaitingChunk) {
            self.write_buf = BytesMut::new();
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn short_packet() -> io::Error {
    io::Error::other("short packet")
}

/// Checks that `method` is a cipher this build supports, for reporting a
/// configuration mistake when the handler is built rather than on the
/// first connection.
pub fn check_method(kind: &str, tag: &str, method: &str) -> anyhow::Result<()> {
    AeadCipher::new(method)
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("[{}] {}: method: {}", tag, kind, e))
}

pub struct ShadowedDatagram {
    cipher: AeadCipher,
    psk: Vec<u8>,
}

impl ShadowedDatagram {
    pub fn new(cipher: &str, password: &str) -> io::Result<Self> {
        let cipher = AeadCipher::new(cipher)
            .map_err(|e| io::Error::other(format!("create AEAD cipher failed: {}", e)))?;
        let psk = kdf(password, cipher.key_len())
            .map_err(|e| io::Error::other(format!("derive key failed: {}", e)))?;
        Ok(ShadowedDatagram { cipher, psk })
    }

    /// Decrypts a message. On success, returns the plaintext.
    pub fn decrypt(&self, mut buf: BytesMut) -> io::Result<Bytes> {
        let salt_size = self.cipher.key_len();
        let tag_len = self.cipher.tag_len();
        let buf_len = buf.len();

        if buf.len() < salt_size {
            return Err(short_packet());
        }

        let salt = buf.split_to(salt_size);

        let key = hkdf_sha1(
            &self.psk,
            &salt,
            String::from("ss-subkey").as_bytes().to_vec(),
            self.cipher.key_len(),
        )
        .map_err(|_| crypto_err())?;
        let nonce = ShadowsocksNonceSequence::new(self.cipher.nonce_len());
        let mut dec = self
            .cipher
            .decryptor(&key, nonce)
            .map_err(|_| crypto_err())?;

        if buf.len() < tag_len {
            debug!("buffer size {}", buf.len());
            return Err(short_packet());
        }

        dec.decrypt(&mut buf).map_err(|_| crypto_err())?;

        let _ = buf.split_off(buf_len - salt_size - tag_len);

        Ok(buf.freeze())
    }

    /// Encrypts a message. On success, returns the ciphertext.
    pub fn encrypt(&self, mut buf: BytesMut) -> io::Result<Bytes> {
        if buf.is_empty() {
            return Ok(Bytes::new());
        }

        let salt_size = self.cipher.key_len();

        // The salt, then the sealed payload and its tag, allocated once.
        let mut buffer = BytesMut::with_capacity(salt_size + buf.len() + self.cipher.tag_len());
        buffer.resize(salt_size, 0);
        StdRng::from_entropy().fill_bytes(&mut buffer[..salt_size]);

        let key = hkdf_sha1(
            &self.psk,
            &buffer[..salt_size],
            String::from("ss-subkey").as_bytes().to_vec(),
            self.cipher.key_len(),
        )
        .map_err(|_| crypto_err())?;
        let nonce = ShadowsocksNonceSequence::new(self.cipher.nonce_len());
        let mut enc = self
            .cipher
            .encryptor(&key, nonce)
            .map_err(|_| crypto_err())?;

        enc.encrypt(&mut buf).map_err(|_| crypto_err())?;

        buffer.extend_from_slice(&buf[..]);

        Ok(buffer.freeze())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_datagram_round_trip() {
        let datagram = ShadowedDatagram::new("aes-128-gcm", "password").unwrap();
        let sealed = datagram
            .encrypt(BytesMut::from(&b"hello, world"[..]))
            .unwrap();
        // The salt, the payload, the tag: nothing more.
        assert_eq!(sealed.len(), 16 + 12 + 16);
        let opened = datagram.decrypt(BytesMut::from(&sealed[..])).unwrap();
        assert_eq!(&opened[..], b"hello, world");
    }

    fn random_test_password() -> String {
        use rand::Rng;
        let mut rng = StdRng::from_entropy();
        (0..16)
            .map(|_| format!("{:02x}", rng.r#gen::<u8>()))
            .collect()
    }

    #[test]
    fn prefix_is_capped_at_half_salt_length_for_outline_compatibility() {
        let pw = random_test_password();
        // 32-byte salt ciphers accept up to 16-byte Outline prefixes.
        for cipher in ["chacha20-ietf-poly1305", "aes-256-gcm"] {
            assert!(ShadowedStream::new(
                tokio::io::empty(),
                cipher,
                &pw,
                Some(vec![0x16; 16].into_boxed_slice()),
            )
            .is_ok());
            assert!(ShadowedStream::new(
                tokio::io::empty(),
                cipher,
                &pw,
                Some(vec![0x16; 17].into_boxed_slice()),
            )
            .is_err());
        }
        // 16-byte salt cipher accepts up to 8-byte prefix.
        assert!(ShadowedStream::new(
            tokio::io::empty(),
            "aes-128-gcm",
            &pw,
            Some(vec![0x16; 8].into_boxed_slice()),
        )
        .is_ok());
        assert!(ShadowedStream::new(
            tokio::io::empty(),
            "aes-128-gcm",
            &pw,
            Some(vec![0x16; 9].into_boxed_slice()),
        )
        .is_err());
    }

    #[tokio::test]
    async fn tcp_salt_replay_and_invalid_chunk_lengths_are_rejected() {
        let pw = random_test_password();
        let replay = Arc::new(ReplayCache::new());
        let mut wire = Vec::new();
        {
            let mut writer = ShadowedStream::new(&mut wire, "aes-256-gcm", &pw, None).unwrap();
            writer.write_all(b"ping").await.unwrap();
            writer.flush().await.unwrap();
        }

        // Unauthenticated garbage with the same salt does not pollute the replay cache.
        let mut corrupted = wire.clone();
        corrupted[32] ^= 0xff;
        let mut bad_reader = ShadowedStream::with_replay(
            &corrupted[..],
            "aes-256-gcm",
            &pw,
            None,
            Some(replay.clone()),
        )
        .unwrap();
        let mut out = [0u8; 4];
        assert!(bad_reader.read_exact(&mut out).await.is_err());

        // Authentic stream opens once.
        let mut ok_reader =
            ShadowedStream::with_replay(&wire[..], "aes-256-gcm", &pw, None, Some(replay.clone()))
                .unwrap();
        ok_reader.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");

        // Replaying the same salt is rejected.
        let mut replayed =
            ShadowedStream::with_replay(&wire[..], "aes-256-gcm", &pw, None, Some(replay)).unwrap();
        let err = replayed.read_exact(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Forged chunk lengths 0 and > 0x3fff are rejected.
        use rand::Rng;
        let cipher = AeadCipher::new("aes-128-gcm").unwrap();
        let psk = kdf(&pw, cipher.key_len()).unwrap();
        let mut rng = StdRng::from_entropy();
        for bad_len in [0u16, 0x4000u16, 0xffffu16] {
            let salt: Vec<u8> = (0..16).map(|_| rng.r#gen::<u8>()).collect();
            let key = hkdf_sha1(&psk, &salt, b"ss-subkey".to_vec(), cipher.key_len()).unwrap();
            let nonce = ShadowsocksNonceSequence::new(cipher.nonce_len());
            let mut enc = cipher.encryptor(&key, nonce).unwrap();
            let mut frame = BytesMut::from(&salt[..]);
            let mut len_block = BytesMut::from(&bad_len.to_be_bytes()[..]);
            enc.encrypt(&mut len_block).unwrap();
            frame.unsplit(len_block);
            let mut reader = ShadowedStream::new(&frame[..], "aes-128-gcm", &pw, None).unwrap();
            let err = reader.read(&mut out).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn write_buf_stays_within_64k_and_partial_read_compacts_on_pending() {
        let pw = random_test_password();
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let mut writer = ShadowedStream::new(client_io, "aes-256-gcm", &pw, None).unwrap();
        let mut reader = ShadowedStream::new(server_io, "aes-256-gcm", &pw, None).unwrap();

        // Single large write seals at most MAX_WRITE so the sealed frame + salt stays < 64 KiB.
        let payload = vec![0x42u8; 128 * 1024];
        let written = writer.write(&payload).await.unwrap();
        assert_eq!(written, MAX_WRITE);
        assert!(
            writer.write_buf.capacity() <= 64 * 1024,
            "write_buf exceeded 64 KiB slot: {}",
            writer.write_buf.capacity()
        );
        writer.flush().await.unwrap();
        assert_eq!(writer.write_buf.capacity(), 0);

        let mut out = vec![0u8; written];
        reader.read_exact(&mut out).await.unwrap();
        assert_eq!(out, payload[..written]);

        // Simulate a 64 KiB read buffer holding only a 2-byte partial header when inner returns Pending.
        reader.read_buf = BytesMut::with_capacity(READ_AHEAD_MAX);
        reader.read_buf.extend_from_slice(&[0x01, 0x02]);
        reader.read_ahead = READ_AHEAD_MAX;

        let mut dst = [0u8; 16];
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut read_buf = ReadBuf::new(&mut dst);
        assert!(Pin::new(&mut reader)
            .poll_read(&mut cx, &mut read_buf)
            .is_pending());
        assert!(
            reader.read_buf.capacity() < READ_COMPACT_CAP,
            "partial read_buf must compact on Pending instead of pinning 64 KiB (cap={})",
            reader.read_buf.capacity()
        );
        assert_eq!(reader.read_buf.as_ref(), &[0x01, 0x02]);
        assert_eq!(reader.read_ahead, READ_AHEAD_MIN);
    }
}
