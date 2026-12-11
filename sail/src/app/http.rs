//! A GET over HTTP/1.1, through an outbound or directly: what downloading a
//! remote rule-set or an outbound provider takes, and no more. It is what
//! `crate::fetch` downloads with too, without an instance where it dials
//! directly.
// With fetch alone, the conditional GET and the per-download clients
// go unused.
#![cfg_attr(not(feature = "rule-set"), allow(dead_code))]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::adapter::AnyStream;
use crate::app::dispatcher::Dispatcher;
use crate::app::SyncDnsClient;
use crate::config::model::{HttpClient, HttpClientRef};
use crate::net::{DialDefaults, Dialer};
use crate::runtime::RuntimeEnv;
use crate::session::{Network, Session, SocksAddr};

/// The most a download may be, as written to the cache (sail asks for no
/// encoding, so as it came): judged, well past the largest published
/// rule-sets and subscriptions; Mihomo has no cap but a provider's
/// `size-limit`, sing-box none.
pub(crate) const MAX_BODY: usize = 64 << 20;
/// The most a response's head may be: judged.
const MAX_HEAD: usize = 64 << 10;
/// Judged; Go's client, and so Mihomo's and sing-box's, follows 10.
const MAX_REDIRECTS: usize = 5;
/// How long a download may take, redirects and all: judged, as one may
/// go through a proxy; Mihomo gives 20s, sing-box no limit.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(60);

/// What a download is made with: an HTTP client, or `download_detour`.
#[derive(Clone, Default)]
pub(crate) struct Client {
    /// None: through the default outbound.
    pub via: Option<Via>,
    pub headers: Vec<(String, String)>,
}

/// How a download connects.
#[derive(Clone)]
pub(crate) enum Via {
    /// Through the outbound of this tag.
    Outbound(String),
    /// With a dialer: an HTTP client's, which goes straight to the server
    /// or through its detour.
    Dialer(Dialer),
}

pub(crate) enum Response {
    /// Unchanged since the ETag given.
    NotModified,
    Body {
        data: Vec<u8>,
        etag: Option<String>,
        /// `subscription-userinfo`, what a subscription says of its
        /// traffic and expiry.
        #[cfg_attr(not(feature = "outbound-provider"), allow(dead_code))]
        userinfo: Option<String>,
    },
}

/// What a GET connects with: the instance's dispatcher, where there is
/// one, else what a direct connection takes.
pub(crate) struct Conn<'a> {
    /// Needed to go through an outbound.
    pub dispatcher: Option<&'a Dispatcher>,
    pub dns: SyncDnsClient,
    pub env: &'a RuntimeEnv,
}

/// How long a GET may take, redirects and all, and how large its body may
/// be.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub timeout: Duration,
    pub max_body: usize,
    /// What `max_body` is, for the error that tells it was passed.
    pub max_body_is: &'static str,
}

/// A rule-set's.
const LIMITS: Limits = Limits {
    timeout: TIMEOUT,
    max_body: MAX_BODY,
    max_body_is: "the most a download may be",
};

/// GETs `url` `via` an outbound or directly, following redirects; with
/// `etag`, asks for it only if changed; no larger than `size_limit`, the
/// download's own (Mihomo's `size-limit`), within the cap of all.
pub(crate) async fn get(
    dispatcher: &Dispatcher,
    via: &Via,
    headers: &[(String, String)],
    url: &str,
    etag: Option<&str>,
    size_limit: Option<u64>,
) -> Result<Response> {
    let conn = Conn {
        dispatcher: Some(dispatcher),
        dns: dispatcher.dns_client(),
        env: dispatcher.env(),
    };
    let limits = match size_limit {
        Some(limit) if (limit as usize) < MAX_BODY => Limits {
            max_body: limit as usize,
            max_body_is: "its size_limit",
            ..LIMITS
        },
        _ => LIMITS,
    };
    get_with(&conn, via, headers, url, etag, limits).await
}

/// `get`, with `conn` and within `limits`.
pub(crate) async fn get_with(
    conn: &Conn<'_>,
    via: &Via,
    headers: &[(String, String)],
    url: &str,
    etag: Option<&str>,
    limits: Limits,
) -> Result<Response> {
    tokio::time::timeout(
        limits.timeout,
        get_following(conn, via, headers, url, etag, limits),
    )
    .await
    .map_err(|_| anyhow!("timed out after {:?}", limits.timeout))?
}

async fn get_following(
    conn: &Conn<'_>,
    via: &Via,
    headers: &[(String, String)],
    url: &str,
    etag: Option<&str>,
    limits: Limits,
) -> Result<Response> {
    let mut url = url::Url::parse(url).map_err(|e| anyhow!("url: {}", e))?;
    let mut effective_headers: Vec<(String, String)> = headers.to_vec();
    let mut effective_etag: Option<&str> = etag;
    for _ in 0..=MAX_REDIRECTS {
        match get_once(conn, via, &effective_headers, &url, effective_etag, limits).await? {
            Step::Done(response) => return Ok(response),
            Step::Redirect(location) => {
                // Neither the location nor the URL is named: either may carry
                // a secret path (a Sub-Store backend's).
                let next = url
                    .join(&location)
                    .map_err(|e| anyhow!("redirect: bad Location: {}", e))?;
                redirect_allowed(&url, &next)?;
                if !same_origin(&url, &next) {
                    effective_headers.retain(|(name, _)| !is_sensitive_redirect_header(name));
                    effective_etag = None;
                }
                url = next;
            }
        }
    }
    Err(anyhow!("more than {} redirects", MAX_REDIRECTS))
}

fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && match (a.host_str(), b.host_str()) {
            (Some(ha), Some(hb)) => ha.eq_ignore_ascii_case(hb),
            _ => false,
        }
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_sensitive_redirect_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
    {
        return Err(anyhow!("invalid HTTP header name {:?}", name));
    }
    Ok(())
}

fn validate_header_value(field: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(anyhow!(
            "invalid control character in HTTP header {}",
            field
        ));
    }
    Ok(())
}

/// Whether a redirect from `from` to `to` is followed: to http or https
/// alone, and never from https down to http, which Go's client, and so
/// Mihomo's and sing-box's, does: what the request carries (a
/// subscription's token, in its path or headers) would go in the clear.
fn redirect_allowed(from: &url::Url, to: &url::Url) -> Result<()> {
    match (from.scheme(), to.scheme()) {
        ("https", "http") => Err(anyhow!("redirect from https to http refused")),
        (_, "http" | "https") => Ok(()),
        (_, scheme) => Err(anyhow!("redirect to a {}: URL refused", scheme)),
    }
}

/// That a body passed `limits.max_body`: what that is, and its bytes.
fn too_large(limits: Limits) -> anyhow::Error {
    anyhow!(
        "larger than {}, {} bytes",
        limits.max_body_is,
        limits.max_body
    )
}

enum Step {
    Done(Response),
    Redirect(String),
}

async fn get_once(
    conn: &Conn<'_>,
    via: &Via,
    headers: &[(String, String)],
    url: &url::Url,
    etag: Option<&str>,
    limits: Limits,
) -> Result<Step> {
    let max_body = limits.max_body;
    for (name, value) in headers {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
    }
    if let Some(etag) = etag {
        validate_header_value("If-None-Match", etag)?;
    }
    let tls = match url.scheme() {
        "https" => true,
        "http" => false,
        other => return Err(anyhow!("{}: not an http(s) URL", other)),
    };
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("url: no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let destination = match host.parse::<IpAddr>() {
        Ok(ip) => SocksAddr::Ip((ip, port).into()),
        Err(_) => SocksAddr::Domain(host.clone(), port),
    };
    let sess = Session {
        network: Network::Tcp,
        destination,
        inbound_tag: "rule-set".to_string(),
        ..Default::default()
    };
    let stream = match via {
        Via::Outbound(detour) => conn
            .dispatcher
            .ok_or_else(|| anyhow!("connect {} through [{}]: no instance runs", host, detour))?
            .stream_via(detour, sess)
            .await
            .map_err(|e| anyhow!("connect {} through [{}]: {}", host, detour, e))?,
        Via::Dialer(dialer) => dialer
            .stream(&conn.dns, Some(&sess), &sess.destination)
            .await
            .map_err(|e| anyhow!("connect {}: {}", host, e))?,
    };
    let mut stream = if tls {
        handshake(&host, stream, conn.env).await?
    } else {
        stream
    };

    let mut path = url.path().to_string();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(anyhow!(
            "url: path contains control characters or whitespace"
        ));
    }
    let authority = match url.port() {
        Some(port) => format!("{}:{}", url.host_str().unwrap_or_default(), port),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    validate_header_value("Host", &authority)?;
    let mut request = format!("GET {} HTTP/1.1\r\nConnection: close\r\n", path);
    let user_agent = format!("sail/{}", env!("CARGO_PKG_VERSION"));
    for (name, value) in [
        ("Host", authority.as_str()),
        ("User-Agent", user_agent.as_str()),
        ("Accept", "*/*"),
    ] {
        if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            request.push_str(&format!("{}: {}\r\n", name, value));
        }
    }
    for (name, value) in headers {
        request.push_str(&format!("{}: {}\r\n", name, value));
    }
    if let Some(etag) = etag {
        request.push_str(&format!("If-None-Match: {}\r\n", etag));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let (head, mut rest) = read_head(&mut stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    response
        .parse(&head)
        .map_err(|e| anyhow!("invalid response: {}", e))?;
    let code = response.code.unwrap_or_default();
    let header = |name: &str| {
        response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .map(str::trim)
    };
    match code {
        200 => {}
        304 => return Ok(Step::Done(Response::NotModified)),
        301 | 302 | 303 | 307 | 308 => {
            let location =
                header("location").ok_or_else(|| anyhow!("{} without Location", code))?;
            return Ok(Step::Redirect(location.to_string()));
        }
        _ => return Err(anyhow!("http status {}", code)),
    }
    let etag = header("etag").map(str::to_string);
    let userinfo = header("subscription-userinfo")
        .filter(|v| !v.trim().is_empty())
        .map(str::to_string);
    let chunked = header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let length = header("content-length")
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| anyhow!("invalid Content-Length"))
        })
        .transpose()?;
    if length.is_some_and(|l| l > max_body) {
        return Err(too_large(limits));
    }
    let data = if chunked {
        read_chunked(&mut stream, rest, limits).await?
    } else {
        read_rest(&mut stream, &mut rest, limits).await?;
        if let Some(length) = length {
            if rest.len() < length {
                return Err(anyhow!(
                    "body cut short: {} of {} bytes",
                    rest.len(),
                    length
                ));
            }
            rest.truncate(length);
        }
        rest
    };
    Ok(Step::Done(Response::Body {
        data,
        etag,
        userinfo,
    }))
}

#[cfg(feature = "tls")]
async fn handshake(
    host: &str,
    stream: AnyStream,
    env: &crate::runtime::RuntimeEnv,
) -> Result<AnyStream> {
    use crate::transport::tls::{Fingerprint, TlsClient};
    let client = TlsClient::new(
        &["http/1.1".to_string()],
        None,
        false,
        Some(Fingerprint::Chrome),
        &env.tls_roots.get()?,
    )?;
    let stream = client
        .connect(host, stream, None, None)
        .await
        .map_err(|e| anyhow!("tls handshake with {}: {}", host, e))?;
    Ok(Box::new(stream))
}

#[cfg(not(feature = "tls"))]
async fn handshake(
    _host: &str,
    _stream: AnyStream,
    _env: &crate::runtime::RuntimeEnv,
) -> Result<AnyStream> {
    Err(anyhow!(
        "https: not supported, the tls feature is not compiled in"
    ))
}

/// The response head, up to the blank line, and what came after it.
async fn read_head(stream: &mut AnyStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(anyhow!("response head longer than {} bytes", MAX_HEAD));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(anyhow!("connection closed before a response"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Reads to the end, which `Connection: close` puts at the body's.
async fn read_rest(stream: &mut AnyStream, buf: &mut Vec<u8>, limits: Limits) -> Result<()> {
    let max_body = limits.max_body;
    let mut chunk = [0u8; 16384];
    loop {
        if buf.len() > max_body {
            return Err(too_large(limits));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// The longest chunk size line, extensions and all.
const MAX_CHUNK_LINE: usize = 4096;

/// A chunked body (RFC 9112 §7.1), `buf` holding what was read already.
async fn read_chunked(stream: &mut AnyStream, mut buf: Vec<u8>, limits: Limits) -> Result<Vec<u8>> {
    let max_body = limits.max_body;
    let mut body = Vec::new();
    let mut at = 0;
    loop {
        // The size line.
        let line_end = loop {
            if let Some(i) = buf[at..].windows(2).position(|w| w == b"\r\n") {
                break at + i;
            }
            if buf.len() - at > MAX_CHUNK_LINE {
                return Err(anyhow!(
                    "chunk size line longer than {} bytes",
                    MAX_CHUNK_LINE
                ));
            }
            more(stream, &mut buf).await?;
        };
        let line = std::str::from_utf8(&buf[at..line_end]).map_err(|_| anyhow!("bad chunk"))?;
        let digits = line.split(';').next().unwrap_or("").trim();
        // The size is the peer's: more digits than a u64 has is no size.
        if digits.len() > 16 {
            return Err(anyhow!("bad chunk size {:?}", line));
        }
        let size =
            usize::from_str_radix(digits, 16).map_err(|_| anyhow!("bad chunk size {:?}", line))?;
        at = line_end + 2;
        if size == 0 {
            return Ok(body);
        }
        if body.len().checked_add(size).is_none_or(|n| n > max_body) {
            return Err(too_large(limits));
        }
        while buf.len() < at + size + 2 {
            more(stream, &mut buf).await?;
        }
        body.extend_from_slice(&buf[at..at + size]);
        at += size + 2;
        // Keeps the buffer from holding the whole body twice.
        buf.drain(..at);
        at = 0;
    }
}

async fn more(stream: &mut AnyStream, buf: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0u8; 16384];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(anyhow!("connection closed in the body"));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

/// Writes `data` to `path` whole or not at all: a download's cache.
pub(crate) fn write_atomically(path: &std::path::Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        crate::common::path::create_private_dirs(dir)?;
    }
    let partial = path.with_extension("partial");
    crate::common::path::write_private_new(&partial, data)?;
    std::fs::rename(&partial, path)?;
    Ok(())
}

/// Identifies the body a download validator describes. The body and its
/// metadata are separate files and a process can stop between their writes.
pub(crate) fn body_sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(data))
}

/// A source-specific cache slot. Writers of a replaced source cannot remove
/// the replacement's files while reclaiming old entries in the tag directory.
#[derive(Clone, Debug)]
pub(crate) struct CacheEntry {
    path: std::path::PathBuf,
    owner: Arc<()>,
    writers: Arc<std::sync::Mutex<Vec<CacheWriter>>>,
}

#[derive(Debug)]
struct CacheWriter {
    path: std::path::PathBuf,
    owner: std::sync::Weak<()>,
}

impl std::ops::Deref for CacheEntry {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<std::path::Path> for CacheEntry {
    fn as_ref(&self) -> &std::path::Path {
        &self.path
    }
}

impl PartialEq for CacheEntry {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

type CacheWriters = std::collections::HashMap<
    std::path::PathBuf,
    std::sync::Weak<std::sync::Mutex<Vec<CacheWriter>>>,
>;
fn cache_writers() -> &'static std::sync::Mutex<CacheWriters> {
    static WRITERS: std::sync::OnceLock<std::sync::Mutex<CacheWriters>> =
        std::sync::OnceLock::new();
    WRITERS.get_or_init(std::sync::Mutex::default)
}

impl Drop for CacheEntry {
    fn drop(&mut self) {
        let mut writers = cache_writers().lock().unwrap_or_else(|e| e.into_inner());
        if Arc::strong_count(&self.writers) == 1 {
            writers.remove(self.path.parent().expect("tag directory"));
        } else if Arc::strong_count(&self.owner) == 1 {
            let owner = Arc::downgrade(&self.owner);
            self.writers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|entry| !entry.owner.ptr_eq(&owner) && entry.owner.strong_count() != 0);
        }
    }
}

/// One directory per full tag, one body and metadata pair per source. The
/// format and headers are part of the source; tokens never appear in paths.
pub(crate) fn cache_entry(
    dir: &std::path::Path,
    tag: &str,
    source: &str,
    ext: &str,
    headers: &[(String, String)],
) -> CacheEntry {
    use sha2::{Digest, Sha256};
    use std::sync::{Mutex, Weak};
    let tag_dir = dir.join(format!("{:x}", Sha256::digest(tag.as_bytes())));
    let identity = serde_json::to_vec(&(source, ext, headers)).expect("strings serialize");
    let path = tag_dir.join(format!("{:x}.{}", Sha256::digest(identity), ext));
    let owner = Arc::new(());
    let mut writers = cache_writers().lock().unwrap_or_else(|e| e.into_inner());
    writers.retain(|_, entry| entry.strong_count() != 0);
    let current = CacheWriter {
        path: path.clone(),
        owner: Arc::downgrade(&owner),
    };
    let shared = if let Some(shared) = writers.get(&tag_dir).and_then(Weak::upgrade) {
        {
            let mut entries = shared.lock().unwrap_or_else(|e| e.into_inner());
            entries.retain(|entry| entry.owner.strong_count() != 0);
            entries.push(current);
        }
        shared
    } else {
        let shared = Arc::new(Mutex::new(vec![current]));
        writers.insert(tag_dir, Arc::downgrade(&shared));
        shared
    };
    drop(writers);
    // Legacy tag-named entries cannot prove which source produced them.
    let legacy = dir.join(file_name(tag));
    let mut old_paths = vec![
        legacy.clone(),
        legacy.with_extension("meta.json"),
        legacy.with_extension("partial"),
        dir.join(format!("{}.meta.json", file_name(tag))),
        dir.join(format!("{}.partial", file_name(tag))),
        dir.join(format!("{}.meta.partial", file_name(tag))),
    ];
    for extension in ["srs", "json", "mrs", "yaml", "txt", "list"] {
        old_paths.push(legacy.with_file_name(format!("{}.{}", file_name(tag), extension)));
    }
    for old in old_paths {
        // A very long old tag may never have been a valid filesystem name.
        if let Err(error) = std::fs::remove_file(&old) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::debug!("legacy download cache not removed: {}", error);
            }
        }
    }
    CacheEntry {
        path,
        owner,
        writers: shared,
    }
}

impl CacheEntry {
    pub(crate) fn save(&self, data: &[u8]) -> Result<()> {
        self.write(&self.path, data, true)
    }

    pub(crate) fn save_meta(&self, data: &[u8]) -> Result<()> {
        self.write(&self.meta_path(), data, false)
    }

    pub(crate) fn meta_path(&self) -> std::path::PathBuf {
        let mut path = self.path.as_os_str().to_os_string();
        path.push(".meta.json");
        path.into()
    }

    fn write(&self, path: &std::path::Path, data: &[u8], cleanup: bool) -> Result<()> {
        let mut writers = self.writers.lock().unwrap_or_else(|e| e.into_inner());
        writers.retain(|entry| entry.owner.strong_count() != 0);
        if writers
            .last()
            .is_some_and(|current| current.path != self.path)
        {
            return Ok(());
        }
        write_atomically(path, data)?;
        if cleanup {
            let meta = self.meta_path();
            for entry in std::fs::read_dir(self.path.parent().expect("tag directory"))? {
                let entry = entry?;
                if entry.path() != self.path && entry.path() != meta && entry.file_type()?.is_file()
                {
                    std::fs::remove_file(entry.path())?;
                }
            }
        }
        Ok(())
    }
}

/// A tag as a file name: what could leave the directory, or trouble a
/// file system, becomes `_`.
pub(crate) fn file_name(tag: &str) -> String {
    let name: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    match name.trim_start_matches('.') {
        "" => "_".to_string(),
        name => name.to_string(),
    }
}

/// What downloads go with: `http_clients`, and the defaults the dialers of
/// those that dial directly are built over. Remote rule-sets and outbound providers take theirs
/// from it.
#[derive(Default)]
pub(crate) struct HttpClients {
    clients: Vec<HttpClient>,
    default: Option<String>,
    dial: Arc<DialDefaults>,
}

impl HttpClients {
    pub(crate) fn new(config: &crate::config::Config, dial: Arc<DialDefaults>) -> Self {
        Self {
            clients: config.http_clients.clone(),
            default: config.route.default_http_client.clone(),
            dial,
        }
    }

    fn get(&self, tag: &str) -> Result<&HttpClient> {
        self.clients
            .iter()
            .find(|c| c.tag == tag)
            .ok_or_else(|| anyhow!("http client [{}] does not exist", tag))
    }

    /// How what names `http_client` and `download_detour` is downloaded,
    /// a remote rule-set or outbound provider, as sing-box has it: with its
    /// `http_client`, or through its `download_detour`, or with the default
    /// client; none, through the default outbound.
    pub(crate) fn client(
        &self,
        http_client: Option<&HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<Client> {
        let client = match http_client {
            Some(HttpClientRef::Tag(tag)) => self.get(tag)?,
            Some(HttpClientRef::Inline(client)) => client,
            None => {
                if let Some(detour) = download_detour {
                    return Ok(Client {
                        via: Some(Via::Outbound(detour.to_string())),
                        headers: Vec::new(),
                    });
                }
                match &self.default {
                    Some(tag) => self.get(tag)?,
                    None => match self.clients.first() {
                        Some(client) => client,
                        None => return Ok(Client::default()),
                    },
                }
            }
        };
        let via = Via::Dialer(
            client
                .dialer(&self.dial)
                .map_err(|e| anyhow!("http_client: {}", e))?,
        );
        Ok(Client {
            via: Some(via),
            headers: client.header_lines(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A redirect stays on http or https, and never goes from https down
    /// to http, which Go's client, and so Mihomo's and sing-box's, follows.
    #[test]
    fn a_redirect_keeps_its_security() {
        let url = |s: &str| url::Url::parse(s).unwrap();
        let ok = |from: &str, to: &str| redirect_allowed(&url(from), &url(to)).is_ok();
        assert!(ok("http://a.example/x", "https://b.example/y"));
        assert!(ok("https://a.example/x", "https://b.example/y"));
        assert!(ok("http://a.example/x", "http://b.example/y"));
        let err = redirect_allowed(&url("https://a.example/x"), &url("http://b.example/y"))
            .unwrap_err()
            .to_string();
        assert_eq!(err, "redirect from https to http refused");
        assert!(!ok("https://a.example/x", "file:///etc/passwd"));
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_credentials_and_etag_and_rejects_control_chars() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        assert!(validate_header_name("X-Bad\r\n").is_err());
        assert!(validate_header_value("Authorization", "Bearer tok\r\nEvil: 1").is_err());

        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let seen_target_req = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_clone = seen_target_req.clone();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = target_listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                *seen_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = origin_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let redirect = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{}/sub\r\nContent-Length: 0\r\n\r\n",
                    target_addr
                );
                let _ = s.write_all(redirect.as_bytes()).await;
            }
        });

        let env = RuntimeEnv::default();
        let dns = crate::app::dns::DnsClient::new(
            &Default::default(),
            Arc::new(crate::net::DialDefaults::default()),
            &env,
        )
        .unwrap()
        .into_shared();
        let conn = Conn {
            dispatcher: None,
            dns,
            env: &env,
        };
        let headers = vec![
            ("Authorization".to_string(), "Bearer secret".to_string()),
            ("Cookie".to_string(), "sid=123".to_string()),
            ("Proxy-Authorization".to_string(), "Basic abc".to_string()),
            ("X-Custom".to_string(), "kept".to_string()),
        ];
        let resp = get_with(
            &conn,
            &Via::Dialer(crate::net::Dialer::system()),
            &headers,
            &format!("http://{}/start", origin_addr),
            Some("\"etag-1\""),
            LIMITS,
        )
        .await
        .unwrap();
        assert!(matches!(resp, Response::Body { data, .. } if data == b"ok"));
        let forwarded = seen_target_req.lock().unwrap().to_ascii_lowercase();
        assert!(!forwarded.contains("authorization:"), "{}", forwarded);
        assert!(!forwarded.contains("cookie:"), "{}", forwarded);
        assert!(!forwarded.contains("if-none-match:"), "{}", forwarded);
        assert!(forwarded.contains("x-custom: kept"), "{}", forwarded);
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn successful_cache_rotation_cleans_only_its_tag_and_rejects_late_writes() {
        let dir = std::env::temp_dir().join(format!(
            "sail-cache-rotation-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let old = cache_entry(&dir, "tag", "https://old.example", "json", &[]);
        old.save(b"old").unwrap();
        old.save_meta(b"old etag").unwrap();
        let sibling = cache_entry(&dir, "another", "https://old.example", "json", &[]);
        sibling.save(b"sibling").unwrap();
        let replacement = cache_entry(&dir, "tag", "https://new.example", "json", &[]);
        assert!(
            old.exists(),
            "loading alone must not delete the last successful copy"
        );
        replacement.save(b"new").unwrap();
        replacement.save_meta(b"new etag").unwrap();
        old.save(b"late old").unwrap();
        old.save_meta(b"late old etag").unwrap();
        assert!(!old.exists());
        assert!(!old.meta_path().exists());
        assert_eq!(std::fs::read(&replacement).unwrap(), b"new");
        assert_eq!(std::fs::read(replacement.meta_path()).unwrap(), b"new etag");
        assert_eq!(std::fs::read(&sibling).unwrap(), b"sibling");
        assert_eq!(
            std::fs::read_dir(replacement.parent().unwrap())
                .unwrap()
                .count(),
            2
        );
        let abandoned = cache_entry(&dir, "tag", "https://abandoned.example", "json", &[]);
        drop(abandoned);
        old.save(b"still retired").unwrap();
        assert!(
            !old.exists(),
            "abandoning a later reload must restore the newest live owner"
        );
        drop(replacement);
        // A rejected/abandoned reload drops its lease; the running instance
        // can write again instead of permanently losing its disk cache.
        old.save(b"running source").unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"running source");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn changed_headers_do_not_share_a_cache() {
        let dir = std::env::temp_dir().join("sail-cache-header-identity");
        let a = cache_entry(
            &dir,
            "tag",
            "https://example.com",
            "yaml",
            &[("Authorization".into(), "first".into())],
        );
        let b = cache_entry(
            &dir,
            "tag",
            "https://example.com",
            "yaml",
            &[("Authorization".into(), "second".into())],
        );
        assert_ne!(a, b);
        assert_eq!(a.parent(), b.parent());
    }
}
