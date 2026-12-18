use std::cmp;
use std::convert::TryFrom;
use std::io;
use std::str;
use std::sync::Arc;

use crate::user::Passwords;
use std::{net::IpAddr, pin::Pin, task::Context, task::Poll};
use tokio::io::{AsyncRead, AsyncWrite};

use ::http::{Method, Uri};
use anyhow::Result;
use async_trait::async_trait;
use base64::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

use super::UnauthenticatedResponse;
use crate::{
    adapter::*,
    session::{Session, SocksAddr},
};

const BUFFER_SIZE: usize = 1024;
const EOL: [u8; 2] = [13, 10];
const EOH: [u8; 4] = [13, 10, 13, 10];

/// How long a request head may be. A client that sends more without ending
/// it is not one to hold memory for.
const MAX_HEAD_SIZE: usize = 16 * 1024;

/// The realm `407` answers name when `realm` is unset, which clients show
/// when asking for credentials.
pub(crate) const DEFAULT_REALM: &str = "sail";

const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";

const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The answer to an HTTP/1 request where only HTTP/2 is served.
const VERSION_NOT_SUPPORTED: &[u8] =
    b"HTTP/1.1 505 HTTP Version Not Supported\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

fn bad_request() -> io::Error {
    io::Error::other("bad request")
}

/// The `407` a request without acceptable credentials is answered with.
fn proxy_auth_required(realm: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\n\
         Proxy-Authenticate: Basic realm=\"{}\"\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n",
        realm
    )
    .into_bytes()
}

fn find(s: &[u8], sep: &[u8]) -> Option<usize> {
    s.windows(sep.len()).position(|w| w == sep)
}

/// Parse destination
impl TryFrom<&Uri> for SocksAddr {
    type Error = io::Error;
    fn try_from(uri: &Uri) -> Result<Self, Self::Error> {
        let (host, port) = (
            uri.host().ok_or(bad_request())?,
            uri.port_u16()
                .or_else(|| match uri.scheme_str() {
                    Some("http") => Some(80),
                    Some("https") => Some(443),
                    _ => None,
                })
                .ok_or(bad_request())?,
        );
        // An IPv6 host comes bracketed.
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let addr = if let Ok(ip) = bare.parse::<IpAddr>() {
            SocksAddr::from((ip, port))
        } else {
            SocksAddr::try_from((host, port))?
        };
        Ok(addr)
    }
}

/// https://www.rfc-editor.org/rfc/rfc7230#section-5.3
enum TargetFormat {
    Origin,
    Absolute,
    Authority,
    Asterisk,
}

struct RequestHead {
    method: Method,
    uri: Uri,
    version: String,
    headers: Vec<(String, String)>,
    target_format: TargetFormat,
}

impl RequestHead {
    fn parse_request_line(request_line: &[u8]) -> io::Result<(Method, Uri, String)> {
        let mut tokens = str::from_utf8(request_line).unwrap_or("").splitn(3, ' ');
        let method = match Method::try_from(tokens.next().unwrap_or("")) {
            Ok(v) => v,
            Err(_e) => return Err(bad_request()),
        };
        let uri = match Uri::try_from(tokens.next().unwrap_or("")) {
            Ok(v) => v,
            Err(_e) => return Err(bad_request()),
        };
        let version = tokens.next().unwrap_or("HTTP/1.1");
        Ok((method, uri, version.to_string()))
    }

    fn parse_headers(header_lines: &[u8]) -> io::Result<Vec<(String, String)>> {
        let mut headers = Vec::new();
        let lines = str::from_utf8(header_lines).unwrap_or("").split("\r\n");
        for line in lines {
            let (name, value) = match line.split_once(':') {
                Some((n, v)) => (n.trim(), v.trim()),
                None => continue,
            };
            headers.push((name.to_string(), value.to_string()));
        }
        Ok(headers)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn set_header(&mut self, name: String, value: String) {
        for (i, (n, _v)) in self.headers.iter().enumerate() {
            if n.eq_ignore_ascii_case(&name) {
                self.headers[i] = (n.clone(), value);
                return;
            }
        }
        self.headers.push((name, value));
    }

    fn remove_header(&mut self, name: &str) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    }
}

impl From<RequestHead> for Vec<u8> {
    fn from(v: RequestHead) -> Self {
        let mut head = Vec::new();
        let request_line = format!("{} {} {}\r\n", v.method, v.uri, v.version);
        head.append(&mut request_line.into_bytes());
        for (name, value) in v.headers {
            let header = format!("{}: {}\r\n", name, value);
            head.append(&mut header.into_bytes());
        }
        head.extend_from_slice("\r\n".as_bytes());
        head
    }
}

impl TryFrom<&[u8]> for RequestHead {
    type Error = io::Error;
    fn try_from(head: &[u8]) -> Result<Self, Self::Error> {
        let (request_line, header) = match find(head, &EOL) {
            Some(i) => (&head[..i], &head[i + EOL.len()..]),
            None => (head, &[][..]),
        };
        let (method, uri, version) = RequestHead::parse_request_line(request_line)?;
        let headers = RequestHead::parse_headers(header)?;
        let target_format = if uri == "*" {
            TargetFormat::Asterisk
        } else if uri.scheme().is_some() {
            TargetFormat::Absolute
        } else if method == Method::CONNECT {
            TargetFormat::Authority
        } else {
            TargetFormat::Origin
        };
        Ok(RequestHead {
            method,
            uri,
            version,
            headers,
            target_format,
        })
    }
}

/// Authentication rules for one HTTP request or connection.
pub(super) struct Auth<'a> {
    pub users: &'a Passwords,
    pub required: bool,
    pub inbound_tag: &'a str,
    pub realm: &'a str,
    pub unauthenticated_response: UnauthenticatedResponse,
}

/// The user `Proxy-Authorization` authenticates as, if it names one of
/// `users` with their password: `Some(None)` for a user without a name.
pub(super) fn authenticate(
    users: &Passwords,
    inbound_tag: &str,
    authorization: Option<&str>,
) -> Option<Option<crate::user::UserRef>> {
    credential(users, authorization)
        .filter(|user| !crate::user::shut_out_on(user, inbound_tag))
        .cloned()
}

/// The user whose name and password `Proxy-Authorization` gives, whether
/// or not `user_limits` shuts it out.
fn credential<'a>(
    users: &'a Passwords,
    authorization: Option<&str>,
) -> Option<&'a Option<crate::user::UserRef>> {
    let (scheme, credentials) = authorization?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(credentials.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (username, password) = decoded.split_once(':')?;
    let Some((expected, user)) = users.get(username) else {
        let _ = crate::common::secret::constant_time_eq(b"", password.as_bytes());
        return None;
    };
    crate::common::secret::constant_time_eq(expected.as_bytes(), password.as_bytes())
        .then_some(user)
}

struct HttpStream {
    cache: Vec<u8>,
    origin: AnyStream,
}

impl HttpStream {
    /// Reads up to the end of the request head, returning the head without
    /// its closing blank line and whatever came after it. `data` is what was
    /// read from the stream already.
    async fn read_head(&mut self, mut data: Vec<u8>) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let mut searched: usize = 0;
        loop {
            // The end may straddle what was searched and what came since.
            let from = searched.saturating_sub(EOH.len() - 1);
            if let Some(i) = find(&data[from..], &EOH) {
                let end = from + i;
                let rest = data.split_off(end + EOH.len());
                data.truncate(end);
                return Ok((data, rest));
            }
            if data.len() > MAX_HEAD_SIZE {
                return Err(io::Error::other(format!(
                    "request head longer than {} bytes",
                    MAX_HEAD_SIZE
                )));
            }
            searched = data.len();
            data.reserve(BUFFER_SIZE);
            let n = self.origin.read_buf(&mut data).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Reads the request, authenticates it against `auth` and finds where
    /// it goes, leaving what the client sent past the proxying in `cache`.
    /// Returns the destination and the user authenticated, if any.
    async fn accept(
        &mut self,
        auth: &Auth<'_>,
        prefix: Vec<u8>,
    ) -> io::Result<(SocksAddr, Option<crate::user::UserRef>)> {
        let (head, rest) = self.read_head(prefix).await?;
        let mut head = match RequestHead::try_from(&head[..]) {
            Ok(head) => head,
            Err(e) => {
                if auth.required && auth.unauthenticated_response == UnauthenticatedResponse::Close
                {
                    let _ = self.origin.shutdown().await;
                } else {
                    let _ = crate::net::refuse(&mut self.origin, BAD_REQUEST).await;
                }
                return Err(e);
            }
        };

        let user = if !auth.required {
            None
        } else {
            match authenticate(
                auth.users,
                auth.inbound_tag,
                head.header("Proxy-Authorization"),
            ) {
                Some(user) => user,
                None => {
                    match auth.unauthenticated_response {
                        UnauthenticatedResponse::ProxyAuthRequired => {
                            let _ = crate::net::refuse(
                                &mut self.origin,
                                &proxy_auth_required(auth.realm),
                            )
                            .await;
                        }
                        UnauthenticatedResponse::NotFound => {
                            let _ = crate::net::refuse(&mut self.origin, NOT_FOUND).await;
                        }
                        UnauthenticatedResponse::Close => {
                            let _ = self.origin.shutdown().await;
                        }
                    }
                    // A user's credential: refused as `user_limits` shuts it out.
                    let shut_out =
                        credential(auth.users, head.header("Proxy-Authorization")).is_some();
                    return Err(crate::app::inbound::observer::shut_out_if(
                        shut_out,
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "http proxy authentication failed",
                        ),
                    ));
                }
            }
        };

        let addr = match head.target_format {
            TargetFormat::Absolute | TargetFormat::Authority => SocksAddr::try_from(&head.uri),
            _ => Err(bad_request()),
        };
        let addr = match addr {
            Ok(addr) => addr,
            Err(e) => {
                let _ = crate::net::refuse(&mut self.origin, BAD_REQUEST).await;
                return Err(e);
            }
        };

        match head.target_format {
            TargetFormat::Absolute => {
                // Forwarded to the origin as a request of its own, which
                // names its target by path and Host, without what was meant
                // for this proxy. The client's Host is kept as it sent it;
                // without one, the request-target's authority is, less a
                // default port 80, as sing-box does (sing's
                // protocol/http/handshake.go, handleHTTPConnection and
                // removeExtraHTTPHostPort).
                if head.header("Host").is_none_or(str::is_empty) {
                    let authority = head.uri.authority().ok_or_else(bad_request)?;
                    let host = match authority.port_u16() {
                        Some(80) => authority.host(),
                        _ => authority.as_str(),
                    };
                    head.set_header("Host".to_string(), host.to_string());
                }
                let path_and_query = head
                    .uri
                    .path_and_query()
                    .map(|paq| paq.as_str())
                    .unwrap_or("/");
                head.uri = path_and_query.parse().map_err(|_| bad_request())?;
                head.remove_header("Proxy-Authorization");
                head.remove_header("Proxy-Connection");
                self.cache = head.into();
                self.cache.extend_from_slice(&rest);
            }
            _ => {
                self.origin
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
                // A client may send what it tunnels without waiting for the
                // answer.
                self.cache = rest;
            }
        }
        Ok((addr, user))
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.cache.is_empty() {
            let n = cmp::min(buf.remaining(), self.cache.len());
            let cached_data = self.cache.drain(..n);
            buf.put_slice(cached_data.as_slice());
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.origin).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.origin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.origin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.origin).poll_shutdown(cx)
    }
}

pub struct Handler {
    /// Passwords by username. Empty lets anyone in unless `require_auth`.
    users: Arc<Passwords>,
    /// Whether credentials are required even when `users` is empty.
    require_auth: bool,
    /// How requests that fail proxy authentication are answered.
    unauthenticated_response: UnauthenticatedResponse,
    /// Who goes in without credentials all the same.
    skip_auth: crate::user::SkipAuth,
    /// What a `407` names as the realm.
    realm: Arc<str>,
    /// Whether HTTP/1.1 is served.
    http1: bool,
    /// HTTP/2, when it is served: to a connection that starts with its
    /// preface.
    h2: Option<super::h2::Server>,
}

impl Handler {
    pub fn new(users: Passwords, realm: &str) -> Self {
        Handler {
            users: Arc::new(users),
            require_auth: false,
            unauthenticated_response: UnauthenticatedResponse::default(),
            skip_auth: Default::default(),
            realm: realm.into(),
            http1: true,
            h2: None,
        }
    }

    /// Requires credentials even when `users` is empty.
    pub fn requiring_auth(mut self, require_auth: bool) -> Self {
        self.require_auth = require_auth;
        self
    }

    /// Chooses how requests without valid credentials are answered.
    pub fn with_unauthenticated_response(
        mut self,
        unauthenticated_response: UnauthenticatedResponse,
    ) -> Self {
        self.unauthenticated_response = unauthenticated_response;
        self
    }

    /// Serves HTTP/1.1 if `http1`, and HTTP/2 as `h2` says if given.
    pub(super) fn with_versions(mut self, http1: bool, h2: Option<super::h2::Server>) -> Self {
        self.http1 = http1;
        self.h2 = h2;
        self
    }

    /// Serves HTTP/2 too, with the defaults of `options`' profile, as the
    /// mixed inbound does.
    #[cfg_attr(not(feature = "inbound-mixed"), allow(dead_code))]
    pub(crate) fn with_http2(mut self, options: &crate::runtime::RuntimeOptions) -> Self {
        let stall_timeout = crate::transport::muxcore::Tuning::from(options).stall_timeout;
        self.h2 = Some(super::h2::Server {
            settings: crate::protocol::http::h2::Settings::new(
                "",
                &Default::default(),
                options.profile,
            )
            .expect("the defaults"),
            stall_timeout,
            handshake_timeout: options.inbound.handshake_timeout,
        });
        self
    }

    /// Lets the clients `skip_auth` covers in without credentials.
    pub fn skipping_auth(mut self, skip_auth: crate::user::SkipAuth) -> Self {
        self.skip_auth = skip_auth;
        self
    }

    /// Handles a stream whose first bytes, `prefix`, were read already: by
    /// the mixed inbound, telling HTTP from SOCKS.
    pub(crate) async fn handle_with_prefix(
        &self,
        mut sess: Session,
        mut stream: AnyStream,
        mut prefix: Vec<u8>,
    ) -> io::Result<AnyInboundTransport> {
        let skip_auth = self.skip_auth.covers(sess.source.ip());
        let auth_required = !skip_auth && (self.require_auth || !self.users.is_empty());
        if let Some(h2) = &self.h2 {
            if super::h2::read_preface(&mut stream, &mut prefix).await? {
                let users = match skip_auth {
                    true => Arc::new(Passwords::new()),
                    false => self.users.clone(),
                };
                let stream = Box::new(HttpStream {
                    cache: prefix,
                    origin: stream,
                });
                return h2
                    .serve(
                        sess,
                        stream,
                        super::h2::ConnectionAuth {
                            users,
                            required: auth_required,
                            realm: self.realm.clone(),
                            unauthenticated_response: self.unauthenticated_response,
                        },
                    )
                    .await;
            }
        }
        let mut http_stream = HttpStream {
            cache: Vec::new(),
            origin: stream,
        };
        if !self.http1 {
            if auth_required {
                match self.unauthenticated_response {
                    UnauthenticatedResponse::ProxyAuthRequired => {
                        let _ = crate::net::refuse(&mut http_stream.origin, VERSION_NOT_SUPPORTED)
                            .await;
                    }
                    UnauthenticatedResponse::NotFound => {
                        let _ = crate::net::refuse(&mut http_stream.origin, NOT_FOUND).await;
                    }
                    UnauthenticatedResponse::Close => {
                        let _ = http_stream.origin.shutdown().await;
                    }
                }
            } else {
                let _ = crate::net::refuse(&mut http_stream.origin, VERSION_NOT_SUPPORTED).await;
            }
            return Err(io::Error::other("http: HTTP/1 is not served (version)"));
        }
        let none = Passwords::new();
        let users = if skip_auth { &none } else { &*self.users };
        let auth = Auth {
            users,
            required: auth_required,
            inbound_tag: &sess.inbound_tag,
            realm: &self.realm,
            unauthenticated_response: self.unauthenticated_response,
        };
        let (destination, user) = http_stream.accept(&auth, prefix).await?;
        sess.destination = destination;
        if user.is_some() {
            sess.user = user;
        }
        Ok(InboundTransport::Stream(Box::new(http_stream), sess))
    }
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        sess: Session,
        stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound stream");
        self.handle_with_prefix(sess, stream, Vec::new()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users() -> Passwords {
        crate::user::passwords(&[("alice", "a:pass"), ("bob", "bpass")])
    }

    /// The name of the user `authenticate` found.
    fn who(user: Option<Option<crate::user::UserRef>>) -> Option<String> {
        user.flatten().map(|user| user.to_string())
    }

    fn basic(credentials: &str) -> String {
        format!("Basic {}", BASE64_STANDARD.encode(credentials))
    }

    #[test]
    fn basic_credentials_name_their_user() {
        let users = users();
        assert_eq!(
            who(authenticate(&users, "in", Some(&basic("bob:bpass")))).as_deref(),
            Some("bob")
        );
        // A password may hold a colon; the username ends at the first.
        assert_eq!(
            who(authenticate(&users, "in", Some(&basic("alice:a:pass")))).as_deref(),
            Some("alice")
        );
        let lower = format!("basic {}", BASE64_STANDARD.encode("bob:bpass"));
        assert_eq!(
            who(authenticate(&users, "in", Some(&lower))).as_deref(),
            Some("bob")
        );
    }

    #[test]
    fn wrong_or_missing_credentials_are_refused() {
        let users = users();
        assert_eq!(authenticate(&users, "in", None), None);
        assert_eq!(authenticate(&users, "in", Some(&basic("bob:wrong"))), None);
        assert_eq!(
            authenticate(&users, "in", Some(&basic("carol:bpass"))),
            None
        );
        assert_eq!(authenticate(&users, "in", Some(&basic("bob"))), None);
        assert_eq!(authenticate(&users, "in", Some("Basic !!!")), None);
        assert_eq!(authenticate(&users, "in", Some("Bearer abc")), None);
    }

    async fn accept(
        users: Passwords,
        request: &[u8],
    ) -> (
        io::Result<(SocksAddr, Option<crate::user::UserRef>)>,
        Vec<u8>,
        Vec<u8>,
    ) {
        accept_with(
            users,
            false,
            DEFAULT_REALM,
            UnauthenticatedResponse::default(),
            request,
        )
        .await
    }

    async fn accept_with(
        users: Passwords,
        require_auth: bool,
        realm: &str,
        unauthenticated_response: UnauthenticatedResponse,
        request: &[u8],
    ) -> (
        io::Result<(SocksAddr, Option<crate::user::UserRef>)>,
        Vec<u8>,
        Vec<u8>,
    ) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        client_w.write_all(request).await.unwrap();
        // All sent: a refusal drains to the end without waiting.
        client_w.shutdown().await.unwrap();
        let mut stream = HttpStream {
            cache: Vec::new(),
            origin: Box::new(server),
        };
        let auth = Auth {
            users: &users,
            required: require_auth || !users.is_empty(),
            inbound_tag: "in",
            realm,
            unauthenticated_response,
        };
        let result = stream.accept(&auth, Vec::new()).await;
        let cache = std::mem::take(&mut stream.cache);
        drop(stream);
        drop(client_w);
        let mut answer = Vec::new();
        client_r.read_to_end(&mut answer).await.unwrap();
        (result, answer, cache)
    }

    #[tokio::test]
    async fn connect_keeps_what_follows_the_head() {
        let (result, answer, cache) = accept(
            Passwords::new(),
            b"CONNECT example.com:443 HTTP/1.1\r\n\r\nhello",
        )
        .await;
        let (addr, user) = result.unwrap();
        assert_eq!(addr.to_string(), "example.com:443");
        assert_eq!(user, None);
        assert!(answer.starts_with(b"HTTP/1.1 200"));
        assert_eq!(cache, b"hello");
    }

    #[tokio::test]
    async fn connect_to_ipv6() {
        let (result, _, _) = accept(Passwords::new(), b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n").await;
        let (addr, _) = result.unwrap();
        assert_eq!(addr.to_string(), "[::1]:443");
    }

    #[tokio::test]
    async fn authenticated_request_is_forwarded_without_proxy_headers() {
        let request = format!(
            "GET http://example.com/a?b HTTP/1.1\r\nHost: example.com\r\n\
             Proxy-Authorization: {}\r\nProxy-Connection: keep-alive\r\n\r\nbody",
            basic("bob:bpass")
        );
        let (result, answer, cache) = accept(users(), request.as_bytes()).await;
        let (addr, user) = result.unwrap();
        assert_eq!(addr.to_string(), "example.com:80");
        assert_eq!(crate::user::name(&user), Some("bob"));
        assert!(answer.is_empty());
        let forwarded = String::from_utf8(cache).unwrap();
        assert!(forwarded.starts_with("GET /a?b HTTP/1.1\r\n"));
        assert!(!forwarded.to_ascii_lowercase().contains("proxy-"));
        assert!(forwarded.ends_with("\r\n\r\nbody"));
    }

    /// The Host a request is forwarded with: the client's, as it sent it,
    /// or the target's without a default port, as sing-box forwards it.
    #[tokio::test]
    async fn the_client_s_host_is_forwarded_as_sent() {
        for (request, host) in [
            (
                "GET http://127.0.0.1:8080/a HTTP/1.1\r\nHost: other.example\r\n\r\n",
                "other.example",
            ),
            (
                "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n",
                "example.com",
            ),
            ("GET http://example.com/a HTTP/1.1\r\n\r\n", "example.com"),
            (
                "GET http://example.com:80/a HTTP/1.1\r\n\r\n",
                "example.com",
            ),
            (
                "GET http://example.com:8080/a HTTP/1.1\r\n\r\n",
                "example.com:8080",
            ),
            ("GET http://[::1]/a HTTP/1.1\r\nHost: \r\n\r\n", "[::1]"),
        ] {
            let (result, _, cache) = accept(Passwords::new(), request.as_bytes()).await;
            result.unwrap();
            let forwarded = String::from_utf8(cache).unwrap();
            let hosts: Vec<&str> = forwarded
                .split("\r\n")
                .filter(|line| line.to_ascii_lowercase().starts_with("host:"))
                .collect();
            assert_eq!(hosts, [format!("Host: {}", host)], "{}", request);
        }
    }

    /// The realm a `407` names is the inbound's `realm`.
    #[tokio::test]
    async fn the_407_names_the_realm_set() {
        let (result, answer, _) = accept_with(
            users(),
            false,
            "Office",
            UnauthenticatedResponse::ProxyAuthRequired,
            b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert!(result.is_err());
        let answer = String::from_utf8(answer).unwrap();
        assert!(
            answer.contains("Proxy-Authenticate: Basic realm=\"Office\"\r\n"),
            "{}",
            answer
        );
    }

    #[tokio::test]
    async fn missing_credentials_get_407() {
        let (result, answer, _) =
            accept(users(), b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
        assert!(result.is_err());
        let answer = String::from_utf8(answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"));
        assert!(answer.contains("Proxy-Authenticate: Basic realm=\"sail\"\r\n"));
    }

    #[tokio::test]
    async fn head_is_bounded() {
        let mut request = b"GET http://example.com/ HTTP/1.1\r\nX: ".to_vec();
        request.resize(MAX_HEAD_SIZE + 2 * BUFFER_SIZE, b'a');
        let (result, _, _) = accept(Passwords::new(), &request).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn origin_form_is_a_bad_request() {
        let (result, answer, _) = accept(Passwords::new(), b"GET / HTTP/1.1\r\n\r\n").await;
        assert!(result.is_err());
        assert!(answer.starts_with(b"HTTP/1.1 400"));
    }

    #[tokio::test]
    async fn require_auth_rejects_empty_users_without_200() {
        for request in [
            &b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
            format!(
                "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
                basic("bob:bpass")
            )
            .as_bytes(),
        ] {
            let (result, answer, _) = accept_with(
                Passwords::new(),
                true,
                DEFAULT_REALM,
                UnauthenticatedResponse::NotFound,
                request,
            )
            .await;
            assert!(result.is_err());
            assert_eq!(answer, NOT_FOUND);
            assert!(!String::from_utf8_lossy(&answer).contains("200"));
        }

        // `skip_auth_prefixes` still admits covered addresses when `require_auth` is true.
        let handler = Handler::new(Passwords::new(), DEFAULT_REALM)
            .requiring_auth(true)
            .with_unauthenticated_response(UnauthenticatedResponse::Close)
            .skipping_auth(crate::user::SkipAuth::new("in", &["10.0.0.0/8".to_string()]).unwrap());
        let (mut client, server) = tokio::io::duplex(4096);
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let sess = Session {
            source: "10.1.2.3:5000".parse().unwrap(),
            ..Default::default()
        };
        let res = handler.handle(sess, Box::new(server)).await;
        assert!(matches!(res, Ok(InboundTransport::Stream(_, _))));
    }

    #[tokio::test]
    async fn unauthenticated_response_modes_http1_exact_bytes() {
        let probes: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET http://example.com/probe HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        ];
        for (table, require_auth) in [(users(), false), (Passwords::new(), true)] {
            for probe in probes {
                let (res_407, ans_407, _) = accept_with(
                    table.clone(),
                    require_auth,
                    "Office",
                    UnauthenticatedResponse::ProxyAuthRequired,
                    probe,
                )
                .await;
                assert!(res_407.is_err());
                assert_eq!(
                    ans_407,
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"Office\"\r\n\
                      Content-Length: 0\r\n\
                      Connection: close\r\n\r\n"
                );

                let (res_404, ans_404, _) = accept_with(
                    table.clone(),
                    require_auth,
                    "Office",
                    UnauthenticatedResponse::NotFound,
                    probe,
                )
                .await;
                assert!(res_404.is_err());
                assert_eq!(
                    ans_404,
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let text_404 = String::from_utf8(ans_404).unwrap();
                assert!(!text_404.to_ascii_lowercase().contains("proxy-authenticate"));
                assert!(!text_404.contains("407"));

                let (res_close, ans_close, _) = accept_with(
                    table.clone(),
                    require_auth,
                    "Office",
                    UnauthenticatedResponse::Close,
                    probe,
                )
                .await;
                assert!(res_close.is_err());
                assert!(ans_close.is_empty());
            }
        }
    }
}
