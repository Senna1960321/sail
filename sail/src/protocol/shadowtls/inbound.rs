//! The ShadowTLS inbound. It relays an authenticated client's handshake
//! with the handshake server, then hands the connection to the inbound its
//! `detour` names, usually a Shadowsocks one, as sing-box does. Everyone
//! else is relayed to the handshake server whole, outside the handshake
//! deadline, so a prober talks to the real site for as long as it likes.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use bytes::BytesMut;
use hmac::Mac;
use serde_derive::Deserialize;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tracing::Instrument;

use super::{
    authenticate, check_version, client_random, data_hmac, picks_tls13, server_name, server_random,
    tag, Records, SiteRecords, VerifiedStream, APPLICATION_DATA, TAGGED_HEADER_LEN,
};
use crate::adapter::inbound::Handler as InboundHandlerImpl;
use crate::adapter::registry::{InboundContext, InboundFactory, InboundRegistry, Options};
use crate::adapter::*;
use crate::net::{InboundDialer, InstanceDial};
use crate::protocol::fallback;
use crate::session::Session;

pub(crate) fn register(registry: &mut InboundRegistry) {
    registry.register("shadowtls", InboundFactory::composite(dependencies, build));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowTlsInboundOptions {
    /// Must be 3: versions 1 and 2 are not supported. sing-box's default
    /// is 1.
    #[serde(default = "version_one")]
    version: u32,
    /// Version 2's, and an error: version 3 takes `users`.
    #[serde(default)]
    password: Option<String>,
    /// At least one.
    #[serde(default)]
    users: Vec<ShadowTlsUser>,
    /// The site whose handshake is relayed, for everyone the other fields
    /// do not send elsewhere. Needed unless `wildcard_sni` is on.
    #[serde(default)]
    handshake: Option<ShadowTlsHandshake>,
    /// Handshake servers by the server name the ClientHello asks for.
    #[serde(default)]
    handshake_for_server_name: HashMap<String, ShadowTlsHandshake>,
    /// Relays a ServerHello that does not pick TLS 1.3 as it would an
    /// unauthenticated client.
    #[serde(default)]
    strict_mode: bool,
    #[serde(default)]
    wildcard_sni: WildcardSni,
    /// The inbound connections go to after the handshake, by tag: needed.
    #[serde(default)]
    detour: Option<String>,
}

fn version_one() -> u32 {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowTlsUser {
    /// Who the user is to routing (`auth_user`), statistics and logs.
    #[serde(default)]
    name: String,
    password: String,
}

/// A server and port, and sing-box's dial fields, which it is dialled
/// with over the instance's defaults, as REALITY's handshake server is.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowTlsHandshake {
    #[serde(default)]
    server: String,
    #[serde(default)]
    server_port: u16,
    #[serde(flatten)]
    dial: crate::net::dial::DialFields,
}

/// Whether the handshake server is the one the ClientHello names, on port
/// 443, when no `handshake_for_server_name` entry does.
#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum WildcardSni {
    #[default]
    #[serde(alias = "")]
    Off,
    /// For authenticated clients; the others go to `handshake`.
    Authed,
    All,
}

#[derive(Clone, Debug)]
struct Target {
    server: String,
    port: u16,
    dialer: InboundDialer,
    is_wildcard: bool,
}

impl ShadowTlsHandshake {
    fn target(
        self,
        tag: &str,
        field: &str,
        listen: Option<SocketAddr>,
        dial: &InstanceDial,
    ) -> Result<Target> {
        let context = |e: anyhow::Error| anyhow!("[{}] inbound: {}: {}", tag, field, e);
        self.dial
            .check(crate::transport::layers::HANDSHAKE_DIAL)
            .map_err(context)?;
        let dialer = dial.dialer(&self.dial).map_err(context)?;
        if self.server.is_empty() || self.server_port == 0 {
            return Err(anyhow!(
                "[{}] inbound: {}: needs server and server_port",
                tag,
                field
            ));
        }
        crate::net::target_guard::check_not_self_listen(
            listen,
            field,
            &self.server,
            self.server_port,
        )
        .map_err(|e| anyhow!("[{}] inbound: {}", tag, e))?;
        Ok(Target {
            server: self.server,
            port: self.server_port,
            dialer,
            is_wildcard: false,
        })
    }
}

fn dependencies(tag: &str, options: &Options) -> Result<Vec<String>> {
    match options.get("detour") {
        Some(Value::String(detour)) => Ok(vec![detour.clone()]),
        Some(_) => Err(anyhow!(
            "[{}] inbound: detour: must be an inbound's tag",
            tag
        )),
        None => Err(anyhow!(
            "[{}] inbound: detour: ShadowTLS needs the inbound its connections go to",
            tag
        )),
    }
}

fn build(ctx: &InboundContext<'_>) -> Result<AnyInboundHandler> {
    let tag = ctx.tag;
    let options: ShadowTlsInboundOptions = ctx.options()?;
    check_version(options.version).map_err(|e| anyhow!("[{}] inbound: version: {}", tag, e))?;
    if options.password.is_some() {
        return Err(anyhow!(
            "[{}] inbound: password: only for ShadowTLS v2; version 3 takes users",
            tag
        ));
    }
    if options.users.is_empty() {
        return Err(anyhow!("[{}] inbound: users: needs at least one", tag));
    }
    let mut users = Vec::new();
    for (i, user) in options.users.into_iter().enumerate() {
        if user.password.is_empty() {
            return Err(anyhow!(
                "[{}] inbound: users[{}].password: cannot be empty",
                tag,
                i
            ));
        }
        let name = ctx.env.users.bind_named(Some(&user.name));
        users.push((name, user.password.into_bytes()));
    }
    let default = options
        .handshake
        .map(|h| h.target(tag, "handshake", ctx.listen, ctx.dial))
        .transpose()?;
    if default.is_none() && options.wildcard_sni == WildcardSni::Off {
        return Err(anyhow!(
            "[{}] inbound: handshake: needs server and server_port",
            tag
        ));
    }
    let mut by_name = HashMap::new();
    for (name, handshake) in options.handshake_for_server_name {
        let target = handshake.target(
            tag,
            &format!("handshake_for_server_name.{}", name),
            ctx.listen,
            ctx.dial,
        )?;
        by_name.insert(name, target);
    }
    let detour_tag = options.detour.unwrap_or_default();
    let detour = ctx.handler(&detour_tag)?;
    detour.stream().map_err(|_| {
        anyhow!(
            "[{}] inbound: detour: [{}] takes no TCP connections",
            tag,
            detour_tag
        )
    })?;
    let replay = ctx
        .state
        .shadowtls_replay
        .get_or_init(|| Arc::new(crate::common::replay::ReplayCache::new()))
        .clone();
    let stream = Arc::new(Handler {
        users,
        default,
        by_name,
        strict: options.strict_mode,
        wildcard: options.wildcard_sni,
        detour,
        detour_tag,
        dialer: ctx.dial.default_dialer(),
        relay: ctx.env.options.relay.clone(),
        listen: ctx.listen,
        replay,
    });
    Ok(Arc::new(InboundHandlerImpl::new(
        tag.to_owned(),
        Some(stream),
        None,
    )))
}

pub struct Handler {
    /// Names, and passwords.
    users: Vec<(Option<crate::user::UserRef>, Vec<u8>)>,
    default: Option<Target>,
    by_name: HashMap<String, Target>,
    strict: bool,
    wildcard: WildcardSni,
    detour: AnyInboundHandler,
    detour_tag: String,
    /// Dials the wildcard handshake servers where there is no `handshake`
    /// to dial them as: the instance's dial defaults.
    dialer: InboundDialer,
    /// How what goes to the handshake server is relayed.
    relay: crate::runtime::options::Relay,
    listen: Option<SocketAddr>,
    replay: Arc<crate::common::replay::ReplayCache>,
}

impl Handler {
    /// The handshake server for a ClientHello naming `name`: an
    /// authenticated client's, and everyone else's.
    fn targets(&self, name: &str) -> (Option<Target>, Option<Target>) {
        if let Some(target) = self.by_name.get(name) {
            return (Some(target.clone()), Some(target.clone()));
        }
        // Dialled as `handshake` is, if it is set. Only public DNS names are
        // eligible for dynamic wildcard SNI dialing.
        let wildcard = crate::net::target_guard::is_valid_public_sni(name).then(|| Target {
            server: name.to_string(),
            port: 443,
            dialer: self
                .default
                .as_ref()
                .map_or_else(|| self.dialer.clone(), |d| d.dialer.clone()),
            is_wildcard: true,
        });
        match self.wildcard {
            WildcardSni::Off => (self.default.clone(), self.default.clone()),
            WildcardSni::Authed => (wildcard, self.default.clone()),
            WildcardSni::All => (wildcard.clone(), wildcard),
        }
    }
}

fn denied(why: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("shadowtls: {}", why),
    )
}

/// Relays `client` and `server` both ways, as `relay` says, with what was
/// read of each and not yet passed on first, on a task of its own.
fn splice(
    sess: &Session,
    mut client: AnyStream,
    client_read: BytesMut,
    mut server: tokio::net::TcpStream,
    server_read: BytesMut,
    relay: crate::runtime::options::Relay,
) {
    let task = async move {
        let result = async {
            server.write_all(&client_read).await?;
            client.write_all(&server_read).await?;
            crate::net::relay::copy_with_options(&mut client, &mut server, &relay).await
        }
        .await;
        if let Err(e) = result {
            tracing::debug!("shadowtls: relay to the handshake server: {}", e);
        }
    };
    crate::runtime::scope::spawn("shadowtls handshake relay", task.instrument(sess.span()));
}

#[async_trait]
impl InboundStreamHandler for Handler {
    async fn handle<'a>(
        &'a self,
        mut sess: Session,
        mut stream: AnyStream,
    ) -> io::Result<AnyInboundTransport> {
        tracing::trace!("handling inbound stream");
        let mut records = Records::default();
        let hello = records.expect(&mut stream).await?;
        let name = server_name(&hello)
            .ok_or_else(|| denied("the first record is not a ClientHello".into()))?;
        let (target, other) = self.targets(&name);
        let mut shut_out = false;
        let user = authenticate(&hello, self.users.iter().map(|(_, p)| p.as_slice()))
            .and_then(|i| match crate::user::shut_out(&self.users[i].0) {
                false => Ok(i),
                true => {
                    shut_out = true;
                    Err("no user's password signed it")
                }
            })
            .and_then(|i| {
                let cr = client_random(&hello).ok_or("ClientHello too short")?;
                if !self.replay.check_and_insert(cr, None) {
                    return Err("replayed ClientHello");
                }
                Ok(i)
            });
        let (user, password) = match user {
            Ok(i) => (&self.users[i].0, &self.users[i].1),
            Err(why) => {
                let other = other.ok_or_else(|| {
                    crate::app::inbound::observer::shut_out_if(
                        shut_out,
                        denied(format!("{}; no handshake server for {:?}", why, name)),
                    )
                })?;
                let mut consumed = hello.to_vec();
                consumed.extend_from_slice(&records.into_inner());
                let local_addr = sess.local_addr;
                let listen = self.listen;
                let is_wildcard = other.is_wildcard;
                crate::runtime::scope::spawn(
                    "shadowtls fallback relay",
                    fallback::relay(
                        other.dialer.clone(),
                        stream,
                        consumed,
                        other.server.clone(),
                        other.port,
                        self.relay.clone(),
                        local_addr,
                        listen,
                        is_wildcard,
                    )
                    .instrument(sess.span()),
                );
                let relayed = crate::app::inbound::observer::relayed(format!(
                    "shadowtls: {}; relayed to the handshake server {}:{}",
                    why, other.server, other.port
                ));
                return Err(crate::app::inbound::observer::shut_out_if(
                    shut_out, relayed,
                ));
            }
        };
        let target = target.ok_or_else(|| denied(format!("no handshake server for {:?}", name)))?;
        let local_addr = sess.local_addr;
        let listen = self.listen;
        let is_wildcard = target.is_wildcard;
        let mut server = target
            .dialer
            .tcp_checked(&target.server, target.port, move |addr| {
                crate::net::target_guard::check_resolved_target(
                    addr,
                    local_addr,
                    listen,
                    is_wildcard,
                )
            })
            .await?;
        server.write_all(&hello).await?;
        let mut server_records = Records::default();
        let server_hello = server_records.expect(&mut server).await?;
        stream.write_all(&server_hello).await?;
        let random = match server_random(&server_hello) {
            Some(random) if !self.strict || picks_tls13(&server_hello) => random,
            random => {
                let why = match random {
                    Some(_) => "the handshake server did not pick TLS 1.3",
                    None => "the handshake server's first record is not a ServerHello",
                };
                splice(
                    &sess,
                    stream,
                    records.into_inner(),
                    server,
                    server_records.into_inner(),
                    self.relay.clone(),
                );
                return Err(denied(format!("{}; relayed", why)));
            }
        };

        // The handshake, relayed, until the client's first data record.
        let mut marks = SiteRecords::new(password, &random);
        let (mut client_rx, mut client_tx) = tokio::io::split(stream);
        let (mut server_rx, mut server_tx) = server.into_split();
        let (mut first, verify) = loop {
            tokio::select! {
                record = records.next(&mut client_rx) => {
                    let record = record?.ok_or_else(|| denied("the client left".into()))?;
                    if record[0] == APPLICATION_DATA && record.len() > TAGGED_HEADER_LEN {
                        let mut verify = data_hmac(password, &random, b"C");
                        verify.update(&record[TAGGED_HEADER_LEN..]);
                        let tag = tag(&verify);
                        if crate::common::secret::constant_time_eq(
                            &tag,
                            &record[super::HEADER_LEN..TAGGED_HEADER_LEN],
                        ) {
                            verify.update(&tag);
                            break (record, verify);
                        }
                    }
                    server_tx.write_all(&record).await?;
                }
                record = server_records.next(&mut server_rx) => {
                    let record = record?.ok_or_else(|| {
                        denied("the handshake server left during the handshake".into())
                    })?;
                    client_tx.write_all(&marks.mark(record)).await?;
                }
            }
        };
        drop((server_rx, server_tx));
        let stream = client_rx.unsplit(client_tx);
        let verified = VerifiedStream::new(
            stream,
            data_hmac(password, &random, b"S"),
            verify,
            None,
            records.into_inner(),
            first.split_off(TAGGED_HEADER_LEN),
        );
        tracing::trace!("shadowtls: handshake relayed");
        sess.user = user.clone();
        sess.inbound_tag = self.detour_tag.clone();
        self.detour.stream()?.handle(sess, Box::new(verified)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::shadowtls::{
        session_id, stream::frame, CLIENT_HELLO, HANDSHAKE, SERVER_HELLO,
    };
    use tokio::io::AsyncReadExt;

    struct EchoDetour;

    #[async_trait]
    impl InboundStreamHandler for EchoDetour {
        async fn handle<'a>(
            &'a self,
            sess: Session,
            stream: AnyStream,
        ) -> io::Result<AnyInboundTransport> {
            Ok(InboundTransport::Stream(stream, sess))
        }
    }

    fn detour_handler() -> AnyInboundHandler {
        Arc::new(InboundHandlerImpl::new(
            "detour".to_string(),
            Some(Arc::new(EchoDetour)),
            None,
        ))
    }

    fn signed_client_hello(password: &[u8], client_rand: [u8; 32], sni: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(name) = sni {
            let nb = name.as_bytes();
            ext.extend_from_slice(&0u16.to_be_bytes());
            ext.extend_from_slice(&((nb.len() + 5) as u16).to_be_bytes());
            ext.extend_from_slice(&((nb.len() + 3) as u16).to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
            ext.extend_from_slice(nb);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&client_rand);
        body.push(32);
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hello = vec![CLIENT_HELLO];
        hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend_from_slice(&body);
        let sid_rand: [u8; 28] = std::array::from_fn(|_| rand::Rng::r#gen(&mut rand::thread_rng()));
        let sid = session_id(password, &hello, sid_rand).unwrap();
        let sid_at = 4 + 2 + 32 + 1;
        hello[sid_at..sid_at + 32].copy_from_slice(&sid);

        let mut rec = vec![HANDSHAKE, 3, 1];
        rec.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hello);
        rec
    }

    fn tls13_server_hello(server_rand: [u8; 32]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[3, 3]);
        body.extend_from_slice(&server_rand);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        body.extend_from_slice(&[0, 6, 0, 43, 0, 2, 3, 4]);
        let mut sh = vec![SERVER_HELLO];
        sh.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        sh.extend_from_slice(&body);
        let mut rec = vec![HANDSHAKE, 3, 3];
        rec.extend_from_slice(&(sh.len() as u16).to_be_bytes());
        rec.extend_from_slice(&sh);
        rec
    }

    #[tokio::test]
    async fn replayed_client_hello_is_relayed_to_handshake_server() {
        let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site_port = site.local_addr().unwrap().port();
        let site_task = tokio::spawn(async move {
            // Connection 1: normal TLS 1.3 ServerHello for authenticated client.
            let (mut s1, _) = site.accept().await.unwrap();
            let mut r1 = Records::default();
            let _ = r1.expect(&mut s1).await.unwrap();
            s1.write_all(&tls13_server_hello([9u8; 32])).await.unwrap();
            let mut sink = [0u8; 64];
            let _ = s1.read(&mut sink).await;

            // Connection 2: fallback relay for replayed ClientHello.
            let (mut s2, _) = site.accept().await.unwrap();
            let mut r2 = Records::default();
            let relayed_hello = r2.expect(&mut s2).await.unwrap();
            s2.write_all(b"FALLBACK-SITE").await.unwrap();
            relayed_hello.to_vec()
        });

        use rand::Rng;
        let mut rng = rand::thread_rng();
        let secret: Vec<u8> = (0..16).map(|_| rng.r#gen::<u8>()).collect();
        let client_rand: [u8; 32] = std::array::from_fn(|_| rng.r#gen::<u8>());

        let dialer = InstanceDial::default().default_dialer();
        let handler = Handler {
            users: vec![(None, secret.clone())],
            default: Some(Target {
                server: "127.0.0.1".to_string(),
                port: site_port,
                dialer: dialer.clone(),
                is_wildcard: false,
            }),
            by_name: HashMap::new(),
            strict: true,
            wildcard: WildcardSni::Off,
            detour: detour_handler(),
            detour_tag: "detour".to_string(),
            dialer,
            relay: crate::runtime::options::Relay::default(),
            listen: None,
            replay: Arc::new(crate::common::replay::ReplayCache::new()),
        };

        let hello = signed_client_hello(&secret, client_rand, Some("www.example.com"));
        let replay_hello = hello.clone();

        // First connection succeeds and reaches detour.
        let (mut c1, s1) = tokio::io::duplex(4096);
        let client_task = tokio::spawn(async move {
            c1.write_all(&hello).await.unwrap();
            let mut recs = Records::default();
            let sh = recs.expect(&mut c1).await.unwrap();
            let sr = server_random(&sh).unwrap();
            let mut add = data_hmac(&secret, &sr, b"C");
            let mut first = Vec::new();
            frame(&mut add, b"hi", &mut first);
            c1.write_all(&first).await.unwrap();
            c1
        });
        let transport = handler
            .handle(Session::default(), Box::new(s1))
            .await
            .unwrap();
        let InboundTransport::Stream(mut verified, _) = transport else {
            panic!("expected stream");
        };
        let mut payload = [0u8; 2];
        verified.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"hi");
        let _ = client_task.await.unwrap();

        // Replaying the exact same ClientHello is rejected and silently relayed
        // to the handshake server.
        let (mut c2, s2) = tokio::io::duplex(4096);
        c2.write_all(&replay_hello).await.unwrap();
        let res = handler.handle(Session::default(), Box::new(s2)).await;
        assert!(res.is_err());
        let mut banner = [0u8; 13];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            c2.read_exact(&mut banner),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&banner, b"FALLBACK-SITE");
        assert_eq!(site_task.await.unwrap(), replay_hello);
    }

    #[test]
    fn wildcard_sni_blocks_non_public_names_and_keeps_static_targets() {
        let dialer = InstanceDial::default().default_dialer();
        let static_local = Target {
            server: "127.0.0.1".to_string(),
            port: 8443,
            dialer: dialer.clone(),
            is_wildcard: false,
        };
        let handler = Handler {
            users: vec![(None, b"pw".to_vec())],
            default: Some(static_local),
            by_name: HashMap::new(),
            strict: false,
            wildcard: WildcardSni::All,
            detour: detour_handler(),
            detour_tag: "detour".to_string(),
            dialer,
            relay: crate::runtime::options::Relay::default(),
            listen: Some("127.0.0.1:443".parse().unwrap()),
            replay: Arc::new(crate::common::replay::ReplayCache::new()),
        };

        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "localhost",
            "api.localhost",
            "printer.local",
            "db.internal",
            "intranet",
        ] {
            let (authed, unauthed) = handler.targets(blocked);
            assert!(authed.is_none(), "expected {} blocked", blocked);
            assert!(unauthed.is_none(), "expected {} blocked", blocked);
        }

        let (authed, unauthed) = handler.targets("www.example.com");
        let t = authed.unwrap();
        assert!(t.is_wildcard);
        assert_eq!(t.server, "www.example.com");
        assert!(unauthed.unwrap().is_wildcard);
    }

    #[test]
    fn static_handshake_rejects_self_loop_only() {
        let dial = InstanceDial::default();
        let listen: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let self_loop = ShadowTlsHandshake {
            server: "127.0.0.1".to_string(),
            server_port: 8443,
            dial: Default::default(),
        };
        assert!(self_loop
            .target("stls", "handshake", Some(listen), &dial)
            .is_err());

        // Static local handshake on a different port remains allowed.
        let local_other_port = ShadowTlsHandshake {
            server: "127.0.0.1".to_string(),
            server_port: 9443,
            dial: Default::default(),
        };
        let target = local_other_port
            .target("stls", "handshake", Some(listen), &dial)
            .unwrap();
        assert!(!target.is_wildcard);
    }
}
