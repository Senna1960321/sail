//! Integration tests for `http` and `socks` inbound `credential_context`
//! binding, dynamic `Instance::{add,replace,remove}_inbound_user` updates,
//! `require_auth` with empty user tables, `http` stealth
//! `unauthenticated_response` modes (`"407"`, `"404"`, `"close"`), and `socks`
//! `udp: false`.

#![cfg(all(
    feature = "inbound-http",
    feature = "inbound-socks",
    feature = "outbound-direct",
))]

use crate::common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use sail::embed::{
    ClosedBy, Config, End, Instance, Options, Outcome, RecordContext, RecordEnvelope, RecordKind,
    RecordStream, Threads, Verdict,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundCredential {
    seq: usize,
    protocol: &'static str,
    inbound: String,
    name: String,
    secret: String,
}

fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

async fn http1_raw_probe<S>(mut stream: S, req: &str) -> std::io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut out = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .map_err(std::io::Error::other)??;
    Ok(out)
}

async fn http1_connect_tunnel<S>(
    mut stream: S,
    target: SocketAddr,
    creds: Option<(&str, &str)>,
) -> anyhow::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let auth = creds
        .map(|(u, p)| format!("Proxy-Authorization: {}\r\n", basic_header(u, p)))
        .unwrap_or_default();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(5), stream.read(&mut byte)).await??;
        if n == 0 {
            anyhow::bail!(
                "EOF before HTTP response headers: {:?}",
                String::from_utf8_lossy(&head)
            );
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    anyhow::ensure!(
        text.starts_with("HTTP/1.1 200 "),
        "expected HTTP/1.1 200, got {:?}",
        text
    );
    Ok(stream)
}

async fn h2_handshake<S>(
    stream: S,
) -> anyhow::Result<(h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (send, conn) = timeout(Duration::from_secs(5), h2::client::handshake(stream)).await??;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((send, driver))
}

async fn h2_connect_echo(
    send: &h2::client::SendRequest<Bytes>,
    target: SocketAddr,
    creds: (&str, &str),
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut ready = send.clone().ready().await?;
    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(target.to_string())
        .header(
            http::header::PROXY_AUTHORIZATION,
            basic_header(creds.0, creds.1),
        )
        .body(())?;
    let (resp_fut, mut send_body) = ready.send_request(req, false)?;
    let resp = timeout(Duration::from_secs(5), resp_fut).await??;
    anyhow::ensure!(
        resp.status() == StatusCode::OK,
        "expected 200, got {}",
        resp.status()
    );
    send_body.send_data(Bytes::copy_from_slice(payload), true)?;
    let mut recv_body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = timeout(Duration::from_secs(5), recv_body.data()).await? {
        got.extend_from_slice(&chunk?);
    }
    anyhow::ensure!(got == payload, "h2 echo mismatch");
    Ok(())
}

async fn socks5_handshake_auth(
    port: u16,
    creds: Option<(&str, &str)>,
) -> anyhow::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    match creds {
        None => {
            s.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut method = [0u8; 2];
            timeout(Duration::from_secs(5), s.read_exact(&mut method)).await??;
            anyhow::ensure!(method == [0x05, 0x00], "unexpected method {:?}", method);
        }
        Some((u, p)) => {
            s.write_all(&[0x05, 0x01, 0x02]).await?;
            let mut method = [0u8; 2];
            timeout(Duration::from_secs(5), s.read_exact(&mut method)).await??;
            anyhow::ensure!(method == [0x05, 0x02], "unexpected method {:?}", method);
            let mut auth = vec![0x01, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(p.len() as u8);
            auth.extend_from_slice(p.as_bytes());
            s.write_all(&auth).await?;
            let mut status = [0u8; 2];
            timeout(Duration::from_secs(5), s.read_exact(&mut status)).await??;
            anyhow::ensure!(status == [0x01, 0x00], "socks5 auth rejected: {:?}", status);
        }
    }
    Ok(s)
}

async fn socks5_command(
    s: &mut TcpStream,
    cmd: u8,
    target: SocketAddr,
) -> anyhow::Result<(u8, SocketAddr)> {
    let SocketAddr::V4(v4) = target else {
        anyhow::bail!("IPv4 target expected");
    };
    let mut req = vec![0x05, cmd, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut reply = [0u8; 10];
    timeout(Duration::from_secs(5), s.read_exact(&mut reply)).await??;
    anyhow::ensure!(
        reply[0] == 0x05 && reply[3] == 0x01,
        "bad reply: {:?}",
        reply
    );
    let ip = std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    Ok((reply[1], SocketAddr::new(ip.into(), port)))
}

#[cfg(feature = "inbound-tls")]
async fn tls_connect(port: u16, alpn: &str) -> anyhow::Result<sail::adapter::AnyStream> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let roots =
        sail::transport::tls::roots::Roots::of(sail::config::model::CertificateStore::None)?;
    let client = sail::transport::tls::client::TlsClient::new(
        &[alpn.to_string()],
        None,
        true,
        None,
        &roots,
    )?;
    let tls = timeout(
        Duration::from_secs(5),
        client.connect("localhost", tcp, None, None),
    )
    .await??;
    Ok(Box::new(tls))
}

async fn next_closed(records: &mut RecordStream) -> (RecordEnvelope, BoundCredential) {
    loop {
        let env = timeout(Duration::from_secs(5), records.next_envelope())
            .await
            .expect("timed out waiting for closed record");
        if matches!(env.record.kind, RecordKind::Closed(_)) {
            let bound = env
                .context
                .as_ref()
                .expect("record context present")
                .get::<RecordContext>()
                .expect("nested credential context")
                .get::<BoundCredential>()
                .expect("BoundCredential payload")
                .clone();
            return (env, bound);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_and_socks_credential_context_require_auth_and_live_user_updates() {
    let (tcp_echo, tcp_echo_fut) = common::run_tcp_echo_server("127.0.0.1:0").await.unwrap();
    let tcp_echo_task = tokio::spawn(tcp_echo_fut);
    let (udp_echo, udp_echo_fut) = common::run_udp_echo_server("127.0.0.1:0").await.unwrap();
    let udp_echo_task = tokio::spawn(udp_echo_fut);

    let [http_port, socks_port] = common::free_ports();
    #[cfg(feature = "inbound-tls")]
    let https_port = common::free_port();

    let seq = Arc::new(AtomicUsize::new(1));
    let seq_bind = seq.clone();
    let admitted: Arc<Mutex<HashMap<u64, BoundCredential>>> = Arc::default();
    let admitted_hook = admitted.clone();

    let instance = Instance::new(
        Options::new()
            .connection_records_lossless(128)
            .credential_context(64, move |row| BoundCredential {
                seq: seq_bind.fetch_add(1, Ordering::SeqCst),
                protocol: row.protocol,
                inbound: row.inbound.to_owned(),
                name: row.name.to_owned(),
                secret: row.credential.to_owned(),
            })
            .unwrap()
            .record_context(64, |info| {
                info.credential_context
                    .clone()
                    .expect("named HTTP or SOCKS user carries credential_context")
            })
            .unwrap()
            .admit(move |info| {
                let cred = info
                    .credential_context
                    .as_ref()
                    .and_then(|c| c.get::<BoundCredential>())
                    .expect("admit sees credential_context")
                    .clone();
                let rec = info
                    .record_context
                    .as_ref()
                    .and_then(|c| c.get::<RecordContext>())
                    .and_then(|c| c.get::<BoundCredential>())
                    .expect("admit sees frozen record_context")
                    .clone();
                assert_eq!(cred, rec);
                assert_eq!(info.user.as_deref(), Some(cred.name.as_str()));
                admitted_hook.lock().unwrap().insert(info.id, cred);
                Verdict::Accept
            })
            .threads(Threads::Workers(2, 2 << 20)),
    )
    .unwrap();
    let mut records = instance.connection_records().unwrap();

    #[allow(unused_mut)]
    let mut inbounds = vec![
        json!({
            "type": "http",
            "tag": "http-plain",
            "listen": "127.0.0.1",
            "listen_port": http_port,
            "require_auth": true,
            "unauthenticated_response": "404",
            "users": []
        }),
        json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
            "require_auth": true,
            "users": []
        }),
    ];
    #[cfg(feature = "inbound-tls")]
    {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        inbounds.push(json!({
            "type": "http",
            "tag": "http-tls",
            "listen": "127.0.0.1",
            "listen_port": https_port,
            "require_auth": true,
            "unauthenticated_response": "404",
            "users": [],
            "tls": {
                "enabled": true,
                "certificate": cert.pem(),
                "key": key_pair.serialize_pem()
            }
        }));
    }

    instance
        .start(Config::Json(
            json!({
                "inbounds": inbounds,
                "outbounds": [{"type": "direct", "tag": "direct"}]
            })
            .to_string(),
        ))
        .await
        .unwrap();

    // 1. `require_auth: true` + `users: []` rejects all unauthenticated or guessed requests
    // without ever emitting HTTP 200 or creating a session record.
    for req in [
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
        format!("CONNECT {tcp_echo} HTTP/1.1\r\nHost: {tcp_echo}\r\n\r\n"),
        format!(
            "CONNECT {tcp_echo} HTTP/1.1\r\nHost: {tcp_echo}\r\nProxy-Authorization: {}\r\n\r\n",
            basic_header("alice", "p1")
        ),
    ] {
        let tcp = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
        let ans = http1_raw_probe(tcp, &req).await.unwrap();
        assert_eq!(
            ans,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    }
    {
        let tcp = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
        let (send, _driver) = h2_handshake(tcp).await.unwrap();
        let mut ready = send.ready().await.unwrap();
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri(tcp_echo.to_string())
            .body(())
            .unwrap();
        let (resp, _) = ready.send_request(req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(resp
            .headers()
            .get(http::header::PROXY_AUTHENTICATE)
            .is_none());
    }
    assert!(socks5_handshake_auth(socks_port, None).await.is_err());
    assert!(socks5_handshake_auth(socks_port, Some(("alice", "p1")))
        .await
        .is_err());
    assert!(records.try_next_envelope().is_none());

    // 2. Dynamically add `alice` and `bob`; verify multi-user credential_context isolation
    // across HTTP/1.1, HTTP/2 (plain & TLS), and SOCKS5.
    #[allow(unused_mut)]
    let mut tags = vec!["http-plain", "socks-in"];
    #[cfg(feature = "inbound-tls")]
    tags.push("http-tls");
    for tag in &tags {
        instance
            .add_inbound_user(tag, json!({"username": "alice", "password": "p1"}))
            .await
            .unwrap();
        instance
            .add_inbound_user(tag, json!({"username": "bob", "password": "p2"}))
            .await
            .unwrap();
    }

    // Keep an open HTTP/1.1 tunnel for `alice` on `http-plain` across password rotation.
    let tcp = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
    let mut alice_held_http = http1_connect_tunnel(tcp, tcp_echo, Some(("alice", "p1")))
        .await
        .unwrap();
    alice_held_http.write_all(b"before").await.unwrap();
    let mut echo_buf = [0u8; 6];
    alice_held_http.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"before");

    // `bob` over HTTP/2 plain (`http-plain`).
    {
        let tcp = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
        let (send, driver) = h2_handshake(tcp).await.unwrap();
        h2_connect_echo(&send, tcp_echo, ("bob", "p2"), b"bob-h2-plain")
            .await
            .unwrap();
        drop(send);
        driver.abort();
    }
    let (bob_h2_rec, bob_h2_cred) = next_closed(&mut records).await;
    assert_eq!(bob_h2_rec.record.outcome, Some(Outcome::Ok));
    assert_eq!(
        (
            bob_h2_cred.protocol,
            bob_h2_cred.inbound.as_str(),
            bob_h2_cred.name.as_str(),
            bob_h2_cred.secret.as_str(),
        ),
        ("http", "http-plain", "bob", "p2")
    );
    drop(bob_h2_rec);

    // TLS HTTP/1.1 and HTTP/2 on `http-tls`.
    #[cfg(feature = "inbound-tls")]
    {
        let tls1 = tls_connect(https_port, "http/1.1").await.unwrap();
        let mut tun1 = http1_connect_tunnel(tls1, tcp_echo, Some(("alice", "p1")))
            .await
            .unwrap();
        tun1.write_all(b"tls1").await.unwrap();
        let mut b4 = [0u8; 4];
        tun1.read_exact(&mut b4).await.unwrap();
        assert_eq!(&b4, b"tls1");
        let _ = tun1.shutdown().await;
        drop(tun1);
        let (rec1, cred1) = next_closed(&mut records).await;
        assert_eq!(
            (
                cred1.protocol,
                cred1.inbound.as_str(),
                cred1.name.as_str(),
                cred1.secret.as_str()
            ),
            ("http", "http-tls", "alice", "p1")
        );
        drop(rec1);

        let tls2 = tls_connect(https_port, "h2").await.unwrap();
        let (send, driver) = h2_handshake(tls2).await.unwrap();
        h2_connect_echo(&send, tcp_echo, ("bob", "p2"), b"tls2-bob")
            .await
            .unwrap();
        drop(send);
        driver.abort();
        let (rec2, cred2) = next_closed(&mut records).await;
        assert_eq!(
            (
                cred2.protocol,
                cred2.inbound.as_str(),
                cred2.name.as_str(),
                cred2.secret.as_str()
            ),
            ("http", "http-tls", "bob", "p2")
        );
        drop(rec2);
    }

    // Keep an open SOCKS5 tunnel for `alice` on `socks-in` across password rotation, and verify `bob`.
    let mut alice_held_socks = socks5_handshake_auth(socks_port, Some(("alice", "p1")))
        .await
        .unwrap();
    let (rep, _) = socks5_command(&mut alice_held_socks, 0x01, tcp_echo)
        .await
        .unwrap();
    assert_eq!(rep, 0x00);
    alice_held_socks.write_all(b"socks1").await.unwrap();
    alice_held_socks.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"socks1");

    {
        let mut bob_socks = socks5_handshake_auth(socks_port, Some(("bob", "p2")))
            .await
            .unwrap();
        let (rep, _) = socks5_command(&mut bob_socks, 0x01, tcp_echo)
            .await
            .unwrap();
        assert_eq!(rep, 0x00);
        bob_socks.write_all(b"bobsck").await.unwrap();
        bob_socks.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, b"bobsck");
        let _ = bob_socks.shutdown().await;
    }
    let (bob_socks_rec, bob_socks_cred) = next_closed(&mut records).await;
    assert_eq!(
        (
            bob_socks_cred.protocol,
            bob_socks_cred.inbound.as_str(),
            bob_socks_cred.name.as_str(),
            bob_socks_cred.secret.as_str(),
        ),
        ("socks", "socks-in", "bob", "p2")
    );
    drop(bob_socks_rec);

    // 3. Rotate `alice`'s password via `replace_inbound_user` (testing omitted `"username"` too).
    instance
        .replace_inbound_user("http-plain", "alice", json!({"password": "p1-new"}))
        .await
        .unwrap();
    instance
        .replace_inbound_user(
            "socks-in",
            "alice",
            json!({"username": "alice", "password": "p1-new"}),
        )
        .await
        .unwrap();

    // Old password rejected; new password binds a fresh `BoundCredential` snapshot.
    assert!(http1_connect_tunnel(
        TcpStream::connect(("127.0.0.1", http_port)).await.unwrap(),
        tcp_echo,
        Some(("alice", "p1")),
    )
    .await
    .is_err());
    assert!(socks5_handshake_auth(socks_port, Some(("alice", "p1")))
        .await
        .is_err());

    {
        let mut new_http = http1_connect_tunnel(
            TcpStream::connect(("127.0.0.1", http_port)).await.unwrap(),
            tcp_echo,
            Some(("alice", "p1-new")),
        )
        .await
        .unwrap();
        new_http.write_all(b"rotate").await.unwrap();
        new_http.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, b"rotate");
        let _ = new_http.shutdown().await;
    }
    let (new_http_rec, new_http_cred) = next_closed(&mut records).await;
    assert_eq!(
        (
            new_http_cred.protocol,
            new_http_cred.inbound.as_str(),
            new_http_cred.name.as_str(),
            new_http_cred.secret.as_str(),
        ),
        ("http", "http-plain", "alice", "p1-new")
    );
    drop(new_http_rec);

    // Close the two pre-rotation connections now: their closed envelopes MUST still hold `"p1"`.
    let _ = alice_held_http.shutdown().await;
    drop(alice_held_http);
    let (old_http_rec, old_http_cred) = next_closed(&mut records).await;
    assert_eq!(old_http_cred.secret, "p1");
    assert!(old_http_cred.seq < new_http_cred.seq);
    drop(old_http_rec);

    let _ = alice_held_socks.shutdown().await;
    drop(alice_held_socks);
    let (old_socks_rec, old_socks_cred) = next_closed(&mut records).await;
    assert_eq!(
        (
            old_socks_cred.protocol,
            old_socks_cred.name.as_str(),
            old_socks_cred.secret.as_str()
        ),
        ("socks", "alice", "p1")
    );
    drop(old_socks_rec);

    // 4. Open a live TCP tunnel and a SOCKS5 UDP association for `alice` (`p1-new`), then remove
    // `alice` via `remove_inbound_user`: both close immediately with `ClosedBy::User`.
    let mut live_http = http1_connect_tunnel(
        TcpStream::connect(("127.0.0.1", http_port)).await.unwrap(),
        tcp_echo,
        Some(("alice", "p1-new")),
    )
    .await
    .unwrap();
    live_http.write_all(b"active").await.unwrap();
    live_http.read_exact(&mut echo_buf).await.unwrap();

    let mut udp_ctrl = socks5_handshake_auth(socks_port, Some(("alice", "p1-new")))
        .await
        .unwrap();
    let (rep, relay_addr) = socks5_command(&mut udp_ctrl, 0x03, "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(rep, 0x00);
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(v4_echo) = udp_echo else {
        panic!("expected IPv4 udp echo");
    };
    let mut socks_dgram = vec![0, 0, 0, 0x01];
    socks_dgram.extend_from_slice(&v4_echo.ip().octets());
    socks_dgram.extend_from_slice(&v4_echo.port().to_be_bytes());
    socks_dgram.extend_from_slice(b"ping-udp");
    client_udp.send_to(&socks_dgram, relay_addr).await.unwrap();
    let mut udp_reply = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut udp_reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&udp_reply[10..n], b"ping-udp");

    instance
        .remove_inbound_user("http-plain", "alice")
        .await
        .unwrap();
    instance
        .remove_inbound_user("socks-in", "alice")
        .await
        .unwrap();

    // Both records close by `ClosedBy::User`, still carrying `p1-new`.
    for _ in 0..2 {
        let (revoked_rec, revoked_cred) = next_closed(&mut records).await;
        assert_eq!(
            revoked_rec.record.kind,
            RecordKind::Closed(End::Closed(ClosedBy::User))
        );
        assert_eq!(revoked_cred.secret, "p1-new");
        drop(revoked_rec);
    }
    let mut eof_buf = [0u8; 8];
    assert_eq!(
        timeout(Duration::from_secs(5), live_http.read(&mut eof_buf))
            .await
            .unwrap()
            .unwrap_or(0),
        0
    );

    // Removing `bob` too leaves `users` empty again, and `require_auth: true` stays fail-closed.
    instance
        .remove_inbound_user("http-plain", "bob")
        .await
        .unwrap();
    instance
        .remove_inbound_user("socks-in", "bob")
        .await
        .unwrap();
    assert!(socks5_handshake_auth(socks_port, None).await.is_err());
    let ans = http1_raw_probe(
        TcpStream::connect(("127.0.0.1", http_port)).await.unwrap(),
        &format!("CONNECT {tcp_echo} HTTP/1.1\r\nHost: {tcp_echo}\r\n\r\n"),
    )
    .await
    .unwrap();
    assert_eq!(
        ans,
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    assert!(!admitted.lock().unwrap().is_empty());

    drop(udp_ctrl);
    instance.stop().await.unwrap();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_inbound_unauthenticated_response_modes_end_to_end() {
    let [p407, p404, pclose] = common::free_ports();
    let instance = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    instance
        .start(Config::Json(
            json!({
                "inbounds": [
                    {
                        "type": "http",
                        "tag": "h407",
                        "listen": "127.0.0.1",
                        "listen_port": p407,
                        "require_auth": true,
                        "unauthenticated_response": "407"
                    },
                    {
                        "type": "http",
                        "tag": "h404",
                        "listen": "127.0.0.1",
                        "listen_port": p404,
                        "require_auth": true,
                        "unauthenticated_response": "404"
                    },
                    {
                        "type": "http",
                        "tag": "hclose",
                        "listen": "127.0.0.1",
                        "listen_port": pclose,
                        "require_auth": true,
                        "unauthenticated_response": "close"
                    }
                ],
                "outbounds": [{"type": "direct", "tag": "direct"}]
            })
            .to_string(),
        ))
        .await
        .unwrap();

    for req in [
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    ] {
        let a407 = http1_raw_probe(TcpStream::connect(("127.0.0.1", p407)).await.unwrap(), req)
            .await
            .unwrap();
        assert_eq!(
            a407,
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"sail\"\r\n\
              Content-Length: 0\r\n\
              Connection: close\r\n\r\n"
        );

        let a404 = http1_raw_probe(TcpStream::connect(("127.0.0.1", p404)).await.unwrap(), req)
            .await
            .unwrap();
        assert_eq!(
            a404,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        assert!(!String::from_utf8_lossy(&a404)
            .to_ascii_lowercase()
            .contains("proxy-authenticate"));

        let aclose = http1_raw_probe(
            TcpStream::connect(("127.0.0.1", pclose)).await.unwrap(),
            req,
        )
        .await
        .unwrap_or_default();
        assert!(
            aclose.is_empty(),
            "expected 0 bytes in close mode, got {:?}",
            aclose
        );
    }

    // HTTP/2 across `"407"`, `"404"`, and `"close"`.
    {
        let (send, driver) = h2_handshake(TcpStream::connect(("127.0.0.1", p407)).await.unwrap())
            .await
            .unwrap();
        let mut ready = send.ready().await.unwrap();
        let (resp, _) = ready
            .send_request(Request::get("https://example.com/").body(()).unwrap(), true)
            .unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        assert_eq!(
            resp.headers()[http::header::PROXY_AUTHENTICATE],
            "Basic realm=\"sail\""
        );
        driver.abort();
    }
    {
        let (send, driver) = h2_handshake(TcpStream::connect(("127.0.0.1", p404)).await.unwrap())
            .await
            .unwrap();
        for req in [
            Request::get("https://example.com/").body(()).unwrap(),
            Request::builder()
                .method(Method::CONNECT)
                .uri("example.com:443")
                .body(())
                .unwrap(),
        ] {
            let mut ready = send.clone().ready().await.unwrap();
            let (resp, _) = ready.send_request(req, true).unwrap();
            let resp = resp.await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert!(resp
                .headers()
                .get(http::header::PROXY_AUTHENTICATE)
                .is_none());
        }
        driver.abort();
    }
    {
        let (send, driver) = h2_handshake(TcpStream::connect(("127.0.0.1", pclose)).await.unwrap())
            .await
            .unwrap();
        let mut ready = send.ready().await.unwrap();
        let (resp, _) = ready
            .send_request(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("example.com:443")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        assert!(resp.await.is_err());
        driver.abort();
    }

    instance.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks_inbound_udp_false_refuses_udp_associate_and_allows_connect() {
    let (tcp_echo, tcp_echo_fut) = common::run_tcp_echo_server("127.0.0.1:0").await.unwrap();
    let tcp_echo_task = tokio::spawn(tcp_echo_fut);
    let (udp_echo, udp_echo_fut) = common::run_udp_echo_server("127.0.0.1:0").await.unwrap();
    let udp_echo_task = tokio::spawn(udp_echo_fut);

    let [no_udp_port, with_udp_port] = common::free_ports();
    let instance = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    instance
        .start(Config::Json(
            json!({
                "inbounds": [
                    {
                        "type": "socks",
                        "tag": "socks-no-udp",
                        "listen": "127.0.0.1",
                        "listen_port": no_udp_port,
                        "udp": false,
                        "users": [{"username": "alice", "password": "secret"}]
                    },
                    {
                        "type": "socks",
                        "tag": "socks-with-udp",
                        "listen": "127.0.0.1",
                        "listen_port": with_udp_port,
                        "udp": true,
                        "users": [{"username": "alice", "password": "secret"}]
                    }
                ],
                "outbounds": [{"type": "direct", "tag": "direct"}]
            })
            .to_string(),
        ))
        .await
        .unwrap();

    // `udp: false`: UDP ASSOCIATE (0x03) returns 0x07 (Command not supported) and closes.
    let mut s = socks5_handshake_auth(no_udp_port, Some(("alice", "secret")))
        .await
        .unwrap();
    let (rep, bound) = socks5_command(&mut s, 0x03, "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(rep, 0x07);
    assert_eq!(bound, "0.0.0.0:0".parse::<SocketAddr>().unwrap());
    let mut rest = Vec::new();
    assert_eq!(
        timeout(Duration::from_secs(5), s.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    // `udp: false`: CONNECT (0x01) works normally.
    let mut s = socks5_handshake_auth(no_udp_port, Some(("alice", "secret")))
        .await
        .unwrap();
    let (rep, _) = socks5_command(&mut s, 0x01, tcp_echo).await.unwrap();
    assert_eq!(rep, 0x00);
    s.write_all(b"tcp-ok").await.unwrap();
    let mut buf = [0u8; 6];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"tcp-ok");
    drop(s);

    // `udp: true`: UDP ASSOCIATE works normally.
    let mut ctrl = socks5_handshake_auth(with_udp_port, Some(("alice", "secret")))
        .await
        .unwrap();
    let (rep, relay) = socks5_command(&mut ctrl, 0x03, "0.0.0.0:0".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(rep, 0x00);
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(v4_echo) = udp_echo else {
        panic!("expected IPv4");
    };
    let mut pkt = vec![0, 0, 0, 0x01];
    pkt.extend_from_slice(&v4_echo.ip().octets());
    pkt.extend_from_slice(&v4_echo.port().to_be_bytes());
    pkt.extend_from_slice(b"udp-ok");
    client_udp.send_to(&pkt, relay).await.unwrap();
    let mut rbuf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[10..n], b"udp-ok");
    drop(ctrl);

    instance.stop().await.unwrap();
    tcp_echo_task.abort();
    udp_echo_task.abort();
}
