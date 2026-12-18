//! Inbound idle carrier rotation (AnyTLS + Sail/1), outbound carrier
//! inspection (`Instance::outbound_carriers`), `Kinds::CARRIER` degradation
//! signals, and `DialStage::Transfer` failures.
#![cfg(all(
    feature = "outbound-direct",
    feature = "inbound-socks",
    feature = "inbound-anytls",
    feature = "outbound-anytls",
    feature = "inbound-tls",
    feature = "outbound-tls",
))]

use std::net::SocketAddr;
use std::time::Duration;

use futures::StreamExt;
use sail::embed::{
    Config, DegradeSignal, DialStage, Event, Instance, Kinds, Options, RetireIdle, Threads,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::common;

struct SelfSignedCert {
    cert_path: String,
    key_path: String,
    sha256: String,
    _dir: common::TempDir,
}

fn generate_cert(name: &str) -> SelfSignedCert {
    let dir = common::TempDir::new(&format!("carriers-{}", name)).unwrap();
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();
    let sha256 = hex::encode(Sha256::digest(cert.der().as_ref()));
    SelfSignedCert {
        cert_path: common::json_path(&cert_path),
        key_path: common::json_path(&key_path),
        sha256,
        _dir: dir,
    }
}

async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn socks5_connect(port: u16, target: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let SocketAddr::V4(v4) = target else {
        unreachable!("IPv4 target");
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "socks5 connect failed: {:?}", reply);
    s
}

async fn echo_roundtrip(s: &mut TcpStream, msg: &[u8]) {
    s.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, msg);
}

async fn wait_carriers_matching(
    instance: &Instance,
    inbound_tag: &str,
    pred: impl Fn(&[sail::embed::CarrierInfo]) -> bool,
) -> Vec<sail::embed::CarrierInfo> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let list = instance.carriers(inbound_tag).unwrap();
            if pred(&list) {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for inbound carriers on {inbound_tag}; got {:?}",
            instance.carriers(inbound_tag)
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anytls_inbound_idle_rotation_oldest_first_and_preserves_active() {
    let echo = start_echo_server().await;
    let cert = generate_cert("anytls");
    let server_port = common::free_port();
    let client_a_socks = common::free_port();
    let client_b_socks = common::free_port();
    let secret = Uuid::new_v4().to_string();

    let server = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    let server_cfg = json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "anytls",
            "tag": "in-anytls",
            "listen": "127.0.0.1",
            "listen_port": server_port,
            "users": [{ "name": "alice", "password": secret }],
            "tls": {
                "enabled": true,
                "certificate_path": cert.cert_path,
                "key_path": cert.key_path,
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    server
        .start(Config::Json(server_cfg.to_string()))
        .await
        .unwrap();

    let make_client = |socks_port: u16| {
        let cfg = json!({
            "log": { "level": "debug" },
            "inbounds": [{
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }],
            "outbounds": [{
                "type": "anytls",
                "tag": "out-anytls",
                "server": "127.0.0.1",
                "server_port": server_port,
                "password": secret,
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate_sha256": cert.sha256,
                }
            }],
        });
        let inst = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
        (inst, cfg.to_string())
    };

    let (client_a, cfg_a) = make_client(client_a_socks);
    let (client_b, cfg_b) = make_client(client_b_socks);
    client_a.start(Config::Json(cfg_a)).await.unwrap();
    client_b.start(Config::Json(cfg_b)).await.unwrap();

    // Carrier 1 (oldest, will become idle) + Carrier 2 (active) via client_a.
    let mut s1 = socks5_connect(client_a_socks, echo).await;
    echo_roundtrip(&mut s1, b"first").await;
    let mut active = socks5_connect(client_a_socks, echo).await;
    echo_roundtrip(&mut active, b"alive").await;
    drop(s1);

    // Wait briefly so Carrier 3 has a strictly newer created_at timestamp.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut s3 = socks5_connect(client_b_socks, echo).await;
    echo_roundtrip(&mut s3, b"third").await;
    drop(s3);

    // Server should see 3 live carriers: 2 idle, 1 active.
    let before = wait_carriers_matching(&server, "in-anytls", |list| {
        list.len() == 3
            && list.iter().filter(|c| c.streams == 0).count() == 2
            && list.iter().filter(|c| c.streams == 1).count() == 1
    })
    .await;
    assert!(before
        .iter()
        .all(|c| c.protocol == "anytls" && c.user.as_deref() == Some("alice")));
    let oldest_idle_id = before
        .iter()
        .filter(|c| c.streams == 0)
        .min_by_key(|c| c.id)
        .unwrap()
        .id;

    // Outbound carriers on client_a should list both its active and idle carriers.
    let out_a = client_a.outbound_carriers(Some("out-anytls")).unwrap();
    assert_eq!(out_a.len(), 2, "{:?}", out_a);
    assert!(out_a
        .iter()
        .all(|c| c.protocol == "anytls" && c.outbound == "out-anytls"));
    assert_eq!(out_a.iter().filter(|c| c.streams == 1).count(), 1);
    assert!(client_a
        .outbound_carriers(Some("nonexistent"))
        .unwrap()
        .is_empty());

    // Retire at most 1 idle carrier: oldest idle goes, newer idle and active stay.
    let report = server
        .retire_idle_carriers(
            "in-anytls",
            RetireIdle::new(Duration::ZERO, Duration::ZERO, 1),
        )
        .unwrap();
    assert_eq!(report.candidates, 2, "{:?}", report);
    assert_eq!(report.retired, 1, "{:?}", report);
    assert_eq!(report.skipped_busy, 0, "{:?}", report);

    let after = wait_carriers_matching(&server, "in-anytls", |list| list.len() == 2).await;
    assert!(
        !after.iter().any(|c| c.id == oldest_idle_id),
        "oldest idle carrier {oldest_idle_id} should have been retired: {:?}",
        after
    );

    // The active stream must continue working completely uninterrupted.
    echo_roundtrip(&mut active, b"still-alive-after-rotation").await;

    drop(active);
    client_a.stop().await.unwrap();
    client_b.stop().await.unwrap();
    server.stop().await.unwrap();
}

#[cfg(all(feature = "inbound-sail", feature = "outbound-sail"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sail_inbound_idle_rotation_and_outbound_carriers() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let echo = start_echo_server().await;
    let cert = generate_cert("sail");
    let server_port = common::free_port();
    let client_a_socks = common::free_port();
    let client_b_socks = common::free_port();
    let token_bytes: [u8; 32] = rand::random();
    let token = URL_SAFE_NO_PAD.encode(token_bytes);

    let server = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    let server_cfg = json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "sail",
            "tag": "in-sail",
            "listen": "127.0.0.1",
            "listen_port": server_port,
            "users": [{ "name": "bob", "token": token }],
            "fallback": { "server": "127.0.0.1", "server_port": echo.port() },
            "tls": {
                "enabled": true,
                "certificate_path": cert.cert_path,
                "key_path": cert.key_path,
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    server
        .start(Config::Json(server_cfg.to_string()))
        .await
        .unwrap();

    let make_client = |socks_port: u16| {
        let cfg = json!({
            "log": { "level": "debug" },
            "inbounds": [{
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }],
            "outbounds": [{
                "type": "sail",
                "tag": "out-sail",
                "server": "127.0.0.1",
                "server_port": server_port,
                "token": token,
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate_sha256": cert.sha256,
                }
            }],
        });
        let inst = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
        (inst, cfg.to_string())
    };

    let (client_a, cfg_a) = make_client(client_a_socks);
    let (client_b, cfg_b) = make_client(client_b_socks);
    client_a.start(Config::Json(cfg_a)).await.unwrap();
    client_b.start(Config::Json(cfg_b)).await.unwrap();

    let mut active = socks5_connect(client_a_socks, echo).await;
    echo_roundtrip(&mut active, b"sail-active").await;

    let mut idle_stream = socks5_connect(client_b_socks, echo).await;
    echo_roundtrip(&mut idle_stream, b"sail-idle").await;
    drop(idle_stream);

    let before = wait_carriers_matching(&server, "in-sail", |list| {
        list.len() == 2
            && list.iter().filter(|c| c.streams == 0).count() == 1
            && list.iter().filter(|c| c.streams == 1).count() == 1
    })
    .await;
    assert!(before
        .iter()
        .all(|c| c.protocol == "sail" && c.user.as_deref() == Some("bob")));

    let out_a = client_a.outbound_carriers(Some("out-sail")).unwrap();
    assert_eq!(out_a.len(), 1, "{:?}", out_a);
    assert_eq!(out_a[0].protocol, "sail");
    assert_eq!(out_a[0].streams, 1);
    assert_eq!(out_a[0].idle_for, None);
    assert!(out_a[0].received_total > 0);

    let report = server
        .retire_idle_carriers(
            "in-sail",
            RetireIdle::new(Duration::ZERO, Duration::ZERO, 10),
        )
        .unwrap();
    assert_eq!(report.candidates, 1, "{:?}", report);
    assert_eq!(report.retired, 1, "{:?}", report);
    assert_eq!(report.skipped_busy, 0, "{:?}", report);

    let after = wait_carriers_matching(&server, "in-sail", |list| list.len() == 1).await;
    assert_eq!(after[0].streams, 1);

    // Active Sail/1 stream must survive untouched.
    echo_roundtrip(&mut active, b"sail-still-open").await;

    drop(active);
    client_a.stop().await.unwrap();
    client_b.stop().await.unwrap();
    server.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carrier_degraded_synack_timeout_emits_event() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let echo = start_echo_server().await;
    let cert = generate_cert("degrade");
    let server_port = common::free_port();
    let client_socks = common::free_port();
    let secret = Uuid::new_v4().to_string();

    let server = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    let server_cfg = json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "anytls",
            "tag": "in-anytls",
            "listen": "127.0.0.1",
            "listen_port": server_port,
            "users": [{ "name": "alice", "password": secret }],
            "tls": {
                "enabled": true,
                "certificate_path": cert.cert_path,
                "key_path": cert.key_path,
            }
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    server
        .start(Config::Json(server_cfg.to_string()))
        .await
        .unwrap();

    // Forwarder: freezes the first carrier connection once `freeze_first` is
    // flipped so the reused stream misses its SYNACK; subsequent connections
    // forward normally so ClientStream's reopen succeeds.
    let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_port = forwarder.local_addr().unwrap().port();
    let freeze_first = Arc::new(AtomicBool::new(false));
    let freeze_flag = freeze_first.clone();
    let conn_seq = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((mut client_tcp, _)) = forwarder.accept().await {
            let n = conn_seq.fetch_add(1, Ordering::SeqCst);
            let freeze = freeze_flag.clone();
            tokio::spawn(async move {
                let Ok(mut server_tcp) = TcpStream::connect(("127.0.0.1", server_port)).await
                else {
                    return;
                };
                if n > 0 {
                    let _ = tokio::io::copy_bidirectional(&mut client_tcp, &mut server_tcp).await;
                    return;
                }
                let (mut cr, mut cw) = client_tcp.split();
                let (mut sr, mut sw) = server_tcp.split();
                let c2s = async {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(k) = cr.read(&mut buf).await else {
                            break;
                        };
                        if k == 0 {
                            break;
                        }
                        if freeze.load(Ordering::Acquire) {
                            std::future::pending::<()>().await;
                        }
                        if sw.write_all(&buf[..k]).await.is_err() {
                            break;
                        }
                    }
                };
                let s2c = async {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(k) = sr.read(&mut buf).await else {
                            break;
                        };
                        if k == 0 {
                            break;
                        }
                        if freeze.load(Ordering::Acquire) {
                            std::future::pending::<()>().await;
                        }
                        if cw.write_all(&buf[..k]).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::join!(c2s, s2c);
            });
        }
    });

    let client = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    let mut events = Box::pin(client.events(Kinds::CARRIER));
    let client_cfg = json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": client_socks,
        }],
        "outbounds": [{
            "type": "anytls",
            "tag": "out-anytls",
            "server": "127.0.0.1",
            "server_port": fwd_port,
            "password": secret,
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate_sha256": cert.sha256,
            }
        }],
    });
    client
        .start(Config::Json(client_cfg.to_string()))
        .await
        .unwrap();

    // Establish an AnyTLS v2 session and return it to the idle pool.
    let mut first = socks5_connect(client_socks, echo).await;
    echo_roundtrip(&mut first, b"warm").await;
    drop(first);
    // Allow peer_version and idle return to settle.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Freeze the first carrier, then open a stream that reuses it.
    freeze_first.store(true, Ordering::Release);
    let mut second = socks5_connect(client_socks, echo).await;
    echo_roundtrip(&mut second, b"reopened").await;
    drop(second);

    let ev = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("timed out waiting for CarrierDegraded")
        .expect("event stream ended");
    assert_eq!(
        ev,
        Event::CarrierDegraded {
            outbound: "out-anytls".into(),
            signal: DegradeSignal::SynackTimeout { reused: true },
            count: 1,
        }
    );

    client.stop().await.unwrap();
    server.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_error_emits_dial_failed_with_transfer_stage() {
    // Accept connection, read a byte, then abort with RST via SO_LINGER(0).
    let rst_server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rst_addr = rst_server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = rst_server.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4];
                let _ = s.read(&mut b).await;
                let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
                drop(s);
            });
        }
    });

    let socks_port = common::free_port();
    let instance = Instance::new(Options::new().threads(Threads::Workers(2, 2 << 20))).unwrap();
    let mut events = Box::pin(instance.events(Kinds::DIAL));
    let cfg = json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    instance.start(Config::Json(cfg.to_string())).await.unwrap();

    let mut s = socks5_connect(socks_port, rst_addr).await;
    s.write_all(b"boom").await.unwrap();
    let mut buf = [0u8; 16];
    let _ = s.read(&mut buf).await;
    drop(s);

    let ev = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("timed out waiting for DialFailed(Transfer)")
        .expect("event stream ended");
    match ev {
        Event::DialFailed { failure, count } => {
            assert_eq!(failure.stage, DialStage::Transfer, "{:?}", failure);
            assert_eq!(failure.chain, "direct");
            assert_eq!(count, 1);
        }
        other => panic!("expected DialFailed(Transfer), got {:?}", other),
    }

    instance.stop().await.unwrap();
}
