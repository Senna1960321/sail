//! AnyTLS, between sail instances and against sing-box in both directions.
//!
//! Each test puts a counting TCP forwarder in front of the AnyTLS server, so
//! that session reuse shows as the number of TLS connections the client
//! made. The sing-box tests need `/opt/homebrew/bin/sing-box` (or
//! `SING_BOX`) and are ignored by default:
//!
//! ```text
//! cargo test -p sail --test it test_anytls:: -- --ignored
//! ```

#![cfg(all(
    feature = "inbound-anytls",
    feature = "outbound-anytls",
    feature = "inbound-socks",
    feature = "outbound-socks",
    feature = "outbound-direct",
    feature = "outbound-tls",
    feature = "inbound-tls",
))]

#[allow(unused_imports)] // Unused where features leave out every test.
use crate::common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use sail::session::{Session, SocksAddr};

const PASSWORD: &str = "anytls-password";

/// A certificate for `localhost`, written where both sail and sing-box can
/// read it.
struct Certs {
    cert: String,
    key: String,
    _dir: common::TempDir,
}

fn certs(name: &str) -> anyhow::Result<Certs> {
    let dir = common::TempDir::new(&format!("anytls-{}", name))?;
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem())?;
    std::fs::write(&key_path, key_pair.serialize_pem())?;
    Ok(Certs {
        cert: crate::common::json_path(&cert_path),
        key: crate::common::json_path(&key_path),
        _dir: dir,
    })
}

/// A TCP forwarder to `target` on a port of the system's choosing, and the
/// count of its connections.
async fn counting_forwarder(target: u16) -> anyhow::Result<(u16, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", target)).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    Ok((port, count))
}

fn session_to(addr: SocketAddr) -> Session {
    Session {
        destination: SocksAddr::from(addr),
        ..Default::default()
    }
}

/// Echoes `len` bytes through a new stream from the SOCKS server at
/// `socks_port`.
async fn echo_stream(
    socks_port: u16,
    echo: SocketAddr,
    seed: u8,
    len: usize,
) -> anyhow::Result<()> {
    let mut stream = timeout(
        Duration::from_secs(5),
        common::new_socks_stream("127.0.0.1", socks_port, &session_to(echo), None, None),
    )
    .await??;
    let data: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect();
    let (mut r, mut w) = tokio::io::split(&mut stream);
    let write = async {
        w.write_all(&data).await?;
        anyhow::Ok(())
    };
    let read = async {
        let mut back = vec![0u8; len];
        r.read_exact(&mut back).await?;
        anyhow::Ok(back)
    };
    let (written, back) =
        timeout(Duration::from_secs(10), async { tokio::join!(write, read) }).await?;
    written?;
    anyhow::ensure!(back? == data, "stream {} echoed something else", seed);
    Ok(())
}

/// Echoes a few packets through each of two UDP associations.
async fn echo_datagrams(socks_port: u16, echo: SocketAddr) -> anyhow::Result<()> {
    let sess = session_to(echo);
    for round in 0..2u8 {
        let dgram = timeout(
            Duration::from_secs(5),
            common::new_socks_datagram("127.0.0.1", socks_port, &sess, None, None),
        )
        .await??;
        let (mut r, mut s) = dgram.split();
        for i in 0..3u8 {
            let msg = vec![round * 16 + i; 100 + i as usize * 500];
            s.send_to(&msg, &sess.destination).await?;
            let mut buf = vec![0u8; 4096];
            let (n, from) = timeout(Duration::from_secs(5), r.recv_from(&mut buf))
                .await
                .map_err(|_| anyhow::anyhow!("udp round {} packet {}: no echo", round, i))??;
            anyhow::ensure!(buf[..n] == msg[..], "udp echo mismatch");
            anyhow::ensure!(from == sess.destination, "udp echo from {}", from);
        }
    }
    Ok(())
}

/// Sequential streams, which have to share one connection, then
/// concurrent ones, then UDP. `connections` counts the client's
/// connections to the server.
async fn exercise(socks_port: u16, connections: &AtomicUsize) -> anyhow::Result<()> {
    let (tcp_echo, tcp) = common::run_tcp_echo_server("127.0.0.1:0").await?;
    let (udp_echo, udp) = common::run_udp_echo_server("127.0.0.1:0").await?;
    let tcp = tokio::spawn(tcp);
    let udp = tokio::spawn(udp);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let result = async {
        for i in 0..5u8 {
            echo_stream(socks_port, tcp_echo, i, 1000 + 40_000 * i as usize).await?;
            // For the relay to finish and the session to go back.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let sequential = connections.load(Ordering::SeqCst);
        anyhow::ensure!(
            sequential == 1,
            "5 sequential streams took {} connections, not 1",
            sequential
        );

        let concurrent: Vec<_> = (0..8u8)
            .map(|i| tokio::spawn(echo_stream(socks_port, tcp_echo, 100 + i, 150_000)))
            .collect();
        for task in concurrent {
            task.await??;
        }
        let after = connections.load(Ordering::SeqCst);
        anyhow::ensure!(
            (2..=8).contains(&after),
            "8 concurrent streams made {} connections in all",
            after
        );

        // Idle sessions from the concurrent streams are reused.
        tokio::time::sleep(Duration::from_millis(300)).await;
        echo_stream(socks_port, tcp_echo, 200, 5000).await?;
        anyhow::ensure!(
            connections.load(Ordering::SeqCst) == after,
            "a stream after the concurrent ones did not reuse a session"
        );

        echo_datagrams(socks_port, udp_echo).await?;
        anyhow::Ok(())
    }
    .await;
    tcp.abort();
    udp.abort();
    result
}

fn socks_to_anytls(socks_port: u16, server_port: u16, password: &str, certs: &Certs) -> String {
    format!(
        r#"{{
            "inbounds": [{{ "type": "socks", "listen": "127.0.0.1", "listen_port": {socks_port} }}],
            "outbounds": [{{
                "type": "anytls",
                "server": "127.0.0.1",
                "server_port": {server_port},
                "password": "{password}",
                "idle_session_check_interval": "30s",
                "idle_session_timeout": "60s",
                "min_idle_session": 1,
                "tls": {{
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate_path": "{cert}"
                }}
            }}]
        }}"#,
        cert = certs.cert,
    )
}

/// Like `socks_to_anytls`, with the connections to the server made through
/// a SOCKS proxy at `detour_port`.
fn detoured(socks_port: u16, server_port: u16, detour_port: u16, certs: &Certs) -> String {
    format!(
        r#"{{
            "inbounds": [{{ "type": "socks", "listen": "127.0.0.1", "listen_port": {socks_port} }}],
            "outbounds": [
                {{
                    "type": "anytls",
                    "server": "127.0.0.1",
                    "server_port": {server_port},
                    "password": "{PASSWORD}",
                    "detour": "hop",
                    "tls": {{
                        "enabled": true,
                        "server_name": "localhost",
                        "certificate_path": "{cert}"
                    }}
                }},
                {{
                    "type": "socks",
                    "tag": "hop",
                    "server": "127.0.0.1",
                    "server_port": {detour_port}
                }}
            ]
        }}"#,
        cert = certs.cert,
    )
}

/// An AnyTLS server that only lets `alice` through: the user's name has to
/// reach routing for anything to work.
fn anytls_server(port: u16, padding_scheme: Option<&str>, certs: &Certs) -> String {
    let padding = padding_scheme
        .map(|s| format!(r#""padding_scheme": {},"#, s))
        .unwrap_or_default();
    format!(
        r#"{{
            "inbounds": [{{
                "type": "anytls",
                "listen": "127.0.0.1",
                "listen_port": {port},
                "users": [
                    {{ "name": "alice", "password": "{PASSWORD}" }},
                    {{ "name": "bob", "password": "bob-password" }}
                ],
                {padding}
                "tls": {{
                    "enabled": true,
                    "certificate_path": "{cert}",
                    "key_path": "{key}"
                }}
            }}],
            "outbounds": [
                {{ "type": "direct", "tag": "direct" }},
                {{ "type": "block", "tag": "block" }}
            ],
            "route": {{
                "rules": [{{ "auth_user": ["alice"], "outbound": "direct" }}],
                "final": "block"
            }}
        }}"#,
        cert = certs.cert,
        key = certs.key,
    )
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

// app(socks) -> sail(anytls) -> forwarder -> sail(anytls, alice only) -> echo
#[test]
fn test_anytls_sail_to_sail() -> anyhow::Result<()> {
    let certs = certs("sail")?;
    common::retry_port_clash(|| {
        let [server, socks, wrong, bob, via_detour, detour] = common::free_ports();
        let rt = runtime()?;
        // The forwarder runs on `rt`, for as long as it does.
        let (forwarder, connections) = rt.block_on(counting_forwarder(server))?;
        // A scheme of the server's own, which it pushes to the client.
        let scheme = r#"["stop=4", "0=10-20", "1=200-300", "2=100-200,c,300-400", "3=50-60"]"#;
        let ids = common::run_sail_instances(
            &rt,
            vec![
                anytls_server(server, Some(scheme), &certs),
                socks_to_anytls(socks, forwarder, PASSWORD, &certs),
                socks_to_anytls(wrong, server, "wrong", &certs),
                socks_to_anytls(bob, server, "bob-password", &certs),
                detoured(via_detour, server, detour, &certs),
                serde_json::json!({
                    "inbounds": [{ "type": "socks", "listen": "127.0.0.1", "listen_port": detour }],
                    "outbounds": [{ "type": "direct" }]
                })
                .to_string(),
            ],
        )?;
        let result = rt.block_on(async {
            exercise(socks, &connections).await?;

            let (echo, server) = common::run_tcp_echo_server("127.0.0.1:0").await?;
            let server = tokio::spawn(server);
            // Through a detour: the sessions' connections are dialled through it.
            for i in 0..3 {
                echo_stream(via_detour, echo, i, 20_000).await?;
            }
            // A wrong password, and a user routing does not let through.
            for port in [wrong, bob] {
                let result = echo_stream(port, echo, 1, 10).await;
                anyhow::ensure!(result.is_err(), "port {}: expected a failure", port);
            }
            server.abort();
            anyhow::Ok(())
        });
        common::shutdown_instances(&rt, ids);
        result
    })
}

#[derive(Default)]
struct WireInspection {
    c2s_bytes: usize,
    /// Parsed outer TLS records `(content_type, payload_len)` sent client -> server.
    c2s_records: Vec<(u8, u16)>,
}

/// Forwarder for connection 1 that records client -> server outer TLS
/// record headers and total bytes, and can silently blackhole connection 1
/// (holding both TCP sockets open with no FIN/RST) while allowing later
/// connections through normally.
async fn inspecting_forwarder(
    target: u16,
    blackhole_first: Arc<AtomicBool>,
) -> anyhow::Result<(u16, Arc<AtomicUsize>, Arc<Mutex<WireInspection>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    let inspection = Arc::new(Mutex::new(WireInspection::default()));
    let inspected = inspection.clone();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            let conn = counted.fetch_add(1, Ordering::SeqCst) + 1;
            let blackhole = blackhole_first.clone();
            let wire = inspected.clone();
            tokio::spawn(async move {
                let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", target)).await else {
                    return;
                };
                if conn > 1 {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    return;
                }
                let (mut ir, mut iw) = inbound.into_split();
                let (mut or, mut ow) = outbound.into_split();
                let b1 = blackhole.clone();
                let c2s = tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut parsed_to = 0usize;
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = ir.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if b1.load(Ordering::Acquire) {
                            continue;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        {
                            let mut st = wire.lock().unwrap();
                            st.c2s_bytes += n;
                            while raw.len() - parsed_to >= 5 {
                                let ctype = raw[parsed_to];
                                let rlen =
                                    u16::from_be_bytes([raw[parsed_to + 3], raw[parsed_to + 4]]);
                                let end = parsed_to + 5 + rlen as usize;
                                if raw.len() < end {
                                    break;
                                }
                                st.c2s_records.push((ctype, rlen));
                                parsed_to = end;
                            }
                        }
                        if ow.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    if b1.load(Ordering::Acquire) {
                        std::future::pending::<()>().await;
                    }
                });
                let b2 = blackhole;
                let s2c = tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = or.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if b2.load(Ordering::Acquire) {
                            continue;
                        }
                        if iw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    if b2.load(Ordering::Acquire) {
                        std::future::pending::<()>().await;
                    }
                });
                let _ = tokio::join!(c2s, s2c);
            });
        }
    });
    Ok((port, count, inspection))
}

// Verifies over real TLS 1.3 with the production 15s stale threshold:
// (a) zero bytes are sent while idle, and opening a stream after >= 15s
//     coalesces `CMD_HEART_REQUEST + CMD_SYN + first` into ONE outer TLS
//     `0x17` record (never emitting a standalone 29B heartbeat record);
// (b) if the idle TLS connection is silently blackholed (CGNAT expiry with
//     no FIN/RST), the next stream fails the 1-RTT liveness check in ~600ms
//     (<< 3.0s) and transparently reopens onto a fresh TLS connection.
#[test]
fn test_anytls_stale_reuse_coalesces_record_and_recovers_blackhole() -> anyhow::Result<()> {
    let certs = certs("stale-reuse")?;
    common::retry_port_clash(|| {
        let [server_a, socks_a, server_b, socks_b] = common::free_ports();
        let rt = runtime()?;
        let bh_a = Arc::new(AtomicBool::new(false));
        let bh_b = Arc::new(AtomicBool::new(false));
        let (fwd_a, conns_a, wire_a) = rt.block_on(inspecting_forwarder(server_a, bh_a))?;
        let (fwd_b, conns_b, wire_b) = rt.block_on(inspecting_forwarder(server_b, bh_b.clone()))?;

        let ids = common::run_sail_instances(
            &rt,
            vec![
                anytls_server(server_a, Some(r#"["stop=1"]"#), &certs),
                socks_to_anytls(socks_a, fwd_a, PASSWORD, &certs),
                anytls_server(server_b, None, &certs),
                socks_to_anytls(socks_b, fwd_b, PASSWORD, &certs),
            ],
        )?;

        let result = rt.block_on(async {
            let (tcp_echo, tcp) = common::run_tcp_echo_server("127.0.0.1:0").await?;
            let tcp = tokio::spawn(tcp);
            tokio::time::sleep(Duration::from_millis(200)).await;

            let res = async {
                // Warm up 1st session on both pairs and let FIN frames settle.
                tokio::try_join!(
                    echo_stream(socks_a, tcp_echo, 1, 1024),
                    echo_stream(socks_b, tcp_echo, 1, 1024),
                )?;
                tokio::time::sleep(Duration::from_millis(400)).await;
                anyhow::ensure!(conns_a.load(Ordering::SeqCst) == 1);
                anyhow::ensure!(conns_b.load(Ordering::SeqCst) == 1);

                let (bytes_a_before, recs_a_before) = {
                    let st = wire_a.lock().unwrap();
                    (st.c2s_bytes, st.c2s_records.len())
                };
                let bytes_b_before = wire_b.lock().unwrap().c2s_bytes;

                // Sit idle past STALE_IDLE_THRESHOLD (15s).
                tokio::time::sleep(Duration::from_millis(15_300)).await;

                // Assert 100% zero bytes emitted during the entire idle period.
                anyhow::ensure!(
                    wire_a.lock().unwrap().c2s_bytes == bytes_a_before,
                    "pair A emitted bytes while idle"
                );
                anyhow::ensure!(
                    wire_b.lock().unwrap().c2s_bytes == bytes_b_before,
                    "pair B emitted bytes while idle"
                );

                let case_a = async {
                    // Connect SOCKS5 without writing payload yet, triggering
                    // `open_stream(SocksAddr)` on the stale AnyTLS session.
                    let mut s = timeout(
                        Duration::from_secs(5),
                        common::new_socks_stream(
                            "127.0.0.1",
                            socks_a,
                            &session_to(tcp_echo),
                            None,
                            None,
                        ),
                    )
                    .await??;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let new_records: Vec<(u8, u16)> =
                        wire_a.lock().unwrap().c2s_records[recs_a_before..].to_vec();
                    // Plaintext = 7B CMD_HEART_REQUEST + 7B CMD_SYN + 14B CMD_PSH(IPv4 SocksAddr)
                    //           = 28B -> TLS 1.3 inner type (1B) + AEAD tag (16B) = 45B payload (50B wire).
                    // A standalone heartbeat would have been rlen == 24 (29B wire).
                    anyhow::ensure!(
                        new_records == vec![(0x17, 45)],
                        "expected single coalesced TLS 0x17 record (0x17, 45), got {:?}",
                        new_records
                    );
                    s.write_all(b"after-coalesced-open").await?;
                    let mut echoed = [0u8; 20];
                    s.read_exact(&mut echoed).await?;
                    anyhow::ensure!(&echoed == b"after-coalesced-open");
                    anyhow::ensure!(conns_a.load(Ordering::SeqCst) == 1);
                    anyhow::Ok(())
                };

                let case_b = async {
                    // Silently blackhole connection 1 on pair B (no FIN/RST).
                    bh_b.store(true, Ordering::Release);
                    let start = Instant::now();
                    echo_stream(socks_b, tcp_echo, 2, 2048).await?;
                    let elapsed = start.elapsed();
                    anyhow::ensure!(
                        conns_b.load(Ordering::SeqCst) == 2,
                        "expected blackholed stale session to reopen onto connection 2"
                    );
                    anyhow::ensure!(
                        elapsed >= Duration::from_millis(550)
                            && elapsed < Duration::from_millis(1600),
                        "expected ~600ms fast reopen (<< 3.0s), took {:?}",
                        elapsed
                    );
                    anyhow::Ok(())
                };

                tokio::try_join!(case_a, case_b)?;
                anyhow::Ok(())
            }
            .await;
            tcp.abort();
            res
        });
        common::shutdown_instances(&rt, ids);
        result
    })
}

// app(socks) -> sail(anytls) -> forwarder -> sing-box(anytls) -> echo
#[test]
#[ignore = "needs sing-box"]
fn test_anytls_sail_to_sing_box() -> anyhow::Result<()> {
    let certs = certs("to-sing-box")?;
    common::retry_port_clash(|| {
        let [server, socks] = common::free_ports();
        let dir = common::TempDir::new("anytls")?;
        let sing_box_config = serde_json::json!({
            "inbounds": [{
                "type": "anytls",
                "listen": "127.0.0.1",
                "listen_port": server,
                "users": [{ "name": "alice", "password": PASSWORD }],
                "padding_scheme": ["stop=3", "0=5-10", "1=300-400", "2=100-200,c,50-60"],
                "tls": {
                    "enabled": true,
                    "certificate_path": certs.cert,
                    "key_path": certs.key
                }
            }],
            "outbounds": [{ "type": "direct" }]
        });
        let _sing_box = common::Daemon::sing_box(dir.path(), "server", sing_box_config)?;
        let rt = runtime()?;
        let (forwarder, connections) = rt.block_on(counting_forwarder(server))?;
        let ids = common::run_sail_instances(
            &rt,
            vec![socks_to_anytls(socks, forwarder, PASSWORD, &certs)],
        )?;
        let result = rt.block_on(exercise(socks, &connections));
        common::shutdown_instances(&rt, ids);
        result
    })
}

// app(socks) -> sing-box(anytls) -> forwarder -> sail(anytls, alice only) -> echo
#[test]
#[ignore = "needs sing-box"]
fn test_anytls_sing_box_to_sail() -> anyhow::Result<()> {
    let certs = certs("from-sing-box")?;
    common::retry_port_clash(|| {
        let [server, socks] = common::free_ports();
        let dir = common::TempDir::new("anytls")?;
        let rt = runtime()?;
        let ids = common::run_sail_instances(&rt, vec![anytls_server(server, None, &certs)])?;
        let result = (|| {
            let (forwarder, connections) = rt.block_on(counting_forwarder(server))?;
            let sing_box_config = serde_json::json!({
                "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": socks }],
                "outbounds": [{
                    "type": "anytls",
                    "server": "127.0.0.1",
                    "server_port": forwarder,
                    "password": PASSWORD,
                    "idle_session_check_interval": "30s",
                    "idle_session_timeout": "60s",
                    "tls": {
                        "enabled": true,
                        "server_name": "localhost",
                        "certificate_path": certs.cert
                    }
                }]
            });
            let sing_box = common::Daemon::sing_box(dir.path(), "client", sing_box_config)?;
            let result = rt.block_on(exercise(socks, &connections));
            drop(sing_box);
            result
        })();
        common::shutdown_instances(&rt, ids);
        result
    })
}
