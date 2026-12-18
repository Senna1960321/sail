//! Host-side inbound TCP observation (`Options::inbound_tcp_observer`):
//! handshake outcomes (ok, auth failure, fallback relay, user shut out,
//! timeout), reload preservation, panic containment, Linux/Android
//! `TCP_INFO` periodic + close sampling, and no-observer baseline behavior.
#![cfg(all(
    feature = "outbound-direct",
    feature = "inbound-socks",
    feature = "inbound-trojan"
))]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android"))]
use sail::embed::SampleKind;
use sail::embed::{
    Config, HandshakeOutcome, InboundHandshakeEvent, InboundTcpObserver, InboundTcpSample,
    Instance, Options, SamplePolicy, Threads, UserLimits,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::common;

#[derive(Debug, Clone)]
struct RecordedHandshake {
    conn_id: u64,
    inbound_tag: String,
    outcome: HandshakeOutcome,
    user: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Clone)]
struct RecordedSample {
    conn_id: u64,
    inbound_tag: String,
    kind: SampleKind,
    snd_cwnd: u32,
    bytes_acked_delta: u64,
    bytes_received_delta: u64,
}

struct RecordingObserver {
    policy: SamplePolicy,
    handshakes: Mutex<Vec<RecordedHandshake>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    samples: Mutex<Vec<RecordedSample>>,
    notify: tokio::sync::Notify,
}

impl RecordingObserver {
    fn new(policy: SamplePolicy) -> Arc<Self> {
        Arc::new(Self {
            policy,
            handshakes: Mutex::new(Vec::new()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            samples: Mutex::new(Vec::new()),
            notify: tokio::sync::Notify::new(),
        })
    }

    async fn wait_handshakes(&self, count: usize) -> Vec<RecordedHandshake> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let notified = self.notify.notified();
                {
                    let events = self.handshakes.lock().unwrap();
                    if events.len() >= count {
                        return events.clone();
                    }
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for {count} handshake events; got {:?}",
                self.handshakes.lock().unwrap()
            )
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn wait_close_sample(&self, conn_id: u64) -> Vec<RecordedSample> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let notified = self.notify.notified();
                {
                    let samples = self.samples.lock().unwrap();
                    if samples
                        .iter()
                        .any(|s| s.conn_id == conn_id && s.kind == SampleKind::Close)
                    {
                        return samples
                            .iter()
                            .filter(|s| s.conn_id == conn_id)
                            .cloned()
                            .collect();
                    }
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for close sample for conn_id={conn_id}; got {:?}",
                self.samples.lock().unwrap()
            )
        })
    }
}

impl InboundTcpObserver for RecordingObserver {
    fn sample_policy(&self) -> SamplePolicy {
        self.policy
    }

    fn on_handshake(&self, event: &InboundHandshakeEvent<'_>) {
        self.handshakes.lock().unwrap().push(RecordedHandshake {
            conn_id: event.conn_id,
            inbound_tag: event.inbound_tag.to_owned(),
            outcome: event.outcome,
            user: event.user.map(str::to_owned),
        });
        self.notify.notify_waiters();
    }

    fn on_tcp_sample(&self, sample: &InboundTcpSample<'_>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.samples.lock().unwrap().push(RecordedSample {
                conn_id: sample.conn_id,
                inbound_tag: sample.inbound_tag.to_owned(),
                kind: sample.kind,
                snd_cwnd: sample.snd_cwnd,
                bytes_acked_delta: sample.bytes_acked_delta,
                bytes_received_delta: sample.bytes_received_delta,
            });
            self.notify.notify_waiters();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = sample;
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

async fn start_fallback_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                }
            });
        }
    });
    addr
}

async fn socks5_auth_connect(
    port: u16,
    user: &str,
    secret: &str,
    target: SocketAddr,
) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(&[5, 1, 2]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method != [5, 2] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unexpected socks5 method reply",
        ));
    }
    let mut auth = Vec::with_capacity(3 + user.len() + secret.len());
    auth.push(1);
    auth.push(user.len() as u8);
    auth.extend_from_slice(user.as_bytes());
    auth.push(secret.len() as u8);
    auth.extend_from_slice(secret.as_bytes());
    s.write_all(&auth).await?;
    let mut auth_reply = [0u8; 2];
    s.read_exact(&mut auth_reply).await?;
    if auth_reply[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "socks5 auth refused",
        ));
    }
    let SocketAddr::V4(v4) = target else {
        unreachable!("IPv4 target");
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::other("socks5 connect failed"));
    }
    Ok(s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_outcomes_and_reload_preservation() {
    let echo = start_echo_server().await;
    let fallback = start_fallback_server().await;
    let socks_port = common::free_port();
    let trojan_port = common::free_port();

    let alice_user = format!("u-{}", Uuid::new_v4().simple());
    let alice_secret = Uuid::new_v4().to_string();
    let wrong_secret = Uuid::new_v4().to_string();
    let trojan_secret = Uuid::new_v4().to_string();

    let observer = RecordingObserver::new(SamplePolicy::default());
    let options = Options::new()
        .settings_json(r#"{"set":["inbound.handshake_timeout=500ms"]}"#)
        .unwrap()
        .threads(Threads::Workers(2, 2 << 20))
        .inbound_tcp_observer(observer.clone());
    let instance = Instance::new(options).unwrap();

    let config = json!({
        "log": { "level": "debug" },
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-auth",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
                "users": [{ "username": alice_user, "password": alice_secret }],
            },
            {
                "type": "trojan",
                "tag": "trojan-fb",
                "listen": "127.0.0.1",
                "listen_port": trojan_port,
                "users": [{ "name": "tuser", "password": trojan_secret }],
                "fallback": { "server": "127.0.0.1", "server_port": fallback.port() },
            }
        ],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    instance
        .start(Config::Json(config.to_string()))
        .await
        .unwrap();

    // 1. Handshake Ok
    {
        let mut s = socks5_auth_connect(socks_port, &alice_user, &alice_secret, echo)
            .await
            .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }
    let events = observer.wait_handshakes(1).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].inbound_tag, "socks-auth");
    assert_eq!(events[0].outcome, HandshakeOutcome::Ok);
    assert_eq!(events[0].user.as_deref(), Some(alice_user.as_str()));

    // 2. AuthFailed
    let err = socks5_auth_connect(socks_port, &alice_user, &wrong_secret, echo)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    let events = observer.wait_handshakes(2).await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].inbound_tag, "socks-auth");
    assert_eq!(events[1].outcome, HandshakeOutcome::AuthFailed);
    assert_eq!(events[1].user, None);

    // 3. FallbackRelayed
    {
        let mut s = TcpStream::connect(("127.0.0.1", trojan_port))
            .await
            .unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).contains("200 OK"),
            "fallback response: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }
    let events = observer.wait_handshakes(3).await;
    assert_eq!(events.len(), 3);
    assert_eq!(events[2].inbound_tag, "trojan-fb");
    assert_eq!(events[2].outcome, HandshakeOutcome::FallbackRelayed);
    assert_eq!(events[2].user, None);

    // 4. Timeout
    {
        let _idle = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
        let events = observer.wait_handshakes(4).await;
        assert_eq!(events.len(), 4);
        assert_eq!(events[3].inbound_tag, "socks-auth");
        assert_eq!(events[3].outcome, HandshakeOutcome::Timeout);
        assert_eq!(events[3].user, None);
    }

    // 5. UserShutOut
    let mut limits = UserLimits::default();
    limits.expire_at = Some(std::time::UNIX_EPOCH);
    instance.set_user_limits(&alice_user, limits).unwrap();
    let err = socks5_auth_connect(socks_port, &alice_user, &alice_secret, echo)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    let events = observer.wait_handshakes(5).await;
    assert_eq!(events.len(), 5);
    assert_eq!(events[4].inbound_tag, "socks-auth");
    assert_eq!(events[4].outcome, HandshakeOutcome::UserShutOut);
    assert_eq!(events[4].user, None);

    // 6. Preserved across reload, with monotonically increasing conn_id.
    instance
        .set_user_limits(&alice_user, UserLimits::default())
        .unwrap();
    let reloaded_socks_port = common::free_port();
    let reloaded_config = json!({
        "log": { "level": "debug" },
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-reloaded",
                "listen": "127.0.0.1",
                "listen_port": reloaded_socks_port,
                "users": [{ "username": alice_user, "password": alice_secret }],
            }
        ],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    instance
        .reload(Some(Config::Json(reloaded_config.to_string())))
        .await
        .unwrap();
    {
        let mut s = socks5_auth_connect(reloaded_socks_port, &alice_user, &alice_secret, echo)
            .await
            .unwrap();
        s.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }
    let events = observer.wait_handshakes(6).await;
    assert_eq!(events.len(), 6);
    assert_eq!(events[5].inbound_tag, "socks-reloaded");
    assert_eq!(events[5].outcome, HandshakeOutcome::Ok);
    assert_eq!(events[5].user.as_deref(), Some(alice_user.as_str()));

    for w in events.windows(2) {
        assert!(
            w[1].conn_id > w[0].conn_id,
            "conn_id must increase: {:?}",
            events
        );
    }

    instance.stop().await.unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_transfer_emits_periodic_and_close_samples() {
    let echo = start_echo_server().await;
    let socks_port = common::free_port();
    let user = format!("u-{}", Uuid::new_v4().simple());
    let secret = Uuid::new_v4().to_string();

    let mut policy = SamplePolicy::default();
    policy.min_interval = Duration::ZERO;
    policy.min_bytes = 128 << 10;
    // Allow the close sample even if the last Periodic sample already covered
    // the final bytes of the transfer.
    policy.close_min_bytes = 0;
    let observer = RecordingObserver::new(policy);

    let options = Options::new()
        .threads(Threads::Workers(2, 2 << 20))
        .inbound_tcp_observer(observer.clone());
    let instance = Instance::new(options).unwrap();
    let config = json!({
        "log": { "level": "debug" },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-bulk",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
            "users": [{ "username": user, "password": secret }],
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
    });
    instance
        .start(Config::Json(config.to_string()))
        .await
        .unwrap();

    const PAYLOAD_BYTES: usize = 1 << 20;
    {
        let mut s = socks5_auth_connect(socks_port, &user, &secret, echo)
            .await
            .unwrap();
        let (mut r, mut w) = s.split();
        let write_task = async {
            let chunk = vec![0x42u8; 32 << 10];
            let mut remaining = PAYLOAD_BYTES;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                w.write_all(&chunk[..n]).await.unwrap();
                remaining -= n;
            }
            w.shutdown().await.unwrap();
        };
        let read_task = async {
            let mut buf = vec![0u8; 32 << 10];
            let mut total = 0usize;
            while total < PAYLOAD_BYTES {
                let n = r.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF after {total} bytes");
                total += n;
            }
        };
        tokio::join!(write_task, read_task);
    }

    let handshakes = observer.wait_handshakes(1).await;
    let conn_id = handshakes[0].conn_id;
    assert_eq!(handshakes[0].outcome, HandshakeOutcome::Ok);

    let samples = observer.wait_close_sample(conn_id).await;
    let (last, rest) = samples.split_last().unwrap();
    assert!(
        !rest.is_empty(),
        "expected at least one periodic sample before close: {:?}",
        samples
    );
    assert!(
        rest.iter()
            .all(|s| s.inbound_tag == "socks-bulk" && s.kind == SampleKind::Periodic),
        "samples before close must be Periodic: {:?}",
        samples
    );
    assert_eq!(last.kind, SampleKind::Close);
    assert_eq!(last.inbound_tag, "socks-bulk");
    assert!(last.snd_cwnd > 0, "{:?}", last);
    let total_moved: u64 = samples
        .iter()
        .map(|s| s.bytes_acked_delta + s.bytes_received_delta)
        .sum();
    assert!(
        total_moved >= PAYLOAD_BYTES as u64,
        "expected kernel counters >= {PAYLOAD_BYTES}, got {total_moved}: {:?}",
        samples
    );

    instance.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panicking_observer_and_no_observer_both_serve_normally() {
    struct PanickingObserver;
    impl InboundTcpObserver for PanickingObserver {
        fn sample_policy(&self) -> SamplePolicy {
            panic!("policy panic");
        }
        fn on_handshake(&self, _event: &InboundHandshakeEvent<'_>) {
            panic!("handshake panic");
        }
        fn on_tcp_sample(&self, _sample: &InboundTcpSample<'_>) {
            panic!("sample panic");
        }
    }

    let echo = start_echo_server().await;
    let user = format!("u-{}", Uuid::new_v4().simple());
    let secret = Uuid::new_v4().to_string();

    for with_panicking_observer in [true, false] {
        let socks_port = common::free_port();
        let mut options = Options::new().threads(Threads::Workers(2, 2 << 20));
        if with_panicking_observer {
            options = options.inbound_tcp_observer(Arc::new(PanickingObserver));
        }
        let instance = Instance::new(options).unwrap();
        let config = json!({
            "log": { "level": "debug" },
            "inbounds": [{
                "type": "socks",
                "tag": "socks-plain",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
                "users": [{ "username": user, "password": secret }],
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
        });
        instance
            .start(Config::Json(config.to_string()))
            .await
            .unwrap();

        let mut s = socks5_auth_connect(socks_port, &user, &secret, echo)
            .await
            .unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(instance.faults().unwrap(), 0);
        instance.stop().await.unwrap();
    }
}
