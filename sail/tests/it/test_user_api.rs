//! The users of a running instance, as a host manages them: their traffic,
//! their limits, disconnecting them, and adding them to or taking them out
//! of an inbound.
#![cfg(all(feature = "inbound-trojan", feature = "outbound-direct"))]
use crate::common;

use std::time::Duration;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A Trojan connection to `echo` through the inbound on `port`, with
/// `password`, that has echoed "ping"; `None` if it was refused.
async fn connect(port: u16, password: &str, echo: std::net::SocketAddr) -> Option<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let mut request = hex::encode(Sha224::digest(password.as_bytes())).into_bytes();
    request.extend_from_slice(b"\r\n\x01");
    sail::session::SocksAddr::from(echo)
        .write_buf(&mut request, sail::session::SocksAddrWireType::PortLast);
    request.extend_from_slice(b"\r\nping");
    stream.write_all(&request).await.ok()?;
    let mut buf = [0u8; 4];
    match tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf)).await {
        Ok(Ok(_)) if &buf == b"ping" => Some(stream),
        _ => None,
    }
}

/// Whether `stream` was closed by the instance.
async fn closed(stream: &mut TcpStream) -> bool {
    let mut buf = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[test]
fn users_are_managed_while_running() -> anyhow::Result<()> {
    common::retry_port_clash(|| users_are_managed(common::free_port()))
}

fn users_are_managed(port: u16) -> anyhow::Result<()> {
    let config = serde_json::json!({
        "inbounds": [{ "type": "trojan", "tag": "t", "listen": "127.0.0.1", "listen_port": port,
                       "users": [{ "name": "alice", "password": "a" }] }],
        "outbounds": [{ "type": "direct" }]
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let ids = common::run_sail_instances(&rt, vec![config.to_string()])?;
    let result = rt.block_on(async {
        let (echo, server) = common::run_tcp_echo_server("127.0.0.1:0").await?;
        tokio::spawn(server);
        let manager = sail::runtime_manager(ids[0])
            .ok_or_else(|| anyhow::anyhow!("the instance is not running"))?;
        let mut events = manager.user_events();

        let alice = manager.user("alice")?.expect("alice");
        assert_eq!(alice.inbounds, ["t"]);
        let mut first = connect(port, "a", echo).await.expect("alice connects");

        // Traffic, read and cleared as ssm-api reads it.
        let traffic = manager.read_traffic(true);
        let (_, counts) = traffic.users.iter().find(|(n, _)| n == "alice").unwrap();
        assert_eq!((counts.up, counts.down, counts.tcp), (4, 4, 1));
        let traffic = manager.read_traffic(false);
        let (_, counts) = traffic.users.iter().find(|(n, _)| n == "alice").unwrap();
        assert_eq!((counts.up, counts.down), (0, 0));
        assert_eq!(manager.user("alice")?.unwrap().traffic.up, 4);

        // Limits changed while running.
        let mut one = sail::user::Limits::default();
        one.max_connections = Some(1);
        manager.set_user_limits("alice", one)?;
        assert!(connect(port, "a", echo).await.is_none(), "one at most");

        // Disconnected, and let in again.
        assert_eq!(manager.disconnect_user("alice")?, 1);
        assert!(closed(&mut first).await);
        let mut again = connect(port, "a", echo).await.expect("alice again");

        // Taken out of the inbound: disconnected and refused; another
        // added.
        manager
            .add_inbound_user("t", serde_json::json!({ "name": "bob", "password": "b" }))
            .await?;
        manager.remove_inbound_user("t", "alice").await?;
        assert!(matches!(
            manager.remove_inbound_user("t", "alice").await,
            Err(sail::control::InboundError::NoUser(..))
        ));
        assert!(closed(&mut again).await);
        assert!(connect(port, "a", echo).await.is_none());
        assert!(connect(port, "b", echo).await.is_some());
        assert_eq!(manager.user("bob")?.unwrap().inbounds, ["t"]);
        assert_eq!(
            events.recv().await?,
            sail::user::UserEvent::Removed {
                user: "alice".into(),
                inbound: "t".into()
            }
        );
        assert!(manager.disconnect_user("carol").is_err());
        Ok::<_, anyhow::Error>(())
    });
    common::shutdown_instances(&rt, ids);
    result
}

#[test]
fn replace_inbound_users_updates_atomically() -> anyhow::Result<()> {
    common::retry_port_clash(|| replace_inbound_users_trojan(common::free_port()))
}

fn replace_inbound_users_trojan(port: u16) -> anyhow::Result<()> {
    let alice_pw1 = uuid::Uuid::new_v4().to_string();
    let bob_pw1 = uuid::Uuid::new_v4().to_string();
    let alice_pw2 = uuid::Uuid::new_v4().to_string();
    let carol_pw1 = uuid::Uuid::new_v4().to_string();
    let config = serde_json::json!({
        "inbounds": [{
            "type": "trojan",
            "tag": "t",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": [
                { "name": "alice", "password": alice_pw1 },
                { "name": "bob", "password": bob_pw1 }
            ]
        }],
        "outbounds": [{ "type": "direct" }]
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async {
        let (echo, server) = common::run_tcp_echo_server("127.0.0.1:0").await?;
        tokio::spawn(server);
        let instance = sail::embed::Instance::new(
            sail::embed::Options::new()
                .runtime(sail::embed::Runtime::Host(tokio::runtime::Handle::current())),
        )?;
        instance
            .start(sail::embed::Config::Json(config.to_string()))
            .await?;

        let mut alice_open = connect(port, &alice_pw1, echo)
            .await
            .expect("alice connects");
        let mut bob_open = connect(port, &bob_pw1, echo).await.expect("bob connects");

        // Atomic bulk replacement: rotate alice's password, drop bob, add carol.
        instance
            .replace_inbound_users(
                "t",
                vec![
                    serde_json::json!({ "name": "alice", "password": alice_pw2 }),
                    serde_json::json!({ "name": "carol", "password": carol_pw1 }),
                ],
            )
            .await?;

        // Removed user is disconnected and refused.
        assert!(closed(&mut bob_open).await);
        assert!(connect(port, &bob_pw1, echo).await.is_none());

        // Retained user's existing connection stays alive, old password is
        // rejected, and new password + newly added user work without rebinding.
        alice_open.write_all(b"stay").await?;
        let mut buf = [0u8; 4];
        alice_open.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"stay");
        assert!(connect(port, &alice_pw1, echo).await.is_none());
        assert!(connect(port, &alice_pw2, echo).await.is_some());
        assert!(connect(port, &carol_pw1, echo).await.is_some());
        assert_eq!(
            instance.inbound_users("t")?,
            Some(vec!["alice".to_string(), "carol".to_string()])
        );

        // Invalid replacement fails atomically without disturbing live users.
        assert!(instance
            .replace_inbound_users("t", vec![serde_json::json!({ "name": "missing-password" })])
            .await
            .is_err());
        assert_eq!(
            instance.inbound_users("t")?,
            Some(vec!["alice".to_string(), "carol".to_string()])
        );
        assert!(connect(port, &alice_pw2, echo).await.is_some());

        instance.stop().await?;
        Ok::<_, anyhow::Error>(())
    });
    result
}

#[cfg(feature = "inbound-http")]
#[test]
fn replace_inbound_users_binds_credential_context_in_single_pass() -> anyhow::Result<()> {
    common::retry_port_clash(|| replace_inbound_users_single_pass(common::free_port()))
}

#[cfg(feature = "inbound-http")]
fn replace_inbound_users_single_pass(port: u16) -> anyhow::Result<()> {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    const N: usize = 64;
    let initial: Vec<serde_json::Value> = (0..N)
        .map(|i| serde_json::json!({ "username": format!("u{i}"), "password": format!("p0-{i}") }))
        .collect();
    let updated: Vec<serde_json::Value> = (0..N)
        .map(|i| serde_json::json!({ "username": format!("u{i}"), "password": format!("p1-{i}") }))
        .collect();
    let config = serde_json::json!({
        "inbounds": [{
            "type": "http",
            "tag": "h",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": initial
        }],
        "outbounds": [{ "type": "direct" }]
    });

    let binds = Arc::new(AtomicUsize::new(0));
    let binds_cb = binds.clone();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        // Capacity 2*N + 8 holds one old + one new table, far below O(N^2) = 4096.
        let options = sail::embed::Options::new()
            .runtime(sail::embed::Runtime::Host(tokio::runtime::Handle::current()))
            .credential_context(2 * N + 8, move |info| {
                binds_cb.fetch_add(1, Ordering::Relaxed);
                info.name.to_owned()
            })?;
        let instance = sail::embed::Instance::new(options)?;
        instance
            .start(sail::embed::Config::Json(config.to_string()))
            .await?;
        assert_eq!(binds.load(Ordering::Relaxed), N);

        instance.replace_inbound_users("h", updated).await?;
        assert_eq!(
            binds.load(Ordering::Relaxed),
            2 * N,
            "bulk replace must bind each credential once, not O(N^2)"
        );
        assert_eq!(instance.inbound_users("h")?.map(|v| v.len()), Some(N));

        // Replacing with an empty list succeeds without extra binds.
        instance.replace_inbound_users("h", Vec::new()).await?;
        assert_eq!(binds.load(Ordering::Relaxed), 2 * N);
        assert_eq!(instance.inbound_users("h")?, Some(Vec::new()));

        instance.stop().await?;
        Ok::<_, anyhow::Error>(())
    })
}
