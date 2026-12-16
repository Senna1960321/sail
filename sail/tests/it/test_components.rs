#[allow(unused_imports)] // Unused where features leave out every test.
use crate::common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

fn outbound(json: serde_json::Value) -> sail::config::Outbound {
    serde_json::from_value(json).unwrap()
}

fn inbound(json: serde_json::Value) -> sail::config::Inbound {
    serde_json::from_value(json).unwrap()
}

/// Whether a connection through the socks inbound on `port` reaches the
/// echo server.
async fn relayed(port: u16, sess: &sail::session::Session) -> bool {
    let Ok(mut stream) = common::new_socks_stream("127.0.0.1", port, sess, None, None).await else {
        return false;
    };
    if stream.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    matches!(
        timeout(Duration::from_secs(10), stream.read(&mut buf)).await,
        Ok(Ok(4))
    ) && &buf == b"ping"
}

// Outbounds and inbounds added to and removed from a running instance.
#[cfg(all(
    feature = "inbound-socks",
    feature = "outbound-socks",
    feature = "outbound-direct",
    feature = "outbound-tryall"
))]
#[test]
fn components_are_added_and_removed_while_running() -> anyhow::Result<()> {
    common::retry_port_clash(|| {
        let [port, extra_port] = common::free_ports();
        components_are_added_and_removed(port, extra_port)
    })
}

/// The test above, with the instance's inbound on `port` and the one added
/// on `extra_port`.
#[allow(dead_code)]
fn components_are_added_and_removed(port: u16, extra_port: u16) -> anyhow::Result<()> {
    let config = serde_json::json!({
        "inbounds": [{ "type": "socks", "listen": "127.0.0.1", "listen_port": port }],
        "outbounds": [{ "type": "direct" }, { "type": "direct", "tag": "routed" }],
        "route": { "rules": [{ "domain": ["example.com"], "outbound": "routed" }] }
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let ids = common::run_sail_instances(&rt, vec![config.to_string()])?;
    let id = ids[0];

    // Fails with an error rather than a panic, so that the instance is shut
    // down either way.
    let result = rt.block_on(async {
        let (echo_addr, echo) = common::run_tcp_echo_server("127.0.0.1:0").await?;
        tokio::spawn(echo);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let manager = sail::runtime_manager(id)
            .ok_or_else(|| anyhow::anyhow!("the instance is not running"))?;
        let sess = sail::session::Session {
            destination: sail::session::SocksAddr::from(echo_addr),
            ..Default::default()
        };

        // Inbounds.
        anyhow::ensure!(
            !relayed(extra_port, &sess).await,
            "nothing listens on {} yet",
            extra_port
        );
        manager
            .add_inbound(inbound(serde_json::json!({
                "type": "socks", "tag": "extra", "listen": "127.0.0.1", "listen_port": extra_port
            })))
            .await?;
        anyhow::ensure!(relayed(extra_port, &sess).await, "the added inbound serves");
        let taken = manager
            .add_inbound(inbound(serde_json::json!({
                "type": "socks", "tag": "again", "listen": "127.0.0.1", "listen_port": extra_port
            })))
            .await;
        anyhow::ensure!(taken.is_err(), "a port in use fails the add");
        manager.remove_inbound("extra").await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        anyhow::ensure!(
            !relayed(extra_port, &sess).await,
            "the removed inbound stops"
        );
        anyhow::ensure!(relayed(port, &sess).await, "the others go on");

        // Outbounds.
        manager
            .add_outbound(outbound(serde_json::json!({
                "type": "tryall", "tag": "group", "outbounds": ["direct"]
            })))
            .await?;
        let err = manager.remove_outbound("direct").await.unwrap_err();
        anyhow::ensure!(
            err.to_string().contains("[group] is built on it"),
            "an outbound another is built on stays: {}",
            err
        );
        let err = manager.remove_outbound("routed").await.unwrap_err();
        anyhow::ensure!(
            err.to_string().contains("the routing uses it"),
            "an outbound the routing uses stays: {}",
            err
        );
        manager.remove_outbound("group").await?;
        let err = manager.remove_outbound("group").await.unwrap_err();
        anyhow::ensure!(err.to_string().contains("does not exist"), "{}", err);
        anyhow::Ok(())
    });
    for id in ids {
        assert!(sail::shutdown(id));
    }
    result
}
