//! The WireGuard endpoint: a [`WireGuard`](super::WireGuard) device whose
//! tunnel carries the userspace TCP/IP stack, as an outbound and an
//! inbound under one tag, configured as sing-box's WireGuard endpoint.
//!
//! ```text
//!             outbound: connect / send_udp          inbound: accepted / datagrams
//!                        \                             /
//!                         NativeRuntimeGroup (one shard)
//!                                 |  ChannelPacketIo
//!                    stack_in (bounded) ^   v stack_out (bounded)
//!                         pump_in task  |   |  pump_out task
//!                                       |   v
//!                         WireGuard shell: device (one mutex), recv and
//!                         timer tasks, over a Transport: a UDP socket or
//!                         a detour outbound's datagrams
//! ```
//!
//! Datagrams the stack delivers are replies to the outbound's UDP flows
//! when their destination is one of the local addresses the outbound
//! handed out, and datagrams from peers to route otherwise.

use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use lru::LruCache;
use sail_netstack::{BudgetProfile, ResourceLedger, RunnerConfig, UdpFlowToken};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::adapter::outbound::HandlerBuilder;
use crate::adapter::registry::{
    BuiltEndpoint, EndpointFactory, EndpointRegistry, EndpointServer, OutboundContext,
};
use crate::adapter::AnyOutboundHandler;
use crate::app::dispatcher::Dispatcher;
use crate::app::nat_manager::{NatManager, UdpPacket};
use crate::app::SyncDnsClient;
use crate::net::netstack::{
    ChannelPacketIo, NativeRuntimeControl, NativeRuntimeGroup, NativeUdpDatagram,
    NativeUdpReplyHandle,
};
use crate::net::network::NetworkChange;
use crate::net::Dialer;
use crate::runtime::options::{Netstack, NetstackBudget};
use crate::runtime::scope::{spawn_child_of, TaskClass};
use crate::session::{DatagramSource, Network, Session, SocksAddr};
use crate::transport::layers::Blocks;

use super::allowed_ips::AllowedIps;
use super::{Device, DeviceConfig, Transport, WireGuard};

mod options;
mod outbound;
mod transport;

pub use options::{Reserved, Settings, WireGuardOptions};
pub use transport::{DetourTransport, SocketTransport};

/// Packets queued between the tunnel and the stack, each way.
const PACKET_QUEUE: usize = 1024;
/// Packets the stack takes or gives at a time.
const PACKET_BATCH: usize = 64;
/// How long the stack keeps a UDP flow without traffic. The NAT sessions
/// the flows carry end sooner, by `udp_timeout`.
const STACK_UDP_IDLE: Duration = Duration::from_secs(10 * 60);
/// How long the outbound waits for the endpoint to be up, once it is
/// starting; one stopped fails it at once.
const START_WAIT: Duration = Duration::from_secs(10);

pub(crate) fn register(registry: &mut EndpointRegistry) {
    registry.register(
        "wireguard",
        EndpointFactory::new(crate::adapter::registry::no_dependencies, build)
            .with_blocks(Blocks::DIALER),
    );
}

fn build(ctx: &mut OutboundContext<'_>) -> Result<BuiltEndpoint> {
    let options: WireGuardOptions = ctx.options()?;
    let settings = Settings::parse(&options, ctx.dialer.detour().is_some())
        .map_err(|e| anyhow!("[{}] endpoint: {}", ctx.tag, e))?;
    let shared = Arc::new(
        Shared::new(
            ctx.tag,
            settings,
            ctx.dialer.clone(),
            ctx.dns_client.clone(),
            ctx.env.options.netstack.clone(),
            ctx.task_class,
        )
        .with_outbound_only(ctx.endpoint_outbound_only),
    );
    Ok(BuiltEndpoint {
        outbound: shared.outbound(),
        server: Arc::new(Server(shared)),
    })
}

/// What the outbound and inbound halves share.
struct Shared {
    tag: String,
    settings: Settings,
    /// Its sockets, or its detour's datagrams.
    dialer: Dialer,
    dns_client: SyncDnsClient,
    netstack: Netstack,
    /// The class of its tasks: a provider's member's are contained.
    class: TaskClass,
    outbound_only: bool,
    on_demand: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send + Sync>>>,
    started: AtomicBool,
    state: watch::Sender<State>,
    /// What the tunnel sends on, while it runs. Its lock orders a stop
    /// against the start binding it.
    bind: parking_lot::Mutex<Option<Arc<dyn Transport>>>,
    /// The last network change it was bound anew for.
    rebound: AtomicU64,
    /// What a test has it send on instead of a socket of its own.
    #[cfg(test)]
    test_transport: parking_lot::Mutex<Option<Arc<dyn Transport>>>,
}

/// Where an endpoint is, as its outbound sees it.
#[derive(Clone)]
enum State {
    /// Not up yet: a dial waits for it, up to `START_WAIT`.
    Starting,
    Running(Arc<Running>),
    /// Ended, however: a task of it ended or panicked, or it was stopped.
    /// It does not start again, and a dial fails at once.
    Stopped,
}

/// Stops the endpoint when its run ends, however it ends: returned,
/// failed, panicked or aborted.
struct StopOnDrop(Arc<Shared>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// A started endpoint, as the outbound uses it.
struct Running {
    control: NativeRuntimeControl,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    /// The outbound's UDP flows, by the local address the outbound handed
    /// each: replies to it go to the flow.
    flows: parking_lot::Mutex<HashMap<SocketAddr, FlowSender>>,
}

/// Where an outbound UDP flow's replies go: their source and payload.
type FlowSender = mpsc::Sender<(SocketAddr, Vec<u8>)>;

/// Outbound UDP flows use ports from the IANA dynamic range (RFC 6335).
const FIRST_PORT: u16 = 49_152;

impl Running {
    /// A local address on `ip` no outbound flow uses, whose replies go to
    /// `tx` until `release`d.
    fn bind(&self, ip: IpAddr, tx: FlowSender) -> io::Result<SocketAddr> {
        let mut flows = self.flows.lock();
        let span = u32::from(u16::MAX - FIRST_PORT) + 1;
        let start = rand::random::<u32>() % span;
        for offset in 0..span {
            let port = FIRST_PORT + ((start + offset) % span) as u16;
            let addr = SocketAddr::new(ip, port);
            if let std::collections::hash_map::Entry::Vacant(e) = flows.entry(addr) {
                e.insert(tx);
                return Ok(addr);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "every UDP port of the endpoint is in use",
        ))
    }

    fn release(&self, addr: &SocketAddr) {
        self.flows.lock().remove(addr);
    }

    /// The endpoint's address for talking to `remote`.
    fn local_for(&self, remote: IpAddr) -> Option<IpAddr> {
        match remote {
            IpAddr::V4(_) => self.v4.map(IpAddr::V4),
            IpAddr::V6(_) => self.v6.map(IpAddr::V6),
        }
    }
}

impl Shared {
    fn new(
        tag: &str,
        settings: Settings,
        dialer: Dialer,
        dns_client: SyncDnsClient,
        netstack: Netstack,
        class: TaskClass,
    ) -> Self {
        Shared {
            tag: tag.to_string(),
            settings,
            dialer,
            dns_client,
            netstack,
            class,
            outbound_only: false,
            on_demand: parking_lot::Mutex::new(None),
            started: AtomicBool::new(false),
            state: watch::Sender::new(State::Starting),
            bind: parking_lot::Mutex::new(None),
            rebound: AtomicU64::new(0),
            #[cfg(test)]
            test_transport: parking_lot::Mutex::new(None),
        }
    }

    fn with_outbound_only(mut self, outbound_only: bool) -> Self {
        self.outbound_only = outbound_only;
        self
    }

    /// The endpoint as an outbound.
    fn outbound(self: &Arc<Self>) -> AnyOutboundHandler {
        HandlerBuilder::default()
            .tag(self.tag.clone())
            .stream_handler(Arc::new(outbound::StreamHandler(self.clone())))
            .datagram_handler(Arc::new(outbound::DatagramHandler(self.clone())))
            .build()
    }

    /// Binds what the tunnel sends on anew, as sing-box's InterfaceUpdated
    /// does with updateBind; the peers' sessions go on over it. Both
    /// halves of the outbound hear of a change, which is acted on once.
    fn network_changed(&self, change: &NetworkChange) {
        if self.rebound.fetch_max(change.generation, Ordering::SeqCst) >= change.generation {
            return;
        }
        let Some(bind) = self.bind.lock().clone() else {
            return;
        };
        let tag = self.tag.clone();
        crate::runtime::scope::spawn("wireguard rebind", async move {
            match bind.rebind().await {
                Ok(()) => debug!("wireguard [{}]: bound anew", tag),
                Err(e) => error!("wireguard [{}]: update bind: {}", tag, e),
            }
        });
    }

    /// The running endpoint, once it is up; an error at once if it has
    /// stopped.
    async fn running(&self) -> io::Result<Arc<Running>> {
        let trigger = self.on_demand.lock().take();
        if let Some(trigger) = trigger {
            trigger();
        }
        let stopped = || {
            io::Error::new(
                io::ErrorKind::NotConnected,
                format!("endpoint [{}] stopped", self.tag),
            )
        };
        let mut rx = self.state.subscribe();
        let state =
            tokio::time::timeout(START_WAIT, rx.wait_for(|s| !matches!(s, State::Starting)))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!("endpoint [{}] is not running", self.tag),
                    )
                })?
                .map_err(|_| stopped())?;
        match &*state {
            State::Running(running) => Ok(running.clone()),
            _ => Err(stopped()),
        }
    }

    /// Stops it for good: what the tunnel sends on is closed and let go
    /// of, and the stack with the running state, whoever still holds the
    /// outbound; every dial fails from then on. Its tasks end as they are
    /// aborted, or as the stack and the tunnel they work on are gone.
    fn stop(&self) {
        let _ = self.on_demand.lock().take();
        let bind = {
            let mut bind = self.bind.lock();
            self.state.send_replace(State::Stopped);
            bind.take()
        };
        if let Some(bind) = bind {
            bind.close();
        }
    }

    fn address(&self, v4: bool) -> Option<IpAddr> {
        self.settings
            .address
            .iter()
            .map(|(ip, _)| *ip)
            .find(|ip| ip.is_ipv4() == v4)
    }

    /// Resolves the peers' hosts, again and again until they resolve: a
    /// peer without an address is not sent to.
    async fn resolve_peers(&self) -> Vec<Option<SocketAddr>> {
        let mut resolved = Vec::with_capacity(self.settings.peers.len());
        for peer in &self.settings.peers {
            let Some((host, port)) = &peer.server else {
                resolved.push(None);
                continue;
            };
            let mut delay = Duration::from_secs(1);
            let addr = loop {
                match self
                    .dns_client
                    .load_full()
                    .lookup_dial(host, self.dialer.resolve_spec())
                    .await
                {
                    Ok(ips) if !ips.is_empty() => {
                        // IPv4 first, unless IPv6 is all there is.
                        let ip = ips
                            .iter()
                            .find(|ip| ip.is_ipv4())
                            .or_else(|| ips.first())
                            .copied()
                            .expect("not empty");
                        break SocketAddr::new(ip, *port);
                    }
                    Ok(_) => warn!("wireguard [{}]: {} has no address", self.tag, host),
                    Err(e) => warn!("wireguard [{}]: resolving {}: {}", self.tag, host, e),
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            };
            resolved.push(Some(addr));
        }
        resolved
    }

    async fn transport(&self, peers: &[Option<SocketAddr>]) -> io::Result<Arc<dyn Transport>> {
        #[cfg(test)]
        if let Some(transport) = self.test_transport.lock().take() {
            return Ok(transport);
        }
        if self.dialer.detour().is_some() {
            let first = self
                .settings
                .peers
                .iter()
                .find_map(|p| p.server.clone())
                .map(|(host, port)| match host.parse::<IpAddr>() {
                    Ok(ip) => SocksAddr::Ip(SocketAddr::new(ip, port)),
                    Err(_) => SocksAddr::Domain(host, port),
                })
                .expect("checked: a detour has a peer to send to");
            return Ok(Arc::new(DetourTransport::new(
                &self.tag,
                self.dialer.clone(),
                self.dns_client.clone(),
                first,
            )));
        }
        let v6 = self.dialer.spec().ipv6 || peers.iter().flatten().any(|p| p.is_ipv6());
        let socket =
            SocketTransport::bind(self.settings.listen_port.unwrap_or(0), v6, &self.dialer).await?;
        info!(
            "wireguard [{}]: listening on udp {}",
            self.tag,
            socket.local_addr()?
        );
        Ok(Arc::new(socket))
    }

    fn runner_config(&self) -> RunnerConfig {
        let mtu = self.settings.mtu;
        let mut config = RunnerConfig::default();
        config.mtu = mtu;
        config.max_packet_size = config.max_packet_size.max(mtu);
        // Segments that fit the endpoint's MTU with the largest IP and TCP
        // headers and options, as the TUN inbound does.
        config.tcp.max_segment_payload_bytes = config
            .tcp
            .max_segment_payload_bytes
            .min(mtu.saturating_sub(sail_netstack::TCP_MAX_HEADER_BYTES));
        config.tcp.keepalive_idle_ms = Some(2 * 60 * 60 * 1_000);
        config.udp_idle_timeout_ms = STACK_UDP_IDLE.as_millis() as u64;
        config
    }

    async fn run(
        self: Arc<Self>,
        inbound: Option<(Arc<Dispatcher>, Arc<NatManager>)>,
    ) -> Result<()> {
        let _stop = StopOnDrop(self.clone());
        let peers = self.resolve_peers().await;
        let transport = self.transport(&peers).await?;
        {
            let mut bind = self.bind.lock();
            if matches!(*self.state.borrow(), State::Stopped) {
                transport.close();
                return Ok(());
            }
            *bind = Some(transport.clone());
        }

        let now = tokio::time::Instant::now().into_std();
        let mut device_config = DeviceConfig::new(*self.settings.private_key);
        device_config.mtu = self.settings.mtu;
        let mut device = Device::new(device_config, now);
        let mut users = AllowedIps::new();
        for (peer, endpoint) in self.settings.peers.iter().zip(&peers) {
            let mut config = peer.config.clone();
            config.endpoint = *endpoint;
            if let Some((dispatcher, _)) = &inbound {
                for &(ip, len) in &config.allowed_ips {
                    users.insert(ip, len, dispatcher.env().users.bind(&peer.name));
                }
            }
            device
                .add_peer(config)
                .map_err(|e| anyhow!("peer {}: {}", peer.name, e))?;
        }
        let (wg, mut from_tunnel) = WireGuard::spawn(device, transport, self.class);
        let tunnel_ended = wg.ended();

        let (stack_in_tx, stack_in_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
        let (stack_out_tx, mut stack_out_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE);
        let io = ChannelPacketIo::new(stack_in_rx, stack_out_tx, PACKET_BATCH);
        let profile = budget_profile(self.netstack.budget);
        let ledger = ResourceLedger::new(profile.budget())?;
        let flow_capacity = profile.budget().max_udp_flows;
        let (mut runtime, mut accepted, datagrams, udp_reply, mut control) =
            NativeRuntimeGroup::new(
                vec![io],
                ledger,
                self.runner_config(),
                self.netstack.command_channel_size,
                self.netstack.command_channel_size,
                self.netstack.udp_uplink_channel_size,
            )?;
        runtime.set_read_ahead(self.netstack.read_ahead << 10);

        let running = Arc::new(Running {
            control: control.clone(),
            v4: self.address(true).and_then(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            }),
            v6: self.address(false).and_then(|ip| match ip {
                IpAddr::V6(v6) => Some(v6),
                IpAddr::V4(_) => None,
            }),
            flows: parking_lot::Mutex::new(HashMap::new()),
        });
        // Not when a stop came meanwhile.
        let up = self.state.send_if_modified(|state| match state {
            State::Starting => {
                *state = State::Running(running.clone());
                true
            }
            _ => false,
        });
        if !up {
            return Ok(());
        }
        info!("wireguard [{}]: started", self.tag);

        let outbound_only = inbound.is_none();
        let (local_v4, local_v6) = (running.v4, running.v6);
        // Out of the tunnel, into the stack. The stack takes packets up to
        // its max_packet_size, so a peer with a larger MTU (a kernel peer at
        // 1420, to an endpoint at 1408) is fine.
        let pump_in = async move {
            while let Some(packet) = from_tunnel.recv().await {
                if outbound_only
                    && !allow_outbound_only_inbound_packet(&packet.packet, local_v4, local_v6)
                {
                    continue;
                }
                if stack_in_tx.send(packet.packet).await.is_err() {
                    return;
                }
            }
        };
        // Out of the stack, into the tunnel.
        let tag = self.tag.clone();
        let pump_out = async move {
            while let Some(packet) = stack_out_rx.recv().await {
                if let Err(e) = wg.send(&packet).await {
                    debug!("wireguard [{}]: a packet is dropped: {}", tag, e);
                }
            }
        };
        // Each on a task of its own, so that they run in parallel; the set
        // aborts them all when the endpoint stops, or is dropped. The end
        // of any, a panic caught among them, ends the endpoint.
        let class = self.class;
        let mut tasks = tokio::task::JoinSet::new();
        let stack_tag = self.tag.clone();
        spawn_child_of(class, &mut tasks, "wireguard stack", async move {
            match runtime.run().await {
                Ok(()) => {}
                // The tunnel's side ended first, as at a stop: that end is
                // told where it happens, not as the stack's failure.
                Err(e) if input_closed(&e) => {
                    debug!("wireguard [{}]: the stack's input closed", stack_tag)
                }
                Err(e) => error!("wireguard [{}]: the stack failed: {}", stack_tag, e),
            }
            "stack"
        });
        spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
            pump_in.await;
            "tunnel to stack"
        });
        spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
            pump_out.await;
            "stack to tunnel"
        });
        // The tunnel's receive and timer tasks are not the set's.
        spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
            tunnel_ended.await;
            "tunnel"
        });
        match inbound {
            Some((dispatcher, nat_manager)) => {
                let users = Arc::new(users);
                let accept_loop = {
                    let tag = self.tag.clone();
                    let users = users.clone();
                    let dispatcher = dispatcher.clone();
                    async move {
                        while let Some(conn) = accepted.recv().await {
                            let sess = Session {
                                network: Network::Tcp,
                                source: conn.connection.source,
                                local_addr: conn.connection.destination,
                                destination: SocksAddr::Ip(conn.connection.destination),
                                inbound_tag: tag.clone(),
                                user: users.lookup(conn.connection.source.ip()).cloned(),
                                ..Default::default()
                            };
                            let dispatcher = dispatcher.clone();
                            crate::runtime::scope::spawn("wireguard stream", async move {
                                dispatcher.dispatch_stream(sess, conn.stream).await;
                            });
                        }
                    }
                };
                let datagram_loop = handle_datagrams(
                    datagrams,
                    udp_reply,
                    self.tag.clone(),
                    running,
                    users,
                    nat_manager,
                    flow_capacity,
                );
                spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
                    accept_loop.await;
                    "accept"
                });
                spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
                    datagram_loop.await;
                    "datagrams"
                });
            }
            None => {
                let datagram_loop =
                    handle_datagrams_outbound_only(datagrams, accepted, udp_reply, running);
                spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
                    datagram_loop.await;
                    "datagrams"
                });
            }
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            let mut control = control.clone();
            let tag = self.tag.clone();
            spawn_child_of(class, &mut tasks, "wireguard endpoint task", async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if let Ok(s) = control.stats_snapshot().await {
                        debug!("wireguard [{}]: stack {:?}", tag, s.stack);
                    }
                }
            });
        }
        let stopped = tasks.join_next().await;
        self.stop();
        match &stopped {
            Some(Ok(what)) => warn!("wireguard [{}]: {} stopped", self.tag, what),
            Some(Err(e)) if e.is_panic() => warn!("wireguard [{}]: a task panicked", self.tag),
            _ => {}
        }
        if let Some(Ok(what)) = stopped {
            if what != "stack" {
                if let Err(e) = control.shutdown(0).await {
                    debug!("wireguard [{}]: stack shutdown failed: {}", self.tag, e);
                    let _ = control.abort().await;
                }
            }
        }
        tasks.shutdown().await;
        Ok(())
    }
}

const fn budget_profile(budget: NetstackBudget) -> BudgetProfile {
    match budget {
        NetstackBudget::Mobile => BudgetProfile::Mobile,
        NetstackBudget::Router => BudgetProfile::Router,
        NetstackBudget::Desktop => BudgetProfile::Desktop,
        NetstackBudget::Server => BudgetProfile::Server,
    }
}

/// The stack's datagrams: replies to the outbound's flows go to them, the
/// rest came from peers and is routed, as a TUN inbound's.
async fn handle_datagrams(
    mut uplink: mpsc::Receiver<NativeUdpDatagram>,
    mut reply: NativeUdpReplyHandle,
    inbound_tag: String,
    running: Arc<Running>,
    users: Arc<AllowedIps<crate::user::UserRef>>,
    nat_manager: Arc<NatManager>,
    flow_capacity: usize,
) {
    let (downlink_tx, mut downlink_rx) =
        mpsc::channel::<UdpPacket>(nat_manager.env().options.udp.downlink_channel_size);
    // Replies name a client and a source; the stack wants the flow token.
    let mut flows = LruCache::<(SocketAddr, SocketAddr), UdpFlowToken>::new(
        NonZeroUsize::new(flow_capacity).unwrap_or(NonZeroUsize::MIN),
    );
    loop {
        tokio::select! {
            datagram = uplink.recv() => {
                let Some(datagram) = datagram else { return };
                let outbound = running.flows.lock().get(&datagram.destination).cloned();
                if let Some(flow) = outbound {
                    // A full flow drops, as a socket's buffer would.
                    let _ = flow.try_send((datagram.source, datagram.payload.to_vec()));
                    continue;
                }
                flows.put((datagram.source, datagram.destination), datagram.token);
                let mut source = DatagramSource::new(datagram.source, None);
                source.user = users.lookup(datagram.source.ip()).cloned();
                let packet = UdpPacket::new(
                    datagram.payload.to_vec(),
                    SocksAddr::Ip(datagram.source),
                    SocksAddr::Ip(datagram.destination),
                );
                nat_manager
                    .send(None, &source, &inbound_tag, &downlink_tx, packet)
                    .await;
            }
            packet = downlink_rx.recv() => {
                let Some(packet) = packet else { return };
                let (SocksAddr::Ip(client), SocksAddr::Ip(source)) = (&packet.dst_addr, &packet.src_addr) else {
                    debug!("wireguard [{}]: a reply without addresses is dropped: {}", inbound_tag, packet);
                    continue;
                };
                let result = match flows.get(&(*client, *source)).copied() {
                    Some(token) => reply.send(token, *source, packet.data).await,
                    // From an address the client did not send to: a flow of
                    // its own, as a full-cone NAT would let through.
                    None => running
                        .control
                        .clone()
                        .send_udp(*source, *client, packet.data)
                        .await
                        .map(|(token, _)| {
                            flows.put((*client, *source), token);
                        }),
                };
                if let Err(e) = result {
                    debug!(
                        "wireguard [{}]: a reply to {} from {} failed to reach the stack: {}",
                        inbound_tag, client, source, e
                    );
                }
            }
        }
    }
}

/// Filters raw IP packets received from the WireGuard tunnel in
/// `outbound_only` mode: drops any packet not addressed to the endpoint's
/// own local tunnel IPv4/IPv6 address and any remote-initiated TCP `SYN`
/// (without `ACK`) or tiny TCP fragment that could obscure TCP flags.
fn allow_outbound_only_inbound_packet(
    packet: &[u8],
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return false;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return false;
            }
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if Some(dst) != local_v4 {
                return false;
            }
            let proto = packet[9];
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            let frag_offset = frag & 0x1fff;
            match proto {
                6 => {
                    if frag_offset == 0 {
                        if packet.len() < ihl + 14 {
                            return false;
                        }
                        let flags = packet[ihl + 13];
                        if (flags & 0x02) != 0 && (flags & 0x10) == 0 {
                            return false;
                        }
                        true
                    } else {
                        // Reject RFC 1858 tiny fragments overlapping the TCP flags byte.
                        frag_offset >= 2
                    }
                }
                1 | 17 => true,
                _ => false,
            }
        }
        6 => {
            if packet.len() < 40 {
                return false;
            }
            let Ok(dst_bytes) = <[u8; 16]>::try_from(&packet[24..40]) else {
                return false;
            };
            if Some(Ipv6Addr::from(dst_bytes)) != local_v6 {
                return false;
            }
            let mut next_hdr = packet[6];
            let mut offset = 40usize;
            for _ in 0..8 {
                match next_hdr {
                    // Hop-by-Hop, Routing, Destination Options
                    0 | 43 | 60 => {
                        if packet.len() < offset + 8 {
                            return false;
                        }
                        let hdr_len = (usize::from(packet[offset + 1]) + 1) * 8;
                        if packet.len() < offset + hdr_len {
                            return false;
                        }
                        next_hdr = packet[offset];
                        offset += hdr_len;
                    }
                    // IPv6 Fragment Header
                    44 => {
                        if packet.len() < offset + 8 {
                            return false;
                        }
                        let inner = packet[offset];
                        let frag_field =
                            u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                        let frag_offset = frag_field >> 3;
                        offset += 8;
                        if frag_offset != 0 {
                            if inner == 6 && frag_offset < 2 {
                                return false;
                            }
                            return matches!(inner, 6 | 17 | 58);
                        }
                        next_hdr = inner;
                    }
                    6 => {
                        if packet.len() < offset + 14 {
                            return false;
                        }
                        let flags = packet[offset + 13];
                        return !((flags & 0x02) != 0 && (flags & 0x10) == 0);
                    }
                    17 | 58 => return true,
                    _ => return false,
                }
            }
            false
        }
        _ => false,
    }
}

/// Outbound-only datagram loop: delivers replies solely to active outbound
/// UDP flows (`running.flows`) and drops unsolicited inbound traffic while
/// keeping `accepted` and `_reply` alive for the lifetime of the stack.
async fn handle_datagrams_outbound_only<A>(
    mut uplink: mpsc::Receiver<NativeUdpDatagram>,
    mut accepted: mpsc::Receiver<A>,
    _reply: NativeUdpReplyHandle,
    running: Arc<Running>,
) {
    loop {
        tokio::select! {
            datagram = uplink.recv() => {
                let Some(datagram) = datagram else { return };
                let outbound = running.flows.lock().get(&datagram.destination).cloned();
                if let Some(flow) = outbound {
                    let _ = flow.try_send((datagram.source, datagram.payload.to_vec()));
                }
            }
            Some(conn) = accepted.recv() => {
                drop(conn);
            }
        }
    }
}

/// The endpoint's running side, started with the instance.
struct Server(Arc<Shared>);

impl Server {
    fn start_with(
        &self,
        inbound: Option<(Arc<Dispatcher>, Arc<NatManager>)>,
    ) -> Result<crate::Runner> {
        if self.0.started.swap(true, Ordering::SeqCst) {
            return Err(anyhow!("started already"));
        }
        let shared = self.0.clone();
        Ok(Box::pin(async move {
            let tag = shared.tag.clone();
            // On a task of its own, which is aborted when the runner is
            // dropped.
            let mut task = tokio::task::JoinSet::new();
            spawn_child_of(
                shared.class,
                &mut task,
                "wireguard endpoint",
                shared.run(inbound),
            );
            if let Some(Ok(Err(e))) = task.join_next().await {
                error!("wireguard [{}]: {:#}", tag, e);
            }
        }))
    }
}

impl EndpointServer for Server {
    fn outbound_only(&self) -> bool {
        self.0.outbound_only
    }

    fn start(
        &self,
        dispatcher: Arc<Dispatcher>,
        nat_manager: Arc<NatManager>,
    ) -> Result<crate::Runner> {
        if self.0.outbound_only {
            self.start_with(None)
        } else {
            self.start_with(Some((dispatcher, nat_manager)))
        }
    }

    fn start_outbound(&self) -> Result<crate::Runner> {
        self.start_with(None)
    }

    fn set_on_demand(&self, trigger: Box<dyn FnOnce() + Send + Sync>) {
        let mut slot = self.0.on_demand.lock();
        if !self.0.started.load(Ordering::SeqCst)
            && !matches!(*self.0.state.borrow(), State::Stopped)
        {
            *slot = Some(trigger);
        }
    }

    fn stop(&self) {
        self.0.stop();
    }
}

/// Whether the stack ended because the packets into it stopped: the
/// tunnel's side of the channel was dropped, not a fault of the stack.
fn input_closed(e: &sail_netstack::RunnerError) -> bool {
    matches!(e, sail_netstack::RunnerError::Io(error) if error.kind() == io::ErrorKind::BrokenPipe)
}

#[cfg(test)]
mod tests {
    /// The stack's input closing, as at a stop, is no failure of the stack;
    /// another I/O error is.
    #[test]
    fn the_stack_s_input_closing_is_no_failure() {
        let closed = sail_netstack::RunnerError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "packet input closed",
        ));
        assert!(input_closed(&closed));
        let other = sail_netstack::RunnerError::Io(io::Error::other("bad packet"));
        assert!(!input_closed(&other));
    }

    use std::sync::atomic::AtomicUsize;

    use async_trait::async_trait;

    use super::*;
    use crate::adapter::registry::{start_member, AnyEndpointServer};
    use crate::net::network::ChangeReason;
    use crate::runtime::scope::TaskScope;

    /// Counts its rebinds.
    #[derive(Default)]
    struct Counting(AtomicUsize);

    #[async_trait]
    impl Transport for Counting {
        async fn send_to(&self, _datagram: &[u8], _dst: SocketAddr) -> io::Result<()> {
            Ok(())
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }

        async fn rebind(&self) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Panics on a send, as a bug would; receives nothing.
    struct PanicsOnSend;

    #[async_trait]
    impl Transport for PanicsOnSend {
        async fn send_to(&self, _datagram: &[u8], _dst: SocketAddr) -> io::Result<()> {
            panic!("a bug in the transport")
        }

        async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    /// An endpoint's options, its peer's with `peer` added.
    fn options(peer: serde_json::Value) -> serde_json::Value {
        let mut options = serde_json::json!({
            "address": ["10.0.0.2/32"],
            "private_key": "YFf6vyGG0nAu8ZlKIYO7nZbcfdd2dbmodt1XRkcCdU4=",
            "peers": [{
                "address": "127.0.0.1",
                "port": 51820,
                "public_key": "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=",
                "allowed_ips": ["0.0.0.0/0"],
            }],
        });
        for (key, value) in peer.as_object().unwrap() {
            options["peers"][0][key] = value.clone();
        }
        options
    }

    fn dns() -> SyncDnsClient {
        crate::app::dns::DnsClient::new(
            &crate::config::Dns::default(),
            Default::default(),
            &Default::default(),
        )
        .unwrap()
        .into_shared()
    }

    /// An endpoint of tasks of `class`, sending on `transport`.
    fn shared_on(
        class: TaskClass,
        peer: serde_json::Value,
        transport: Arc<dyn Transport>,
    ) -> Arc<Shared> {
        let options: WireGuardOptions = serde_json::from_value(options(peer)).unwrap();
        let shared = Arc::new(Shared::new(
            "wg",
            Settings::parse(&options, false).unwrap(),
            Dialer::system(),
            dns(),
            Netstack::default(),
            class,
        ));
        *shared.test_transport.lock() = Some(transport);
        shared
    }

    fn shared() -> Arc<Shared> {
        shared_on(
            TaskClass::Essential,
            serde_json::json!({}),
            Arc::new(Counting::default()),
        )
    }

    /// What an instance routes with, and the instance, to keep.
    fn routing() -> (
        crate::app::instance::Instance,
        Arc<Dispatcher>,
        Arc<NatManager>,
    ) {
        let config = crate::config::Config::from_json("{}").unwrap();
        let instance = crate::app::instance::Instance::build(
            &config,
            Vec::new(),
            Arc::default(),
            Arc::default(),
        )
        .unwrap();
        let dispatcher = instance.dispatcher.clone();
        let nat = Arc::new(NatManager::new(dispatcher.clone(), &[]));
        (instance, dispatcher, nat)
    }

    /// Waits up to 5 s for the endpoint's state to be as `is` says.
    async fn until(shared: &Shared, is: impl FnMut(&State) -> bool) {
        let mut state = shared.state.subscribe();
        tokio::time::timeout(Duration::from_secs(5), state.wait_for(is))
            .await
            .expect("in time")
            .unwrap();
    }

    /// The error a TCP dial through `outbound` fails with, and how long it
    /// took.
    async fn dial(outbound: &AnyOutboundHandler) -> (io::Error, Duration) {
        let sess = Session {
            destination: SocksAddr::Ip("10.0.0.9:80".parse().unwrap()),
            ..Default::default()
        };
        let started = tokio::time::Instant::now();
        match outbound.stream().unwrap().handle(&sess, None, None).await {
            Ok(_) => panic!("dialed"),
            Err(e) => (e, started.elapsed()),
        }
    }

    fn change(generation: u64) -> NetworkChange {
        NetworkChange {
            generation,
            reason: ChangeReason::DefaultInterface,
            old: Arc::default(),
            new: Arc::default(),
        }
    }

    /// The rebinds once `n` are done, and after a moment more.
    async fn rebinds(bind: &Counting, n: usize) -> usize {
        for _ in 0..100 {
            if bind.0.load(Ordering::SeqCst) >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        bind.0.load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_network_change_rebinds_the_tunnel_once() {
        let shared = shared();
        let outbound = shared.outbound();
        // Not running: nothing to rebind.
        outbound.network_changed(&change(1));

        let bind = Arc::new(Counting::default());
        *shared.bind.lock() = Some(bind.clone());
        // Both halves of the outbound hear of it.
        outbound.network_changed(&change(2));
        assert_eq!(rebinds(&bind, 1).await, 1);
        outbound.network_changed(&change(2));
        assert_eq!(rebinds(&bind, 1).await, 1);
        outbound.network_changed(&change(3));
        assert_eq!(rebinds(&bind, 2).await, 2);
    }

    /// A provider's member whose timer task panics (a contained one, not
    /// in the endpoint's own set of tasks) stops, and fails a dial at once;
    /// the scope counts the panic and goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_s_panic_stops_it_alone() {
        let scope = TaskScope::default();
        // The timer sends the first keepalive's handshake at once.
        let shared = shared_on(
            TaskClass::Contained,
            serde_json::json!({ "persistent_keepalive_interval": 25 }),
            Arc::new(PanicsOnSend),
        );
        let server: AnyEndpointServer = Arc::new(Server(shared.clone()));
        let (_instance, dispatcher, nat) = routing();
        let run = start_member(&server, dispatcher, nat, &scope).unwrap();
        until(&shared, |s| matches!(s, State::Stopped)).await;
        assert_eq!(scope.faults(), 1);
        assert!(scope.failure().is_none(), "{:?}", scope.failure());
        let (e, took) = dial(&shared.outbound()).await;
        assert!(e.to_string().contains("endpoint [wg] stopped"), "{}", e);
        assert!(took < Duration::from_millis(100), "{:?}", took);
        run.stop();
    }

    /// The configuration's endpoints are essential: the same panic fails
    /// the instance.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_configured_endpoint_s_panic_fails_the_instance() {
        let scope = TaskScope::default();
        let shared = shared_on(
            TaskClass::Essential,
            serde_json::json!({ "persistent_keepalive_interval": 25 }),
            Arc::new(PanicsOnSend),
        );
        let (_instance, dispatcher, nat) = routing();
        let runner = Server(shared.clone()).start(dispatcher, nat).unwrap();
        scope.spawn_essential("endpoint", runner);
        tokio::time::timeout(Duration::from_secs(5), scope.failed())
            .await
            .expect("failed in time");
        let why = scope.failure().unwrap();
        assert!(why.contains("[wireguard timer] panicked"), "{}", why);
        assert_eq!(scope.faults(), 0);
        scope.stop(Duration::from_secs(2)).await;
    }

    /// A stopped member lets its port go at once, though its outbound is
    /// still held, as a connection or a group holds it. The port is the
    /// one the member says it is bound to: a bind of the same port by the
    /// test does not tell on Windows, where it may succeed beside it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_member_frees_its_port() {
        let options: WireGuardOptions =
            serde_json::from_value(options(serde_json::json!({}))).unwrap();
        let shared = Arc::new(Shared::new(
            "p/wg",
            Settings::parse(&options, false).unwrap(),
            Dialer::system(),
            dns(),
            Netstack::default(),
            TaskClass::Contained,
        ));
        let server: AnyEndpointServer = Arc::new(Server(shared.clone()));
        let outbound = shared.outbound();

        let (_instance, dispatcher, nat) = routing();
        let scope = TaskScope::default();
        let run = start_member(&server, dispatcher, nat, &scope).unwrap();
        // Up, on a port of its own.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let bound = loop {
            let bound = shared
                .bind
                .lock()
                .as_ref()
                .and_then(|bind| bind.local_addr());
            if let Some(bound) = bound {
                break bound;
            }
            assert!(tokio::time::Instant::now() < deadline, "never bound");
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_ne!(bound.port(), 0);
        // Taken while it runs: its own address cannot be bound again.
        // (Not asked of Windows, where a probe by binding did not tell.)
        #[cfg(not(windows))]
        assert!(std::net::UdpSocket::bind(bound).is_err());

        run.stop();
        let started = tokio::time::Instant::now();
        assert!(shared.bind.lock().is_none(), "it still holds its socket");
        let deadline = started + Duration::from_secs(1);
        while std::net::UdpSocket::bind(bound).is_err() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "port {} is still taken",
                bound.port()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        eprintln!("the port was free in {:?}", started.elapsed());
        let (e, _) = dial(&outbound).await;
        assert!(e.to_string().contains("endpoint [p/wg] stopped"), "{}", e);
        drop(outbound);
    }

    /// A member not started yet has a dial wait for it; one stopped fails
    /// a dial at once, not after `START_WAIT`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_member_fails_a_dial_at_once() {
        let shared = shared_on(
            TaskClass::Contained,
            serde_json::json!({}),
            Arc::new(Counting::default()),
        );
        let outbound = shared.outbound();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), dial(&outbound))
                .await
                .is_err(),
            "not started: the dial waits"
        );
        let server: AnyEndpointServer = Arc::new(Server(shared.clone()));
        let (_instance, dispatcher, nat) = routing();
        let scope = TaskScope::default();
        let run = start_member(&server, dispatcher.clone(), nat.clone(), &scope).unwrap();
        until(&shared, |s| matches!(s, State::Running(_))).await;
        run.stop();
        let (e, took) = dial(&outbound).await;
        assert!(e.to_string().contains("endpoint [wg] stopped"), "{}", e);
        assert!(took < Duration::from_millis(100), "{:?}", took);
        assert!(server.start(dispatcher, nat).is_err(), "started once");
    }

    /// A UDP session through the endpoint is recorded as going out through
    /// its stack, which a change of network leaves be; a TCP dial that
    /// fails records nothing. (`test_wireguard_endpoint` has a TCP
    /// connection through it survive a move.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_through_it_is_recorded_as_through_its_stack() {
        use crate::net::dial::{BoundInterface, Egress};

        let shared = shared_on(
            TaskClass::Contained,
            serde_json::json!({}),
            Arc::new(Counting::default()),
        );
        let outbound = shared.outbound();
        let server: AnyEndpointServer = Arc::new(Server(shared.clone()));
        let (_instance, dispatcher, nat) = routing();
        let scope = TaskScope::default();
        let run = start_member(&server, dispatcher, nat, &scope).unwrap();
        until(&shared, |s| matches!(s, State::Running(_))).await;

        let sess = Session {
            destination: SocksAddr::Ip("10.0.0.9:53".parse().unwrap()),
            ..Default::default()
        };
        let _datagram = outbound
            .datagram()
            .unwrap()
            .handle(&sess, None)
            .await
            .unwrap();
        assert_eq!(
            sess.state.get::<BoundInterface>().get(),
            Some(Egress::Tunnel {
                endpoint: "wg".into()
            })
        );
        // No peer answers: the dial fails, and is not recorded as one.
        let failed = Session {
            destination: SocksAddr::Ip("10.0.0.9:80".parse().unwrap()),
            ..Default::default()
        };
        assert!(outbound
            .stream()
            .unwrap()
            .handle(&failed, None, None)
            .await
            .is_err());
        assert_eq!(failed.state.get::<BoundInterface>().get(), None);
        run.stop();
    }

    /// A member started from a task outside every scope, as a host's
    /// reload is, runs in the scope it is given: the scope's stop ends it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_runs_in_the_scope_it_is_given() {
        assert!(TaskScope::current().is_none());
        let shared = shared_on(
            TaskClass::Contained,
            serde_json::json!({}),
            Arc::new(Counting::default()),
        );
        let server: AnyEndpointServer = Arc::new(Server(shared.clone()));
        let (_instance, dispatcher, nat) = routing();
        let scope = TaskScope::default();
        let run = start_member(&server, dispatcher, nat, &scope).unwrap();
        until(&shared, |s| matches!(s, State::Running(_))).await;
        let tasks = scope.tasks();
        for name in ["endpoint member", "wireguard recv", "wireguard timer"] {
            assert!(tasks.iter().any(|(n, _)| *n == name), "{:?}", tasks);
        }
        let report = scope.stop(Duration::from_secs(2)).await;
        assert!(report.clean(), "{:?}", report);
        until(&shared, |s| matches!(s, State::Stopped)).await;
        drop(run);
    }

    #[test]
    fn outbound_only_filter_drops_inbound_syn_and_foreign_destinations() {
        let local_v4 = Some(Ipv4Addr::new(10, 77, 0, 2));
        let v6_ip = "fd77::2".parse::<Ipv6Addr>().unwrap();
        let local_v6 = Some(v6_ip);

        let v4_tcp = |dst: [u8; 4], flags: u8, frag_word: u16| -> Vec<u8> {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[6..8].copy_from_slice(&frag_word.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&[10, 77, 0, 1]);
            pkt[16..20].copy_from_slice(&dst);
            pkt[33] = flags;
            pkt
        };

        // Inbound SYN without ACK to local tunnel IP is dropped.
        assert!(!allow_outbound_only_inbound_packet(
            &v4_tcp([10, 77, 0, 2], 0x02, 0),
            local_v4,
            local_v6
        ));
        // SYN+ACK and ACK replies to local tunnel IP are allowed.
        assert!(allow_outbound_only_inbound_packet(
            &v4_tcp([10, 77, 0, 2], 0x12, 0),
            local_v4,
            local_v6
        ));
        assert!(allow_outbound_only_inbound_packet(
            &v4_tcp([10, 77, 0, 2], 0x10, 0),
            local_v4,
            local_v6
        ));
        // Foreign LAN/loopback destination IPs are dropped even for ACK/UDP.
        assert!(!allow_outbound_only_inbound_packet(
            &v4_tcp([192, 168, 1, 1], 0x10, 0),
            local_v4,
            local_v6
        ));
        assert!(!allow_outbound_only_inbound_packet(
            &v4_tcp([127, 0, 0, 1], 0x12, 0),
            local_v4,
            local_v6
        ));
        // Tiny TCP fragments overlapping the flags byte (offset 1) are dropped.
        assert!(!allow_outbound_only_inbound_packet(
            &v4_tcp([10, 77, 0, 2], 0x10, 1),
            local_v4,
            local_v6
        ));

        // IPv6 inbound SYN without ACK (including behind Hop-by-Hop ext header) is dropped.
        let mut v6_syn = vec![0u8; 68];
        v6_syn[0] = 0x60;
        v6_syn[6] = 0; // Hop-by-Hop
        v6_syn[24..40].copy_from_slice(&v6_ip.octets());
        v6_syn[40] = 6; // Next header: TCP
        v6_syn[41] = 0; // 8-byte ext header
        v6_syn[48 + 13] = 0x02; // SYN
        assert!(!allow_outbound_only_inbound_packet(
            &v6_syn, local_v4, local_v6
        ));
        v6_syn[48 + 13] = 0x12; // SYN+ACK
        assert!(allow_outbound_only_inbound_packet(
            &v6_syn, local_v4, local_v6
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn on_demand_outbound_member_does_not_bind_until_first_dial() {
        use crate::adapter::registry::start_outbound_member;

        let options: WireGuardOptions =
            serde_json::from_value(options(serde_json::json!({}))).unwrap();
        let shared = Arc::new(
            Shared::new(
                "p/lazy-wg",
                Settings::parse(&options, false).unwrap(),
                Dialer::system(),
                dns(),
                Netstack::default(),
                TaskClass::Contained,
            )
            .with_outbound_only(true),
        );
        let server: AnyEndpointServer = Arc::new(Server(shared.clone()));
        assert!(server.outbound_only());
        let scope = TaskScope::default();
        let handle = tokio::runtime::Handle::current();
        let run_slot: Arc<std::sync::Mutex<Option<crate::adapter::registry::MemberRun>>> =
            Arc::new(std::sync::Mutex::new(None));
        {
            let server_for_cb = server.clone();
            let scope_for_cb = scope.clone();
            let run_slot_cb = run_slot.clone();
            server.set_on_demand(Box::new(move || {
                let started =
                    start_outbound_member(&server_for_cb, &handle, &scope_for_cb).unwrap();
                *run_slot_cb.lock().unwrap() = Some(started);
            }));
        }
        // Unselected: no socket bound and not started yet.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!shared.started.load(Ordering::SeqCst));
        assert!(shared.bind.lock().is_none());

        // First outbound UDP session triggers lazy start and binds the socket.
        let sess = Session {
            destination: SocksAddr::Ip("10.0.0.9:53".parse().unwrap()),
            ..Default::default()
        };
        let _datagram = shared
            .outbound()
            .datagram()
            .unwrap()
            .handle(&sess, None)
            .await
            .unwrap();
        assert!(shared.started.load(Ordering::SeqCst));
        assert!(shared.bind.lock().is_some());

        let _ = run_slot.lock().unwrap().take();
        let _ = scope.stop(Duration::from_secs(2)).await;
    }
}
