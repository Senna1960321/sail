//! What turns a configured inbound or outbound into a handler.
//!
//! Every protocol registers a factory under its protocol name, and the
//! managers look the name up instead of knowing each protocol themselves.
//! Which factories exist is decided in one place, `crate::include`, so that
//! adding a protocol touches that list and the protocol's own directory and
//! nothing else.

use crate::runtime::resource::{HotResource, ResourceUpdate};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::app::SyncDnsClient;
use crate::runtime::scope::{TaskClass, TaskScope};
use crate::runtime::RuntimeEnv;
use crate::transport::layers::{self, Blocks, InboundBlocks, OutboundBlocks, OutboundLayering};
use anyhow::{anyhow, Result};
use futures::future::AbortHandle;

use super::{AnyInboundHandler, AnyOutboundHandler};

/// Factories by protocol name.
pub struct Registry<F> {
    kind: &'static str,
    factories: HashMap<&'static str, F>,
}

impl<F> Registry<F> {
    pub fn new(kind: &'static str) -> Self {
        Self {
            kind,
            factories: HashMap::new(),
        }
    }

    /// Registers `factory` under `protocol`.
    ///
    /// Panics if the name is taken: two protocols answering to one name is a
    /// mistake in the build, not in anyone's configuration.
    pub fn register(&mut self, protocol: &'static str, factory: F) {
        if self.factories.insert(protocol, factory).is_some() {
            panic!("{} protocol \"{}\" registered twice", self.kind, protocol);
        }
    }

    /// `protocol` as it was registered, if it was.
    pub fn name(&self, protocol: &str) -> Option<&'static str> {
        self.factories
            .get_key_value(protocol)
            .map(|(name, _)| *name)
    }

    pub fn get(&self, protocol: &str) -> Option<&F> {
        self.factories.get(protocol)
    }

    /// Looks up `protocol`, failing with an error that names the offending
    /// inbound or outbound.
    pub fn require(&self, tag: &str, protocol: &str) -> Result<&F> {
        self.get(protocol).ok_or_else(|| {
            anyhow!(
                "[{}] {}: unknown protocol \"{}\" (not supported, or not compiled into this build)",
                tag,
                self.kind,
                protocol,
            )
        })
    }
}

pub use crate::config::model::{parse_options, Options};

/// Every handler a factory is being built into, keyed by tag.
pub type Handlers<H> = HashMap<String, H>;

/// For a factory that depends on nothing.
pub fn no_dependencies(_tag: &str, _options: &Options) -> Result<Vec<String>> {
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------
// Outbounds
// ---------------------------------------------------------------------------

pub type OutboundRegistry = Registry<OutboundFactory>;

/// Builds one outbound protocol.
pub struct OutboundFactory {
    /// Tags of the outbounds this one is built on. Each must exist, and is
    /// built first.
    pub dependencies: fn(&str, &Options) -> Result<Vec<String>>,
    pub build: fn(&mut OutboundContext<'_>) -> Result<AnyOutboundHandler>,
    /// Whether outbounds with this protocol and identical options may
    /// share one handler instead of each building their own.
    pub shareable: bool,
    /// The shared blocks it can be configured with. They are taken out of
    /// its options before `dependencies` and `build` see them, and applied
    /// around what `build` returns.
    pub blocks: Blocks,
    /// Whether the blocks are applied to the protocol's connections rather
    /// than around its handler: `build` gets them as a `Connector`
    /// (`OutboundContext::connector`), and what it returns is used as is;
    /// by its options and blocks.
    pub over_connector: fn(&Options, &OutboundBlocks) -> bool,
    /// Checks its options against its blocks, for protocols whose options
    /// only make sense over some layerings.
    pub check: fn(&str, &Options, &OutboundBlocks) -> Result<()>,
    /// The ALPN the protocol speaks over TLS directly under it, from its
    /// options, for a `tls.alpn` left unset: empty for none, the TLS
    /// client's own then. See `OutboundBlocks::protocol_alpn`.
    pub alpn: fn(&Options) -> &'static [&'static str],
}

impl OutboundFactory {
    /// A protocol that stands on its own.
    pub fn standalone(build: fn(&mut OutboundContext<'_>) -> Result<AnyOutboundHandler>) -> Self {
        Self {
            dependencies: no_dependencies,
            build,
            shareable: true,
            blocks: Blocks::NONE,
            over_connector: |_, _| false,
            check: |_, _, _| Ok(()),
            alpn: |_| &[],
        }
    }

    /// A protocol built out of other outbounds.
    pub fn composite(
        dependencies: fn(&str, &Options) -> Result<Vec<String>>,
        build: fn(&mut OutboundContext<'_>) -> Result<AnyOutboundHandler>,
    ) -> Self {
        Self {
            dependencies,
            build,
            shareable: false,
            blocks: Blocks::NONE,
            over_connector: |_, _| false,
            check: |_, _, _| Ok(()),
            alpn: |_| &[],
        }
    }

    pub fn with_blocks(mut self, blocks: Blocks) -> Self {
        self.blocks = blocks;
        self
    }

    /// Its blocks make its connections, see `over_connector`.
    pub fn over_connector(mut self) -> Self {
        self.over_connector = |_, _| true;
        self
    }

    /// Its blocks make its connections where `when` says, see
    /// `over_connector`.
    pub fn over_connector_when(mut self, when: fn(&Options, &OutboundBlocks) -> bool) -> Self {
        self.over_connector = when;
        self
    }

    /// Speaks `alpn` over TLS directly under it, see `alpn`.
    pub fn with_alpn(mut self, alpn: fn(&Options) -> &'static [&'static str]) -> Self {
        self.alpn = alpn;
        self
    }

    /// Checks its options against its blocks with `check`.
    pub fn checked_by(mut self, check: fn(&str, &Options, &OutboundBlocks) -> Result<()>) -> Self {
        self.check = check;
        self
    }
}

/// What an outbound factory is given to build with.
pub struct OutboundContext<'a> {
    pub tag: &'a str,
    /// Its `type`.
    pub protocol: &'a str,
    pub options: &'a Options,
    pub dns_client: &'a SyncDnsClient,
    /// How this outbound opens its sockets: what it asks to have dialled
    /// through `connect_addr` comes with it, and a handler that dials by
    /// itself dials with it.
    pub dialer: crate::net::Dialer,
    /// The instance's tuning and host.
    pub env: &'a RuntimeEnv,
    /// Tasks the handler spawned, aborted when the outbounds are replaced.
    pub abort_handles: &'a mut Vec<AbortHandle>,
    /// The class of the tasks what is built runs: `Essential` for the
    /// configuration's own, `Contained` for a provider's members, whose
    /// failure takes that member down and leaves the instance running.
    pub task_class: TaskClass,
    /// For endpoints: whether inbound routing from the tunnel is disabled.
    pub endpoint_outbound_only: bool,
    #[cfg(feature = "outbound-select")]
    pub selectors: &'a mut crate::app::outbound::Selectors,
    #[cfg(feature = "plugin")]
    pub external_handlers: &'a mut crate::app::outbound::plugin::ExternalHandlers,
    /// What groups take members from besides their outbounds.
    #[cfg(feature = "outbound-provider")]
    pub providers: &'a mut crate::protocol::group::merge::Sources,
    /// Where a group that tests its members puts its checker.
    #[cfg(any(
        feature = "outbound-urltest",
        feature = "outbound-load-balance",
        feature = "outbound-fallback"
    ))]
    pub(crate) checkers: &'a mut crate::app::outbound::Checkers,
    handlers: &'a Handlers<AnyOutboundHandler>,
    /// The instance's outbounds, by tag, once they are built: what a
    /// host's outbound dials through (`embed::Via`).
    pub(crate) outbounds: crate::net::dial::Outbounds,
    /// Its blocks, which make its connections when it is built
    /// `over_connector`.
    blocks: &'a OutboundBlocks,
}

impl OutboundContext<'_> {
    /// This outbound's options, read into its protocol's options type.
    pub fn options<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        parse_options("outbound", self.tag, self.options)
    }

    /// The outbound `tag`, which must be one of this outbound's
    /// dependencies.
    pub fn handler(&self, tag: &str) -> Result<AnyOutboundHandler> {
        dependency(self.handlers, "outbound", self.tag, tag)
    }

    /// The outbounds `tags`, which must be among this outbound's
    /// dependencies. There may be none.
    pub fn actors(&self, tags: &[String]) -> Result<Vec<AnyOutboundHandler>> {
        tags.iter().map(|tag| self.handler(tag)).collect()
    }

    /// Whether its blocks put TLS (or REALITY) under it.
    pub fn has_tls(&self) -> bool {
        self.blocks.has_tls()
    }

    /// Whether that TLS is REALITY's.
    pub fn has_reality(&self) -> bool {
        self.blocks.has_reality()
    }

    /// The connections its blocks make, for a factory built
    /// `over_connector`.
    pub fn connector(&mut self) -> Result<layers::Connector> {
        layers::Connector::new(self.blocks, self.layering())
    }

    /// The connections its blocks make with TLS run last, telling what it
    /// negotiated, for a factory built `over_connector`: see
    /// `layers::TlsConnector`.
    pub fn tls_connector(&mut self, fallback_alpn: &str) -> Result<layers::TlsConnector> {
        layers::TlsConnector::new(self.blocks, self.layering(), fallback_alpn)
    }

    fn layering(&mut self) -> OutboundLayering<'_> {
        OutboundLayering {
            tag: self.tag,
            options: self.options,
            dns_client: self.dns_client,
            abort_handles: &mut *self.abort_handles,
            dialer: self.dialer.clone(),
            env: self.env,
        }
    }

    /// The server this outbound dials, from its `server` and
    /// `server_port`, which a detour lets it leave out: see
    /// `layers::server_address`.
    pub fn server(&self, server: Option<String>, port: Option<u16>) -> Result<(String, u16)> {
        layers::server_address(self.tag, server, port, &self.dialer)
    }

    /// Like `actors`, for a group that needs at least one member.
    pub fn members(&self, tags: &[String]) -> Result<Vec<AnyOutboundHandler>> {
        non_empty("outbound", self.tag, self.actors(tags)?)
    }
}

/// The state outbound factories build into, kept by the outbound manager.
pub struct OutboundBuildState<'a> {
    pub dns_client: &'a SyncDnsClient,
    /// What outbounds dial with where their dial fields leave off.
    pub dial_defaults: &'a crate::net::DialDefaults,
    pub env: &'a RuntimeEnv,
    /// Built already, besides those built here; they may be depended on.
    pub handlers: &'a mut Handlers<AnyOutboundHandler>,
    /// The tasks each outbound's handler spawned.
    pub abort_handles: &'a mut HashMap<String, Vec<AbortHandle>>,
    /// The outbounds each outbound is built on.
    pub dependencies: &'a mut HashMap<String, Vec<String>>,
    /// The endpoints built, besides their outbounds in `handlers`.
    pub endpoints: &'a mut HashMap<String, EndpointEntry>,
    #[cfg(feature = "outbound-select")]
    pub selectors: &'a mut crate::app::outbound::Selectors,
    #[cfg(feature = "plugin")]
    pub external_handlers: &'a mut crate::app::outbound::plugin::ExternalHandlers,
    /// What groups take members from besides their outbounds.
    #[cfg(feature = "outbound-provider")]
    pub providers: &'a mut crate::protocol::group::merge::Sources,
    /// The checkers of the groups that test their members.
    #[cfg(any(
        feature = "outbound-urltest",
        feature = "outbound-load-balance",
        feature = "outbound-fallback"
    ))]
    pub(crate) checkers: &'a mut crate::app::outbound::Checkers,
}

/// What `build_outbounds` builds one of.
enum Buildable<'a> {
    Outbound(&'a crate::config::model::Outbound, &'a OutboundFactory),
    Endpoint(&'a crate::config::model::Endpoint, &'a EndpointFactory),
}

/// The outbounds that take sing-box's `network`, `tcp` or `udp`: the one
/// network they carry, the other refused. Both when unset.
const ONE_NETWORK: &[&str] = &["shadowsocks", "socks", "trojan", "vless", "vmess"];

/// The groups that take `disable_udp`, a sail extension (Mihomo's
/// `disable-udp`): they carry TCP alone, whatever member they pick.
const DISABLE_UDP: &[&str] = &["selector", "urltest", "fallback", "load-balance", "smart"];

/// The fields of `o` that the registry takes, not its protocol.
fn registry_fields(protocol: &str) -> &'static [&'static str] {
    match () {
        _ if ONE_NETWORK.contains(&protocol) => &["network"],
        _ if DISABLE_UDP.contains(&protocol) => &["disable_udp"],
        _ => &[],
    }
}

/// The `network` of `o`, checked, or its `disable_udp`: whether it carries
/// TCP alone (true) or UDP alone (false); None for both.
fn one_network(o: &crate::config::model::Outbound) -> Result<Option<bool>> {
    if DISABLE_UDP.contains(&o.protocol.as_str()) {
        return match o.options.get("disable_udp") {
            None => Ok(None),
            Some(serde_json::Value::Bool(disable)) => Ok(disable.then_some(true)),
            Some(other) => Err(anyhow!(
                "[{}] outbound: disable_udp: {} is not a boolean",
                o.tag,
                other
            )),
        };
    }
    if !ONE_NETWORK.contains(&o.protocol.as_str()) {
        return Ok(None);
    }
    match o.options.get("network").map(|n| n.as_str()) {
        None => Ok(None),
        Some(Some("tcp")) => Ok(Some(true)),
        Some(Some("udp")) => Ok(Some(false)),
        Some(Some("")) => Ok(None),
        Some(_) => Err(anyhow!(
            "[{}] outbound: network: {} is neither tcp nor udp",
            o.tag,
            o.options["network"]
        )),
    }
}

/// What `build_outbounds` hands back besides what it builds into its
/// state.
#[derive(Default)]
pub struct BuiltOutbounds {
    /// The running sides of the endpoints built, by tag, to start: the
    /// instance's at its start, a provider's members with `start_member`.
    pub servers: Vec<(String, AnyEndpointServer)>,
}

/// Builds every outbound in `outbounds` and every endpoint in
/// `endpoints`, each after the ones it is built on, into `state`, where
/// they may be built on the outbounds already there. Their tasks are
/// essential: `build_outbounds_as` builds a provider's members.
pub fn build_outbounds(
    registry: &OutboundRegistry,
    endpoint_registry: &EndpointRegistry,
    outbounds: &[crate::config::model::Outbound],
    endpoints: &[crate::config::model::Endpoint],
    state: OutboundBuildState<'_>,
) -> Result<BuiltOutbounds> {
    build_outbounds_as(
        TaskClass::Essential,
        registry,
        endpoint_registry,
        outbounds,
        endpoints,
        state,
    )
}

/// `build_outbounds`, with what is built running tasks of `class`.
pub fn build_outbounds_as(
    class: TaskClass,
    registry: &OutboundRegistry,
    endpoint_registry: &EndpointRegistry,
    outbounds: &[crate::config::model::Outbound],
    endpoints: &[crate::config::model::Endpoint],
    state: OutboundBuildState<'_>,
) -> Result<BuiltOutbounds> {
    let env = state.env;
    let outbound_nodes = outbounds.iter().map(|o| {
        let factory = crate::embed::kinds::outbound_factory(registry, env, &o.tag, &o.protocol)?;
        // `network` and `disable_udp` are the registry's, not the protocol's.
        one_network(o)?;
        let mut own = o.options.clone();
        for field in registry_fields(&o.protocol) {
            own.remove(*field);
        }
        let (options, blocks) = factory.blocks.split(&own);
        let mut blocks = OutboundBlocks::parse(&o.tag, &blocks)?;
        blocks.protocol_alpn((factory.alpn)(&options));
        (factory.check)(&o.tag, &options, &blocks)?;
        let mut dependencies = (factory.dependencies)(&o.tag, &options)?;
        dependencies.extend(blocks.dial.detour.clone());
        Ok(Node {
            tag: &o.tag,
            dependencies,
            item: (Buildable::Outbound(o, factory), options, blocks),
        })
    });
    let endpoint_nodes = endpoints.iter().map(|e| {
        let factory = endpoint_registry.require(&e.tag, &e.protocol)?;
        let (options, blocks) = factory.blocks.split(&e.options);
        let blocks = OutboundBlocks::parse(&e.tag, &blocks)?;
        let mut dependencies = (factory.dependencies)(&e.tag, &options)?;
        dependencies.extend(blocks.dial.detour.clone());
        Ok(Node {
            tag: &e.tag,
            dependencies,
            item: (Buildable::Endpoint(e, factory), options, blocks),
        })
    });
    let nodes = outbound_nodes
        .chain(endpoint_nodes)
        .collect::<Result<Vec<_>>>()?;

    // Outbounds with identical options share a handler, see
    // `OutboundFactory::shareable`.
    let mut shared: Vec<(&str, &str, &Options)> = Vec::new();
    let existing: HashSet<String> = state.handlers.keys().cloned().collect();
    let mut built = BuiltOutbounds::default();

    in_dependency_order(
        "outbound",
        nodes,
        &existing,
        |(buildable, options, blocks), dependencies| {
            let (outbound, factory) = match buildable {
                Buildable::Outbound(outbound, factory) => (outbound, factory),
                Buildable::Endpoint(endpoint, factory) => {
                    state
                        .dependencies
                        .insert(endpoint.tag.clone(), dependencies);
                    let mut tasks = Vec::new();
                    let detour = match &blocks.dial.detour {
                        Some(detour) => Some(dependency(
                            state.handlers,
                            "endpoint",
                            &endpoint.tag,
                            detour,
                        )?),
                        None => None,
                    };
                    let mut ctx = OutboundContext {
                        tag: &endpoint.tag,
                        protocol: &endpoint.protocol,
                        options: &options,
                        dns_client: state.dns_client,
                        dialer: blocks.dialer(
                            &endpoint.tag,
                            &endpoint.protocol,
                            state.dial_defaults,
                            detour,
                        )?,
                        env: state.env,
                        abort_handles: &mut tasks,
                        task_class: class,
                        endpoint_outbound_only: endpoint.outbound_only,
                        #[cfg(feature = "outbound-select")]
                        selectors: state.selectors,
                        #[cfg(feature = "plugin")]
                        external_handlers: state.external_handlers,
                        #[cfg(feature = "outbound-provider")]
                        providers: state.providers,
                        #[cfg(any(
                            feature = "outbound-urltest",
                            feature = "outbound-load-balance",
                            feature = "outbound-fallback"
                        ))]
                        checkers: state.checkers,
                        handlers: state.handlers,
                        outbounds: state.dial_defaults.env.outbounds.clone(),
                        blocks: &blocks,
                    };
                    let endpoint_built = (factory.build)(&mut ctx)?;
                    state
                        .handlers
                        .insert(endpoint.tag.clone(), endpoint_built.outbound);
                    state.abort_handles.insert(endpoint.tag.clone(), tasks);
                    built
                        .servers
                        .push((endpoint.tag.clone(), endpoint_built.server.clone()));
                    state.endpoints.insert(
                        endpoint.tag.clone(),
                        EndpointEntry {
                            config: endpoint.clone(),
                            server: endpoint_built.server,
                        },
                    );
                    return Ok(());
                }
            };
            state
                .dependencies
                .insert(outbound.tag.clone(), dependencies);
            if factory.shareable {
                if let Some((tag, _, _)) = shared.iter().find(|(_, protocol, options)| {
                    *protocol == outbound.protocol && *options == &outbound.options
                }) {
                    let handler = state.handlers[*tag].clone();
                    state.handlers.insert(outbound.tag.clone(), handler);
                    return Ok(());
                }
            }
            let mut tasks = Vec::new();
            let detour = match &blocks.dial.detour {
                Some(detour) => Some(dependency(
                    state.handlers,
                    "outbound",
                    &outbound.tag,
                    detour,
                )?),
                None => None,
            };
            let dialer = blocks.dialer(
                &outbound.tag,
                &outbound.protocol,
                state.dial_defaults,
                detour,
            )?;
            let over_connector = (factory.over_connector)(&options, &blocks);
            let mut ctx = OutboundContext {
                tag: &outbound.tag,
                protocol: &outbound.protocol,
                options: &options,
                dns_client: state.dns_client,
                dialer: dialer.clone(),
                env: state.env,
                abort_handles: &mut tasks,
                task_class: class,
                endpoint_outbound_only: false,
                #[cfg(feature = "outbound-select")]
                selectors: state.selectors,
                #[cfg(feature = "plugin")]
                external_handlers: state.external_handlers,
                #[cfg(feature = "outbound-provider")]
                providers: state.providers,
                #[cfg(any(
                    feature = "outbound-urltest",
                    feature = "outbound-load-balance",
                    feature = "outbound-fallback"
                ))]
                checkers: state.checkers,
                handlers: state.handlers,
                outbounds: state.dial_defaults.env.outbounds.clone(),
                blocks: &blocks,
            };
            let core = (factory.build)(&mut ctx)?;
            let handler = if over_connector {
                core
            } else {
                layers::outbound(
                    core,
                    &blocks,
                    OutboundLayering {
                        tag: &outbound.tag,
                        options: &options,
                        dns_client: state.dns_client,
                        abort_handles: &mut tasks,
                        dialer,
                        env: state.env,
                    },
                )?
            };
            let handler = match one_network(outbound)? {
                Some(tcp) => super::outbound::one_network(handler, tcp),
                None => handler,
            };
            state.handlers.insert(outbound.tag.clone(), handler);
            state.abort_handles.insert(outbound.tag.clone(), tasks);
            if factory.shareable {
                shared.push((&outbound.tag, &outbound.protocol, &outbound.options));
            }
            Ok(())
        },
    )?;
    Ok(built)
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

pub type EndpointRegistry = Registry<EndpointFactory>;

/// Builds one endpoint protocol: an outbound and an inbound under one tag.
///
/// It is built with the outbounds, in one dependency order with them, for
/// outbounds may be built on it and it on them (`detour`). Its inbound
/// side is started with the instance, once there is a dispatcher to
/// route what comes in.
pub struct EndpointFactory {
    /// Tags of the outbounds this one is built on.
    pub dependencies: fn(&str, &Options) -> Result<Vec<String>>,
    pub build: fn(&mut OutboundContext<'_>) -> Result<BuiltEndpoint>,
    /// The shared blocks it can be configured with; see
    /// `OutboundFactory::blocks`. They are handed to `build`, not applied
    /// around what it returns.
    pub blocks: Blocks,
}

impl EndpointFactory {
    pub fn new(
        dependencies: fn(&str, &Options) -> Result<Vec<String>>,
        build: fn(&mut OutboundContext<'_>) -> Result<BuiltEndpoint>,
    ) -> Self {
        Self {
            dependencies,
            build,
            blocks: Blocks::NONE,
        }
    }

    pub fn with_blocks(mut self, blocks: Blocks) -> Self {
        self.blocks = blocks;
        self
    }
}

/// What an endpoint factory builds.
pub struct BuiltEndpoint {
    pub outbound: AnyOutboundHandler,
    pub server: AnyEndpointServer,
}

/// An endpoint's running side: the inbound half, and whatever it shares
/// with the outbound half.
pub trait EndpointServer: Send + Sync {
    /// Whether this endpoint runs outbound-only without inbound routing.
    fn outbound_only(&self) -> bool {
        false
    }

    /// Starts the endpoint, routing what comes in through `dispatcher`. It
    /// runs until the returned future is dropped. Called once.
    fn start(
        &self,
        dispatcher: Arc<crate::app::dispatcher::Dispatcher>,
        nat_manager: Arc<crate::app::nat_manager::NatManager>,
    ) -> Result<crate::Runner>;

    /// Starts an outbound-only endpoint without attaching a dispatcher or
    /// NAT manager. Called once.
    fn start_outbound(&self) -> Result<crate::Runner> {
        Err(anyhow!("endpoint does not support outbound-only start"))
    }

    /// Arms a lazy start callback triggered on the first outbound dial.
    fn set_on_demand(&self, _trigger: Box<dyn FnOnce() + Send + Sync>) {}

    /// Stops the endpoint for good, at once: what it holds in the system
    /// (a socket, a stack) is let go of though its outbound is still held,
    /// and the outbound fails every dial from then on. It does not start
    /// again.
    fn stop(&self);
}

pub type AnyEndpointServer = Arc<dyn EndpointServer>;

/// Starts `server`, a provider's member, as contained work of `scope`:
/// its tasks are the scope's whichever task this is called on (a reload
/// on a host's own, outside every scope), and a panic in one of them ends
/// the member alone. It runs until the returned `MemberRun` is stopped or
/// dropped.
pub fn start_member(
    server: &AnyEndpointServer,
    dispatcher: Arc<crate::app::dispatcher::Dispatcher>,
    nat: Arc<crate::app::nat_manager::NatManager>,
    scope: &TaskScope,
) -> Result<MemberRun> {
    let handle = tokio::runtime::Handle::try_current()
        .map_err(|_| anyhow!("an endpoint is started within a runtime"))?;
    let started = if server.outbound_only() {
        server.start_outbound()?
    } else {
        server.start(dispatcher, nat)?
    };
    let (runner, abort) = futures::future::abortable(started);
    scope.spawn_on(&handle, "endpoint member", async move {
        let _ = runner.await;
    });
    Ok(MemberRun {
        server: server.clone(),
        abort,
    })
}

/// Starts an outbound-only provider member endpoint on `handle` within
/// `scope`, without holding or requiring a dispatcher or NAT manager.
pub fn start_outbound_member(
    server: &AnyEndpointServer,
    handle: &tokio::runtime::Handle,
    scope: &TaskScope,
) -> Result<MemberRun> {
    let (runner, abort) = futures::future::abortable(server.start_outbound()?);
    scope.spawn_on(handle, "endpoint member", async move {
        let _ = runner.await;
    });
    Ok(MemberRun {
        server: server.clone(),
        abort,
    })
}

/// A provider's member endpoint, running (`start_member`).
pub struct MemberRun {
    server: AnyEndpointServer,
    abort: AbortHandle,
}

impl MemberRun {
    /// Stops it: its tasks are aborted, and the endpoint stopped at once
    /// (`EndpointServer::stop`). As when it is dropped.
    pub fn stop(self) {
        drop(self)
    }

    /// Aborts its tasks, as a provider aborts a retired member's. The
    /// endpoint stops as they end.
    pub fn abort_handle(&self) -> AbortHandle {
        self.abort.clone()
    }
}

impl Drop for MemberRun {
    fn drop(&mut self) {
        self.abort.abort();
        self.server.stop();
    }
}

/// A built endpoint, as the outbound manager keeps it: its configuration,
/// to tell whether a reload changed it, and its running side.
#[derive(Clone)]
pub struct EndpointEntry {
    pub config: crate::config::model::Endpoint,
    pub server: AnyEndpointServer,
}

// ---------------------------------------------------------------------------
// Inbounds
// ---------------------------------------------------------------------------

pub type InboundRegistry = Registry<InboundFactory>;

/// Builds one inbound protocol.
pub struct InboundFactory {
    /// Tags of the inbounds this one is built on. Each must exist, and is
    /// built first.
    pub dependencies: fn(&str, &Options) -> Result<Vec<String>>,
    pub build: fn(&InboundContext<'_>) -> Result<AnyInboundHandler>,
    /// The shared blocks it can be configured with; see
    /// `OutboundFactory::blocks`. `detour` means nothing to an inbound.
    pub blocks: Blocks,
    /// Checks its options against its blocks; see `OutboundFactory::check`.
    pub check: fn(&str, &Options, &InboundBlocks) -> Result<()>,
    /// The ALPN its TLS offers, from its options, for a `tls.alpn` left
    /// unset; see `OutboundFactory::alpn`.
    pub alpn: fn(&Options) -> &'static [&'static str],
}

impl InboundFactory {
    /// A protocol that stands on its own.
    pub fn standalone(build: fn(&InboundContext<'_>) -> Result<AnyInboundHandler>) -> Self {
        Self {
            dependencies: no_dependencies,
            build,
            blocks: Blocks::NONE,
            check: |_, _, _| Ok(()),
            alpn: |_| &[],
        }
    }

    /// A protocol built out of other inbounds.
    pub fn composite(
        dependencies: fn(&str, &Options) -> Result<Vec<String>>,
        build: fn(&InboundContext<'_>) -> Result<AnyInboundHandler>,
    ) -> Self {
        Self {
            dependencies,
            build,
            blocks: Blocks::NONE,
            check: |_, _, _| Ok(()),
            alpn: |_| &[],
        }
    }

    pub fn with_blocks(mut self, blocks: Blocks) -> Self {
        debug_assert!(!blocks.detour, "an inbound cannot detour");
        self.blocks = blocks;
        self
    }

    /// Offers `alpn` over TLS directly under it, see `alpn`.
    pub fn with_alpn(mut self, alpn: fn(&Options) -> &'static [&'static str]) -> Self {
        self.alpn = alpn;
        self
    }

    /// Checks its options against its blocks with `check`.
    pub fn checked_by(mut self, check: fn(&str, &Options, &InboundBlocks) -> Result<()>) -> Self {
        self.check = check;
        self
    }
}

/// What an inbound factory is given to build with.
pub struct InboundContext<'a> {
    pub tag: &'a str,
    /// Its `type`.
    pub protocol: &'a str,
    /// Its bound `(listen, listen_port)`, when `listen_port` is configured and
    /// `listen` (defaulting to `127.0.0.1`) parses as an IP address.
    pub listen: Option<std::net::SocketAddr>,
    pub options: &'a Options,
    /// The instance's tuning and host.
    pub env: &'a RuntimeEnv,
    /// What the inbound dials with when it connects somewhere itself.
    pub dial: &'a crate::net::InstanceDial,
    pub(crate) state: &'a InboundState,
    #[cfg_attr(
        not(any(feature = "inbound-hysteria2", feature = "inbound-tuic")),
        allow(dead_code)
    )]
    updates: &'a std::cell::RefCell<Vec<ResourceUpdate>>,
    handlers: &'a Handlers<AnyInboundHandler>,
}

/// Listener-lifetime protocol state, separate from replaceable credentials.
/// Candidates borrow the same state without resetting or consuming it.
#[derive(Default)]
pub(crate) struct InboundState {
    #[cfg(feature = "inbound-shadowsocks")]
    pub(crate) shadowsocks_legacy:
        std::sync::OnceLock<HotResource<crate::protocol::shadowsocks::inbound::LegacyResources>>,
    #[cfg(feature = "inbound-shadowsocks")]
    pub(crate) shadowsocks_sessions:
        std::sync::OnceLock<Arc<crate::protocol::shadowsocks::inbound::Sessions>>,
    #[cfg(feature = "inbound-socks")]
    pub(crate) socks_associations:
        std::sync::OnceLock<Arc<crate::protocol::socks::inbound::Associations>>,
    #[cfg(feature = "inbound-shadowsocks")]
    pub(crate) shadowsocks:
        std::sync::OnceLock<HotResource<crate::protocol::shadowsocks::inbound::Resources>>,
    #[cfg(feature = "inbound-quic")]
    pub(crate) quic: std::sync::OnceLock<HotResource<crate::transport::quic::inbound::Resources>>,
    #[cfg(feature = "inbound-hysteria2")]
    pub(crate) hysteria2:
        std::sync::OnceLock<HotResource<crate::protocol::hysteria2::inbound::Resources>>,
    #[cfg(feature = "inbound-tuic")]
    pub(crate) tuic: std::sync::OnceLock<HotResource<crate::protocol::tuic::inbound::Resources>>,
    #[cfg(feature = "inbound-vmess")]
    pub(crate) vmess_replay:
        std::sync::OnceLock<std::sync::Arc<crate::protocol::vmess::inbound::ReplayFilter>>,
    #[cfg(feature = "inbound-reality")]
    pub(crate) reality_replay:
        std::sync::OnceLock<std::sync::Arc<crate::common::replay::ReplayCache>>,
    #[cfg(feature = "inbound-shadowtls")]
    pub(crate) shadowtls_replay:
        std::sync::OnceLock<std::sync::Arc<crate::common::replay::ReplayCache>>,
    /// The certificate `tls.self_signed` serves, kept across the reloads
    /// that rebuild the inbound in place: a reload drops the state of an
    /// inbound it replaces, and one built anew makes another.
    #[cfg(any(
        feature = "inbound-tls",
        feature = "inbound-quic",
        feature = "inbound-hysteria2",
        feature = "inbound-tuic"
    ))]
    pub(crate) self_signed: crate::transport::tls::self_signed::Slot,
}

impl InboundContext<'_> {
    /// Initial construction installs the first generation. Rebuilds only
    /// stage publication: no live credential changes during validation.
    #[cfg_attr(
        not(any(feature = "inbound-hysteria2", feature = "inbound-tuic")),
        allow(dead_code)
    )]
    pub(crate) fn resource<T: Send + Sync + 'static>(
        &self,
        slot: &std::sync::OnceLock<HotResource<T>>,
        candidate: Arc<T>,
    ) -> HotResource<T> {
        let resource = slot
            .get_or_init(|| HotResource::from_arc(candidate.clone()))
            .clone();
        let publish = resource.clone();
        self.updates
            .borrow_mut()
            .push(Box::new(move || publish.publish(candidate)));
        resource
    }
    /// This inbound's options, read into its protocol's options type.
    pub fn options<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        parse_options("inbound", self.tag, self.options)
    }

    /// The inbound `tag`, which must be one of this inbound's dependencies.
    pub fn handler(&self, tag: &str) -> Result<AnyInboundHandler> {
        dependency(self.handlers, "inbound", self.tag, tag)
    }

    /// The inbounds `tags`, which must be among this inbound's
    /// dependencies. There may be none.
    pub fn actors(&self, tags: &[String]) -> Result<Vec<AnyInboundHandler>> {
        tags.iter().map(|tag| self.handler(tag)).collect()
    }

    /// Like `actors`, for a composite that needs at least one member.
    pub fn members(&self, tags: &[String]) -> Result<Vec<AnyInboundHandler>> {
        non_empty("inbound", self.tag, self.actors(tags)?)
    }
}

/// Builds every inbound in `inbounds` whose protocol makes a handler, each
/// after the ones it is built on. Protocols in `listeners` are served by a
/// listener of their own rather than a handler, and are skipped.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_inbounds(
    registry: &InboundRegistry,
    inbounds: &[crate::config::model::Inbound],
    listeners: &[&str],
    env: &RuntimeEnv,
    dial: &crate::net::InstanceDial,
    handlers: &mut Handlers<AnyInboundHandler>,
    dependencies: &mut HashMap<String, Vec<String>>,
    states: &mut HashMap<String, std::sync::Arc<InboundState>>,
) -> Result<Vec<ResourceUpdate>> {
    let updates = std::cell::RefCell::new(Vec::new());
    let nodes = inbounds
        .iter()
        .filter(|i| !listeners.contains(&i.protocol.as_str()))
        .map(|i| {
            let factory = crate::embed::kinds::inbound_factory(registry, env, &i.tag, &i.protocol)?;
            let (options, blocks) = factory.blocks.split(&i.options);
            let mut blocks = InboundBlocks::parse(&i.tag, &blocks)?;
            blocks.protocol_alpn((factory.alpn)(&options));
            (factory.check)(&i.tag, &options, &blocks)?;
            let dependencies = (factory.dependencies)(&i.tag, &options)?;
            Ok(Node {
                tag: &i.tag,
                dependencies,
                item: (i, factory, options, blocks),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let existing: HashSet<String> = handlers.keys().cloned().collect();
    in_dependency_order(
        "inbound",
        nodes,
        &existing,
        |(inbound, factory, options, blocks), deps| {
            dependencies.insert(inbound.tag.clone(), deps);
            let listen = inbound.listen_port.and_then(|port| {
                inbound
                    .listen
                    .as_deref()
                    .unwrap_or("127.0.0.1")
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| std::net::SocketAddr::new(ip, port))
            });
            let ctx = InboundContext {
                tag: &inbound.tag,
                protocol: &inbound.protocol,
                listen,
                options: &options,
                env,
                dial,
                state: states.entry(inbound.tag.clone()).or_default(),
                updates: &updates,
                handlers,
            };
            let core = (factory.build)(&ctx)?;
            let handler = layers::inbound(core, &blocks, &ctx)?;
            handlers.insert(inbound.tag.clone(), handler);
            Ok(())
        },
    )?;
    Ok(updates.into_inner())
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

fn dependency<H: Clone>(handlers: &Handlers<H>, kind: &str, tag: &str, dep: &str) -> Result<H> {
    handlers.get(dep).cloned().ok_or_else(|| {
        anyhow!(
            "[{}] {}: [{}] is used but not declared as a dependency",
            tag,
            kind,
            dep
        )
    })
}

fn non_empty<H>(kind: &str, tag: &str, members: Vec<H>) -> Result<Vec<H>> {
    if members.is_empty() {
        return Err(anyhow!("[{}] {}: needs at least one actor", tag, kind));
    }
    Ok(members)
}

struct Node<'a, T> {
    tag: &'a str,
    dependencies: Vec<String>,
    item: T,
}

/// Runs `build` over `nodes` so that every node comes after the nodes it
/// depends on, keeping configuration order otherwise.
///
/// The graph is checked first: two nodes sharing a tag, a dependency on a
/// tag no node has, and a cycle are each an error, and nothing is built.
/// Builds `nodes`, each after those it depends on, which are among `nodes`
/// or `existing`, the ones built before.
fn in_dependency_order<T>(
    kind: &str,
    nodes: Vec<Node<'_, T>>,
    existing: &HashSet<String>,
    mut build: impl FnMut(T, Vec<String>) -> Result<()>,
) -> Result<()> {
    let mut known: HashSet<&str> = existing.iter().map(String::as_str).collect();
    for node in &nodes {
        if !known.insert(node.tag) {
            return Err(anyhow!("[{}] {}: tag used more than once", node.tag, kind));
        }
    }
    for node in &nodes {
        if let Some(missing) = node
            .dependencies
            .iter()
            .find(|d| !known.contains(d.as_str()))
        {
            return Err(anyhow!(
                "[{}] {}: depends on [{}], which does not exist",
                node.tag,
                kind,
                missing
            ));
        }
    }
    if let Some(cycle) = find_cycle(&nodes) {
        return Err(anyhow!(
            "{}s depend on each other in a cycle: {}",
            kind,
            cycle.join(" -> ")
        ));
    }

    // Acyclic with every dependency present, so each pass settles at least
    // one node.
    let mut settled: HashSet<String> = existing.clone();
    let mut pending = nodes;
    while !pending.is_empty() {
        let mut waiting = Vec::new();
        for node in pending {
            if node.dependencies.iter().all(|d| settled.contains(d)) {
                let tag = node.tag.to_owned();
                build(node.item, node.dependencies)?;
                settled.insert(tag);
            } else {
                waiting.push(node);
            }
        }
        pending = waiting;
    }
    Ok(())
}

/// A cycle among `nodes`, as the tags along it with the first repeated at
/// the end, if there is one.
fn find_cycle<T>(nodes: &[Node<'_, T>]) -> Option<Vec<String>> {
    let deps: HashMap<&str, &[String]> = nodes
        .iter()
        .map(|n| (n.tag, n.dependencies.as_slice()))
        .collect();

    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: HashMap<&str, Mark> = HashMap::new();

    fn visit<'a>(
        tag: &'a str,
        deps: &HashMap<&'a str, &'a [String]>,
        marks: &mut HashMap<&'a str, Mark>,
        path: &mut Vec<&'a str>,
    ) -> Option<Vec<String>> {
        match marks.get(tag) {
            Some(Mark::Done) => return None,
            Some(Mark::Visiting) => {
                let start = path
                    .iter()
                    .position(|t| *t == tag)
                    .expect("a tag being visited is on the path");
                let mut cycle: Vec<String> = path[start..].iter().map(|t| t.to_string()).collect();
                cycle.push(tag.to_owned());
                return Some(cycle);
            }
            None => {}
        }
        marks.insert(tag, Mark::Visiting);
        path.push(tag);
        for dep in deps.get(tag).copied().unwrap_or_default() {
            if let Some(cycle) = visit(dep.as_str(), deps, marks, path) {
                return Some(cycle);
            }
        }
        path.pop();
        marks.insert(tag, Mark::Done);
        None
    }

    for node in nodes {
        let mut path = Vec::new();
        if let Some(cycle) = visit(node.tag, &deps, &mut marks, &mut path) {
            return Some(cycle);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node<'a>(tag: &'a str, deps: &[&str]) -> Node<'a, &'a str> {
        Node {
            tag,
            dependencies: deps.iter().map(|d| d.to_string()).collect(),
            item: tag,
        }
    }

    fn order(nodes: Vec<Node<'_, &str>>) -> Result<Vec<String>> {
        order_onto(nodes, &[])
    }

    fn order_onto(nodes: Vec<Node<'_, &str>>, existing: &[&str]) -> Result<Vec<String>> {
        let existing = existing.iter().map(|t| t.to_string()).collect();
        let mut built = Vec::new();
        in_dependency_order("test", nodes, &existing, |tag, _| {
            built.push(tag.to_owned());
            Ok(())
        })?;
        Ok(built)
    }

    #[test]
    fn nodes_may_depend_on_those_built_before_but_not_take_their_tags() {
        let built = order_onto(vec![node("group", &["a"])], &["a"]).unwrap();
        assert_eq!(built, ["group"]);
        let err = order_onto(vec![node("a", &[])], &["a"]).unwrap_err();
        assert!(
            err.to_string().contains("tag used more than once"),
            "{}",
            err
        );
    }

    #[test]
    fn dependencies_come_first_and_config_order_is_kept_otherwise() {
        let built = order(vec![
            node("group", &["b", "a"]),
            node("a", &[]),
            node("outer", &["group"]),
            node("b", &[]),
        ])
        .unwrap();
        assert_eq!(built, ["a", "b", "group", "outer"]);
    }

    #[test]
    fn a_missing_dependency_is_an_error() {
        let err = order(vec![node("a", &[]), node("group", &["a", "nowhere"])]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "[group] test: depends on [nowhere], which does not exist"
        );
    }

    #[test]
    fn a_cycle_is_an_error_that_spells_out_the_cycle() {
        let err = order(vec![
            node("a", &[]),
            node("entry", &["x"]),
            node("x", &["y"]),
            node("y", &["z"]),
            node("z", &["x"]),
        ])
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "tests depend on each other in a cycle: x -> y -> z -> x"
        );
    }

    #[test]
    fn depending_on_itself_is_a_cycle() {
        let err = order(vec![node("a", &["a"])]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tests depend on each other in a cycle: a -> a"
        );
    }

    #[test]
    fn a_tag_used_twice_is_an_error() {
        let err = order(vec![node("a", &[]), node("a", &[])]).unwrap_err();
        assert_eq!(err.to_string(), "[a] test: tag used more than once");
    }

    #[test]
    fn an_unknown_protocol_names_the_tag() {
        let registry: OutboundRegistry = Registry::new("outbound");
        let err = registry.require("proxy-1", "nope").err().unwrap();
        let msg = err.to_string();
        assert!(msg.contains("[proxy-1]"), "{}", msg);
        assert!(msg.contains("\"nope\""), "{}", msg);
    }

    #[test]
    fn an_unknown_inbound_protocol_is_an_error_but_a_listener_is_not() {
        let inbound = |tag: &str, protocol: &str| crate::config::model::Inbound {
            protocol: protocol.to_string(),
            tag: tag.to_string(),
            listen: None,
            listen_port: None,
            udp_timeout: None,
            tcp_keep_alive: None,
            tcp_keep_alive_interval: None,
            disable_tcp_keep_alive: false,
            tcp_fast_open: false,
            udp_fragment: None,
            options: Options::new(),
        };
        let unknown = inbound("in-1", "no-such-protocol");
        let listener = inbound("tun-1", "tun");

        let mut handlers = Handlers::new();
        let registry: InboundRegistry = Registry::new("inbound");
        let env = RuntimeEnv::default();
        build_inbounds(
            &registry,
            std::slice::from_ref(&listener),
            &["tun"],
            &env,
            &Default::default(),
            &mut handlers,
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .unwrap();
        let err = build_inbounds(
            &registry,
            &[listener, unknown],
            &["tun"],
            &env,
            &Default::default(),
            &mut handlers,
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("[in-1]"), "{}", err);
    }

    #[test]
    #[should_panic(expected = "registered twice")]
    fn a_protocol_cannot_be_registered_twice() {
        fn build(_: &InboundContext<'_>) -> Result<AnyInboundHandler> {
            unreachable!()
        }
        let mut registry: InboundRegistry = Registry::new("inbound");
        registry.register("x", InboundFactory::standalone(build));
        registry.register("x", InboundFactory::standalone(build));
    }
}
