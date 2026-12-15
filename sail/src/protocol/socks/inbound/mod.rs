use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};

use crate::adapter::inbound::Handler;
use crate::adapter::registry::{InboundContext, InboundFactory, InboundRegistry};
use crate::adapter::AnyInboundHandler;
use serde_derive::Deserialize;

mod association;
mod datagram;
mod stream;

pub use association::Associations;
pub use stream::Handler as StreamHandler;

pub(crate) fn register(registry: &mut InboundRegistry) {
    registry.register("socks", InboundFactory::standalone(build));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocksInboundOptions {
    /// Clients must authenticate as one of these; anyone may connect when
    /// there are none, unless `require_auth` is set.
    #[serde(default)]
    users: Vec<SocksUser>,
    /// Whether clients not covered by `skip_auth_prefixes` must authenticate
    /// even when `users` is empty: a sail extension; `false` when unset.
    #[serde(default)]
    require_auth: bool,
    /// Whether SOCKS5 `UDP ASSOCIATE` is served: a sail extension; `true`
    /// when unset.
    #[serde(default)]
    udp: Option<bool>,
    /// The clients that go in without credentials, by the IP prefixes
    /// they connect from: Mihomo's `skip-auth-prefixes`, a sail extension.
    #[serde(default)]
    skip_auth_prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SocksUser {
    pub username: String,
    pub password: String,
}

/// The users by username, with their passwords.
///
/// A username may appear only once: which of two passwords would name the
/// user is otherwise ambiguous. RFC 1929 carries each in at most 255 bytes,
/// so a longer one could never authenticate.
pub(crate) fn users_by_name(
    tag: &str,
    users: Vec<SocksUser>,
    registry: &crate::user::UserRegistry,
    admission: Option<&crate::app::inbound::admission::Admission>,
) -> Result<crate::user::Passwords> {
    let mut map = HashMap::with_capacity(users.len());
    for user in users {
        if user.username.is_empty() || user.username.len() > 255 {
            return Err(anyhow!(
                "[{}] inbound: users: username \"{}\" must be 1 to 255 bytes",
                tag,
                user.username
            ));
        }
        if user.password.is_empty() || user.password.len() > 255 {
            return Err(anyhow!(
                "[{}] inbound: users: {}: password must be 1 to 255 bytes",
                tag,
                user.username
            ));
        }
        if map.contains_key(&user.username) {
            return Err(anyhow!(
                "[{}] inbound: users: username \"{}\" appears more than once",
                tag,
                user.username
            ));
        }
        let bound = match admission {
            Some(admission) => admission.bind_credential(
                registry,
                "socks",
                tag,
                Some(&user.username),
                &user.password,
            )?,
            None => registry.bind_named(Some(&user.username)),
        };
        map.insert(user.username, (user.password, bound));
    }
    Ok(map)
}

fn build(ctx: &InboundContext<'_>) -> Result<AnyInboundHandler> {
    let options: SocksInboundOptions = ctx.options()?;
    let users = users_by_name(
        ctx.tag,
        options.users,
        &ctx.env.users,
        ctx.env.admission.as_deref(),
    )?;
    let associations = ctx
        .state
        .socks_associations
        .get_or_init(Default::default)
        .clone();
    let skip_auth = crate::user::SkipAuth::new(ctx.tag, &options.skip_auth_prefixes)?;
    let stream = Arc::new(
        StreamHandler::new(users, associations, ctx.env.listen_mark)
            .requiring_auth(options.require_auth)
            .with_udp(options.udp.unwrap_or(true))
            .skipping_auth(skip_auth),
    );
    // No datagram handler: UDP ASSOCIATE binds a relay socket per
    // association, as RFC 1928 and sing-box do, and nothing is served on
    // the listen port's UDP.
    Ok(Arc::new(Handler::new(
        ctx.tag.to_owned(),
        Some(stream),
        None,
    )))
}
