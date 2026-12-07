//! Clash / Mihomo's YAML, read as Mihomo 1.19 reads it, lowered to sail's
//! model: the same configuration sing-box's JSON reads into.
//!
//! What Mihomo takes and sail does not implement is sorted out as for
//! sing-box's JSON: an error when ignoring it would route or secure traffic
//! otherwise, else a warning. Unlike sing-box, Mihomo passes over a field it
//! does not know, and templates lean on that, keeping anchors under keys of
//! their own; sail warns of such a field, but for one holding an anchor.
//!
//! Where sail does what Mihomo does otherwise, and the configuration cannot
//! say it: a proxy without `udp: true` carries UDP too, where in Mihomo UDP
//! to it passes to the next rule.

use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};

use super::model::Config;

mod dns;
mod fields;
mod general;
mod group;
mod hosts;
mod listeners;
mod node;
/// The rule-sets rules name, which Surge's rules name too.
pub(in crate::config) mod provider;
mod proxy;
mod proxy_provider;
mod rule;
mod sniffer;
/// What outbound providers read.
#[cfg(feature = "outbound-provider")]
pub(crate) mod subscription;
mod tun;

use fields::Fields;

/// Reads a Clash / Mihomo configuration.
pub fn parse(s: &str) -> Result<Config> {
    parse_in(s, None)
}

/// Reads a Mihomo profile whose providers' paths stay in `home`, the data
/// directory, as Mihomo keeps them in its own.
pub fn parse_in(s: &str, home: Option<&std::path::Path>) -> Result<Config> {
    let root = node::parse(s)?;
    let holders = node::anchor_holders(s);
    let mut doc = Fields::typed(root, "")?;
    let mut warnings = Vec::new();
    let mut out = Lowered {
        home: home.map(std::path::Path::to_path_buf),
        ..Default::default()
    };
    let fake_ip = tun::fake_ip_address(&mut doc);
    general::lower(&mut doc, &mut out, &mut warnings)?;
    let proxies = proxy::lower(&mut doc, &mut out, &mut warnings)?;
    let providers = proxy_provider::lower(&mut doc, &mut out, &mut warnings)?;
    let groups = group::lower(&mut doc, &proxies, &providers, &mut out, &mut warnings)?;
    let mut sets = provider::lower(&mut doc, &groups, &mut out, &mut warnings)?;
    let hosts = hosts::read(&mut doc, &mut warnings)?;
    dns::lower(&mut doc, &groups, &mut sets, &mut out, &mut warnings)?;
    hosts.apply(&mut out)?;
    let mut listeners = listeners::lower(&mut doc, &groups, &mut out, &mut warnings)?;
    sets.set_inbounds(listeners.kinds.clone());
    let tun_listeners = std::mem::take(&mut listeners.tuns);
    rule::lower(&mut doc, &groups, &mut sets, &mut out, &mut warnings)?;
    listeners.apply(&mut out);
    sniffer::lower(&mut doc, &mut sets, &mut out, &mut warnings)?;
    tun::lower(
        &mut doc,
        fake_ip,
        tun_listeners,
        &mut sets,
        &mut out,
        &mut warnings,
    )?;
    // Before every other rule, sniffing among them.
    if let Some(rule) = listeners::lan_rule(&out) {
        out.rules.push_front(rule);
    }
    out.rule_sets.extend(sets.into_geo_sets(out.geo_update));
    out.apply_keep_alive(&mut warnings);
    out.apply_user_agent();
    doc.finish(general::TOP, |key| holders.contains(key), &mut warnings)?;

    // Its inline rules' adjacent lines were merged as they were lowered,
    // each still told and numbered as itself; a lowering's own, never a
    // native configuration.
    let (value, told) = out.into_json();
    let mut config: Config = serde_path_to_error::deserialize(value).map_err(|e| {
        anyhow!(
            "{}: {} (as sail reads it)",
            super::inline::original(&super::model::path(&e), &told),
            e.inner()
        )
    })?;
    for endpoint in &mut config.endpoints {
        endpoint.outbound_only = true;
    }
    config
        .validate()
        .map_err(|e| anyhow!("{}", super::inline::original(&format!("{:#}", e), &told)))?;
    super::inline::attach(&mut config.route.rules, told);
    config.warnings = warnings;
    Ok(config)
}

/// A line of a classical rule-provider, a Clash rule without its target,
/// as a rule-set's rule.
#[cfg(feature = "rule-set")]
pub(crate) fn headless(line: &str) -> Result<super::rule_set::HeadlessRule> {
    let rule = rule::headless(line)?;
    serde_json::from_value(Value::Object(rule)).map_err(|e| anyhow!("{}", e))
}

/// The `payload`, or `rules`, of a YAML rule-provider.
#[cfg(feature = "rule-set")]
pub(crate) fn payload(s: &str) -> Result<Vec<String>> {
    let mut doc = Fields::typed(node::parse(s)?, "")?;
    let payload = doc.strings("payload")?;
    if !payload.is_empty() {
        return Ok(payload);
    }
    doc.strings("rules")
}

/// What a warning of a field this platform refuses says, and sail takes
/// elsewhere: the registry measures it as supported, wherever it runs.
pub(crate) const NOT_ON_THIS_PLATFORM: &str = "not on this platform";

/// The configuration being built, in sing-box's shape.
#[derive(Default)]
pub struct Lowered {
    /// Where a provider's `path` must stay: the data directory, Mihomo's
    /// home; none when not read for a host, which keeps paths relative.
    pub home: Option<std::path::PathBuf>,
    pub log: Map<String, Value>,
    pub dns: Map<String, Value>,
    pub inbounds: Vec<Value>,
    pub outbounds: Vec<Value>,
    pub endpoints: Vec<Value>,
    pub outbound_providers: Vec<Value>,
    /// The route rules, merged as they are lowered.
    pub(in crate::config) rules: super::inline::Rules,
    pub rule_sets: Vec<Value>,
    pub route: Map<String, Value>,
    /// Mihomo's `mode`, which the Clash API may change.
    pub mode: Option<String>,
    /// The Clash API's fields, but its mode.
    pub clash_api: Map<String, Value>,
    /// What is kept across restarts, as `profile` says.
    pub cache_file: Option<Map<String, Value>>,
    /// The users of `authentication`, which listeners take too.
    pub authentication: Vec<Value>,
    /// The inbounds that authenticate as `authentication` says, which
    /// `lan-allowed-ips` and `lan-disallowed-ips` keep to.
    pub lan_inbounds: Vec<String>,
    /// `lan-allowed-ips`, unless it allows everyone.
    pub lan_allowed: Option<Vec<String>>,
    pub lan_disallowed: Vec<String>,
    /// `skip-auth-prefixes`: who goes in without `authentication`.
    pub skip_auth: Vec<String>,
    /// The TCP keepalive fields every outbound that dials and every
    /// listener takes: `keep-alive-idle` and the like.
    pub keep_alive: Map<String, Value>,
    /// How often the GEOIP and GEOSITE rule-sets are downloaded again:
    /// `geo-update-interval`, with `geo-auto-update`.
    pub geo_update: Option<std::time::Duration>,
    /// The dial fields every outbound that dials takes besides:
    /// `tcp-concurrent`.
    pub outbound_dial: Map<String, Value>,
    /// `ntp`, enabled.
    pub ntp: Option<Value>,
    /// The listen fields every inbound that listens takes besides:
    /// `inbound-tfo`.
    pub inbound_listen: Map<String, Value>,
    /// `unified-delay`, for the groups that test their members.
    pub unified_delay: bool,
    /// `global-ua`: the User-Agent of every download.
    pub user_agent: Option<String>,
}

impl Lowered {
    /// Sets `keep_alive` on each outbound that dials (a direct one, or one
    /// with a server) and each inbound that listens, where it sets none of
    /// its own. A provider's proxies, read as it runs, keep sail's
    /// default, which `warnings` tells.
    fn apply_keep_alive(&mut self, warnings: &mut Vec<String>) {
        if self.keep_alive.is_empty()
            && self.outbound_dial.is_empty()
            && self.inbound_listen.is_empty()
        {
            return;
        }
        let dials = |o: &Value| o.get("server").is_some() || o["type"] == "direct";
        let listens = |i: &Value| i.get("listen_port").is_some();
        let set = |item: &mut Value, fields: &Map<String, Value>| {
            if let Some(item) = item.as_object_mut() {
                for (field, value) in fields {
                    item.entry(field.clone()).or_insert_with(|| value.clone());
                }
            }
        };
        for outbound in self.outbounds.iter_mut().filter(|o| dials(o)) {
            set(outbound, &self.keep_alive);
            set(outbound, &self.outbound_dial);
        }
        for inbound in self.inbounds.iter_mut().filter(|i| listens(i)) {
            set(inbound, &self.keep_alive);
            set(inbound, &self.inbound_listen);
        }
        if !self.outbound_providers.is_empty() {
            warnings.push(
                "keep-alive-idle, keep-alive-interval, disable-keep-alive, tcp-concurrent: the \
                 proxies of proxy-providers keep sail's TCP keepalive and dialing"
                    .to_string(),
            );
        }
    }

    /// Gives every remote rule-set and outbound provider `user_agent`,
    /// where its own headers name none, as Mihomo does with `global-ua`.
    /// Each remote one is lowered with a `download_detour` (DIRECT where
    /// it names no proxy) or an inline `http_client`, never a tag of one:
    /// a local or inline one has neither, and is left as it is.
    fn apply_user_agent(&mut self) {
        let Some(ua) = &self.user_agent else {
            return;
        };
        for item in self
            .rule_sets
            .iter_mut()
            .chain(&mut self.outbound_providers)
        {
            let Some(item) = item.as_object_mut() else {
                continue;
            };
            if let Some(detour) = item.remove("download_detour") {
                item.insert(
                    "http_client".into(),
                    json!({ "detour": detour, "headers": { "User-Agent": [ua] } }),
                );
            } else if let Some(Value::Object(client)) = item.get_mut("http_client") {
                if let Value::Object(headers) = client.entry("headers").or_insert(json!({})) {
                    if !headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")) {
                        headers.insert("User-Agent".into(), json!([ua]));
                    }
                }
            }
        }
    }

    /// The configuration, and what its merged `route.rules` keeps of the
    /// rules lowered.
    pub(in crate::config) fn into_json(self) -> (Value, super::inline::Told) {
        let mut route = self.route;
        let (rules, told) = self.rules.finish();
        route.insert("rules".into(), Value::Array(rules));
        if !self.rule_sets.is_empty() {
            route.insert("rule_set".into(), Value::Array(self.rule_sets));
        }
        // Each part moved in: `json!` would serialize a copy of each, all
        // the rules among them, beside what it copies.
        let mut config = Map::new();
        config.insert("log".into(), Value::Object(self.log));
        config.insert("dns".into(), Value::Object(self.dns));
        config.insert("inbounds".into(), Value::Array(self.inbounds));
        config.insert("outbounds".into(), Value::Array(self.outbounds));
        config.insert("route".into(), Value::Object(route));
        if let Some(ntp) = self.ntp {
            config.insert("ntp".into(), ntp);
        }
        if !self.endpoints.is_empty() {
            config.insert("endpoints".into(), Value::Array(self.endpoints));
        }
        if !self.outbound_providers.is_empty() {
            config.insert(
                "outbound_providers".into(),
                Value::Array(self.outbound_providers),
            );
        }
        let mut clash_api = self.clash_api;
        if let Some(mode) = self.mode {
            clash_api.insert("default_mode".into(), json!(mode));
        }
        if !clash_api.is_empty() {
            config.insert("clash_api".into(), Value::Object(clash_api));
        }
        let mut experimental = Map::new();
        if let Some(cache) = self.cache_file {
            experimental.insert("cache_file".into(), Value::Object(cache));
        }
        if !experimental.is_empty() {
            config.insert("experimental".into(), Value::Object(experimental));
        }
        (Value::Object(config), told)
    }
}

#[cfg(test)]
mod registry;
#[cfg(test)]
mod tests;
