//! Surge 5's profiles, read as Surge reads them (manual.nssurge.com),
//! lowered to sail's model: the same configuration sing-box's JSON reads
//! into.
//!
//! What Surge takes and sail does not implement is sorted out as for the
//! other formats: an error when ignoring it would route or secure traffic
//! otherwise, else a warning; what means something only on Surge's
//! platforms or in its interface is passed over. Surge passes over keys,
//! parameters and sections it does not know; sail warns of them. HTTP
//! processing (MITM, rewrites, scripts but for rule and DNS ones) is
//! warned of once a section.
//!
//! It reads the listeners, the proxies, with the client certificates of
//! `[Keystore]`, the groups, with the policies of their `policy-path` as
//! outbound providers, the rules and the rule-sets they name, and DNS
//! with `[Host]`.
//!
//! Fetching the profile is the host's (the operations plane's), as is
//! fetching what it includes from URLs: sail reads the copies a host keeps
//! in `includes_dir`, and a `#!MANAGED-CONFIG` profile as it is.
//!
//! Where sail does otherwise, the profile cannot say it:
//! - A group tests its members with `proxy-test-url`, not each member's
//!   `test-url`.
//! - `udp-policy-not-supported-behaviour` holds for a rule whose policy is,
//!   or is a group all of whose members are, proxies without UDP; a group
//!   of some with UDP and some without carries UDP through whichever it
//!   picks, as the proxy may or may not relay it.
//! - `FINAL,dns-failed`: a name that does not resolve matches no IP rule,
//!   and the rules after go on; Surge goes to FINAL at once.
//! - A sniffed domain is what domain rules match from the sniff on (see
//!   the rule module), and a rule-set file is taken to hold IP and HTTP
//!   rules until read; the DNS module says what its answers do
//!   otherwise.
//! - `IP-ASN` needs `asn.mmdb` (GeoLite2-ASN's format) in the asset
//!   directory, where Surge has its own.

use std::path::Path;

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use super::clash::Lowered;
use super::model::Config;

mod dns;
mod general;
mod group;
mod keystore;
mod params;
mod proxy;
mod quic;
mod requirement;
mod rule;
mod sections;
mod sets;
mod subnet;
mod text;

#[cfg(feature = "outbound-provider")]
pub(crate) use proxy::external;
pub(super) use text::after_requirement;
use text::Profile;
pub use text::{include_path, managed, remote_includes, Managed};

/// Where a host keeps the URLs Surge profiles include, fetched, in its
/// cache directory `cache_dir`.
pub fn includes_dir(cache_dir: &Path) -> std::path::PathBuf {
    cache_dir.join("surge-include")
}

/// `path`, a local file a profile names at `at`, as it is read. Next to the
/// profile when it was read from its file, wherever an absolute one is; a
/// profile read without a directory, a host's text or a download, names
/// files only in `home`, the data directory (a relative path there), so
/// that one from elsewhere makes sail read no file it likes.
fn local_file(dir: Option<&Path>, home: Option<&Path>, at: &str, path: &str) -> Result<String> {
    match dir {
        Some(dir) if Path::new(path).is_relative() => {
            Ok(dir.join(path).to_string_lossy().to_string())
        }
        Some(_) => Ok(path.to_string()),
        None if crate::common::path::stays_in(home, path) => Ok(path.to_string()),
        None => Err(anyhow!(
            "{}: {:?} is not in the data directory, which a profile read from text or a \
             URL names its files in",
            at,
            path
        )),
    }
}

/// Reads a Surge profile, which includes no files.
pub fn parse(s: &str) -> Result<Config> {
    parse_in(s, None)
}

/// Reads a Surge profile in the directory `dir`, which the files it
/// includes are named relative to.
pub fn parse_in(s: &str, dir: Option<&Path>) -> Result<Config> {
    parse_with(s, dir, None, None)
}

/// Reads a Surge profile, as `parse_in`; the URLs it includes are the
/// copies a host fetched into `fetched`, each at its `include_path`. One
/// read without a directory names local files only in `home`, the data
/// directory, as [`local_file`] has it.
pub fn parse_with(
    s: &str,
    dir: Option<&Path>,
    fetched: Option<&Path>,
    home: Option<&Path>,
) -> Result<Config> {
    let mut warnings = Vec::new();
    let mut profile = Profile::read_with(s, dir, fetched, &mut warnings)?;
    let mut out = Lowered::default();
    let mut general = general::lower(profile.take("General"), &mut out, &mut warnings)?;
    let proxies = proxy::lower(&mut profile, &mut out, &mut warnings)?;
    let policies = group::lower(
        profile.take("Proxy Group"),
        &proxies,
        &general,
        dir,
        home,
        &mut out,
        &mut warnings,
    )?;
    let mut sets = sets::Sets::new(dir, home, profile.take_named("Ruleset"));
    rule::lower(
        profile.take("Rule"),
        &policies,
        &general,
        &mut sets,
        &mut out,
        &mut warnings,
    )?;
    let host = profile.take("Host");
    sections::lower(profile, &policies, &mut out, &mut warnings)?;
    if let Some(dns) = general.dns.take() {
        dns::host(host, dns, &mut sets, &mut out, &mut warnings)?;
    }
    // The policies whose QUIC is refused, after the rules have chosen
    // one; each UDP connection sniffed for QUIC first, for it to be told.
    let block_quic = quic::blocked(general.block_quic, &proxies, &policies);
    if !block_quic.is_empty() {
        out.route.insert("block_quic".into(), json!(block_quic));
    }
    general.apply(&mut out);
    if !block_quic.is_empty() {
        out.rules
            .push_front(json!({ "network": ["udp"], "action": "sniff", "sniffer": ["quic"] }));
    }
    out.rule_sets.extend(sets.into_rule_sets());
    // Surge, the device's VPN, always knows the interfaces a `hybrid`
    // chooses among; sail's network strategy does with
    // auto_detect_interface, without which sing-box's takes no effect.
    let hybrid = |o: &Value| o["network_strategy"] == "hybrid";
    if out.route.contains_key("default_network_strategy")
        || out.outbounds.iter().chain(&out.endpoints).any(hybrid)
    {
        out.route
            .insert("auto_detect_interface".into(), json!(true));
    }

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

/// A line of a Surge rule-set's file, a rule without its policy, as a
/// rule-set's rule.
#[cfg(feature = "rule-set")]
pub(crate) fn headless(line: &str) -> Result<super::rule_set::HeadlessRule> {
    let rule = rule::headless(line)?;
    serde_json::from_value(Value::Object(rule)).map_err(|e| anyhow!("{}", e))
}

#[cfg(test)]
mod registry;
#[cfg(test)]
mod tests;
