//! What a proxy-provider holds, as Mihomo reads it: Clash's YAML, its
//! `proxies`, or else share links, a line each and maybe in base64; or
//! what a Surge `policy-path` holds, Surge's policy lines or a profile's
//! `[Proxy]` section, as Surge reads it, a line that does not read left
//! out with a warning. Its
//! `filter`, `exclude-filter` and `exclude-type` pick the proxies, by the
//! names and types the subscription gives them, and its `override` then
//! changes them.
//!
//! A proxy of a type, or with a field, sail does not implement is left
//! out, with a warning, where Mihomo would take it; any other mistake fails
//! the whole update, as in Mihomo, and the proxies held before stay.

use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};

use super::fields::Fields;
use super::node::Node;
use super::proxy;
pub use crate::common::name_filter::NameFilter;

/// The longest name a proxy may have; longer ones are cut.
const MAX_NAME: usize = 256;

/// A provider's choice of proxies, and what it changes in them.
#[derive(Default)]
pub struct Selection {
    pub filters: Vec<NameFilter>,
    pub exclude: Vec<NameFilter>,
    /// Clash types, compared without case.
    pub exclude_types: Vec<String>,
    pub dialer_proxy: Option<String>,
    pub overrides: Override,
}

impl Selection {
    /// A provider's choice, as sail's JSON gives it: `filter` and
    /// `exclude_filter` regular expressions, `exclude_type` Clash types,
    /// `detour` the dialer-proxy, `overrides` in Mihomo's keys.
    pub fn of(
        filter: &[String],
        exclude_filter: &[String],
        exclude_type: &[String],
        detour: Option<&str>,
        overrides: Option<&Map<String, Value>>,
        warnings: &mut Vec<String>,
    ) -> Result<Self> {
        let filters = |patterns: &[String]| {
            patterns
                .iter()
                .map(|p| NameFilter::new(p))
                .collect::<Result<Vec<_>>>()
        };
        Ok(Selection {
            filters: filters(filter).map_err(|e| anyhow!("filter: {}", e))?,
            exclude: filters(exclude_filter).map_err(|e| anyhow!("exclude_filter: {}", e))?,
            exclude_types: exclude_type.to_vec(),
            dialer_proxy: detour.map(str::to_string),
            overrides: match overrides {
                Some(o) => Override::from_json(o, warnings)?,
                None => Override::default(),
            },
        })
    }
}

/// A provider's `override`.
#[derive(Default)]
pub struct Override {
    /// Fields of each proxy, set whatever the subscription says.
    fields: Map<String, Value>,
    names: Vec<(NameFilter, String)>,
    prefix: Option<String>,
    suffix: Option<String>,
}

use super::proxy_provider::{OVERRIDDEN, OVERRIDE_NAMES};

impl Override {
    pub fn read(f: Option<Fields>, warnings: &mut Vec<String>) -> Result<Self> {
        let Some(mut f) = f else {
            return Ok(Override::default());
        };
        let mut o = Override::default();
        for key in OVERRIDDEN {
            if let Some(value) = f.take(key) {
                o.fields.insert(key.to_string(), value.to_json());
            }
        }
        for (i, node) in f.list("proxy-name")?.into_iter().enumerate() {
            let mut e = Fields::of(node, &format!("{}[{}]", f.at("proxy-name"), i))?;
            let pattern = e
                .string("pattern")?
                .ok_or_else(|| anyhow!("{}: missing", e.at("pattern")))?;
            let target = e.string("target")?.unwrap_or_default();
            let filter =
                NameFilter::new(&pattern).map_err(|err| anyhow!("{}: {}", e.at("pattern"), err))?;
            e.finish(&[], |_| false, warnings)?;
            o.names.push((filter, target));
        }
        o.prefix = f.string("additional-prefix")?;
        o.suffix = f.string("additional-suffix")?;
        f.finish(
            &[
                ("name-cert-verify", super::fields::Tier::Unsupported),
                ("override-expr", super::fields::Tier::Unsupported),
            ],
            |_| false,
            warnings,
        )?;
        Ok(o)
    }

    /// An `override` as sail's JSON gives it, an object in Mihomo's own
    /// keys: one Mihomo's does not take is an error there.
    pub fn from_json(value: &Map<String, Value>, warnings: &mut Vec<String>) -> Result<Self> {
        if let Some(key) = value
            .keys()
            .find(|k| !OVERRIDDEN.contains(&k.as_str()) && !OVERRIDE_NAMES.contains(&k.as_str()))
        {
            return Err(anyhow!(
                "override.{}: not a field Mihomo's override takes",
                key
            ));
        }
        let node = json_node(&Value::Object(value.clone()));
        Self::read(Some(Fields::of(node, "override")?), warnings)
    }

    /// The name, changed as `proxy-name`, `additional-prefix` and
    /// `additional-suffix` say.
    fn name(&self, name: &str) -> String {
        let mut name = name.to_string();
        for (filter, target) in &self.names {
            name = filter.replace(&name, target);
        }
        format!(
            "{}{}{}",
            self.prefix.as_deref().unwrap_or(""),
            name,
            self.suffix.as_deref().unwrap_or("")
        )
    }
}

fn json_node(value: &Value) -> Node {
    match value {
        Value::Null => Node::Null,
        Value::Bool(b) => Node::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map(Node::Int)
            .unwrap_or_else(|| Node::Float(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => Node::Str(s.clone()),
        Value::Array(items) => Node::Seq(items.iter().map(json_node).collect()),
        Value::Object(m) => Node::Map(m.iter().map(|(k, v)| (k.clone(), json_node(v))).collect()),
    }
}

/// The proxies a provider holds: each its name, and its outbound.
#[derive(Debug)]
pub struct Proxies {
    pub proxies: Vec<(String, Value)>,
    pub warnings: Vec<String>,
}

/// Reads what an external (`remote` or `local`) provider downloaded or
/// read from disk.
#[cfg(test)]
pub fn read(body: &str, selection: &Selection) -> Result<Proxies> {
    read_external(body, selection, None)
}

/// Reads an external subscription for provider `provider_tag`, scoping any
/// candidate-supplied `dialer-proxy` / `underlying-proxy` to
/// `<provider_tag>/<target>` so it can only resolve within the same provider.
pub(crate) fn read_for_provider(
    body: &str,
    selection: &Selection,
    provider_tag: &str,
) -> Result<Proxies> {
    read_external(body, selection, Some(provider_tag))
}

fn read_external(body: &str, selection: &Selection, provider_tag: Option<&str>) -> Result<Proxies> {
    let mut warnings = Vec::new();
    let candidates = match clash_proxies(body)? {
        Some(proxies) => proxies,
        None => match surge_policies(body, &mut warnings)? {
            Some(policies) => policies,
            None => share_links(body, &mut warnings),
        },
    };
    select(candidates, selection, warnings, provider_tag, true)
}

/// Clash proxies a provider holds in place, its `payload`.
pub(super) fn read_clash(items: Vec<Node>, selection: &Selection) -> Result<Proxies> {
    select(clash_candidates(items), selection, Vec::new(), None, false)
}

fn is_disallowed_external_type(kind: &str) -> bool {
    let lower = kind.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "direct"
            | "block"
            | "reject"
            | "reject-drop"
            | "reject-tinygif"
            | "reject-no-drop"
            | "dns"
            | "pass"
            | "plugin"
    ) || crate::config::model::GROUP_PROTOCOLS.contains(&lower.as_str())
}

fn clash_node_has_local_cert_or_key_path(
    kind: &str,
    map: &indexmap::IndexMap<String, Node>,
) -> bool {
    let check_private_key = !matches!(
        kind.to_ascii_lowercase().as_str(),
        "wireguard" | "ssh" | "masque" | "easytier"
    );
    for key in ["certificate", "private-key"] {
        if key == "private-key" && !check_private_key {
            continue;
        }
        match map.get(key) {
            None | Some(Node::Null) => {}
            Some(node) => match node.as_string() {
                Some(s) if s.is_empty() || s.contains("-----BEGIN") => {}
                _ => return true,
            },
        }
    }
    false
}

fn value_has_local_path_field(value: &Value) -> bool {
    const FORBIDDEN_PATH_KEYS: &[&str] = &[
        "certificate_path",
        "client_certificate_path",
        "client_key_path",
        "key_path",
        "protect_path",
        "config_path",
    ];
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            FORBIDDEN_PATH_KEYS.contains(&k.as_str()) || value_has_local_path_field(v)
        }),
        Value::Array(items) => items.iter().any(value_has_local_path_field),
        _ => false,
    }
}

/// The proxies `selection` takes of `candidates`, lowered.
fn select(
    candidates: Vec<Candidate>,
    selection: &Selection,
    mut warnings: Vec<String>,
    provider_tag: Option<&str>,
    external: bool,
) -> Result<Proxies> {
    // As Mihomo: each filter in turn over the proxies, so that those of the
    // first come first; a name once taken is not taken again.
    let passes: Vec<Option<&NameFilter>> = if selection.filters.is_empty() {
        vec![None]
    } else {
        selection.filters.iter().map(Some).collect()
    };
    let mut taken = std::collections::HashSet::new();
    let mut lowered_items: Vec<(String, String, Value)> = Vec::new();
    let mut left_out = 0usize;
    let mut first_left_out = None;
    let mut unread = 0usize;
    let mut first_unread = None;
    for filter in passes {
        for candidate in &candidates {
            let name = candidate.name.as_str();
            if external && is_disallowed_external_type(&candidate.kind) {
                warnings.push(format!(
                    "proxy {:?} left out: type {:?} is not allowed in an external subscription",
                    name, candidate.kind
                ));
                continue;
            }
            if selection
                .exclude_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&candidate.kind))
            {
                continue;
            }
            if selection
                .exclude
                .iter()
                .any(|f| f.matches(name, &mut warnings))
            {
                continue;
            }
            if let Some(filter) = filter {
                if !filter.matches(name, &mut warnings) {
                    continue;
                }
            }
            if !taken.insert(name.to_string()) {
                continue;
            }
            if let Form::Unread(why) = &candidate.form {
                unread += 1;
                first_unread.get_or_insert_with(|| why.clone());
                continue;
            }
            if external {
                if let Form::Clash(Node::Map(map)) = &candidate.form {
                    if clash_node_has_local_cert_or_key_path(&candidate.kind, map) {
                        warnings.push(format!(
                            "proxy {:?} left out: local certificate or key file path is not allowed in an external subscription",
                            name
                        ));
                        continue;
                    }
                }
                if let Form::Outbound(outbound) = &candidate.form {
                    if value_has_local_path_field(outbound) {
                        warnings.push(format!(
                            "proxy {:?} left out: local file path is not allowed in an external subscription",
                            name
                        ));
                        continue;
                    }
                }
            }
            match candidate.lower(selection, external) {
                Ok((final_name, proxy)) => {
                    let proto = proxy
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if external && is_disallowed_external_type(proto) {
                        warnings.push(format!(
                            "proxy {:?} left out: type {:?} is not allowed in an external subscription",
                            name, proto
                        ));
                        continue;
                    }
                    if external && value_has_local_path_field(&proxy) {
                        warnings.push(format!(
                            "proxy {:?} left out: local file path is not allowed in an external subscription",
                            name
                        ));
                        continue;
                    }
                    lowered_items.push((candidate.name.clone(), final_name, proxy));
                }
                Err(e) if e.to_string().contains("sail does not implement") => {
                    left_out += 1;
                    first_left_out.get_or_insert(format!("{:?}: {}", name, e));
                }
                Err(e) => return Err(anyhow!("proxy {:?}: {}", name, e)),
            }
        }
    }
    let host_sets_detour =
        selection.dialer_proxy.is_some() || selection.overrides.fields.contains_key("dialer-proxy");
    let proxies = if external && !host_sets_detour {
        let mut raw_to_final = std::collections::HashMap::with_capacity(lowered_items.len());
        let mut final_names = std::collections::HashSet::with_capacity(lowered_items.len());
        for (raw, final_name, _) in &lowered_items {
            raw_to_final
                .entry(raw.clone())
                .or_insert_with(|| final_name.clone());
            final_names.insert(final_name.clone());
        }
        let mut scoped = Vec::with_capacity(lowered_items.len());
        for (_, final_name, mut proxy) in lowered_items {
            let candidate_detour = proxy
                .get("detour")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(target) = candidate_detour {
                let resolved = if final_names.contains(&target) {
                    Some(target.clone())
                } else {
                    raw_to_final.get(&target).cloned()
                };
                match resolved {
                    Some(resolved_target) if resolved_target != final_name => {
                        let rewritten = match provider_tag {
                            Some(ptag) => format!("{}/{}", ptag, resolved_target),
                            None => resolved_target,
                        };
                        if let Some(obj) = proxy.as_object_mut() {
                            obj.insert("detour".into(), json!(rewritten));
                        }
                    }
                    _ => {
                        warnings.push(format!(
                            "proxy {:?} left out: dialer-proxy {:?} is not in this subscription",
                            final_name, target
                        ));
                        continue;
                    }
                }
            }
            scoped.push((final_name, proxy));
        }
        scoped
    } else {
        lowered_items
            .into_iter()
            .map(|(_, final_name, proxy)| (final_name, proxy))
            .collect()
    };
    if let Some(first) = first_left_out {
        warnings.push(format!(
            "{} proxies left out, as sail does not implement them yet; the first, {}",
            left_out, first
        ));
    }
    if let Some(first) = first_unread {
        warnings.push(format!(
            "{} policies left out, as they do not read, as Surge leaves them; the first, {}",
            unread, first
        ));
    }
    if proxies.is_empty() {
        return Err(if selection.filters.is_empty() {
            anyhow!("no proxy sail can use in it")
        } else {
            anyhow!("no proxy matches the filter")
        });
    }
    Ok(Proxies { proxies, warnings })
}

/// A proxy as the subscription gives it.
struct Candidate {
    name: String,
    /// Its Clash type.
    kind: String,
    form: Form,
}

enum Form {
    /// A Clash proxy, still to be lowered.
    Clash(Node),
    /// An outbound, from a share link or a Surge policy line.
    Outbound(Value),
    /// A Surge policy line that does not read, and why.
    #[cfg_attr(not(feature = "config-surge"), allow(dead_code))]
    Unread(String),
}

/// The proxies of Clash's YAML: none when it is not that.
fn clash_proxies(body: &str) -> Result<Option<Vec<Candidate>>> {
    let Ok(Node::Map(mut root)) = super::node::parse(body) else {
        return Ok(None);
    };
    let Some(proxies) = root.shift_remove("proxies") else {
        return Ok(None);
    };
    let Node::Seq(items) = proxies else {
        return Err(anyhow!("proxies: a list, not {}", proxies.kind()));
    };
    Ok(Some(clash_candidates(items)))
}

/// Clash proxies, those with a name and a type.
fn clash_candidates(items: Vec<Node>) -> Vec<Candidate> {
    items
        .into_iter()
        .filter_map(|node| {
            let Node::Map(map) = &node else { return None };
            let name = map.get("name")?.as_string()?;
            let kind = map.get("type")?.as_string()?.to_ascii_lowercase();
            Some(Candidate {
                name: cut(name),
                kind,
                form: Form::Clash(node),
            })
        })
        .collect()
}

/// The policies of what a Surge `policy-path` holds: none when it holds
/// no policy line.
#[cfg(feature = "config-surge")]
fn surge_policies(body: &str, warnings: &mut Vec<String>) -> Result<Option<Vec<Candidate>>> {
    let mut read = Vec::new();
    let Some(policies) = crate::config::surge::external(body, &mut read)? else {
        return Ok(None);
    };
    // One warning of many alike: a subscription's lines are.
    if let Some(first) = read.first() {
        warnings.push(match read.len() {
            1 => first.clone(),
            n => format!("{} (and {} more warnings)", first, n - 1),
        });
    }
    let candidates = policies
        .into_iter()
        .map(|policy| {
            let (kind, form) = match policy.outbound {
                Ok(outbound) => (clash_type(&outbound), Form::Outbound(outbound)),
                Err(e) => (String::new(), Form::Unread(format!("{:#}", e))),
            };
            Candidate {
                name: cut(policy.name),
                kind,
                form,
            }
        })
        .collect();
    Ok(Some(candidates))
}

#[cfg(not(feature = "config-surge"))]
fn surge_policies(_: &str, _: &mut Vec<String>) -> Result<Option<Vec<Candidate>>> {
    Ok(None)
}

/// The Clash type of an outbound, which `exclude_type` goes by.
fn clash_type(outbound: &Value) -> String {
    match outbound
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "shadowsocks" => "ss",
        "socks" => "socks5",
        other => other,
    }
    .to_string()
}

/// The proxies of share links.
fn share_links(body: &str, warnings: &mut Vec<String>) -> Vec<Candidate> {
    let (outbounds, link_warnings) = crate::config::share_link::parse_subscription(body);
    warnings.extend(link_warnings);
    outbounds
        .into_iter()
        .filter_map(|outbound| {
            let name = outbound.get("tag")?.as_str()?.to_string();
            let kind = clash_type(&outbound);
            Some(Candidate {
                name: cut(name),
                kind,
                form: Form::Outbound(outbound),
            })
        })
        .collect()
}

fn cut(mut name: String) -> String {
    if name.len() > MAX_NAME {
        let mut end = MAX_NAME;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name.truncate(end);
    }
    name
}

impl Candidate {
    /// The outbound, with the provider's changes, tagged with its name.
    fn lower(&self, selection: &Selection, external: bool) -> Result<(String, Value)> {
        let name = selection.overrides.name(&self.name);
        let mut outbound = match &self.form {
            Form::Clash(node) => {
                let Node::Map(map) = node else {
                    unreachable!("a map, taken as one")
                };
                let mut map = map.clone();
                if external {
                    for stripped in [
                        "interface-name",
                        "routing-mark",
                        "protect-path",
                        "protect_path",
                        "listen-port",
                        "listen_port",
                    ] {
                        map.shift_remove(stripped);
                    }
                }
                if let Some(via) = &selection.dialer_proxy {
                    map.insert("dialer-proxy".into(), Node::Str(via.clone()));
                }
                for (key, value) in &selection.overrides.fields {
                    map.insert(key.clone(), json_node(value));
                }
                map.insert("name".into(), Node::Str(name.clone()));
                let mut warnings = Vec::new();
                proxy::lower_one(Fields::of(Node::Map(map), "proxy")?, &mut warnings)?
            }
            Form::Outbound(outbound) => {
                let mut outbound = outbound.clone();
                if external {
                    if let Some(obj) = outbound.as_object_mut() {
                        for stripped in [
                            "bind_interface",
                            "routing_mark",
                            "protect_path",
                            "listen_port",
                        ] {
                            obj.remove(stripped);
                        }
                    }
                }
                override_outbound(&mut outbound, selection)?;
                outbound["tag"] = json!(name);
                outbound
            }
            Form::Unread(why) => return Err(anyhow!("{}", why)),
        };
        if external {
            if let Some(obj) = outbound.as_object_mut() {
                obj.remove("protect_path");
                obj.remove("listen_port");
                if !selection.overrides.fields.contains_key("interface-name") {
                    obj.remove("bind_interface");
                }
                if !selection.overrides.fields.contains_key("routing-mark") {
                    obj.remove("routing_mark");
                }
            }
        }
        Ok((name, outbound))
    }
}

/// The provider's `override` and `dialer-proxy` of an outbound a share link
/// gave, in sing-box's names for them.
fn override_outbound(outbound: &mut Value, selection: &Selection) -> Result<()> {
    let Some(o) = outbound.as_object_mut() else {
        return Ok(());
    };
    if let Some(via) = &selection.dialer_proxy {
        o.insert("detour".into(), json!(via));
    }
    for (key, value) in &selection.overrides.fields {
        match key.as_str() {
            "dialer-proxy" => {
                o.insert("detour".into(), value.clone());
            }
            "interface-name" => {
                o.insert("bind_interface".into(), value.clone());
            }
            "routing-mark" => {
                o.insert("routing_mark".into(), value.clone());
            }
            "skip-cert-verify" => {
                if let Some(Value::Object(tls)) = o.get_mut("tls") {
                    tls.insert("insecure".into(), value.clone());
                }
            }
            "ip-version" => {
                let strategy = match value.as_str() {
                    Some("ipv4") => Some("ipv4_only"),
                    Some("ipv6") => Some("ipv6_only"),
                    Some("ipv4-prefer") => Some("prefer_ipv4"),
                    Some("ipv6-prefer") => Some("prefer_ipv6"),
                    _ => None,
                };
                if let Some(strategy) = strategy {
                    o.insert("domain_strategy".into(), json!(strategy));
                }
            }
            // UDP is carried either way; the rest tunes the connection.
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASH: &str = r#"
proxies:
  - { name: "🇭🇰 HK 01", type: ss, server: hk.example, port: 443, cipher: aes-128-gcm, password: p }
  - { name: "🇭🇰 HK 02 IPLC", type: trojan, server: hk2.example, port: 443, password: p }
  - { name: "🇯🇵 JP 01", type: vmess, server: jp.example, port: 443, uuid: 00000000-0000-0000-0000-000000000001 }
  - { name: "🇺🇦 Ukraine 01", type: ss, server: ua.example, port: 443, cipher: aes-128-gcm, password: p }
  - { name: "old", type: ssr, server: o.example, port: 1, cipher: none, password: p, protocol: origin, obfs: plain }
  - { name: "🇭🇰 HK 01", type: ss, server: dup.example, port: 443, cipher: aes-128-gcm, password: p }
"#;

    fn names(proxies: &Proxies) -> Vec<&str> {
        proxies.proxies.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[test]
    fn clash_proxies_are_read_and_filtered_as_mihomo_does() {
        let selection = Selection {
            filters: NameFilter::list(Some("(?i)jp`(?!.*Ukraine)(HK|港)")).unwrap(),
            exclude: NameFilter::list(Some("IPLC")).unwrap(),
            ..Default::default()
        };
        let proxies = read(CLASH, &selection).unwrap();
        // The first filter's first, the duplicate name once.
        assert_eq!(names(&proxies), ["🇯🇵 JP 01", "🇭🇰 HK 01"]);
        assert_eq!(proxies.proxies[1].1["server"], "hk.example");
        assert_eq!(proxies.proxies[1].1["tag"], "🇭🇰 HK 01");

        let all = read(CLASH, &Selection::default()).unwrap();
        assert_eq!(all.proxies.len(), 4);
        assert!(
            all.warnings[0].starts_with("1 proxies left out, as sail does not implement them yet"),
            "{:?}",
            all.warnings
        );
    }

    #[test]
    fn exclude_type_and_overrides() {
        let mut warnings = Vec::new();
        let overrides = Override::read(
            Some(
                Fields::of(
                    super::super::node::parse(
                        "{ additional-prefix: 'A|', skip-cert-verify: true, interface-name: en0,\n\
                           proxy-name: [{ pattern: '🇭🇰 ', target: '' }] }",
                    )
                    .unwrap(),
                    "override",
                )
                .unwrap(),
            ),
            &mut warnings,
        )
        .unwrap();
        let selection = Selection {
            exclude_types: vec!["SS".into()],
            dialer_proxy: Some("relay".into()),
            overrides,
            ..Default::default()
        };
        let proxies = read(CLASH, &selection).unwrap();
        assert_eq!(names(&proxies), ["A|HK 02 IPLC", "A|🇯🇵 JP 01"]);
        let trojan = &proxies.proxies[0].1;
        assert_eq!(trojan["detour"], "relay");
        assert_eq!(trojan["bind_interface"], "en0");
        assert_eq!(trojan["tls"]["insecure"], true);
    }

    #[test]
    fn share_links_are_read_too() {
        let links = "trojan://p@a.example:443#A%20HK\nvless://00000000-0000-0000-0000-000000000001@b.example:443?security=tls#B%20JP\n";
        let body = links;
        let selection = Selection {
            filters: NameFilter::list(Some("HK")).unwrap(),
            dialer_proxy: Some("relay".into()),
            ..Default::default()
        };
        let proxies = read(body, &selection).unwrap();
        assert_eq!(names(&proxies), ["A HK"]);
        assert_eq!(proxies.proxies[0].1["detour"], "relay");
    }

    /// What a subscription server gives a User-Agent it does not know,
    /// as sail's own: share links, plain or in base64, padding and all,
    /// which no Clash or Surge reading takes for its own.
    #[test]
    fn what_a_server_gives_an_unknown_user_agent_is_read() {
        let plain =
            "trojan://p@a.example:443#A%20HK\nss://YWVzLTEyOC1nY206cA@b.example:8388#B%20JP\n";
        let encoded = "dHJvamFuOi8vcEBhLmV4YW1wbGU6NDQzI0ElMjBISwpzczovL1lXVnpMVEV5T0MxblkyMDZjQUBiLmV4YW1wbGU6ODM4OCNCJTIwSlAKCg==";
        for body in [plain, encoded] {
            let proxies = read(body, &Selection::default()).unwrap();
            assert_eq!(names(&proxies), ["A HK", "B JP"], "{}", body);
        }
    }

    #[test]
    fn nothing_left_is_an_error() {
        let selection = Selection {
            filters: NameFilter::list(Some("nowhere")).unwrap(),
            ..Default::default()
        };
        assert!(read(CLASH, &selection)
            .unwrap_err()
            .to_string()
            .contains("no proxy matches"));
        assert!(read("proxies: []", &Selection::default()).is_err());
        let bad = "proxies:\n  - { name: a, type: ss, server: s, port: 1, password: p }\n";
        assert!(read(bad, &Selection::default())
            .unwrap_err()
            .to_string()
            .contains("cipher"));
    }

    #[cfg(feature = "config-surge")]
    const SURGE: &str = "# nodes\n\
        🇭🇰 HK 01 = ss, hk.example.com, 8388, encrypt-method=aes-128-gcm, password=pw, udp-relay=true\n\
        🇯🇵 JP 01 = trojan, jp.example.com, 443, password=pw, sni=jp.example.com\n\
        Old = snell, s.example.com, 443, psk=x\n\
        Bad = vmess, b.example.com, 443\n\
        // skipped\n\
        🇭🇰 HK 01 = socks5, dup.example.com, 1080\n";

    #[cfg(feature = "config-surge")]
    #[test]
    fn a_surge_policy_list_is_read() {
        let proxies = read(SURGE, &Selection::default()).unwrap();
        assert_eq!(names(&proxies), ["🇭🇰 HK 01", "🇯🇵 JP 01"]);
        assert_eq!(proxies.proxies[0].1["type"], "shadowsocks");
        assert_eq!(proxies.proxies[0].1["server"], "hk.example.com");
        assert_eq!(proxies.proxies[1].1["tls"]["server_name"], "jp.example.com");
        let warnings = proxies.warnings.join("\n");
        assert!(
            warnings.contains("2 policies left out, as they do not read")
                && warnings.contains("Snell"),
            "{}",
            warnings
        );

        // As a provider of Surge's group takes them: a prefix, a detour,
        // the modifier's in Mihomo's names.
        let mut w = Vec::new();
        let overrides = serde_json::json!({
            "additional-prefix": "A-", "skip-cert-verify": true, "ip-version": "ipv4"
        });
        let selection = Selection::of(
            &["JP".into()],
            &[],
            &[],
            Some("relay"),
            overrides.as_object(),
            &mut w,
        )
        .unwrap();
        let proxies = read(SURGE, &selection).unwrap();
        assert_eq!(names(&proxies), ["A-🇯🇵 JP 01"]);
        let jp = &proxies.proxies[0].1;
        assert_eq!(jp["tag"], "A-🇯🇵 JP 01");
        assert_eq!(jp["detour"], "relay");
        assert_eq!(jp["tls"]["insecure"], true);
        assert_eq!(jp["domain_strategy"], "ipv4_only");
    }

    #[cfg(feature = "config-surge")]
    #[test]
    fn a_surge_profile_s_proxy_section_is_read() {
        let profile = "#!MANAGED-CONFIG https://example.com/p.conf\n[General]\nloglevel = notify\n\
                       [Proxy]\nA = http, a.example.com, 80\nDIRECT = direct\n\
                       [Proxy Group]\nG = select, A\n[Rule]\nFINAL,G\n";
        let proxies = read(profile, &Selection::default()).unwrap();
        assert_eq!(names(&proxies), ["A"]);
        // Share links are not taken for policy lines.
        let links = "trojan://p@a.example:443#A%20HK\n";
        assert_eq!(
            names(&read(links, &Selection::default()).unwrap()),
            ["A HK"]
        );
        // Not even one whose query reads as a policy of Surge's type.
        let link = "vless://00000000-0000-0000-0000-000000000001@b.example:443?type=http#B\n";
        assert!(crate::config::surge::external(link, &mut Vec::new())
            .unwrap()
            .is_none());
    }

    #[test]
    fn external_subscription_sanitizes_untrusted_fields_and_preserves_host_selection() {
        let pem_cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        let pem_key = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----";
        let yaml = format!(
            "proxies:\n\
             - {{ name: skip-direct, type: direct }}\n\
             - {{ name: skip-reject, type: reject }}\n\
             - {{ name: skip-dns, type: dns }}\n\
             - {{ name: bad-cert, type: trojan, server: c.example, port: 443, password: p, \
                  certificate: /etc/ssl/cert.pem, private-key: /etc/ssl/key.pem }}\n\
             - {{ name: inline-pem, type: trojan, server: p.example, port: 443, password: p, \
                  certificate: {:?}, private-key: {:?}, interface-name: eth9, routing-mark: 42 }}\n\
             - {{ name: hop, type: ss, server: h.example, port: 443, cipher: aes-128-gcm, \
                  password: p, dialer-proxy: inline-pem }}\n\
             - {{ name: wg-ok, type: wireguard, server: w.example, port: 51820, ip: 10.0.0.2, \
                  private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=, \
                  public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= }}\n\
             - {{ name: cross, type: ss, server: x.example, port: 443, cipher: aes-128-gcm, \
                  password: p, dialer-proxy: private-main-outbound }}\n",
            pem_cert, pem_key
        );

        let read_scoped = read_for_provider(&yaml, &Selection::default(), "sub").unwrap();
        assert_eq!(names(&read_scoped), ["inline-pem", "hop", "wg-ok"]);
        // Candidate-supplied interface-name and routing-mark are stripped, inline PEM stays.
        let first = &read_scoped.proxies[0].1;
        assert!(first.get("bind_interface").is_none());
        assert!(first.get("routing_mark").is_none());
        assert!(first["tls"]["client_certificate"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        // Same-provider dialer-proxy is rewritten to `<provider>/<target>`, while
        // cross-boundary `private-main-outbound` was skipped with a warning.
        assert_eq!(read_scoped.proxies[1].1["detour"], "sub/inline-pem");
        assert_eq!(read_scoped.proxies[2].1["type"], "wireguard");
        assert!(read_scoped.proxies[2].1.get("listen_port").is_none());
        assert!(
            read_scoped.warnings.len() >= 5,
            "expected warnings for skipped nodes: {:?}",
            read_scoped.warnings
        );

        // Host-configured Selection overrides (`interface-name`, `routing-mark`, `detour`)
        // continue to apply cleanly after external sanitization.
        let mut warn = Vec::new();
        let host_overrides = serde_json::json!({
            "interface-name": "utun9",
            "routing-mark": 777
        });
        let host_sel = Selection::of(
            &[],
            &[],
            &[],
            Some("host-relay"),
            host_overrides.as_object(),
            &mut warn,
        )
        .unwrap();
        let with_host = read_for_provider(&yaml, &host_sel, "sub").unwrap();
        let node = &with_host.proxies[0].1;
        assert_eq!(node["bind_interface"], "utun9");
        assert_eq!(node["routing_mark"], 777);
        assert_eq!(node["detour"], "host-relay");
    }
}
