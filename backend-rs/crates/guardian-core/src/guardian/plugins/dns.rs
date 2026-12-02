//! `guardian/plugins/dns.py`: what a changed name-resolution setting can affect, per object type and attribute.
//!
//! There is no generic mapping. Every entry is one verified row of the frozen record of DNS attribute semantics; an
//! attribute it classes unverified, or does not list, is not handled, so its rows stay uncovered. A device's own
//! resolver gets an infrastructure obligation whose empty data is a hole (`incomplete`); a resolver handed to clients
//! gets a client obligation whose empty data means it was never tried (`not_exercised`); a dual-use setting gets
//! both. The plug-in reads nothing: it plans monitoring observations, which the outage results answer.

use super::base::{self, PlanTarget, PluginError, PluginPlan, RulePlugin, RuleReading};
use crate::guardian::change::{ChangeSet, ChangedObject};
use crate::guardian::contracts::{
    ChangeAtom, Conclusion, EmptyPolicy, ExpectedDevice, Obligation, ObligationKind,
    ObligationRole, RulePlan, Target,
};
use crate::guardian::reader::{BoxFuture, Reader};
use std::collections::{BTreeMap, BTreeSet};

pub const ID: &str = "dns";
pub const VERSION: &str = "1";
pub const MAX_READS: i64 = 0;

const MANAGEMENT: &str = "management_resolution";
const CLIENT: &str = "client_resolution";
const DUAL: &str = "management_and_client_resolution";

pub const INFRASTRUCTURE_INCIDENTS: [&str; 3] =
    ["AP_DISCONNECTED", "GW_DISCONNECTED", "SW_DISCONNECTED"];
pub const INFRASTRUCTURE_FINDINGS: [&str; 1] = ["device_disconnected"];

pub const AGENT_HINT: &str = "A changed DNS setting is judged by what the schema says it does. A device's own resolver is judged by the device's reachability and health, and no data there is a hole, not health. A resolver handed to clients is judged by client connection and application experience, and no client traffic means the setting was never exercised. A setting that is both is judged by both. Attributes with no verified effect stay uncovered; do not infer one from a name.";

/// The metric each monitored family answers an infrastructure obligation with.
fn infrastructure_metric(device_type: &str) -> Option<&'static str> {
    match device_type {
        "ap" => Some("ap-health"),
        "switch" => Some("switch-health"),
        "gateway" => Some("gateway-health"),
        _ => None,
    }
}

/// The metric each monitored family answers a client obligation with.
fn client_metric(device_type: &str) -> Option<&'static str> {
    match device_type {
        "ap" => Some("successful-connect"),
        "switch" => Some("switch-stc"),
        "gateway" => Some("application-health"),
        _ => None,
    }
}

const DHCPD: &[&[&str]] = &[
    &["dhcpd_config", "*", "dns_servers"],
    &["dhcpd_config", "*", "dns_suffix"],
];
const IP_CONFIG: &[&[&str]] = &[&["ip_config", "dns"], &["ip_config", "dns_suffix"]];
const SERVERS: &[&[&str]] = &[&["dns_servers"]];
const SUFFIX: &[&[&str]] = &[&["dns_suffix"]];
const OVERRIDE: &[&[&str]] = &[&["dnsOverride"]];
const REWRITE: &[&[&str]] = &[&["dns_server_rewrite"]];
const NO_STATIC: &[&[&str]] = &[&["no_static_dns"]];
const OOB: &[&[&str]] = &[&["oob_ip_config", "dns"]];
const GATEWAY_DHCPD: &[&[&str]] = &[
    &["gateway", "dhcpd_config", "*", "dns_servers"],
    &["gateway", "dhcpd_config", "*", "dns_suffix"],
];
const GATEWAY_DUAL: &[&[&str]] = &[
    &["gateway", "dnsOverride"],
    &["gateway", "dns_servers"],
    &["gateway", "dns_suffix"],
];
const SWITCH_DUAL: &[&[&str]] = &[&["switch", "dns_servers"], &["switch", "dns_suffix"]];

/// `DnsMapping`: one verified (object type, attribute) classification, with the path patterns it covers. `*`
/// matches one object key and `[]` one list index. `mxedge` is no family Guardian monitors, so its row stays uncovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsMapping {
    pub object_type: &'static str,
    pub attribute: &'static str,
    pub semantics: &'static str,
    pub device_type: &'static str,
    pub paths: &'static [&'static [&'static str]],
}

impl DnsMapping {
    fn classes(&self) -> &'static [&'static str] {
        if self.semantics == DUAL {
            &[MANAGEMENT, CLIENT]
        } else if self.semantics == MANAGEMENT {
            &[MANAGEMENT]
        } else {
            &[CLIENT]
        }
    }
}

const fn row(
    object_type: &'static str,
    attribute: &'static str,
    semantics: &'static str,
    device_type: &'static str,
    paths: &'static [&'static [&'static str]],
) -> DnsMapping {
    DnsMapping {
        object_type,
        attribute,
        semantics,
        device_type,
        paths,
    }
}

pub const MAPPINGS: [DnsMapping; 31] = [
    row(
        "org:deviceprofiles",
        "ip_config",
        MANAGEMENT,
        "ap",
        IP_CONFIG,
    ),
    row(
        "org:gatewaytemplates",
        "dhcpd_config",
        CLIENT,
        "gateway",
        DHCPD,
    ),
    row(
        "org:gatewaytemplates",
        "dnsOverride",
        DUAL,
        "gateway",
        OVERRIDE,
    ),
    row(
        "org:gatewaytemplates",
        "dns_servers",
        DUAL,
        "gateway",
        SERVERS,
    ),
    row(
        "org:gatewaytemplates",
        "dns_suffix",
        DUAL,
        "gateway",
        SUFFIX,
    ),
    row("org:hubprofiles", "dhcpd_config", CLIENT, "gateway", DHCPD),
    row("org:hubprofiles", "dnsOverride", DUAL, "gateway", OVERRIDE),
    row("org:hubprofiles", "dns_servers", DUAL, "gateway", SERVERS),
    row("org:hubprofiles", "dns_suffix", DUAL, "gateway", SUFFIX),
    row("org:mxedges", "oob_ip_config", MANAGEMENT, "mxedge", OOB),
    row(
        "org:networktemplates",
        "dns_servers",
        DUAL,
        "switch",
        SERVERS,
    ),
    row("org:networktemplates", "dns_suffix", DUAL, "switch", SUFFIX),
    row(
        "org:switchprofiles",
        "dhcpd_config",
        CLIENT,
        "switch",
        DHCPD,
    ),
    row("org:switchprofiles", "dns_servers", DUAL, "switch", SERVERS),
    row("org:switchprofiles", "dns_suffix", DUAL, "switch", SUFFIX),
    row("org:switchprofiles", "ip_config", DUAL, "switch", IP_CONFIG),
    row("org:wlans", "dns_server_rewrite", CLIENT, "ap", REWRITE),
    row("org:wlans", "no_static_dns", CLIENT, "ap", NO_STATIC),
    row("site:devices", "ip_config", MANAGEMENT, "ap", IP_CONFIG),
    row("site:devices", "dhcpd_config", CLIENT, "gateway", DHCPD),
    row("site:devices", "dns_servers", DUAL, "gateway", SERVERS),
    row("site:devices", "dns_suffix", DUAL, "gateway", SUFFIX),
    row("site:devices", "dhcpd_config", CLIENT, "switch", DHCPD),
    row("site:devices", "dns_servers", DUAL, "switch", SERVERS),
    row("site:devices", "dns_suffix", DUAL, "switch", SUFFIX),
    row("site:devices", "ip_config", DUAL, "switch", IP_CONFIG),
    row("site:settings", "gateway", CLIENT, "gateway", GATEWAY_DHCPD),
    row("site:settings", "gateway", DUAL, "gateway", GATEWAY_DUAL),
    row("site:settings", "switch", DUAL, "switch", SWITCH_DUAL),
    row("site:wlans", "dns_server_rewrite", CLIENT, "ap", REWRITE),
    row("site:wlans", "no_static_dns", CLIENT, "ap", NO_STATIC),
];

/// One obligation per atom, device, metric and policy, keyed in the order the plan lists them.
type Claims = BTreeMap<(String, String, String, &'static str), BTreeSet<Vec<String>>>;

/// `DnsPlugin`: DNS attributes, per object type; monitoring observations only, and only where the effect is verified.
pub struct DnsPlugin;

impl RulePlugin for DnsPlugin {
    fn id(&self) -> &'static str {
        ID
    }

    fn version(&self) -> &'static str {
        VERSION
    }

    fn max_reads(&self) -> i64 {
        MAX_READS
    }

    fn agent_hint(&self) -> &'static str {
        AGENT_HINT
    }

    fn plan(
        &self,
        change: &ChangeSet,
        devices: &[ExpectedDevice],
    ) -> Result<Option<PluginPlan>, PluginError> {
        let mut claims = Claims::new();
        let mut management = false;
        for changed in &change.objects {
            for atom in base::atoms_of(change, changed) {
                for mapping in mappings(changed, atom) {
                    let matched: Vec<&Vec<String>> = atom
                        .paths
                        .iter()
                        .filter(|path| matches(mapping.paths, path))
                        .collect();
                    if matched.is_empty() {
                        continue;
                    }
                    management |= mapping.classes().contains(&MANAGEMENT);
                    for mac in targets(mapping, changed, devices) {
                        for semantics in mapping.classes() {
                            let (metric, policy) = observation(mapping.device_type, semantics);
                            claims
                                .entry((atom.id.clone(), mac.clone(), metric.to_string(), policy))
                                .or_default()
                                .extend(matched.iter().map(|path| (*path).clone()));
                        }
                    }
                }
            }
        }
        if claims.is_empty() {
            return Ok(None);
        }
        let obligations = claims
            .into_iter()
            .map(|((atom, mac, metric, policy), paths)| Obligation {
                id: "O1".into(),
                owner: ID.into(),
                change_ref: Some(atom),
                paths: paths.into_iter().collect(),
                role: ObligationRole::Observation,
                kind: ObligationKind::Monitoring,
                target: Target {
                    site_id: devices
                        .iter()
                        .find(|device| device.mac == mac)
                        .map(|device| device.site_id.clone()),
                    device_mac: Some(mac),
                    ..Target::default()
                },
                metric: Some(metric),
                empty_policy: Some(if policy == "incomplete" {
                    EmptyPolicy::Incomplete
                } else {
                    EmptyPolicy::NotExercised
                }),
            })
            .collect();
        let listed = |items: &[&str]| -> Vec<String> {
            if management {
                items.iter().map(|item| item.to_string()).collect()
            } else {
                Vec::new()
            }
        };
        Ok(Some(PluginPlan {
            rule: RulePlan {
                obligations: base::numbered(obligations),
                exclusions: Vec::new(),
                incident_types: listed(&INFRASTRUCTURE_INCIDENTS),
                finding_kinds: listed(&INFRASTRUCTURE_FINDINGS),
            },
            gaps: Vec::new(),
            target: PlanTarget::Rule,
        }))
    }

    /// This rule reads nothing: the outage results already hold what answers its obligations.
    fn collect<'a, 'r: 'a>(
        &'a self,
        _plan: &'a PluginPlan,
        _reader: &'a mut Reader<'r>,
    ) -> BoxFuture<'a, Result<Vec<RuleReading>, PluginError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    /// It claims no rule coverage, so it reports no status of its own.
    fn evaluate(
        &self,
        _plan: &PluginPlan,
        _readings: &[RuleReading],
    ) -> Result<Conclusion, PluginError> {
        Ok(Conclusion::default())
    }
}

/// A monitored family's metric and empty policy for one class; [`targets`] admits no other family.
fn observation(device_type: &str, semantics: &str) -> (&'static str, &'static str) {
    if semantics == MANAGEMENT {
        (
            infrastructure_metric(device_type).unwrap_or_default(),
            "incomplete",
        )
    } else {
        (
            client_metric(device_type).unwrap_or_default(),
            "not_exercised",
        )
    }
}

fn mappings(changed: &ChangedObject, atom: &ChangeAtom) -> Vec<&'static DnsMapping> {
    let key = format!("{}:{}", changed.scope.as_str(), changed.object_type);
    MAPPINGS
        .iter()
        .filter(|item| item.object_type == key && item.attribute == atom.attribute)
        .collect()
}

/// The devices a mapping applies to: the changed device itself, or the mapped family at the changed scope. A device
/// of another family, or one whose family no trigger established, is never targeted.
fn targets(
    mapping: &DnsMapping,
    changed: &ChangedObject,
    devices: &[ExpectedDevice],
) -> Vec<String> {
    if infrastructure_metric(mapping.device_type).is_none()
        || client_metric(mapping.device_type).is_none()
    {
        return Vec::new();
    }
    let family = base::cohort(devices, mapping.device_type, changed.site_id.as_deref());
    match &changed.device_mac {
        Some(mac) if family.contains(mac) => vec![mac.clone()],
        Some(_) => Vec::new(),
        None => family,
    }
}

/// `matches`: whether a verified pattern names this changed path or an ancestor of it.
pub fn matches(patterns: &[&[&str]], path: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        pattern.len() <= path.len()
            && pattern
                .iter()
                .zip(path)
                .all(|(left, right)| segment(left, right))
    })
}

fn segment(pattern: &str, segment: &str) -> bool {
    match pattern {
        "*" => true,
        "[]" => py_isdigit(segment),
        _ => pattern == segment,
    }
}

/// Python's `str.isdigit`: not empty, and every character a digit (ASCII, or a numeric character beyond it).
fn py_isdigit(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || (!c.is_ascii() && c.is_numeric()))
}
