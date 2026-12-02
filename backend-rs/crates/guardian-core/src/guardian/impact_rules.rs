//! `guardian/impact_rules.py`: digital-twin impact-rule applicability hints for the investigator.
//!
//! The twin's check registry names the IR entity kinds each check applies to; this module maps the changed Mist
//! configuration roots to the entities they can change, conservatively, and names the checks that could apply. A
//! candidate is only an investigation guide, never a finding and never deterministic coverage.

use super::change::{ChangeSet, ObjectChangeKind};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const SOURCE_REPOSITORY: &str = "https://github.com/tmunzer-AIDE/digital-twin";
pub const SOURCE_COMMIT: &str = "6840acea3c4ac2cf27411e443c04756074362e0f";

/// `ImpactRule`: one digital-twin check and the IR entity kinds that make it applicable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImpactRule {
    pub id: &'static str,
    pub touches: &'static [&'static str],
}

const fn rule(id: &'static str, touches: &'static [&'static str]) -> ImpactRule {
    ImpactRule { id, touches }
}

/// `IMPACT_RULES`, in the digital twin's registry order.
pub const IMPACT_RULES: &[ImpactRule] = &[
    rule(
        "wired.l2.topology_coverage",
        &["device", "link", "l3intf", "port", "vlan"],
    ),
    rule("wired.l2.loop", &["link", "port", "vlan", "device"]),
    rule(
        "wired.l2.blackhole",
        &["link", "port", "vlan", "l3intf", "device"],
    ),
    rule("wired.l2.isolation", &["link", "port", "device"]),
    rule(
        "wired.l2.vlan_segmentation",
        &["link", "port", "vlan", "device"],
    ),
    rule("wired.l2.native_mismatch", &["link", "port", "device"]),
    rule("wired.l2.mtu_mismatch", &["link", "port", "device"]),
    rule("wired.l1.link_param_mismatch", &["link", "port", "device"]),
    rule("wired.stp.edge_on_uplink", &["link", "port", "device"]),
    rule("wired.stp.policy", &["port"]),
    rule("wired.stp.root_change", &["device", "link", "port"]),
    rule("wired.l3.gateway_gap", &["vlan", "l3intf"]),
    rule("wired.l3.ospf_withdrawal", &["ospf_intf", "vlan_subnet"]),
    rule("wired.l3.bgp_adjacency", &["bgp_peer"]),
    rule("wired.dhcp.path", &["vlan", "device"]),
    rule("wired.dhcp.scope_lint", &["dhcp_scope", "vlan"]),
    rule(
        "wired.dhcp.snooping",
        &["device", "port", "dhcp_scope", "vlan", "link"],
    ),
    rule("wired.poe.disconnect", &["port"]),
    rule("wired.port.admin_disable", &["port"]),
    rule("wired.auth.access_change", &["port", "client"]),
    rule(
        "wired.client.impact",
        &["port", "link", "vlan", "client", "l3intf"],
    ),
    rule("wireless.wlan.client_impact", &["wlan"]),
    rule("wireless.wlan.open_guest", &["wlan"]),
    rule("wireless.wlan.duplicate_ssid", &["wlan"]),
    rule("wired.l3.subnet_overlap", &["vlan"]),
    rule("wired.l2.vlan_collision", &["vlan"]),
    rule("wired.port.mac_limit_exceeded", &["port", "client"]),
    rule("wired.port.unmodeled_change", &["port"]),
    rule("wired.auth.radius_missing", &["device", "port"]),
    rule(
        "wired.l3.static_route_reachability",
        &["static_route", "l3intf"],
    ),
    rule(
        "wired.l3.control_plane_reachability",
        &["static_route", "l3intf", "port"],
    ),
    rule("wired.port.storm_control_policy", &["port", "link"]),
    rule("nac.rule.change", &["nacrule"]),
    rule("nac.rule.shadowed", &["nacrule"]),
];

const WIRED_ENTITIES: &[&str] = &[
    "device",
    "port",
    "link",
    "vlan",
    "vlan_subnet",
    "l3intf",
    "dhcp_scope",
    "ospf_intf",
    "bgp_peer",
    "static_route",
    "client",
];
const PORT_ENTITIES: &[&str] = &["device", "port", "link", "vlan", "client"];
const NETWORK_ENTITIES: &[&str] = &["vlan", "vlan_subnet", "l3intf"];
const OSPF_ENTITIES: &[&str] = &["ospf_intf", "vlan_subnet"];
const ROUTE_ENTITIES: &[&str] = &["static_route"];

/// `_ROOT_ENTITIES`: deliberately conservative, so an entity that might change admits a candidate check.
fn root_entities(root: &str) -> &'static [&'static str] {
    match root {
        "networks" | "org_networks" | "other_ip_configs" | "ip_configs" => NETWORK_ENTITIES,
        "ip_config" => &["l3intf"],
        "port_usages"
        | "port_config"
        | "local_port_config"
        | "port_config_overwrite"
        | "switch_matching" => PORT_ENTITIES,
        "stp_config" => &["device", "port", "link"],
        "dhcpd_config" => &["device", "dhcp_scope", "vlan"],
        "dhcp_snooping" => &["device", "port", "link", "dhcp_scope", "vlan"],
        "ospf_config" | "ospf_areas" => OSPF_ENTITIES,
        "bgp_config" => &["bgp_peer"],
        "radius_config" | "mist_nac" => &["device"],
        "extra_routes" | "extra_routes6" => ROUTE_ENTITIES,
        // Templates, nested site switch/gateway settings and variables can ripple through any modeled leaf.
        "networktemplate_id" | "gatewaytemplate_id" | "sitetemplate_id" | "switch" | "gateway"
        | "vars" => WIRED_ENTITIES,
        _ => &[],
    }
}

const WIRED_OBJECTS: &[&str] = &[
    "settings",
    "sites",
    "devices",
    "networktemplates",
    "gatewaytemplates",
    "sitetemplates",
    "switchprofiles",
    "hubprofiles",
];

/// `_OBJECT_ENTITIES`: object types whose change admits candidates whatever its paths. Mist's generic `/templates`
/// paths do not identify a template subtype, so they admit both wired and WLAN candidates.
fn object_entities(object_type: &str) -> Option<Vec<&'static str>> {
    match object_type {
        "wlans" => Some(vec!["wlan"]),
        "templates" => Some(WIRED_ENTITIES.iter().copied().chain(["wlan"]).collect()),
        "nacrules" => Some(vec!["nacrule"]),
        "networks" => Some(NETWORK_ENTITIES.to_vec()),
        _ => None,
    }
}

const HINT_CHARS: usize = 440;
const HINT_PREFIX: &str =
    "Digital-twin candidates, not findings; verify before/after service health: ";

/// `candidate_rules`: the twin checks that could apply to this audit's changed paths, in registry order.
pub fn candidate_rules(change: &ChangeSet) -> Vec<ImpactRule> {
    let mut attributes: HashMap<(&str, i64), BTreeSet<&str>> = HashMap::new();
    for atom in &change.atoms {
        attributes
            .entry((atom.logical_object_id.as_str(), atom.version))
            .or_default()
            .insert(atom.attribute.as_str());
    }
    let empty = BTreeSet::new();
    let mut entities: HashSet<&str> = HashSet::new();
    for changed in &change.objects {
        let roots = attributes
            .get(&(changed.logical_object_id.as_str(), changed.version))
            .unwrap_or(&empty);
        let modified = changed.change_kind == ObjectChangeKind::Modified;
        if let Some(kinds) = object_entities(&changed.object_type) {
            if !modified || !roots.is_empty() {
                entities.extend(kinds);
            }
            continue;
        }
        if !WIRED_OBJECTS.contains(&changed.object_type.as_str()) {
            continue;
        }
        if !modified {
            entities.extend(WIRED_ENTITIES);
        }
        for root in roots {
            entities.extend(root_entities(root));
        }
    }
    IMPACT_RULES
        .iter()
        .filter(|rule| rule.touches.iter().any(|kind| entities.contains(kind)))
        .copied()
        .collect()
}

/// `agent_hints`: bounded prompt hints naming the applicable checks without claiming a finding, each at most
/// `_HINT_CHARS` characters unless a single check id is longer.
pub fn agent_hints(change: &ChangeSet) -> IndexMap<String, String> {
    let identities: Vec<&str> = candidate_rules(change).iter().map(|rule| rule.id).collect();
    let mut hints = IndexMap::new();
    if identities.is_empty() {
        return hints;
    }
    let mut chunks = Vec::new();
    let mut current = HINT_PREFIX.to_string();
    for identity in identities {
        let separator = if current.ends_with(' ') { "" } else { ", " };
        // Python measures characters; every id and the prefix are ASCII, so bytes are characters here.
        if current.chars().count() + separator.len() + identity.chars().count() > HINT_CHARS {
            chunks.push(std::mem::replace(&mut current, identity.to_string()));
        } else {
            current.push_str(separator);
            current.push_str(identity);
        }
    }
    chunks.push(current);
    for (index, chunk) in chunks.into_iter().enumerate() {
        hints.insert(format!("impact-rules-{}", index + 1), chunk);
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_touches_known_entities() {
        let known: HashSet<&str> = WIRED_ENTITIES
            .iter()
            .copied()
            .chain(["wlan", "nacrule"])
            .collect();
        for rule in IMPACT_RULES {
            assert!(
                rule.touches.iter().all(|kind| known.contains(kind)),
                "{}",
                rule.id
            );
        }
        assert_eq!(IMPACT_RULES.len(), 34);
    }

    #[test]
    fn an_empty_change_has_no_hints() {
        assert!(agent_hints(&ChangeSet::default()).is_empty());
    }
}
