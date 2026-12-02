//! `guardian/mcp_allowlist.py`: the frozen MCP read allowlist, `(tool, discriminator value)` to the server-owned
//! evidence kind, with each tool's frozen scope facts.
//!
//! Events, statistics, SLE, insights and operational searches are `service_health`; configuration and schema reads
//! are `configuration`; constants and documentation are `reference`. A combination that is absent is not
//! allowlisted: the secret-bearing `psks` and `webhooks` objects, the discovery, inventory, identity and rogue
//! searches, and the `find_mist_entity` and `get_mist_self` tools are all absent on purpose.

use super::contracts::EvidenceKind;
use serde_json::{Map, Value};

const CONFIGURATION_OBJECTS: &[&str] = &[
    "sites",
    "alarmtemplates",
    "deviceprofiles",
    "gatewaytemplates",
    "networktemplates",
    "networks",
    "rftemplates",
    "services",
    "servicepolicies",
    "sitegroups",
    "sitetemplates",
    "vpns",
    "wlantemplates",
    "wlans",
    "wxrules",
    "wxtags",
    "evpn_topologies",
    "nactags",
    "nacrules",
    "avprofiles",
    "idpprofiles",
    "aamwprofiles",
    "mxclusters",
    "mxedges",
    "mxtunnels",
    "devices",
    "maps",
];
const CONSTANTS: &[&str] = &[
    "insight_metrics",
    "device_events",
    "client_events",
    "nac_events",
    "mxedge_events",
    "system_events",
    "otherdevice_events",
    "alarm_definitions",
    "device_models",
    "mxedge_models",
    "otherdevice_models",
    "ap_channels",
    "ap_led_status",
    "default_gateway_config",
    "traffic_types",
    "app_categories",
    "app_subcategories",
    "applications",
    "gateway_applications",
    "license_types",
    "fingerprint_types",
    "webhook_topics",
    "ap_esl_versions",
    "marvisclient_versions",
    "countries",
    "states",
    "languages",
];
const INSIGHTS: &[&str] = &["marvis_actions", "troubleshoot", "insight_metrics", "sle"];
const STATISTICS: &[&str] = &[
    "org",
    "sites",
    "org_mxedges",
    "org_devices",
    "org_bgp",
    "org_ospf",
    "org_peer_paths",
    "org_ports",
    "org_tunnels",
    "site_mxedges",
    "site_wireless_clients",
    "site_devices",
    "site_bgp",
    "site_ospf",
    "site_ports",
];
const SEARCHES: &[&str] = &[
    "devices",
    "wireless_clients",
    "wired_clients",
    "wan_clients",
    "nac_clients",
    "device_events",
    "wireless_client_events",
    "wan_client_events",
    "nac_client_events",
    "mxedge_events",
    "alarms",
    "client_sessions",
];

/// `AllowedTool`: one allowlisted read-only tool, the evidence kind of its discriminator values, and its frozen scope
/// facts. The Reader applies the scope facts, never what a server advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedTool {
    pub name: &'static str,
    pub discriminator: &'static str,
    pub values: &'static [&'static str],
    pub kind: EvidenceKind,
    pub requires_org: bool,
    pub site_scopable: bool,
    pub time_ranged: bool,
}

pub const ALLOWLIST: [AllowedTool; 5] = [
    AllowedTool {
        name: "get_mist_config",
        discriminator: "resource_type",
        values: CONFIGURATION_OBJECTS,
        kind: EvidenceKind::Configuration,
        requires_org: true,
        site_scopable: true,
        time_ranged: false,
    },
    AllowedTool {
        name: "get_mist_constants",
        discriminator: "constant_type",
        values: CONSTANTS,
        kind: EvidenceKind::Reference,
        requires_org: false,
        site_scopable: false,
        time_ranged: false,
    },
    AllowedTool {
        name: "get_mist_insights",
        discriminator: "insight_type",
        values: INSIGHTS,
        kind: EvidenceKind::ServiceHealth,
        requires_org: true,
        site_scopable: true,
        time_ranged: true,
    },
    AllowedTool {
        name: "get_mist_stats",
        discriminator: "stats_type",
        values: STATISTICS,
        kind: EvidenceKind::ServiceHealth,
        requires_org: true,
        site_scopable: true,
        time_ranged: true,
    },
    AllowedTool {
        name: "search_mist_data",
        discriminator: "search_type",
        values: SEARCHES,
        kind: EvidenceKind::ServiceHealth,
        requires_org: true,
        site_scopable: true,
        time_ranged: true,
    },
];

/// The allowlisted tool of that name.
pub fn allowed(tool: &str) -> Option<&'static AllowedTool> {
    ALLOWLIST.iter().find(|entry| entry.name == tool)
}

/// `discriminator_value`: the discriminating argument of an allowlisted tool, when it is present and a string.
pub fn discriminator_value<'a>(tool: &str, arguments: &'a Map<String, Value>) -> Option<&'a str> {
    arguments.get(allowed(tool)?.discriminator)?.as_str()
}

/// `evidence_kind`: the server-owned evidence kind of one call, or none when it is outside the allowlist.
pub fn evidence_kind(tool: &str, arguments: &Map<String, Value>) -> Option<EvidenceKind> {
    let entry = allowed(tool)?;
    let value = discriminator_value(tool, arguments)?;
    entry.values.contains(&value).then_some(entry.kind)
}
