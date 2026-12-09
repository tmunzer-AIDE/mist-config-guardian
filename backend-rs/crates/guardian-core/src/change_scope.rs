//! Which signals a configuration change can move: the first step of the redesigned outage detection.
//!
//! The per-device monitoring that Python runs watches every SLE metric and every incident of every device that
//! received a push, so any drop anywhere is blamed on the change. Here the changed objects and the paths their diff
//! touched decide, per object, what the change can plausibly affect ([`Effect`]), which device families receive it,
//! which SLE metrics and classifiers to watch, which events are hard evidence on their own, and whether a drop is an
//! intended consequence (clients leaving a removed SSID, a port the administrator disabled).
//!
//! It is a pure function of the stored object versions, so the same change always gets the same scope, and the
//! evaluator that grades a drop never has to know Mist's configuration schema. Anything the table below does not
//! map is watched for hard evidence only: a failed or reverted deployment, or a device going offline. Objects that
//! Mist never pushes to a device (PSKs, portals, webhooks…) are out of scope. NAC rules and tags are not pushed
//! either, but Mist's cloud NAC decides with them who may join, so they are watched on the clients' connections.

use crate::diffing::{DiffBuilder, DiffPath, comparison_document};
use bson::{Bson, Document};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// At most this many changed paths are kept per scope item, as the reason it exists.
pub const MAX_PATHS: usize = 20;

/// How the stored change group recorded one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectEvent {
    Created,
    Modified,
    Deleted,
}

impl ObjectEvent {
    /// The stored `ChangedObjectRef.event` vocabulary. A restore writes an earlier version back, which devices
    /// receive like any update; an initial capture is not a change.
    pub fn parse(event: &str) -> Option<Self> {
        match event {
            "created" => Some(Self::Created),
            "updated" | "restored" => Some(Self::Modified),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// One changed object, with its protected configuration on each side as stored (`None` where a side does not exist).
#[derive(Debug, Clone, Copy)]
pub struct ObjectChange<'a> {
    /// The registry key, such as `wlans` or `networktemplates`.
    pub object_type: &'a str,
    pub event: ObjectEvent,
    pub before: Option<&'a Document>,
    pub after: Option<&'a Document>,
}

/// What a change can do, which decides the signals to watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// WLAN security, RADIUS, PSK or portal: clients of that WLAN may fail to authenticate.
    WlanAccess,
    /// WLAN VLAN, DHCP or DNS handling: clients may associate but get no address or name resolution.
    WlanNetwork,
    /// The WLAN was removed, disabled or renamed: its clients leaving is the intended effect.
    WlanRemoved,
    /// A new WLAN has no clients to lose.
    WlanAdded,
    /// RF template, radio, power or channel.
    Radio,
    /// Switch port configuration, port profile or VLAN.
    SwitchPorts,
    /// Switch or gateway routing: BGP, OSPF, static routes.
    Routing,
    /// Gateway WAN, tunnels, path preference or application policy.
    Wan,
    /// Template assignment or site variables: anything the assigned templates carry, at lower confidence.
    Assignment,
    /// An access point's own DNS resolver: the AP may lose the cloud or its services, which its health shows.
    DeviceDns,
    /// A NAC rule or tag: nothing is pushed, but Mist's cloud NAC may now refuse clients, wired or wireless.
    NacPolicy,
    /// Pushed to devices, but not mapped to a signal: hard evidence only.
    Unmapped,
    /// Never pushed to a device: not monitored.
    NotPushed,
}

/// A family of devices a change reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Ap,
    Switch,
    Gateway,
}

const ALL_FAMILIES: &[Family] = &[Family::Ap, Family::Switch, Family::Gateway];

/// One SLE metric to watch, with the classifier name fragments that the change can explain. Classifier names are
/// discovered from Mist per metric; a classifier matches when its lower-cased name contains a fragment. An empty
/// list means the metric itself is the signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Signal {
    pub metric: &'static str,
    pub classifiers: &'static [&'static str],
}

/// Client-side evidence that settles attribution on its own when it names the changed WLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientEvidence {
    AuthFailures,
    DhcpFailures,
    DnsFailures,
}

/// An intended consequence, shown as a neutral note rather than an outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Expected {
    /// The clients that were on the SSID; the note carries their count from before the change.
    ClientsLeaveSsid,
    /// The ports the administrator disabled ([`ScopeItem::disabled_ports`]).
    PortsDisabled,
}

/// How directly the changed paths name what is affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Direct,
    /// Template assignments and variables: the union of what the templates carry.
    Broad,
}

/// What one object's change can affect, for one [`Effect`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScopeItem {
    /// Position of the object in the input.
    pub object: usize,
    pub effect: Effect,
    pub families: Vec<Family>,
    /// The SSID as it was before the change (after, for a new WLAN).
    pub ssid: Option<String>,
    /// Changed switch or gateway ports, as Mist names them (ranges such as `ge-0/0/1-4` included).
    pub ports: Vec<String>,
    /// The changed ports the administrator disabled: losing what was behind them is the intended effect, while the
    /// other changed ports are still watched.
    pub disabled_ports: Vec<String>,
    /// Changed port profiles (`port_usages`); every port using one is affected.
    pub port_profiles: Vec<String>,
    /// Some change reaches every port of the switches, not only those in [`Self::ports`]: a port profile, the
    /// networks, STP, or a whole port map.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub all_ports: bool,
    /// The devices the item is limited to, as MACs without separators in lower case, when the changed object is
    /// one device; empty when it reaches every device the change was pushed to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    /// Changed radio bands, such as `band_5`.
    pub bands: Vec<String>,
    pub signals: Vec<Signal>,
    /// Device events that are hard evidence against the change on a device that received it.
    pub device_events: Vec<&'static str>,
    pub client_evidence: Vec<ClientEvidence>,
    pub expected: Option<Expected>,
    pub confidence: Confidence,
    /// The changed paths behind this item, dotted, at most [`MAX_PATHS`].
    pub paths: Vec<String>,
}

// Mist reports connection failures as `failed-to-connect` on current sites and `successful-connect` on older ones;
// both are listed and the collection reads whichever the site supports.
const FAILED_TO_CONNECT: &str = "failed-to-connect";
const SUCCESSFUL_CONNECT: &str = "successful-connect";
const TIME_TO_CONNECT: &str = "time-to-connect";

const ACCESS_CLASSIFIERS: &[&str] = &["auth", "assoc"];
const NETWORK_CLASSIFIERS: &[&str] = &["dhcp", "arp", "dns"];

const WLAN_ACCESS_SIGNALS: &[Signal] = &[
    Signal {
        metric: FAILED_TO_CONNECT,
        classifiers: ACCESS_CLASSIFIERS,
    },
    Signal {
        metric: SUCCESSFUL_CONNECT,
        classifiers: ACCESS_CLASSIFIERS,
    },
    Signal {
        metric: TIME_TO_CONNECT,
        classifiers: ACCESS_CLASSIFIERS,
    },
];
const WLAN_NETWORK_SIGNALS: &[Signal] = &[
    Signal {
        metric: FAILED_TO_CONNECT,
        classifiers: NETWORK_CLASSIFIERS,
    },
    Signal {
        metric: SUCCESSFUL_CONNECT,
        classifiers: NETWORK_CLASSIFIERS,
    },
    Signal {
        metric: TIME_TO_CONNECT,
        classifiers: &["dhcp", "ip-services"],
    },
];
const RADIO_SIGNALS: &[Signal] = &[
    Signal {
        metric: "coverage",
        classifiers: &[],
    },
    Signal {
        metric: "capacity",
        classifiers: &[],
    },
    Signal {
        metric: "roaming",
        classifiers: &[],
    },
    Signal {
        metric: "throughput",
        classifiers: &[],
    },
];
const SWITCH_PORT_SIGNALS: &[Signal] = &[
    Signal {
        metric: "switch-stc",
        classifiers: &[],
    },
    Signal {
        metric: "switch-stc-new",
        classifiers: &[],
    },
];
const SWITCH_ROUTING_SIGNALS: &[Signal] = &[Signal {
    metric: "switch-health",
    classifiers: &[],
}];
const GATEWAY_ROUTING_SIGNALS: &[Signal] = &[Signal {
    metric: "gateway-health",
    classifiers: &[],
}];
const WAN_SIGNALS: &[Signal] = &[
    Signal {
        metric: "wan-link-health",
        classifiers: &[],
    },
    Signal {
        metric: "application-health",
        classifiers: &[],
    },
];

const PORT_EVENTS: &[&str] = &["SW_PORT_DOWN", "SW_POE_PORT_DISABLED", "AP_DISCONNECTED"];
const SWITCH_ROUTING_EVENTS: &[&str] = &["SW_BGP_NEIGHBOR_DOWN", "SW_OSPF_NEIGHBOR_DOWN"];
const GATEWAY_ROUTING_EVENTS: &[&str] = &["GW_BGP_NEIGHBOR_DOWN", "GW_OSPF_NEIGHBOR_DOWN"];
const WAN_EVENTS: &[&str] = &["GW_TUNNEL_DOWN", "GW_VPN_PATH_DOWN"];

/// Every pushed change is watched for these on the families it reaches.
fn deployment_events(family: Family) -> &'static [&'static str] {
    match family {
        Family::Ap => &["AP_CONFIG_FAILED", "AP_DISCONNECTED"],
        Family::Switch => &["SW_CONFIG_FAILED", "SW_CONFIG_REVERTED", "SW_DISCONNECTED"],
        Family::Gateway => &["GW_CONFIG_FAILED", "GW_CONFIG_REVERTED", "GW_DISCONNECTED"],
    }
}

/// Objects Mist keeps in the cloud only: a change to one reaches no device.
const NOT_PUSHED: &[&str] = &[
    "alarmtemplates",
    "assetfilters",
    "assets",
    "beacons",
    "data",
    "maps",
    "mxclusters",
    "mxedges",
    "nacportals",
    "pskportals",
    "psks",
    "rssizones",
    "sitegroups",
    "ssoroles",
    "ssos",
    "vbeacons",
    "webhooks",
    "zones",
];

/// WLAN fields that decide who may join and how they authenticate.
const WLAN_ACCESS_FIELDS: &[&str] = &[
    "acct_interim_interval",
    "acct_servers",
    "auth",
    "auth_server_selection",
    "auth_servers",
    "auth_servers_nas_id",
    "auth_servers_nas_ip",
    "auth_servers_retries",
    "auth_servers_timeout",
    "cisco_cwa",
    "coa_servers",
    "dynamic_psk",
    "fast_dot1x_timers",
    "mist_nac",
    "portal",
    "portal_allowed_hostnames",
    "portal_allowed_subnets",
    "portal_denied_hostnames",
    "radsec",
    "roam_mode",
];

/// WLAN fields that decide the network a client lands on once associated.
const WLAN_NETWORK_FIELDS: &[&str] = &[
    "arp_filter",
    "dhcp_option_82",
    "dns_server_rewrite",
    "dynamic_vlan",
    "interface",
    "limit_bcast",
    "mxtunnel_ids",
    "mxtunnel_name",
    "vlan_enabled",
    "vlan_id",
    "vlan_ids",
    "vlan_pooling",
    "wxtunnel_id",
];

/// Port configuration keyed by port name.
const PORT_MAPS: &[&str] = &["port_config", "local_port_config", "port_config_overwrite"];
/// Other switching configuration whose effect is on the ports and their clients.
const SWITCHING_FIELDS: &[&str] = &[
    "dhcp_snooping",
    "networks",
    "port_mirroring",
    "port_usages",
    "radius_config",
    "stp_config",
    "switch_matching",
    "vrf_instances",
];
const ROUTING_FIELDS: &[&str] = &[
    "bgp_config",
    "extra_routes",
    "extra_routes6",
    "ospf_areas",
    "ospf_config",
    "routing_policies",
    "vrf_config",
];
const WAN_FIELDS: &[&str] = &[
    "path_preferences",
    "port_config",
    "service_policies",
    "tunnel_configs",
    "tunnel_provider_options",
];
const RADIO_FIELDS: &[&str] = &["radio_config"];
/// The keys of `ip_config` that set a device's own resolver.
const RESOLVER_FIELDS: &[&str] = &["dns", "dns_suffix"];
const AP_HEALTH_SIGNALS: &[Signal] = &[Signal {
    metric: "ap-health",
    classifiers: &[],
}];
/// Objects Mist's cloud NAC decides with.
const NAC_TYPES: &[&str] = &["nacrules", "nactags"];
/// Fields that only label or place an object: changing them changes nothing a device or the NAC does.
const LABEL_FIELDS: &[&str] = &["description", "map_id", "name", "notes", "x", "y"];
/// Radio bands as RF templates and `radio_config` key them.
const BANDS: &[&str] = &["band_24", "band_5", "band_5_on_24_radio", "band_6"];
const ASSIGNMENT_FIELDS: &[&str] = &[
    "aptemplate_id",
    "gatewaytemplate_id",
    "networktemplate_id",
    "rftemplate_id",
    "secpolicy_id",
    "sitegroup_ids",
    "sitetemplate_id",
    "vars",
];
/// WLAN template fields that decide where its WLANs apply.
const TEMPLATE_ASSIGNMENT_FIELDS: &[&str] = &["applies", "exceptions", "filter_by_deviceprofile"];

/// The device families an object type reaches, read from the object for devices and device profiles.
pub fn families(change: &ObjectChange<'_>) -> Vec<Family> {
    let device_type = || {
        [change.after, change.before]
            .into_iter()
            .flatten()
            .find_map(|d| d.get_str("type").ok())
    };
    match change.object_type {
        "wlans" | "rftemplates" | "aptemplates" | "templates" | "wxrules" | "wxtags"
        | "mxtunnels" => {
            vec![Family::Ap]
        }
        "networktemplates" | "switchprofiles" => vec![Family::Switch],
        "gatewaytemplates" | "hubprofiles" | "networks" | "vpns" | "services"
        | "servicepolicies" | "secpolicies" | "idpprofiles" | "avprofiles" | "secintelprofiles" => {
            vec![Family::Gateway]
        }
        "devices" | "deviceprofiles" => match device_type() {
            Some("ap") => vec![Family::Ap],
            Some("switch") => vec![Family::Switch],
            Some("gateway") => vec![Family::Gateway],
            _ => ALL_FAMILIES.to_vec(),
        },
        "sitetemplates" => vec![Family::Switch, Family::Gateway],
        "nacrules" | "nactags" => vec![Family::Ap, Family::Switch],
        _ => ALL_FAMILIES.to_vec(),
    }
}

/// The MAC of the device a device object is, without separators in lower case: from its `mac`, or from the MAC
/// Mist ends a device id with.
fn device_of(change: &ObjectChange<'_>) -> Vec<String> {
    if change.object_type != "devices" {
        return Vec::new();
    }
    let normalized = |value: &str| -> String {
        value
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    [change.after, change.before]
        .into_iter()
        .flatten()
        .find_map(|d| {
            let mac = d.get_str("mac").map(normalized).ok();
            let from_id = d
                .get_str("id")
                .ok()
                .and_then(|id| id.rsplit('-').next())
                .map(normalized);
            mac.or(from_id).filter(|m| m.len() == 12)
        })
        .into_iter()
        .collect()
}

/// Every changed leaf of a modified object, as path segments, ignoring the fields every diff ignores.
fn changed_paths(before: &Document, after: &Document) -> Vec<Vec<String>> {
    let mut builder = DiffBuilder::new(usize::MAX);
    builder.walk(
        &DiffPath::default(),
        Some(&Bson::Document(comparison_document(before))),
        Some(&Bson::Document(comparison_document(after))),
    );
    builder.paths
}

fn ssid_of(document: Option<&Document>) -> Option<String> {
    document
        .and_then(|d| d.get_str("ssid").ok())
        .map(str::to_string)
}

/// Builds the items of one object, merging paths that land on the same effect; signals and evidence are derived
/// once the families each item reaches are known.
struct Items {
    object: usize,
    families: Vec<Family>,
    /// The device the object is, when it is one.
    devices: Vec<String>,
    ssid: Option<String>,
    items: Vec<ScopeItem>,
}

impl Items {
    /// The item for an effect, reaching at least these families.
    fn add_for(&mut self, effect: Effect, families: &[Family], path: &[String]) -> &mut ScopeItem {
        let at = match self.items.iter().position(|i| i.effect == effect) {
            Some(at) => at,
            None => {
                self.items.push(ScopeItem {
                    object: self.object,
                    effect,
                    families: Vec::new(),
                    ssid: self.ssid.clone(),
                    ports: Vec::new(),
                    disabled_ports: Vec::new(),
                    port_profiles: Vec::new(),
                    all_ports: false,
                    devices: self.devices.clone(),
                    bands: Vec::new(),
                    signals: Vec::new(),
                    device_events: Vec::new(),
                    client_evidence: Vec::new(),
                    expected: match effect {
                        Effect::WlanRemoved => Some(Expected::ClientsLeaveSsid),
                        _ => None,
                    },
                    confidence: Confidence::Direct,
                    paths: Vec::new(),
                });
                self.items.len() - 1
            }
        };
        let item = &mut self.items[at];
        for family in families {
            if !item.families.contains(family) {
                item.families.push(*family);
            }
        }
        item.families.sort();
        if !path.is_empty() {
            let dotted = path.join(".");
            if item.paths.len() < MAX_PATHS {
                item.paths.push(dotted);
            }
        }
        item
    }

    fn add(&mut self, effect: Effect, path: &[String]) -> &mut ScopeItem {
        let families = self.families.clone();
        self.add_for(effect, &families, path)
    }

    fn finish(mut self) -> Vec<ScopeItem> {
        for item in &mut self.items {
            let (signals, events, clients, confidence) = provisions(item.effect, &item.families);
            item.signals = signals;
            item.device_events = events;
            item.client_evidence = clients;
            item.confidence = confidence;
        }
        self.items.sort_by_key(|i| i.effect);
        self.items
    }
}

/// Insert into a sorted list of names once.
fn insert_sorted(list: &mut Vec<String>, value: String) {
    if let Err(at) = list.binary_search(&value) {
        list.insert(at, value);
    }
}

/// The signals, hard evidence and confidence an effect carries for the families it reaches.
fn provisions(
    effect: Effect,
    families: &[Family],
) -> (
    Vec<Signal>,
    Vec<&'static str>,
    Vec<ClientEvidence>,
    Confidence,
) {
    let mut signals: BTreeSet<Signal> = BTreeSet::new();
    let mut events: BTreeSet<&'static str> = BTreeSet::new();
    let mut clients: BTreeSet<ClientEvidence> = BTreeSet::new();
    let has = |family| families.contains(&family);
    let mut confidence = Confidence::Direct;
    match effect {
        Effect::WlanAccess => {
            signals.extend(WLAN_ACCESS_SIGNALS);
            clients.insert(ClientEvidence::AuthFailures);
        }
        Effect::WlanNetwork => {
            signals.extend(WLAN_NETWORK_SIGNALS);
            clients.extend([ClientEvidence::DhcpFailures, ClientEvidence::DnsFailures]);
        }
        Effect::Radio => signals.extend(RADIO_SIGNALS),
        Effect::DeviceDns => signals.extend(AP_HEALTH_SIGNALS),
        Effect::NacPolicy => {
            if has(Family::Ap) {
                signals.extend(WLAN_ACCESS_SIGNALS);
                clients.insert(ClientEvidence::AuthFailures);
            }
            if has(Family::Switch) {
                signals.extend(SWITCH_PORT_SIGNALS);
            }
        }
        Effect::SwitchPorts => {
            signals.extend(SWITCH_PORT_SIGNALS);
            events.extend(PORT_EVENTS);
        }
        Effect::Routing => {
            if has(Family::Switch) {
                signals.extend(SWITCH_ROUTING_SIGNALS);
                events.extend(SWITCH_ROUTING_EVENTS);
            }
            if has(Family::Gateway) {
                signals.extend(GATEWAY_ROUTING_SIGNALS);
                events.extend(GATEWAY_ROUTING_EVENTS);
            }
        }
        Effect::Wan => {
            signals.extend(WAN_SIGNALS);
            events.extend(WAN_EVENTS);
        }
        Effect::Assignment => {
            confidence = Confidence::Broad;
            if has(Family::Ap) {
                signals.extend(WLAN_ACCESS_SIGNALS);
                signals.extend(WLAN_NETWORK_SIGNALS);
                signals.extend(RADIO_SIGNALS);
            }
            if has(Family::Switch) {
                signals.extend(SWITCH_PORT_SIGNALS);
                signals.extend(SWITCH_ROUTING_SIGNALS);
                events.extend(PORT_EVENTS);
                events.extend(SWITCH_ROUTING_EVENTS);
            }
            if has(Family::Gateway) {
                signals.extend(GATEWAY_ROUTING_SIGNALS);
                signals.extend(WAN_SIGNALS);
                events.extend(GATEWAY_ROUTING_EVENTS);
                events.extend(WAN_EVENTS);
            }
        }
        Effect::WlanRemoved | Effect::WlanAdded | Effect::Unmapped | Effect::NotPushed => {}
    }
    // Nothing is deployed for a NAC policy, so no device can fail to apply it.
    if effect != Effect::NacPolicy {
        for family in families {
            events.extend(deployment_events(*family));
        }
    }
    (
        signals.into_iter().collect(),
        events.into_iter().collect(),
        clients.into_iter().collect(),
        confidence,
    )
}

fn is_true(value: Option<&Bson>) -> bool {
    matches!(value, Some(Bson::Boolean(true)))
}

/// The value at a path of segments, through mappings only.
fn lookup<'a>(document: Option<&'a Document>, path: &[String]) -> Option<&'a Bson> {
    let (first, rest) = path.split_first()?;
    let mut value = document?.get(first)?;
    for segment in rest {
        value = match value {
            Bson::Document(d) => d.get(segment)?,
            _ => return None,
        };
    }
    Some(value)
}

fn classify_wlan(items: &mut Items, change: &ObjectChange<'_>, paths: &[Vec<String>]) {
    let enabled = |d: Option<&Document>| d.is_none_or(|d| d.get_bool("enabled").unwrap_or(true));
    let removed = change.event == ObjectEvent::Deleted
        || (enabled(change.before) && !enabled(change.after))
        || (change.event == ObjectEvent::Modified
            && ssid_of(change.before) != ssid_of(change.after));
    if change.event == ObjectEvent::Created {
        items.add(Effect::WlanAdded, &[]);
        return;
    }
    if removed {
        let reason: Vec<String> = match change.event {
            ObjectEvent::Deleted => Vec::new(),
            _ if !enabled(change.after) => vec!["enabled".into()],
            _ => vec!["ssid".into()],
        };
        items.add(Effect::WlanRemoved, &reason);
        return;
    }
    for path in paths {
        let root = path[0].as_str();
        let effect = if WLAN_ACCESS_FIELDS.contains(&root) {
            Effect::WlanAccess
        } else if WLAN_NETWORK_FIELDS.contains(&root) {
            Effect::WlanNetwork
        } else {
            Effect::Unmapped
        };
        items.add(effect, path);
    }
}

fn classify_settings(items: &mut Items, change: &ObjectChange<'_>, paths: &[Vec<String>]) {
    let gateway = items.families == [Family::Gateway];
    let ap = items.families == [Family::Ap];
    for path in paths {
        let root = path[0].as_str();
        if ASSIGNMENT_FIELDS.contains(&root) {
            let families = match root {
                // Site groups decide which WLAN templates apply.
                "aptemplate_id" | "rftemplate_id" | "secpolicy_id" | "sitegroup_ids" => {
                    vec![Family::Ap]
                }
                "networktemplate_id" => vec![Family::Switch],
                "gatewaytemplate_id" => vec![Family::Gateway],
                _ => items.families.clone(),
            };
            items.add_for(Effect::Assignment, &families, path);
        } else if RADIO_FIELDS.contains(&root) || change.object_type == "rftemplates" {
            let band = if change.object_type == "rftemplates" {
                path.first()
            } else {
                path.get(1)
            };
            let band = band.filter(|b| BANDS.contains(&b.as_str())).cloned();
            let item = items.add(Effect::Radio, path);
            if let Some(band) = band {
                insert_sorted(&mut item.bands, band);
            }
        } else if ap
            && root == "ip_config"
            && path
                .get(1)
                .is_none_or(|key| RESOLVER_FIELDS.contains(&key.as_str()))
        {
            // The whole `ip_config` appearing or going carries the resolver too.
            items.add(Effect::DeviceDns, path);
        } else if change.object_type == "templates" && TEMPLATE_ASSIGNMENT_FIELDS.contains(&root) {
            items.add(Effect::Assignment, path);
        } else if ROUTING_FIELDS.contains(&root) && !ap {
            items.add(Effect::Routing, path);
        } else if gateway && WAN_FIELDS.contains(&root) {
            items.add(Effect::Wan, path);
        } else if !ap && !gateway && PORT_MAPS.contains(&root) {
            let port = path.get(1).cloned();
            let disabled = port.is_some()
                && is_true(lookup(
                    change.after,
                    &[root.to_string(), path[1].clone(), "disabled".into()],
                ))
                && !is_true(lookup(
                    change.before,
                    &[root.to_string(), path[1].clone(), "disabled".into()],
                ));
            let item = items.add(Effect::SwitchPorts, path);
            if port.is_none() {
                item.all_ports = true;
            }
            if let Some(port) = port {
                if disabled {
                    insert_sorted(&mut item.disabled_ports, port.clone());
                    item.expected = Some(Expected::PortsDisabled);
                }
                insert_sorted(&mut item.ports, port);
            }
        } else if !ap && !gateway && SWITCHING_FIELDS.contains(&root) {
            let profile = (root == "port_usages")
                .then(|| path.get(1).cloned())
                .flatten();
            let item = items.add(Effect::SwitchPorts, path);
            item.all_ports = true;
            if let Some(profile) = profile {
                insert_sorted(&mut item.port_profiles, profile);
            }
        } else if LABEL_FIELDS.contains(&root) {
            items.add(Effect::Unmapped, path);
        } else if change.object_type == "mxtunnels" {
            // The tunnel carries the traffic of the WLANs that use it.
            items.add(Effect::WlanNetwork, path);
        } else if gateway {
            // Whatever else a gateway receives (networks, services, DHCP, DNS…) shows in its WAN and application
            // service levels, the only ones a gateway has.
            items.add(Effect::Wan, path);
        } else {
            items.add(Effect::Unmapped, path);
        }
    }
}

/// A NAC rule or tag: any change but a new label may refuse clients that were let in, or let in others.
fn classify_nac(items: &mut Items, change: &ObjectChange<'_>) {
    let paths = match (change.event, change.before, change.after) {
        (ObjectEvent::Modified, Some(before), Some(after)) => changed_paths(before, after),
        _ => {
            items.add(Effect::NacPolicy, &[]);
            return;
        }
    };
    for path in &paths {
        if LABEL_FIELDS.contains(&path[0].as_str()) {
            items.add_for(Effect::NotPushed, &[], path);
        } else {
            items.add(Effect::NacPolicy, path);
        }
    }
}

/// The scope of a change: one item per object and effect, in input order then effect order.
pub fn scope_change(objects: &[ObjectChange<'_>]) -> Vec<ScopeItem> {
    let mut scope = Vec::new();
    for (index, change) in objects.iter().enumerate() {
        let mut items = Items {
            object: index,
            families: families(change),
            devices: device_of(change),
            ssid: match change.event {
                ObjectEvent::Created => ssid_of(change.after),
                _ => ssid_of(change.before),
            },
            items: Vec::new(),
        };
        if NOT_PUSHED.contains(&change.object_type) {
            items.families = Vec::new();
            items.add(Effect::NotPushed, &[]);
        } else if NAC_TYPES.contains(&change.object_type) {
            classify_nac(&mut items, change);
        } else if change.object_type == "wlans" {
            let paths = match (change.event, change.before, change.after) {
                (ObjectEvent::Modified, Some(before), Some(after)) => changed_paths(before, after),
                _ => Vec::new(),
            };
            classify_wlan(&mut items, change, &paths);
        } else {
            match (change.event, change.before, change.after) {
                (ObjectEvent::Modified, Some(before), Some(after)) => {
                    let paths = changed_paths(before, after);
                    classify_settings(&mut items, change, &paths);
                }
                // A whole object appearing or disappearing: what it carried is now applied or gone everywhere it
                // was assigned, so its own effect is unknown beyond hard evidence.
                _ => {
                    items.add(Effect::Unmapped, &[]);
                }
            }
        }
        scope.extend(items.finish());
    }
    scope
}
