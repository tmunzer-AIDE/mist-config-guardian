//! The change scope map: which signals, evidence and expected effects each kind of change carries.

use bson::{Document, doc};
use guardian_core::change_scope::{
    ClientEvidence, Confidence, Effect, Expected, Family, ObjectChange, ObjectEvent, ScopeItem,
    scope_change,
};

fn modified<'a>(
    object_type: &'a str,
    before: &'a Document,
    after: &'a Document,
) -> ObjectChange<'a> {
    ObjectChange {
        object_type,
        event: ObjectEvent::Modified,
        before: Some(before),
        after: Some(after),
    }
}

fn one(object_type: &str, before: Document, after: Document) -> Vec<ScopeItem> {
    scope_change(&[modified(object_type, &before, &after)])
}

fn effects(items: &[ScopeItem]) -> Vec<Effect> {
    items.iter().map(|i| i.effect).collect()
}

fn metrics(item: &ScopeItem) -> Vec<&'static str> {
    item.signals.iter().map(|s| s.metric).collect()
}

fn wlan() -> Document {
    doc! {
        "id": "w1", "ssid": "Corp", "enabled": true, "vlan_id": 10,
        "auth": { "type": "psk", "pairwise": ["wpa2-ccmp"] },
        "auth_servers": [{ "host": "10.0.0.1", "port": 1812 }],
        "band": "both", "modified_time": 1,
    }
}

#[test]
fn a_wlan_security_change_watches_connects_through_authorization_and_association() {
    let mut after = wlan();
    after.insert("auth", doc! { "type": "psk", "pairwise": ["wpa3"] });
    let items = one("wlans", wlan(), after);
    assert_eq!(effects(&items), [Effect::WlanAccess]);
    let item = &items[0];
    assert_eq!(item.families, [Family::Ap]);
    assert_eq!(item.ssid.as_deref(), Some("Corp"));
    assert_eq!(
        metrics(item),
        ["failed-to-connect", "successful-connect", "time-to-connect"]
    );
    assert!(
        item.signals
            .iter()
            .all(|s| s.classifiers == ["auth", "assoc"])
    );
    assert_eq!(item.client_evidence, [ClientEvidence::AuthFailures]);
    assert_eq!(item.device_events, ["AP_CONFIG_FAILED", "AP_DISCONNECTED"]);
    assert_eq!(item.paths, ["auth.pairwise.0"]);
    assert_eq!(item.confidence, Confidence::Direct);
    assert_eq!(item.expected, None);
}

#[test]
fn a_radius_server_change_is_an_access_change() {
    let mut after = wlan();
    after.insert(
        "auth_servers",
        vec![doc! { "host": "10.0.0.2", "port": 1812 }],
    );
    assert_eq!(effects(&one("wlans", wlan(), after)), [Effect::WlanAccess]);
}

#[test]
fn a_wlan_vlan_change_watches_dhcp_arp_and_dns() {
    let mut after = wlan();
    after.insert("vlan_id", 20);
    let items = one("wlans", wlan(), after);
    assert_eq!(effects(&items), [Effect::WlanNetwork]);
    let item = &items[0];
    assert_eq!(
        metrics(item),
        ["failed-to-connect", "successful-connect", "time-to-connect"]
    );
    assert_eq!(item.signals[0].classifiers, ["dhcp", "arp", "dns"]);
    assert_eq!(item.signals[1].classifiers, ["dhcp", "arp", "dns"]);
    assert_eq!(item.signals[2].classifiers, ["dhcp", "ip-services"]);
    assert_eq!(
        item.client_evidence,
        [ClientEvidence::DhcpFailures, ClientEvidence::DnsFailures]
    );
}

#[test]
fn one_wlan_edit_touching_several_kinds_of_field_gives_one_item_each() {
    let mut after = wlan();
    after.insert("vlan_id", 20);
    after.insert("auth", doc! { "type": "eap", "pairwise": ["wpa2-ccmp"] });
    after.insert("band", "5");
    let items = one("wlans", wlan(), after);
    assert_eq!(
        effects(&items),
        [Effect::WlanAccess, Effect::WlanNetwork, Effect::Unmapped]
    );
    assert!(items.iter().all(|i| i.object == 0));
    let unmapped = &items[2];
    assert!(unmapped.signals.is_empty());
    assert!(unmapped.client_evidence.is_empty());
    assert_eq!(
        unmapped.device_events,
        ["AP_CONFIG_FAILED", "AP_DISCONNECTED"]
    );
    assert_eq!(unmapped.paths, ["band"]);
}

#[test]
fn removing_disabling_or_renaming_a_wlan_is_an_expected_effect() {
    let before = wlan();
    let deleted = scope_change(&[ObjectChange {
        object_type: "wlans",
        event: ObjectEvent::Deleted,
        before: Some(&before),
        after: None,
    }]);
    let mut disabled = wlan();
    disabled.insert("enabled", false);
    disabled.insert("vlan_id", 30);
    let mut renamed = wlan();
    renamed.insert("ssid", "Corp-new");
    for (items, path) in [
        (deleted, None),
        (one("wlans", wlan(), disabled), Some("enabled")),
        (one("wlans", wlan(), renamed), Some("ssid")),
    ] {
        assert_eq!(effects(&items), [Effect::WlanRemoved]);
        let item = &items[0];
        assert_eq!(item.expected, Some(Expected::ClientsLeaveSsid));
        assert_eq!(
            item.ssid.as_deref(),
            Some("Corp"),
            "the SSID its clients were on"
        );
        assert!(item.signals.is_empty());
        assert_eq!(item.paths, path.into_iter().collect::<Vec<_>>());
    }
}

#[test]
fn enabling_a_wlan_is_not_a_removal() {
    let mut before = wlan();
    before.insert("enabled", false);
    let items = one("wlans", before, wlan());
    assert_eq!(effects(&items), [Effect::Unmapped]);
    assert_eq!(items[0].paths, ["enabled"]);
}

#[test]
fn a_new_wlan_has_nothing_to_lose_but_is_watched_for_failed_pushes() {
    let after = wlan();
    let items = scope_change(&[ObjectChange {
        object_type: "wlans",
        event: ObjectEvent::Created,
        before: None,
        after: Some(&after),
    }]);
    assert_eq!(effects(&items), [Effect::WlanAdded]);
    assert_eq!(items[0].ssid.as_deref(), Some("Corp"));
    assert!(items[0].signals.is_empty());
    assert_eq!(
        items[0].device_events,
        ["AP_CONFIG_FAILED", "AP_DISCONNECTED"]
    );
}

#[test]
fn an_rf_template_change_watches_radio_signals_per_band() {
    let before = doc! { "name": "rf", "band_5": { "power": 10, "channels": [36, 40] }, "band_24": { "power": 8 } };
    let after = doc! { "name": "rf", "band_5": { "power": 14, "channels": [36, 44] }, "band_24": { "power": 8 } };
    let items = one("rftemplates", before, after);
    assert_eq!(effects(&items), [Effect::Radio]);
    let item = &items[0];
    assert_eq!(item.bands, ["band_5"]);
    assert_eq!(
        metrics(item),
        ["capacity", "coverage", "roaming", "throughput"]
    );
    assert_eq!(item.paths, ["band_5.channels.1", "band_5.power"]);
    assert_eq!(item.families, [Family::Ap]);
}

#[test]
fn an_rf_template_rename_is_radio_without_a_band() {
    let items = one("rftemplates", doc! { "name": "rf" }, doc! { "name": "rf2" });
    assert_eq!(effects(&items), [Effect::Radio]);
    assert!(items[0].bands.is_empty());
}

#[test]
fn an_ap_radio_config_change_is_radio_with_its_bands() {
    let before = doc! { "type": "ap", "name": "AP 1", "radio_config": { "band_24": { "power": 5 }, "band_6": { "power": 5 } } };
    let after = doc! { "type": "ap", "name": "AP 1", "radio_config": { "band_24": { "power": 9 }, "band_6": { "power": 9 } } };
    let items = one("devices", before, after);
    assert_eq!(effects(&items), [Effect::Radio]);
    assert_eq!(items[0].bands, ["band_24", "band_6"]);
    assert_eq!(items[0].families, [Family::Ap]);
}

#[test]
fn switch_port_changes_name_their_ports_and_watch_wired_connects() {
    let before = doc! { "type": "switch", "port_config": {
    "ge-0/0/1": { "usage": "ap" }, "ge-0/0/2-4": { "usage": "access" }, "ge-0/0/9": { "usage": "ap" } } };
    let after = doc! { "type": "switch", "port_config": {
    "ge-0/0/1": { "usage": "access" }, "ge-0/0/2-4": { "usage": "iot" }, "ge-0/0/9": { "usage": "ap" } } };
    let items = one("devices", before, after);
    assert_eq!(effects(&items), [Effect::SwitchPorts]);
    let item = &items[0];
    assert_eq!(item.families, [Family::Switch]);
    assert_eq!(item.ports, ["ge-0/0/1", "ge-0/0/2-4"]);
    assert_eq!(metrics(item), ["switch-stc", "switch-stc-new"]);
    assert_eq!(
        item.device_events,
        [
            "AP_DISCONNECTED",
            "SW_CONFIG_FAILED",
            "SW_CONFIG_REVERTED",
            "SW_DISCONNECTED",
            "SW_POE_PORT_DISABLED",
            "SW_PORT_DOWN"
        ]
    );
    assert_eq!(item.expected, None);
}

#[test]
fn disabling_a_port_is_an_expected_effect_but_enabling_one_is_not() {
    let up = doc! { "port_config": { "ge-0/0/5": { "usage": "access" } } };
    let down = doc! { "port_config": { "ge-0/0/5": { "usage": "access", "disabled": true } } };
    let items = one("networktemplates", up.clone(), down.clone());
    assert_eq!(items[0].expected, Some(Expected::PortsDisabled));
    assert_eq!(items[0].disabled_ports, ["ge-0/0/5"]);
    assert_eq!(items[0].families, [Family::Switch]);
    let items = one("networktemplates", down, up);
    assert_eq!(items[0].expected, None);
    assert!(items[0].disabled_ports.is_empty());
    let was_disabled =
        doc! { "port_config": { "ge-0/0/5": { "usage": "access", "disabled": true } } };
    let still = doc! { "port_config": { "ge-0/0/5": { "usage": "iot", "disabled": true } } };
    assert_eq!(
        one("networktemplates", was_disabled, still)[0].expected,
        None
    );
}

#[test]
fn a_port_profile_change_names_the_profile() {
    let before = doc! { "port_usages": { "ap": { "mode": "trunk", "all_networks": true }, "iot": { "mode": "access" } } };
    let after = doc! { "port_usages": { "ap": { "mode": "trunk", "all_networks": false }, "iot": { "mode": "access" } } };
    let items = one("networktemplates", before, after);
    assert_eq!(effects(&items), [Effect::SwitchPorts]);
    assert_eq!(items[0].port_profiles, ["ap"]);
    assert!(items[0].ports.is_empty());
}

#[test]
fn routing_watches_the_health_of_the_family_it_reaches() {
    let before = doc! { "bgp_config": { "peer": { "neighbors": { "10.0.0.1": { "neighbor_as": 65000 } } } } };
    let after = doc! { "bgp_config": { "peer": { "neighbors": { "10.0.0.1": { "neighbor_as": 65001 } } } } };
    let switch = one("networktemplates", before.clone(), after.clone());
    assert_eq!(effects(&switch), [Effect::Routing]);
    assert_eq!(metrics(&switch[0]), ["switch-health"]);
    assert!(switch[0].device_events.contains(&"SW_BGP_NEIGHBOR_DOWN"));
    assert!(!switch[0].device_events.contains(&"GW_BGP_NEIGHBOR_DOWN"));
    let gateway = one("gatewaytemplates", before.clone(), after.clone());
    assert_eq!(metrics(&gateway[0]), ["gateway-health"]);
    assert!(gateway[0].device_events.contains(&"GW_OSPF_NEIGHBOR_DOWN"));
    // Site settings reach every family, so both are watched.
    let site = one("settings", before, after);
    assert_eq!(metrics(&site[0]), ["gateway-health", "switch-health"]);
}

#[test]
fn gateway_wan_and_tunnel_changes_watch_wan_and_application_health() {
    let before = doc! { "type": "gateway", "port_config": { "ge-0/0/0": { "usage": "wan", "wan_type": "broadband" } },
    "tunnel_configs": { "zs": { "provider": "zscaler-gre" } } };
    let after = doc! { "type": "gateway", "port_config": { "ge-0/0/0": { "usage": "wan", "wan_type": "lte" } },
    "tunnel_configs": { "zs": { "provider": "zscaler-ipsec" } } };
    let items = one("devices", before, after);
    assert_eq!(effects(&items), [Effect::Wan]);
    let item = &items[0];
    assert_eq!(item.families, [Family::Gateway]);
    assert_eq!(metrics(item), ["application-health", "wan-link-health"]);
    assert_eq!(
        item.device_events,
        [
            "GW_CONFIG_FAILED",
            "GW_CONFIG_REVERTED",
            "GW_DISCONNECTED",
            "GW_TUNNEL_DOWN",
            "GW_VPN_PATH_DOWN"
        ]
    );
    assert!(item.ports.is_empty(), "WAN ports are not switch ports");
}

#[test]
fn a_template_assignment_is_broad_and_reaches_the_templates_family() {
    let before =
        doc! { "name": "Paris", "rftemplate_id": "a", "networktemplate_id": "n", "address": "x" };
    let after =
        doc! { "name": "Paris", "rftemplate_id": "b", "networktemplate_id": "n", "address": "y" };
    let items = one("sites", before, after);
    assert_eq!(effects(&items), [Effect::Assignment, Effect::Unmapped]);
    let assignment = &items[0];
    assert_eq!(assignment.confidence, Confidence::Broad);
    assert_eq!(assignment.families, [Family::Ap]);
    assert!(metrics(assignment).contains(&"coverage"));
    assert!(metrics(assignment).contains(&"successful-connect"));
    assert!(!metrics(assignment).contains(&"switch-stc"));
    assert_eq!(assignment.paths, ["rftemplate_id"]);
    assert_eq!(items[1].paths, ["address"]);
    assert_eq!(
        items[1].families,
        [Family::Ap, Family::Switch, Family::Gateway]
    );
}

#[test]
fn several_assignments_widen_one_item_to_every_family_they_reach() {
    let before = doc! { "networktemplate_id": "n1", "gatewaytemplate_id": "g1" };
    let after = doc! { "networktemplate_id": "n2", "gatewaytemplate_id": "g2" };
    let items = one("sites", before, after);
    assert_eq!(effects(&items), [Effect::Assignment]);
    let item = &items[0];
    assert_eq!(item.families, [Family::Switch, Family::Gateway]);
    let m = metrics(item);
    for metric in [
        "switch-stc",
        "switch-health",
        "gateway-health",
        "wan-link-health",
    ] {
        assert!(m.contains(&metric), "{metric}");
    }
    assert!(!m.contains(&"coverage"));
    assert!(item.device_events.contains(&"GW_TUNNEL_DOWN"));
    assert!(item.device_events.contains(&"SW_PORT_DOWN"));
    assert!(!item.device_events.contains(&"AP_CONFIG_FAILED"));
}

#[test]
fn site_variables_reach_everything_at_lower_confidence() {
    let items = one(
        "settings",
        doc! { "vars": { "VLAN": "10" } },
        doc! { "vars": { "VLAN": "20" } },
    );
    assert_eq!(effects(&items), [Effect::Assignment]);
    assert_eq!(
        items[0].families,
        [Family::Ap, Family::Switch, Family::Gateway]
    );
    assert_eq!(items[0].confidence, Confidence::Broad);
    assert_eq!(items[0].paths, ["vars.VLAN"]);
}

#[test]
fn a_wlan_template_scope_change_is_an_assignment() {
    let before = doc! { "applies": { "site_ids": ["s1"] }, "name": "t" };
    let after = doc! { "applies": { "site_ids": ["s1", "s2"] }, "name": "t2" };
    let items = one("templates", before, after);
    assert_eq!(effects(&items), [Effect::Assignment, Effect::Unmapped]);
    assert_eq!(items[0].families, [Family::Ap]);
}

#[test]
fn objects_never_pushed_to_a_device_are_not_monitored() {
    for object_type in [
        "nacrules",
        "psks",
        "webhooks",
        "alarmtemplates",
        "sitegroups",
    ] {
        let items = one(object_type, doc! { "name": "a" }, doc! { "name": "b" });
        assert_eq!(effects(&items), [Effect::NotPushed], "{object_type}");
        assert!(items[0].families.is_empty());
        assert!(items[0].device_events.is_empty());
        assert!(items[0].signals.is_empty());
    }
}

#[test]
fn a_created_or_deleted_template_is_watched_for_hard_evidence_only() {
    let template = doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } } };
    for (event, before, after) in [
        (ObjectEvent::Created, None, Some(&template)),
        (ObjectEvent::Deleted, Some(&template), None),
    ] {
        let items = scope_change(&[ObjectChange {
            object_type: "networktemplates",
            event,
            before,
            after,
        }]);
        assert_eq!(effects(&items), [Effect::Unmapped]);
        assert!(items[0].paths.is_empty());
        assert_eq!(
            items[0].device_events,
            ["SW_CONFIG_FAILED", "SW_CONFIG_REVERTED", "SW_DISCONNECTED"]
        );
    }
}

#[test]
fn ignored_fields_alone_change_nothing() {
    let before = doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } }, "modified_time": 1, "created_time": 1 };
    let after = doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } }, "modified_time": 2, "created_time": 1 };
    assert!(one("networktemplates", before, after).is_empty());
}

#[test]
fn ap_objects_never_take_switch_or_routing_effects() {
    let before = doc! { "type": "ap", "port_config": { "eth1": { "vlan_id": 1 } }, "bgp_config": { "a": 1 } };
    let after = doc! { "type": "ap", "port_config": { "eth1": { "vlan_id": 2 } }, "bgp_config": { "a": 2 } };
    assert_eq!(effects(&one("devices", before, after)), [Effect::Unmapped]);
}

#[test]
fn a_device_of_unknown_type_reaches_every_family() {
    let items = one("devices", doc! { "notes": "a" }, doc! { "notes": "b" });
    assert_eq!(
        items[0].families,
        [Family::Ap, Family::Switch, Family::Gateway]
    );
}

#[test]
fn several_objects_keep_their_order_and_positions() {
    let w = wlan();
    let mut w2 = wlan();
    w2.insert("vlan_id", 99);
    let rf_before = doc! { "band_6": { "power": 1 } };
    let rf_after = doc! { "band_6": { "power": 2 } };
    let items = scope_change(&[
        modified("rftemplates", &rf_before, &rf_after),
        modified("wlans", &w, &w2),
    ]);
    assert_eq!(effects(&items), [Effect::Radio, Effect::WlanNetwork]);
    assert_eq!(items.iter().map(|i| i.object).collect::<Vec<_>>(), [0, 1]);
}

#[test]
fn paths_are_capped() {
    let before: Document = (0..40)
        .map(|i| {
            (
                format!("ge-0/0/{i}"),
                bson::Bson::Document(doc! { "usage": "a" }),
            )
        })
        .collect();
    let after: Document = (0..40)
        .map(|i| {
            (
                format!("ge-0/0/{i}"),
                bson::Bson::Document(doc! { "usage": "b" }),
            )
        })
        .collect();
    let items = one(
        "switchprofiles",
        doc! { "port_config": before },
        doc! { "port_config": after },
    );
    assert_eq!(items[0].paths.len(), guardian_core::change_scope::MAX_PATHS);
    assert_eq!(items[0].ports.len(), 40, "every port is still named");
}

#[test]
fn the_scope_serializes_in_snake_case() {
    let mut after = wlan();
    after.insert("vlan_id", 20);
    let value = serde_json::to_value(&one("wlans", wlan(), after)[0]).unwrap();
    assert_eq!(value["effect"], "wlan_network");
    assert_eq!(value["families"], serde_json::json!(["ap"]));
    assert_eq!(
        value["client_evidence"],
        serde_json::json!(["dhcp_failures", "dns_failures"])
    );
    assert_eq!(value["confidence"], "direct");
    assert_eq!(
        value["signals"][0],
        serde_json::json!({"metric": "failed-to-connect", "classifiers": ["dhcp", "arp", "dns"]})
    );
}

#[test]
fn stored_event_names_parse() {
    assert_eq!(ObjectEvent::parse("created"), Some(ObjectEvent::Created));
    assert_eq!(ObjectEvent::parse("updated"), Some(ObjectEvent::Modified));
    assert_eq!(ObjectEvent::parse("restored"), Some(ObjectEvent::Modified));
    assert_eq!(ObjectEvent::parse("deleted"), Some(ObjectEvent::Deleted));
    assert_eq!(ObjectEvent::parse("initial"), None);
    assert_eq!(ObjectEvent::parse("modified"), None);
}

#[test]
fn only_the_disabled_ports_are_expected_to_go_quiet() {
    let before = doc! { "port_config": { "ge-0/0/5": { "usage": "access" }, "ge-0/0/6": { "usage": "access" } } };
    let after = doc! { "port_config": { "ge-0/0/5": { "usage": "access", "disabled": true }, "ge-0/0/6": { "usage": "iot" } } };
    let items = one("switchprofiles", before, after);
    assert_eq!(items[0].expected, Some(Expected::PortsDisabled));
    assert_eq!(items[0].disabled_ports, ["ge-0/0/5"]);
    assert_eq!(items[0].ports, ["ge-0/0/5", "ge-0/0/6"]);
    assert_eq!(items[0].signals.len(), 2, "the other port is still watched");
}

#[test]
fn a_wlan_without_an_enabled_field_is_enabled() {
    let mut before = wlan();
    before.remove("enabled");
    let mut after = before.clone();
    after.insert("vlan_id", 11);
    assert_eq!(effects(&one("wlans", before, after)), [Effect::WlanNetwork]);
    // Dropping the field returns the WLAN to Mist's default, enabled.
    let mut dropped = wlan();
    dropped.remove("enabled");
    assert_eq!(effects(&one("wlans", wlan(), dropped)), [Effect::Unmapped]);
}

#[test]
fn whatever_else_a_gateway_receives_is_watched_on_its_wan_and_applications() {
    let before =
        doc! { "type": "gateway", "local_port_config": { "ge-0/0/3": { "usage": "lan" } } };
    let after =
        doc! { "type": "gateway", "local_port_config": { "ge-0/0/3": { "usage": "guest" } } };
    let items = one("devices", before, after);
    assert_eq!(effects(&items), [Effect::Wan]);
    assert_eq!(
        metrics(&items[0]),
        ["application-health", "wan-link-health"]
    );
    // A network's subnet, a service's addresses: what the gateways that use them carry.
    let network = one(
        "networks",
        doc! { "name": "PRD-SRV", "subnet": "10.1.0.0/24", "vlan_id": 10 },
        doc! { "name": "PRD-SRV", "subnet": "10.2.0.0/24", "vlan_id": 10 },
    );
    assert_eq!(effects(&network), [Effect::Wan]);
    assert_eq!(network[0].families, [Family::Gateway]);
    assert_eq!(network[0].paths, ["subnet"]);
    let service = one(
        "services",
        doc! { "name": "app", "addresses": ["10.0.0.1"] },
        doc! { "name": "app", "addresses": ["10.0.0.2"] },
    );
    assert_eq!(effects(&service), [Effect::Wan]);
    // Its labels change nothing a gateway does.
    let renamed = one(
        "gatewaytemplates",
        doc! { "name": "a", "notes": "x" },
        doc! { "name": "b", "notes": "y" },
    );
    assert_eq!(effects(&renamed), [Effect::Unmapped]);
}

#[test]
fn a_nac_rule_is_watched_on_the_connections_it_decides() {
    let rule = doc! { "name": "staff", "action": "allow", "matching": { "auth_type": "eap-tls" } };
    let mut denied = rule.clone();
    denied.insert("action", "block");
    let items = one("nacrules", rule.clone(), denied);
    assert_eq!(effects(&items), [Effect::NacPolicy]);
    let item = &items[0];
    assert_eq!(item.families, [Family::Ap, Family::Switch]);
    assert_eq!(
        metrics(item),
        [
            "failed-to-connect",
            "successful-connect",
            "switch-stc",
            "switch-stc-new",
            "time-to-connect"
        ]
    );
    assert_eq!(item.client_evidence, [ClientEvidence::AuthFailures]);
    // Nothing is pushed, so no device can fail to apply it.
    assert!(item.device_events.is_empty());
    // A new or removed rule decides too, and so does a tag.
    for (event, before, after) in [
        (ObjectEvent::Created, None, Some(&rule)),
        (ObjectEvent::Deleted, Some(&rule), None),
    ] {
        let items = scope_change(&[ObjectChange {
            object_type: "nacrules",
            event,
            before,
            after,
        }]);
        assert_eq!(effects(&items), [Effect::NacPolicy]);
    }
    let tag = one(
        "nactags",
        doc! { "type": "vlan", "vlan": "10" },
        doc! { "type": "vlan", "vlan": "20" },
    );
    assert_eq!(effects(&tag), [Effect::NacPolicy]);
}

#[test]
fn a_mist_tunnel_carries_the_traffic_of_the_wlans_using_it() {
    let items = one(
        "mxtunnels",
        doc! { "name": "campus", "mtu": 1500, "vlan_ids": [10] },
        doc! { "name": "campus", "mtu": 1400, "vlan_ids": [10] },
    );
    assert_eq!(effects(&items), [Effect::WlanNetwork]);
    assert_eq!(items[0].families, [Family::Ap]);
}

#[test]
fn moving_a_site_between_site_groups_reassigns_its_wlan_templates() {
    let items = one(
        "sites",
        doc! { "name": "toronto", "sitegroup_ids": ["g1"] },
        doc! { "name": "toronto", "sitegroup_ids": ["g2"] },
    );
    assert_eq!(effects(&items), [Effect::Assignment]);
    assert_eq!(items[0].families, [Family::Ap]);
}

#[test]
fn families_stay_in_a_fixed_order_whatever_order_the_paths_come_in() {
    let before =
        doc! { "gatewaytemplate_id": "g1", "networktemplate_id": "n1", "rftemplate_id": "r1" };
    let after =
        doc! { "gatewaytemplate_id": "g2", "networktemplate_id": "n2", "rftemplate_id": "r2" };
    assert_eq!(
        one("sites", before, after)[0].families,
        [Family::Ap, Family::Switch, Family::Gateway]
    );
}

#[test]
fn a_port_entry_that_is_not_a_mapping_is_never_read_as_disabled() {
    let before = doc! { "port_config": { "ge-0/0/7": false } };
    let after = doc! { "port_config": { "ge-0/0/7": true } };
    let items = one("networktemplates", before, after);
    assert_eq!(items[0].ports, ["ge-0/0/7"]);
    assert_eq!(items[0].expected, None);
}

#[test]
fn an_access_points_own_resolver_is_watched_through_ap_health() {
    for object_type in ["devices", "deviceprofiles"] {
        let before = doc! { "type": "ap", "name": "ap-1", "ip_config": { "type": "static", "ip": "10.0.0.5", "dns": ["10.0.0.53"] } };
        let mut after = before.clone();
        after.insert(
            "ip_config",
            doc! { "type": "static", "ip": "10.0.0.5", "dns": ["10.0.0.54"], "dns_suffix": ["corp"] },
        );
        let items = one(object_type, before.clone(), after);
        assert_eq!(effects(&items), [Effect::DeviceDns], "{object_type}");
        let item = &items[0];
        assert_eq!(item.families, [Family::Ap]);
        assert_eq!(metrics(item), ["ap-health"]);
        assert!(item.signals[0].classifiers.is_empty());
        assert_eq!(item.paths, ["ip_config.dns.0", "ip_config.dns_suffix.0"]);
        assert_eq!(item.device_events, ["AP_CONFIG_FAILED", "AP_DISCONNECTED"]);
        assert_eq!(item.confidence, Confidence::Direct);
        // The whole ip_config appearing carries the resolver too, beside its address.
        let mut bare = before.clone();
        bare.remove("ip_config");
        let appeared = one(object_type, bare, before.clone());
        assert_eq!(effects(&appeared), [Effect::DeviceDns, Effect::Unmapped]);
        assert_eq!(appeared[0].paths, ["ip_config.dns.0"]);
        // A resolver cleared whole is still the resolver.
        let mut cleared = before.clone();
        cleared.insert("ip_config", bson::Bson::Null);
        assert_eq!(
            effects(&one(object_type, before.clone(), cleared))[0],
            Effect::DeviceDns
        );
        // Its address alone is not the resolver.
        let mut moved = before.clone();
        moved.insert(
            "ip_config",
            doc! { "type": "static", "ip": "10.0.0.6", "dns": ["10.0.0.53"] },
        );
        assert_eq!(
            effects(&one(object_type, before, moved)),
            [Effect::Unmapped]
        );
    }
    // A switch's resolver is not an access point's.
    let before = doc! { "type": "switch", "ip_config": { "dns": ["10.0.0.53"] } };
    let after = doc! { "type": "switch", "ip_config": { "dns": ["10.0.0.54"] } };
    assert_eq!(effects(&one("devices", before, after)), [Effect::Unmapped]);
}

#[test]
fn a_device_change_is_limited_to_that_device_and_its_named_ports() {
    let scope = |before: Document, after: Document| {
        scope_change(&[ObjectChange {
            object_type: "devices",
            event: ObjectEvent::Modified,
            before: Some(&before),
            after: Some(&after),
        }])
    };
    let items = scope(
        doc! { "type": "switch", "mac": "34:C5:15:51:31:20", "port_config": {} },
        doc! { "type": "switch", "mac": "34:C5:15:51:31:20", "port_config": { "1/1/11": { "usage": "ap" } } },
    );
    assert_eq!(items[0].devices, ["34c515513120"]);
    assert_eq!(items[0].ports, ["1/1/11"]);
    assert!(!items[0].all_ports);
    // Without a MAC, the one Mist ends the device id with.
    let items = scope(
        doc! { "type": "switch", "id": "00000000-0000-0000-1000-34c515513120", "stp_config": { "bridge_priority": "32k" } },
        doc! { "type": "switch", "id": "00000000-0000-0000-1000-34c515513120", "stp_config": { "bridge_priority": "4k" } },
    );
    assert_eq!(items[0].devices, ["34c515513120"]);
    assert!(items[0].all_ports);
    // A whole port map appearing still names the ports it holds.
    let items = scope(
        doc! { "type": "switch", "mac": "34c515513120" },
        doc! { "type": "switch", "mac": "34c515513120", "port_config": { "1/1/11": { "usage": "ap" } } },
    );
    assert_eq!(items[0].ports, ["1/1/11"]);
    assert!(!items[0].all_ports);
    // A template reaches whatever it is pushed to.
    let template = scope_change(&[ObjectChange {
        object_type: "networktemplates",
        event: ObjectEvent::Modified,
        before: Some(&doc! { "port_usages": { "ap": { "mode": "trunk" } } }),
        after: Some(&doc! { "port_usages": { "ap": { "mode": "access" } } }),
    }]);
    assert!(template[0].devices.is_empty());
    assert!(template[0].all_ports);
}
