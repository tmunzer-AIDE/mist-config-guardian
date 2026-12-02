//! The rule plug-ins' edges, run the way an attempt runs them: every plug-in planned, collected through a Reader whose
//! rule transport hands back scripted answers in order, and evaluated.

use guardian_core::guardian::change::{ObjectChange, Scope, build_change_set};
use guardian_core::guardian::contracts::{Conclusion, ExpectedDevice};
use guardian_core::guardian::evidence::EvidenceRegistry;
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::plugins::base::{self, RuleRun};
use guardian_core::guardian::plugins::plugins;
use guardian_core::guardian::reader::{
    BoxFuture, Deadlines, Reader, ReaderSetup, RuleTransport, SiteAuthority, TransportError,
    evidence_windows,
};
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Mutex;

const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const OTHER_SITE: &str = "a1b2c3d4-0000-1111-2222-333344445555";
const WLAN: &str = "8c1a7c3e-0000-4000-8000-000000000001";
const WLAN_2: &str = "8c1a7c3e-0000-4000-8000-000000000002";
const SWITCH: &str = "d0dd49000001";
const ORG: &str = "4ac1dcf4-9d8b-7211-65c4-057819f0862b";
const CHANGED: &str = "2026-09-16T04:41:35Z";

/// Seconds from the change, as a row timestamp.
fn t(offset: f64) -> f64 {
    Moment::parse(CHANGED).unwrap().micros() as f64 / 1e6 + offset
}

fn ap(n: usize) -> String {
    format!("5c5b350000{n:02}")
}

fn client(n: usize) -> String {
    format!("a0b1c20000{n:02}")
}

/// One read as the transport was given it: the path and the parameters.
type Made = (String, IndexMap<String, String>);

struct Answers(Mutex<(VecDeque<Value>, Vec<Made>)>);

impl RuleTransport for Answers {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a IndexMap<String, String>,
        _timeout: f64,
        _max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        let mut state = self.0.lock().unwrap();
        state.1.push((path.to_string(), params.clone()));
        let outcome = match state.0.pop_front().expect("an answer for every read") {
            Value::String(text) => Err(TransportError(text)),
            other => Ok(other),
        };
        Box::pin(std::future::ready(outcome))
    }
}

fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a scripted transport never waits"),
    }
}

fn document(value: Value) -> bson::Document {
    guardian_core::capture::json_to_bson(value.as_object().unwrap()).unwrap()
}

struct Object {
    scope: Scope,
    object_type: &'static str,
    name: &'static str,
    before: Value,
    after: Value,
    site_id: Option<&'static str>,
    device_mac: Option<&'static str>,
    mist_id: Option<&'static str>,
}

fn wlan(before: Value, after: Value) -> Object {
    Object {
        scope: Scope::Site,
        object_type: "wlans",
        name: "Corp",
        before,
        after,
        site_id: Some(SITE),
        device_mac: None,
        mist_id: Some(WLAN),
    }
}

fn switch(before: Value, after: Value) -> Object {
    Object {
        scope: Scope::Site,
        object_type: "devices",
        name: "sw",
        before,
        after,
        site_id: Some(SITE),
        device_mac: Some(SWITCH),
        mist_id: None,
    }
}

fn device(mac: &str, kind: &str) -> ExpectedDevice {
    serde_json::from_value(json!({"mac": mac, "site_id": SITE, "device_type": kind})).unwrap()
}

fn aps(count: usize) -> Vec<ExpectedDevice> {
    (1..=count).map(|n| device(&ap(n), "ap")).collect()
}

/// A run's result and every read it made.
struct Ran {
    run: RuleRun,
    reads: Vec<Made>,
}

impl Ran {
    fn conclusion(&self, id: &str) -> &Conclusion {
        &self.run.conclusions[id]
    }

    /// Each status of a plug-in as `status: reason`.
    fn statuses(&self, id: &str) -> Vec<String> {
        self.conclusion(id)
            .statuses
            .values()
            .map(|status| {
                let value = serde_json::to_value(status).unwrap();
                format!(
                    "{}: {}",
                    value["status"].as_str().unwrap(),
                    value["reason"].as_str().unwrap_or("")
                )
            })
            .collect()
    }

    fn texts(&self, id: &str) -> Vec<String> {
        self.conclusion(id)
            .findings
            .iter()
            .map(|finding| finding.text.clone())
            .collect()
    }

    fn bands(&self, id: &str) -> (String, String) {
        let conclusion = serde_json::to_value(self.conclusion(id)).unwrap();
        (
            conclusion["peak"].as_str().unwrap().to_string(),
            conclusion["current"].as_str().unwrap().to_string(),
        )
    }

    fn impacted(&self, id: &str) -> Vec<String> {
        self.conclusion(id)
            .impacted_devices
            .iter()
            .map(|device| device.mac.clone())
            .collect()
    }

    fn gaps(&self, id: &str) -> Vec<String> {
        self.conclusion(id).gaps.clone()
    }
}

fn run(objects: Vec<Object>, devices: &[ExpectedDevice], answers: Vec<Value>) -> Ran {
    let changes = objects
        .into_iter()
        .enumerate()
        .map(|(index, item)| ObjectChange {
            logical_object_id: format!("lo{}", 9 - index),
            scope: item.scope,
            object_type: item.object_type.to_string(),
            name: item.name.to_string(),
            version: 1,
            before: document(item.before),
            after: document(item.after),
            site_id: item.site_id.map(str::to_string),
            device_mac: item.device_mac.map(str::to_string),
            mist_id: item.mist_id.map(str::to_string),
        })
        .collect();
    let change = build_change_set(changes).unwrap();
    let transport = Box::leak(Box::new(Answers(Mutex::new((
        answers.into_iter().collect(),
        Vec::new(),
    )))));
    let set = plugins();
    let mut registry = EvidenceRegistry::new();
    let changed_at = Moment::parse(CHANGED).unwrap();
    let mut reader = Reader::new(
        ReaderSetup {
            org_id: ORG.to_string(),
            authority: SiteAuthority {
                site_ids: [SITE.to_string(), OTHER_SITE.to_string()]
                    .into_iter()
                    .collect(),
                org_wide: true,
            },
            windows: evidence_windows(
                changed_at,
                Moment::from_micros(changed_at.micros() + 3_600_000_000),
            ),
            deadlines: Deadlines {
                rule: 1000.0,
                agent: 1000.0,
            },
            rule_allowances: base::rule_allowances(&set).unwrap(),
            mcp: None,
            rules: Some(Box::new(&*transport) as Box<dyn RuleTransport>),
            clock: Box::new(|| 0.0),
            secrets: Vec::new(),
        },
        &mut registry,
    );
    let run = ready(base::run_rules(&set, &change, devices, &mut reader));
    let state = transport.0.lock().unwrap();
    assert!(state.0.is_empty(), "every scripted answer is read");
    Ran {
        run,
        reads: state.1.clone(),
    }
}

impl RuleTransport for &Answers {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a IndexMap<String, String>,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        (**self).fetch(path, params, timeout, max_bytes)
    }
}

fn results(rows: Vec<Value>) -> Value {
    json!({"results": rows})
}

// -- the fixed set ------------------------------------------------------------------------------------------------

#[test]
fn the_set_is_in_id_order_within_the_rule_budget() {
    let set = plugins();
    let ids: Vec<&str> = set.iter().map(|plugin| plugin.id()).collect();
    assert_eq!(ids, ["dns", "switch-port", "wlan-auth", "wlan-removal"]);
    let allowances = base::rule_allowances(&set).unwrap();
    assert_eq!(
        allowances.into_iter().collect::<Vec<_>>(),
        [
            ("dns".to_string(), 0),
            ("switch-port".to_string(), 3),
            ("wlan-auth".to_string(), 2),
            ("wlan-removal".to_string(), 2)
        ]
    );
    for plugin in set {
        assert_eq!(plugin.version(), "1");
        assert!(!plugin.agent_hint().is_empty());
    }
}

// -- WLAN removal ---------------------------------------------------------------------------------------------------

fn disabled() -> Object {
    wlan(
        json!({"ssid": "Corp", "enabled": true}),
        json!({"ssid": "Corp", "enabled": false}),
    )
}

fn session(mac: &str, ap_mac: &str, connect: f64, disconnect: f64) -> Value {
    json!({"mac": mac, "ap": ap_mac, "wlan_id": WLAN, "connect": connect, "disconnect": disconnect})
}

#[test]
fn a_disabled_wlan_counts_the_clients_that_left_after_the_change() {
    let before = results(vec![
        session(&client(1), &ap(1), t(-600.0), t(-10.0)),
        session(&client(1), &ap(1), t(-300.0), t(-5.0)),
        session(&client(2), &ap(2), t(-900.0), t(-800.0)),
    ]);
    let after = results(vec![
        // Connected before and gone after, up to the end of the window inclusive.
        session(&client(1), &ap(1), t(-60.0), t(0.0)),
        session(&client(2), &ap(2), t(-60.0), t(3600.0)),
        // Joined at the change, left after the window, or never left: not departures.
        session(&client(3), &ap(3), t(0.0), t(30.0)),
        session(&client(4), &ap(3), t(-60.0), t(3600.5)),
        json!({"mac": client(5), "ap": ap(3), "connect": t(-60.0)}),
        json!({"mac": client(5), "ap": ap(3), "connect": t(-60.0), "disconnect": "1"}),
    ]);
    let ran = run(vec![disabled()], &aps(3), vec![before, after]);
    let id = "wlan-removal";
    assert_eq!(ran.statuses(id), vec!["satisfied: "; 3]);
    assert_eq!(ran.bands(id), ("warning".into(), "warning".into()));
    assert_eq!(
        ran.texts(id),
        [
            "2 client(s) connected to WLAN Corp before the change disconnected after it. The before window recorded 2 connected client(s). Ordinary disconnects or roaming remain possible; AP failure and causation are not established."
        ]
    );
    assert_eq!(ran.impacted(id), [ap(1), ap(2)]);
    let (path, params) = &ran.reads[0];
    assert_eq!(
        path,
        &format!("/api/v1/sites/{SITE}/clients/sessions/search")
    );
    assert_eq!(params["wlan_id"], WLAN);
    assert_eq!(params["limit"], "1000");
    assert!(ran.reads[0].1["start"] < ran.reads[1].1["start"]);
    let plan = ran.run.plans[id].to_value();
    assert_eq!(
        plan["finding_kinds"],
        json!(["ssid_removed", "radio_wlans_reduced"])
    );
    assert_eq!(plan["label"], "Corp");
    assert_eq!(plan["obligations"][2]["target"]["device_mac"], ap(3));
}

#[test]
fn no_departure_is_quiet_and_shown_devices_are_bounded() {
    let ran = run(
        vec![disabled()],
        &aps(1),
        vec![results(vec![]), results(vec![])],
    );
    assert_eq!(ran.bands("wlan-removal"), ("none".into(), "none".into()));
    assert_eq!(
        ran.texts("wlan-removal"),
        [
            "No client of WLAN Corp disconnected after the change. The before window recorded 0 connected client(s). Failed joins and unrecorded sessions are not covered."
        ]
    );
    let after = results(
        (1..=12)
            .map(|n| session(&client(n), &ap(n), t(-60.0), t(60.0)))
            .collect(),
    );
    let ran = run(vec![disabled()], &aps(1), vec![results(vec![]), after]);
    assert_eq!(
        ran.impacted("wlan-removal"),
        (1..=10).map(ap).collect::<Vec<_>>()
    );
}

#[test]
fn removal_evidence_that_cannot_be_relied_on_leaves_obligations_unsatisfied() {
    let foreign = results(vec![json!({"mac": client(1), "wlan_id": WLAN_2})]);
    let ran = run(vec![disabled()], &aps(1), vec![results(vec![]), foreign]);
    assert_eq!(
        ran.statuses("wlan-removal"),
        ["unsatisfied: The session evidence named another WLAN"]
    );
    let ran = run(
        vec![disabled()],
        &aps(1),
        vec![json!("boom"), results(vec![])],
    );
    assert_eq!(
        ran.statuses("wlan-removal"),
        ["unsatisfied: The read failed: boom"]
    );
    assert!(ran.texts("wlan-removal").is_empty());
    let ran = run(
        vec![disabled()],
        &aps(1),
        vec![results(vec![]), json!({"x": 1})],
    );
    assert_eq!(
        ran.statuses("wlan-removal"),
        ["unsatisfied: The result held no results"]
    );
}

#[test]
fn removal_plans_only_what_a_removal_explains() {
    let id = "wlan-removal";
    // Switched on, created, or not touching `enabled`: nothing to claim.
    for object in [
        wlan(json!({"enabled": false}), json!({"enabled": true})),
        wlan(json!({}), json!({"enabled": false, "ssid": "x"})),
        wlan(json!({"ssid": "a"}), json!({"ssid": "b"})),
    ] {
        let ran = run(vec![object], &aps(1), vec![]);
        assert!(!ran.run.plans.contains_key(id));
        assert!(!ran.run.conclusions.contains_key(id));
    }
    // A deleted WLAN claims every atom; a disabled one only `enabled`.
    let ran = run(
        vec![wlan(json!({"enabled": true, "ssid": "a"}), json!({}))],
        &aps(1),
        vec![results(vec![]), results(vec![])],
    );
    assert_eq!(ran.run.plans[id].rule.obligations.len(), 2);
    let ran = run(
        vec![wlan(
            json!({"enabled": true, "ssid": "a"}),
            json!({"enabled": false, "ssid": "b"}),
        )],
        &aps(2),
        vec![results(vec![]), results(vec![])],
    );
    let plan = &ran.run.plans[id].rule;
    assert_eq!(plan.obligations.len(), 2);
    assert!(
        plan.obligations
            .iter()
            .all(|o| o.paths == [vec!["enabled".to_string()]])
    );
}

#[test]
fn removal_gaps_name_what_was_not_read() {
    let id = "wlan-removal";
    let mut org = disabled();
    org.scope = Scope::Org;
    org.site_id = None;
    let ran = run(vec![org], &aps(1), vec![]);
    assert_eq!(
        ran.gaps(id),
        [
            "Organization WLAN consumer resolution is not implemented; assume the change is effective."
        ]
    );
    assert!(ran.reads.is_empty());
    let mut unnamed = disabled();
    unnamed.mist_id = None;
    let ran = run(vec![unnamed], &aps(1), vec![]);
    assert_eq!(
        ran.gaps(id),
        [
            "WLAN Corp: the site or provider identity of the change is unknown, so its client sessions cannot be read."
        ]
    );
    // No access point at the site: the plan has no obligations, so nothing is read.
    let ran = run(vec![disabled()], &[device(&ap(1), "switch")], vec![]);
    assert_eq!(
        ran.gaps(id),
        [
            "No access point at this site had an audit-linked configuration change, so no device row is claimed."
        ]
    );
    assert!(ran.reads.is_empty());
    // Two WLANs: the first by site, then provider id, is read.
    let mut second = disabled();
    second.mist_id = Some(WLAN_2);
    let mut first = disabled();
    first.name = "Guest";
    let ran = run(
        vec![second, first],
        &aps(1),
        vec![results(vec![]), results(vec![])],
    );
    assert_eq!(ran.reads[0].1["wlan_id"], WLAN);
    assert_eq!(
        ran.gaps(id),
        [
            "1 further changed WLAN(s) were not checked; this attempt reads one WLAN's client sessions."
        ]
    );
}

// -- WLAN authentication --------------------------------------------------------------------------------------------

fn auth_change() -> Object {
    wlan(
        json!({"ssid": "Corp", "auth": {"type": "psk"}}),
        json!({"ssid": "Corp", "auth": {"type": "eap"}}),
    )
}

fn auth(kind: &str, mac: &str, at: f64) -> Value {
    json!({"type": kind, "mac": mac, "timestamp": at, "ap": ap(1), "wlan_id": WLAN})
}

const OK: &str = "CLIENT_AUTHENTICATED";
const FAIL: &str = "MARVIS_EVENT_CLIENT_AUTH_FAILURE";

fn auth_run(before: Vec<Value>, after: Vec<Value>) -> Ran {
    run(
        vec![auth_change()],
        &aps(1),
        vec![results(before), results(after)],
    )
}

#[test]
fn a_client_that_authenticated_before_and_failed_after_is_affected() {
    let id = "wlan-auth";
    let ran = auth_run(
        vec![
            auth(FAIL, &client(1), t(-50.0)),
            auth(OK, &client(1), t(-40.0)),
            auth(OK, &client(2), t(-30.0)),
        ],
        vec![
            auth(FAIL, &client(1), t(10.0)),
            auth(OK, &client(2), t(20.0)),
        ],
    );
    assert_eq!(ran.statuses(id), ["satisfied: "]);
    assert_eq!(ran.bands(id), ("warning".into(), "warning".into()));
    assert_eq!(
        ran.texts(id),
        [
            "1 client(s) that authenticated on WLAN Corp before the change failed after it. Causation is provisional; RADIUS, RF and client-side causes remain unresolved."
        ]
    );
    assert_eq!(ran.impacted(id), [ap(1)]);
    assert!(ran.reads[0].0.ends_with("/clients/events/search"));
    assert!(ran.run.plans[id].rule.finding_kinds.is_empty());
}

#[test]
fn a_later_success_is_recovery() {
    let id = "wlan-auth";
    let ran = auth_run(
        vec![auth(OK, &client(1), t(-40.0))],
        vec![
            auth(OK, &client(1), t(30.0)),
            auth(FAIL, &client(1), t(10.0)),
        ],
    );
    assert_eq!(ran.bands(id), ("warning".into(), "none".into()));
    assert_eq!(
        ran.texts(id),
        [
            "1 client(s) that authenticated on WLAN Corp before the change failed after it, of which 1 authenticated again. Causation is provisional; RADIUS, RF and client-side causes remain unresolved."
        ]
    );
    // A last failure before the change, or a client seen only after, is not affected.
    let ran = auth_run(
        vec![
            auth(OK, &client(1), t(-40.0)),
            auth(FAIL, &client(1), t(-30.0)),
        ],
        vec![
            auth(FAIL, &client(1), t(10.0)),
            auth(FAIL, &client(2), t(10.0)),
        ],
    );
    assert_eq!(ran.bands(id), ("none".into(), "none".into()));
    assert_eq!(
        ran.texts(id),
        [
            "Every client that authenticated on WLAN Corp before the change kept authenticating after it. No attempt is not successful authentication."
        ]
    );
    assert!(ran.impacted(id).is_empty());
}

#[test]
fn no_attempt_is_not_exercised() {
    let id = "wlan-auth";
    let ran = auth_run(
        vec![json!({"type": "CLIENT_DEAUTHENTICATED", "mac": client(1)})],
        vec![],
    );
    assert_eq!(ran.statuses(id), ["not_exercised: "]);
    assert_eq!(
        ran.texts(id),
        [
            "No authentication attempt was observed on WLAN Corp in either window. No attempt is not successful authentication."
        ]
    );
    assert_eq!(ran.conclusion(id).findings[0].evidence_ids.len(), 2);
}

#[test]
fn authentication_evidence_that_cannot_be_paired_is_unsatisfied() {
    let id = "wlan-auth";
    let ran = auth_run(
        vec![auth(OK, &client(1), t(-5.0))],
        vec![json!({"type": FAIL, "timestamp": t(5.0)})],
    );
    assert_eq!(
        ran.statuses(id),
        [
            "unsatisfied: An authentication event carried no usable client identity, so the clients cannot be paired"
        ]
    );
    let ran = auth_run(vec![json!({"type": FAIL, "mac": client(1)})], vec![]);
    assert!(ran.statuses(id)[0].contains("no usable client identity"));
    let ran = auth_run(vec![], vec![json!({"wlan_id": WLAN_2})]);
    assert_eq!(
        ran.statuses(id),
        ["unsatisfied: The authentication evidence named another WLAN"]
    );
    // One second, two outcomes, before and after the change alike.
    let ran = auth_run(
        vec![
            auth(OK, &client(1), t(-5.0)),
            auth(FAIL, &client(1), t(-5.0)),
        ],
        vec![auth(FAIL, &client(1), t(5.0))],
    );
    assert_eq!(
        ran.statuses(id),
        ["unsatisfied: Same-time contradictory authentication outcomes remain unresolved"]
    );
    // The same outcome twice in one second is not a contradiction.
    let ran = auth_run(
        vec![auth(OK, &client(1), t(-5.0)), auth(OK, &client(1), t(-5.0))],
        vec![
            auth(FAIL, &client(1), t(5.0)),
            auth(FAIL, &client(1), t(5.0)),
        ],
    );
    assert_eq!(ran.statuses(id), ["satisfied: "]);
    let ran = run(
        vec![auth_change()],
        &aps(1),
        vec![results(vec![]), json!("down")],
    );
    assert_eq!(ran.statuses(id), ["unsatisfied: The read failed: down"]);
}

#[test]
fn authentication_plans_only_live_wlans_and_their_auth_attributes() {
    let id = "wlan-auth";
    let deleted = wlan(json!({"auth": {"type": "psk"}}), json!({}));
    let ran = run(
        vec![deleted],
        &aps(1),
        vec![results(vec![]), results(vec![])],
    );
    assert!(!ran.run.plans.contains_key(id));
    let ran = run(
        vec![wlan(json!({"vlan_id": 1}), json!({"vlan_id": 2}))],
        &aps(1),
        vec![],
    );
    assert!(!ran.run.plans.contains_key(id));
    for attribute in [
        "auth_servers",
        "auth_server_selection",
        "auth_servers_nas_id",
        "auth_servers_nas_ip",
        "auth_servers_retries",
        "auth_servers_timeout",
        "dynamic_psk",
    ] {
        let ran = run(
            vec![wlan(json!({attribute: 1}), json!({attribute: 2}))],
            &aps(1),
            vec![results(vec![]), results(vec![])],
        );
        assert_eq!(ran.run.plans[id].rule.obligations.len(), 1, "{attribute}");
    }
    let mut second = auth_change();
    second.mist_id = Some(WLAN_2);
    let ran = run(
        vec![second, auth_change()],
        &aps(1),
        vec![results(vec![]), results(vec![])],
    );
    assert_eq!(
        ran.gaps(id),
        [
            "1 further WLAN(s) with changed authentication were not checked; this attempt reads one WLAN's authentication events."
        ]
    );
    let mut unnamed = auth_change();
    unnamed.site_id = None;
    let ran = run(vec![unnamed], &aps(1), vec![]);
    assert_eq!(
        ran.gaps(id),
        [
            "WLAN Corp: the site or provider identity of the change is unknown, so its authentication events cannot be read."
        ]
    );
}

// -- switch port ----------------------------------------------------------------------------------------------------

const PORT: &str = "ge-0/0/1";

fn port_change(attribute: &str) -> Object {
    switch(
        json!({"port_config": {PORT: {"usage": "ap", attribute: false}}}),
        json!({"port_config": {PORT: {"usage": "ap", attribute: true}}}),
    )
}

fn event(kind: &str, at: f64) -> Value {
    json!({"type": kind, "port_id": PORT, "mac": SWITCH, "timestamp": at})
}

fn snapshot(poe_on: bool, draw: f64, at: f64) -> Value {
    results(vec![
        json!({"port_id": PORT, "mac": SWITCH, "poe_on": poe_on, "power_draw": draw, "timestamp": at}),
    ])
}

fn uplink(mac: &str, port: &str) -> Value {
    json!({"mac": mac, "type": "ap", "lldp_stat": {"chassis_id": SWITCH, "port_id": port}})
}

fn switches() -> Vec<ExpectedDevice> {
    vec![device(SWITCH, "switch")]
}

#[test]
fn a_previously_active_port_that_went_down_is_a_warning() {
    let id = "switch-port";
    let events = results(vec![
        event("SW_PORT_UP", t(-100.0)),
        event("SW_PORT_DOWN", t(10.0)),
    ]);
    let neighbours = json!([
        uplink(&ap(2), PORT),
        uplink(&ap(1), PORT),
        uplink(&ap(3), "ge-0/0/9")
    ]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events, results(vec![]), neighbours],
    );
    assert_eq!(ran.statuses(id), ["satisfied: "]);
    assert_eq!(ran.bands(id), ("warning".into(), "warning".into()));
    assert_eq!(
        ran.texts(id),
        [format!(
            "Previously active port went down after the change; alternate paths and causes remain unresolved. Managed access point {}, {} reports this port as its uplink. Past dependency, sole power path and impact remain unproven.",
            ap(1),
            ap(2)
        )]
    );
    assert_eq!(ran.impacted(id), [SWITCH]);
    assert_eq!(ran.conclusion(id).impacted_devices[0].evidence_ids.len(), 1);
    assert_eq!(ran.conclusion(id).findings[0].evidence_ids.len(), 2);
    let paths: Vec<&str> = ran.reads.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            format!("/api/v1/sites/{SITE}/devices/events/search"),
            format!("/api/v1/sites/{SITE}/stats/ports/search"),
            format!("/api/v1/orgs/{ORG}/stats/devices"),
        ]
    );
    assert_eq!(ran.reads[0].1["sort"], "timestamp");
    assert_eq!(ran.reads[1].1["limit"], "2");
    assert_eq!(ran.reads[1].1["port_id"], PORT);
    assert_eq!(ran.reads[2].1["limit"], "50");
    assert_eq!(ran.reads[2].1["site_id"], SITE);
    let plan = ran.run.plans[id].to_value();
    assert_eq!(plan["port_id"], PORT);
    assert_eq!(
        plan["finding_kinds"],
        json!(["port_down", "occupied_port_down", "poe_power_lost"])
    );
}

#[test]
fn a_later_up_event_is_link_recovery() {
    let id = "switch-port";
    let events = results(vec![
        event("SW_PORT_UP", t(-100.0)),
        event("SW_PORT_DOWN", t(10.0)),
        event("SW_PORT_UP", t(20.0)),
    ]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events, results(vec![]), json!([])],
    );
    assert_eq!(ran.bands(id), ("warning".into(), "none".into()));
    assert!(ran.texts(id)[0].ends_with("No managed access point reports this port as its uplink."));
    // Down again after the recovery: not recovered.
    let events = results(vec![
        event("SW_PORT_UP", t(-100.0)),
        event("SW_PORT_DOWN", t(10.0)),
        event("SW_PORT_UP", t(20.0)),
        event("SW_PORT_DOWN", t(30.0)),
    ]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events, results(vec![]), json!([])],
    );
    assert_eq!(ran.bands(id), ("warning".into(), "warning".into()));
}

#[test]
fn a_loss_needs_service_before_the_change() {
    let id = "switch-port";
    for before in [
        vec![],
        vec![event("SW_PORT_DOWN", t(-100.0))],
        vec![event("SW_PORT_UP", t(0.0))],
    ] {
        let mut rows = before;
        rows.push(event("SW_PORT_DOWN", t(10.0)));
        let ran = run(
            vec![port_change("disabled")],
            &switches(),
            vec![results(rows), results(vec![]), json!([])],
        );
        assert_eq!(
            ran.statuses(id),
            [
                "unsatisfied: A scoped down event occurred, but prior active service is not established"
            ]
        );
        assert!(ran.texts(id).is_empty());
    }
    // No loss at all: unsatisfied, and the neighbours are never read.
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![
            results(vec![
                event("SW_PORT_UP", t(-100.0)),
                event("SW_PORT_DOWN", t(-10.0)),
            ]),
            results(vec![]),
        ],
    );
    assert_eq!(
        ran.statuses(id),
        [
            "unsatisfied: No scoped loss event was observed; absence of events does not establish service health"
        ]
    );
    assert_eq!(ran.reads.len(), 2);
    assert_eq!(ran.conclusion(id).statuses[0].evidence_ids.len(), 1);
}

#[test]
fn power_loss_needs_measured_power_just_before_the_change() {
    let id = "switch-port";
    let events = || {
        results(vec![
            event("SW_POE_PORT_DISABLED", t(10.0)),
            event("SW_POE_PORT_ENABLED", t(20.0)),
        ])
    };
    for (observed, powered) in [
        (-300.0, true),
        (-1.0, true),
        (-300.5, false),
        (0.0, false),
        (5.0, false),
    ] {
        let ran = run(
            vec![port_change("poe_disabled")],
            &switches(),
            vec![events(), snapshot(true, 4.5, t(observed)), json!([])],
        );
        if powered {
            assert_eq!(ran.statuses(id), ["satisfied: "], "{observed}");
            // Enabling PoE again never establishes restored delivery.
            assert_eq!(ran.bands(id), ("critical".into(), "critical".into()));
            assert!(ran.texts(id)[0].starts_with(
                "Previously powered port was disabled after the change; AP failure is not established."
            ));
            assert_eq!(ran.conclusion(id).findings[0].evidence_ids.len(), 3);
        } else {
            assert_eq!(
                ran.statuses(id),
                [
                    "unsatisfied: A scoped PoE disable occurred, but measured power before the change is not established"
                ],
                "{observed}"
            );
        }
    }
    for snapshot in [
        snapshot(false, 4.5, t(-10.0)),
        snapshot(true, 0.0, t(-10.0)),
        results(vec![
            json!({"poe_on": "true", "power_draw": 4.5, "timestamp": t(-10.0)}),
        ]),
        results(vec![
            json!({"poe_on": true, "power_draw": 4.5, "timestamp": 0}),
        ]),
        results(vec![json!({"poe_on": true, "timestamp": t(-10.0)})]),
        results(vec![
            json!({"poe_on": true, "power_draw": 4.5, "timestamp": t(-10.0)}),
            json!({"poe_on": true, "power_draw": 4.5, "timestamp": t(-10.0)}),
        ]),
        json!({"x": 1}),
    ] {
        let ran = run(
            vec![port_change("poe_disabled")],
            &switches(),
            vec![events(), snapshot, json!([])],
        );
        assert!(
            ran.statuses(id)[0].contains("measured power"),
            "{:?}",
            ran.statuses(id)
        );
    }
}

#[test]
fn port_history_that_cannot_be_ordered_is_unsatisfied() {
    let id = "switch-port";
    let cases = [
        (
            vec![event("SW_PORT_UP", t(10.0)), event("SW_PORT_DOWN", t(10.0))],
            "Contradictory same-time port events prevent state ordering",
        ),
        (
            vec![
                json!({"type": "SW_PORT_DOWN", "port_id": PORT, "mac": "d0dd49000002", "timestamp": t(1.0)}),
            ],
            "A port event named another device or carried no time",
        ),
        (
            vec![json!({"type": "SW_PORT_DOWN", "port_id": PORT, "mac": SWITCH})],
            "A port event named another device or carried no time",
        ),
        (
            vec![event("SW_PORT_DOWN", t(3600.5))],
            "A port event fell outside the window it was read for",
        ),
        (
            vec![event("SW_PORT_DOWN", t(-3600.5))],
            "A port event fell outside the window it was read for",
        ),
    ];
    for (rows, reason) in cases {
        let ran = run(
            vec![port_change("disabled")],
            &switches(),
            vec![results(rows), results(vec![])],
        );
        assert_eq!(ran.statuses(id), [format!("unsatisfied: {reason}")]);
        assert_eq!(ran.conclusion(id).statuses[0].evidence_ids.len(), 0);
    }
    // Another port, another event type, or a colon-written MAC: none of these is a reason.
    let rows = vec![
        json!({"type": "SW_PORT_DOWN", "port_id": "ge-0/0/2", "mac": "x", "timestamp": t(1.0)}),
        json!({"type": "SW_CONFIGURED", "port_id": PORT, "mac": "x"}),
        json!({"type": "SW_PORT_UP", "port_id": PORT, "mac": "D0:DD:49:00:00:01", "timestamp": t(-3600.0)}),
        event("SW_PORT_DOWN", t(3600.0)),
        event("SW_PORT_DOWN", t(3600.0)),
    ];
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![results(rows), results(vec![]), json!([])],
    );
    assert_eq!(ran.statuses(id), ["satisfied: "]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![json!("down"), results(vec![])],
    );
    assert_eq!(ran.statuses(id), ["unsatisfied: The read failed: down"]);
}

#[test]
fn an_unanswered_neighbour_question_leaves_the_loss_unsatisfied() {
    let id = "switch-port";
    let events = || {
        results(vec![
            event("SW_PORT_UP", t(-100.0)),
            event("SW_PORT_DOWN", t(10.0)),
        ])
    };
    let full = json!(
        (0..50)
            .map(|n| json!({"mac": format!("5c5b3501{n:04}"), "type": "ap"}))
            .collect::<Vec<_>>()
    );
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events(), results(vec![]), full],
    );
    let bounded = "The organization's access-point list came back at its row limit, so no access point in it naming this port does not establish that none does";
    assert_eq!(ran.statuses(id), [format!("unsatisfied: {bounded}")]);
    assert_eq!(ran.bands(id), ("warning".into(), "warning".into()));
    assert!(ran.texts(id)[0].ends_with(bounded));
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events(), results(vec![]), json!("down")],
    );
    assert_eq!(ran.statuses(id), ["unsatisfied: The read failed: down"]);
    // The list form of LLDP, and an LLDP claim that names this switch in another spelling.
    let rows = json!([
        {"mac": ap(1), "lldp_stats": {"0": {"chassis_id": "D0:DD:49:00:00:01", "port_id": PORT}, "1": "x"}},
        {"mac": ap(2), "lldp_stat": {"chassis_id": "d0dd49000002", "port_id": PORT}},
        {"mac": ap(3), "lldp_stats": [{"chassis_id": SWITCH, "port_id": PORT}], "lldp_stat": {"chassis_id": SWITCH, "port_id": PORT}},
        {"mac": "bad", "lldp_stat": {"chassis_id": SWITCH, "port_id": PORT}},
    ]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events(), results(vec![]), rows],
    );
    assert!(
        ran.texts(id)[0].contains(&format!(
            "Managed access point {}, {} reports",
            ap(1),
            ap(3)
        )),
        "{:?}",
        ran.texts(id)
    );
}

#[test]
fn switch_port_plans_one_concrete_port_of_a_known_switch() {
    let id = "switch-port";
    let ports = json!({
        "ge-0/0/2": {"disabled": false},
        "ge-0/0/1": {"disabled": false, "poe_disabled": false},
        "ge-0/0/1-3": {"disabled": false},
        "xe-1000/0/1": {"disabled": false},
        "et-1/0/47": {"usage": "ap"},
    });
    let mut changed = ports.clone();
    for (_, entry) in changed.as_object_mut().unwrap() {
        let entry = entry.as_object_mut().unwrap();
        for key in ["disabled", "poe_disabled"] {
            if entry.contains_key(key) {
                entry.insert(key.into(), json!(true));
            }
        }
        entry.insert("usage".into(), json!("trunk"));
    }
    let object = switch(
        json!({"port_config_overwrite": ports}),
        json!({"port_config_overwrite": changed}),
    );
    let ran = run(
        vec![object],
        &switches(),
        vec![results(vec![]), results(vec![])],
    );
    assert_eq!(ran.reads[1].1["port_id"], "ge-0/0/1");
    let plan = &ran.run.plans[id].rule;
    let paths: Vec<Vec<Vec<String>>> = plan.obligations.iter().map(|o| o.paths.clone()).collect();
    assert_eq!(
        paths,
        [
            vec![vec![
                "port_config_overwrite".to_string(),
                "ge-0/0/1".into(),
                "disabled".into()
            ]],
            vec![vec![
                "port_config_overwrite".to_string(),
                "ge-0/0/1".into(),
                "poe_disabled".into()
            ]]
        ]
    );
    assert_eq!(
        ran.gaps(id),
        [
            "Port ranges, aggregates and dynamic selectors require additional resolution.",
            "1 further changed port(s) were not checked; this attempt reads one port.",
        ]
    );
    assert_eq!(ran.statuses(id).len(), 2);
    // A device that is not a known switch, or a change without a site: no port is resolved.
    let ran = run(
        vec![port_change("disabled")],
        &[device(SWITCH, "ap")],
        vec![],
    );
    assert_eq!(
        ran.gaps(id),
        [
            "A changed device had no audit-linked configuration change, so its device type is unknown and its ports were not resolved."
        ]
    );
    let mut siteless = port_change("disabled");
    siteless.site_id = None;
    let ran = run(vec![siteless], &switches(), vec![]);
    assert!(!ran.run.conclusions.contains_key(id));
}

#[test]
fn concrete_ports_follow_the_interface_pattern() {
    let id = "switch-port";
    for (name, concrete) in [
        ("ge-0/0/1", true),
        ("xe-10/1/100", true),
        ("et-999/999/999", true),
        ("ge-1000/0/1", false),
        ("ge-0/0", false),
        ("ge-0/0/1/2", false),
        ("Ge-0/0/1", false),
        ("fe-0/0/1", false),
        ("ge-0//1", false),
        ("ge-a/0/1", false),
        ("ge-٣/0/1", false),
    ] {
        let object = switch(
            json!({"port_config": {name: {"disabled": false}}}),
            json!({"port_config": {name: {"disabled": true}}}),
        );
        let answers = if concrete {
            vec![results(vec![]), results(vec![])]
        } else {
            vec![]
        };
        let ran = run(vec![object], &switches(), answers);
        let planned = ran
            .run
            .plans
            .get(id)
            .is_some_and(|plan| !plan.rule.obligations.is_empty());
        assert_eq!(planned, concrete, "{name}");
    }
}

// -- DNS ------------------------------------------------------------------------------------------------------------

#[test]
fn dns_plans_monitoring_observations_and_reads_nothing() {
    let id = "dns";
    let object = Object {
        scope: Scope::Site,
        object_type: "devices",
        name: "ap",
        before: json!({"ip_config": {"dns": ["1.1.1.1"], "type": "static"}}),
        after: json!({"ip_config": {"dns": ["8.8.8.8"], "type": "dhcp"}}),
        site_id: Some(SITE),
        device_mac: Some("5c5b35000001"),
        mist_id: None,
    };
    let ran = run(vec![object], &aps(2), vec![]);
    let plan = ran.run.plans[id].to_value();
    assert_eq!(plan["obligations"].as_array().unwrap().len(), 1);
    assert_eq!(plan["obligations"][0]["kind"], "monitoring");
    assert_eq!(plan["obligations"][0]["empty_policy"], "incomplete");
    assert_eq!(plan["obligations"][0]["target"]["device_mac"], ap(1));
    assert_eq!(
        plan["obligations"][0]["paths"],
        json!([["ip_config", "dns", "0"]])
    );
    assert_eq!(
        plan["incident_types"],
        json!(["AP_DISCONNECTED", "GW_DISCONNECTED", "SW_DISCONNECTED"])
    );
    assert_eq!(plan["finding_kinds"], json!(["device_disconnected"]));
    assert!(ran.conclusion(id).statuses.is_empty());
    assert!(ran.reads.is_empty());
}

// -- edges the random runs rarely reach -----------------------------------------------------------------------------

#[test]
fn a_wlan_without_a_name_is_named_by_its_provider_id() {
    // Python's plan refuses an empty label and reports a planning failure; this backend names the WLAN instead.
    let mut unnamed = disabled();
    unnamed.name = "";
    let ran = run(
        vec![unnamed],
        &aps(1),
        vec![results(vec![]), results(vec![])],
    );
    assert!(
        ran.texts("wlan-removal")[0].starts_with(&format!("No client of WLAN {WLAN} disconnected"))
    );
}

#[test]
fn authentication_shown_devices_are_bounded() {
    let before = (1..=12).map(|n| auth(OK, &client(n), t(-40.0))).collect();
    let after = (1..=12)
        .map(|n| json!({"type": FAIL, "mac": client(n), "timestamp": t(10.0), "ap": ap(n), "wlan_id": WLAN}))
        .collect();
    let ran = auth_run(before, after);
    assert_eq!(
        ran.impacted("wlan-auth"),
        (1..=10).map(ap).collect::<Vec<_>>()
    );
}

#[test]
fn removal_lists_only_devices_its_stored_evidence_names() {
    // A result too large to store whole is stored as a digest; a device only the whole result names still counts in
    // the finding but is not listed.
    let rows: Vec<Value> = (1..=40)
        .map(|n| {
            let mut row = session(&client(n), &ap(n), t(-60.0), t(60.0));
            row["note"] = json!("x".repeat(1500));
            row
        })
        .collect();
    let ran = run(
        vec![disabled()],
        &aps(1),
        vec![results(vec![]), results(rows)],
    );
    assert!(ran.texts("wlan-removal")[0].starts_with("40 client(s)"));
    let listed = ran.impacted("wlan-removal");
    assert!(listed.len() < 10, "{listed:?}");
}

#[test]
fn a_loss_at_the_moment_of_the_change_counts() {
    let events = results(vec![
        event("SW_PORT_UP", t(-100.0)),
        event("SW_PORT_DOWN", t(0.0)),
    ]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events, results(vec![]), json!([])],
    );
    assert_eq!(ran.statuses("switch-port"), ["satisfied: "]);
}

#[test]
fn a_change_below_the_port_attribute_is_not_a_port_claim() {
    let object = switch(
        json!({"port_config": {PORT: {"disabled": {"a": 1}}}}),
        json!({"port_config": {PORT: {"disabled": {"a": 2}}}}),
    );
    let ran = run(vec![object], &switches(), vec![]);
    assert!(!ran.run.conclusions.contains_key("switch-port"));
}

#[test]
fn snapshot_rows_that_are_not_objects_are_dropped() {
    let events = || results(vec![event("SW_POE_PORT_DISABLED", t(10.0))]);
    let row = json!({"poe_on": true, "power_draw": 4.5, "timestamp": t(-10.0)});
    let ran = run(
        vec![port_change("poe_disabled")],
        &switches(),
        vec![
            events(),
            results(vec![row, json!("x"), json!(5)]),
            json!([]),
        ],
    );
    assert_eq!(ran.statuses("switch-port"), ["satisfied: "]);
    // A time no datetime can hold is no observation, not a failure.
    let row = json!({"poe_on": true, "power_draw": 4.5, "timestamp": -1e15});
    let ran = run(
        vec![port_change("poe_disabled")],
        &switches(),
        vec![events(), results(vec![row]), json!([])],
    );
    assert!(ran.statuses("switch-port")[0].contains("measured power"));
}

#[test]
fn every_lldp_entry_of_an_access_point_is_checked() {
    let events = results(vec![
        event("SW_PORT_UP", t(-100.0)),
        event("SW_PORT_DOWN", t(10.0)),
    ]);
    let rows = json!([{"mac": ap(1), "lldp_stats": {
        "0": {"chassis_id": "d0dd49000002", "port_id": PORT},
        "1": {"chassis_id": SWITCH, "port_id": PORT},
    }}]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events, results(vec![]), rows],
    );
    assert!(
        ran.texts("switch-port")[0].contains(&format!("Managed access point {} reports", ap(1)))
    );
}

#[test]
fn a_finding_is_stripped_like_python_strips_it() {
    let events = results(vec![
        event("SW_PORT_UP", t(-100.0)),
        event("SW_PORT_DOWN", t(10.0)),
    ]);
    let ran = run(
        vec![port_change("disabled")],
        &switches(),
        vec![events, results(vec![]), json!("down \x1f ")],
    );
    let text = &ran.texts("switch-port")[0];
    assert!(text.ends_with("The read failed: down"), "{text:?}");
}

fn dns_object(
    scope: Scope,
    object_type: &'static str,
    before: Value,
    after: Value,
    mac: Option<&'static str>,
) -> Object {
    Object {
        scope,
        object_type,
        name: "dns",
        before,
        after,
        site_id: (scope == Scope::Site).then_some(SITE),
        device_mac: mac,
        mist_id: None,
    }
}

#[test]
fn dns_mappings_are_per_scope_and_follow_wildcards() {
    // `switch` DNS servers are mapped for site settings only, never for organization settings.
    let site = dns_object(
        Scope::Site,
        "settings",
        json!({"switch": {"dns_servers": ["1.1.1.1"]}}),
        json!({"switch": {"dns_servers": ["8.8.8.8"]}}),
        None,
    );
    let ran = run(vec![site], &switches(), vec![]);
    assert!(ran.run.plans.contains_key("dns"));
    let org = dns_object(
        Scope::Org,
        "settings",
        json!({"switch": {"dns_servers": ["1.1.1.1"]}}),
        json!({"switch": {"dns_servers": ["8.8.8.8"]}}),
        None,
    );
    let ran = run(vec![org], &switches(), vec![]);
    assert!(!ran.run.plans.contains_key("dns"));
    // A DHCP scope of any name hands its DNS servers to clients.
    let dhcp = dns_object(
        Scope::Site,
        "devices",
        json!({"dhcpd_config": {"lan": {"dns_servers": ["1.1.1.1"]}}}),
        json!({"dhcpd_config": {"lan": {"dns_servers": ["8.8.8.8"]}}}),
        Some(SWITCH),
    );
    let ran = run(vec![dhcp], &switches(), vec![]);
    let plan = ran.run.plans["dns"].to_value();
    assert_eq!(plan["obligations"][0]["empty_policy"], "not_exercised");
    assert_eq!(plan["incident_types"], json!([]));
}
