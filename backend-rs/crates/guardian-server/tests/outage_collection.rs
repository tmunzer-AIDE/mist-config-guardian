//! The site-level SLE reads against a scripted Mist, and the collection that turns a change's scope into measurements
//! against a scripted source.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bson::{Document, doc};
use guardian_core::change_scope::{Family, ObjectChange, ObjectEvent, ScopeItem, scope_change};
use guardian_core::outage_verdict::Bucket;
use guardian_server::mist::MistEndpoint;
use guardian_server::outage_collection::{Device, Plan, collect};
use guardian_server::outage_reads::{
    ImpactField, ImpactRow, Series, SleReads, SleSource, SleTarget, parse_impact, parse_summary,
};
use guardian_store::documents::organization::MistCloudRegion;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SITE: &str = "5f1c0b2e-7a3d-4e5f-8a6b-000000000001";
const PUSH: i64 = 1_800_000_000;

// ---------- parsing ----------

#[test]
fn a_summary_becomes_buckets_from_its_start_and_interval() {
    let payload = json!({
        "start": 1000.7, "end": 2800,
        "sle": { "interval": 600, "samples": { "total": [100, null, 50, -5], "degraded": [10, null, 80, 3], "value": [0.9, null, 0.8, 0] } },
        "classifiers": [
            { "name": "authorization", "samples": { "degraded": [4, null, 30, -2], "total": [null, null, null, null] } },
            { "name": "dhcp", "samples": { "degraded": [1] } },
            { "samples": { "degraded": [9, 9, 9] } },
        ],
    });
    let series = parse_summary(&payload).unwrap();
    assert_eq!(series.interval, 600);
    assert_eq!(
        series.buckets,
        [
            Bucket {
                start: 1000,
                total: 100.0,
                degraded: 10.0
            },
            Bucket {
                start: 1600,
                total: 0.0,
                degraded: 0.0
            },
            Bucket {
                start: 2200,
                total: 50.0,
                degraded: 50.0
            },
            Bucket {
                start: 2800,
                total: 0.0,
                degraded: 0.0
            },
        ],
        "a null or negative total has no samples, and degraded never exceeds total"
    );
    assert_eq!(
        series.classifiers,
        [
            ("authorization".to_string(), vec![4.0, 0.0, 30.0, 0.0]),
            ("dhcp".to_string(), vec![1.0, 0.0, 0.0, 0.0])
        ],
        "a classifier without a name is skipped, and missing counts are zero"
    );
}

#[test]
fn a_malformed_summary_is_an_error() {
    let good = json!({ "start": 0, "sle": { "interval": 600, "samples": { "total": [1], "degraded": [0] } } });
    assert!(parse_summary(&good).is_ok());
    for (path, value) in [
        ("/start", Value::Null),
        ("/sle/interval", json!(0)),
        ("/sle/interval", json!("600")),
        ("/sle/samples/total", Value::Null),
        ("/sle/samples/degraded", json!({})),
        ("/sle/samples/degraded", json!([0, 1])),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(parse_summary(&bad).is_err(), "{path}");
    }
    assert!(parse_summary(&json!({ "classifiers": [] })).is_err());
}

#[test]
fn an_impact_summary_gives_one_row_per_wlan_or_ap() {
    let payload = json!({
        "wlan": [
            { "wlan_id": "w1", "name": "Corp", "total": 200, "degraded": 30, "duration": 600 },
            { "wlan_id": "w2", "name": "Guest", "total": null, "degraded": 5 },
            { "wlan_id": "", "name": "Nameless", "total": 10, "degraded": 1 },
            { "name": "Orphan", "total": 10, "degraded": 1 },
        ],
        "ap": [
            { "ap_mac": "5c5b35000001", "name": "AP 1", "total": 40, "degraded": 50 },
            { "ap_mac": "5c5b35000002", "name": "AP 2", "total": -3, "degraded": 2 },
        ],
    });
    assert_eq!(
        parse_impact(&payload, ImpactField::Wlan).unwrap(),
        [
            ImpactRow {
                id: "w1".into(),
                name: "Corp".into(),
                total: 200.0,
                degraded: 30.0
            },
            ImpactRow {
                id: "w2".into(),
                name: "Guest".into(),
                total: 0.0,
                degraded: 0.0
            },
        ]
    );
    assert_eq!(
        parse_impact(&payload, ImpactField::Ap).unwrap(),
        [
            ImpactRow {
                id: "5c5b35000001".into(),
                name: "AP 1".into(),
                total: 40.0,
                degraded: 40.0
            },
            ImpactRow {
                id: "5c5b35000002".into(),
                name: "AP 2".into(),
                total: 0.0,
                degraded: 0.0
            },
        ]
    );
    assert!(parse_impact(&json!({ "ap": [] }), ImpactField::Wlan).is_err());
}

// ---------- reads against a scripted Mist ----------

/// A request the fake Mist answered: its path, query and authorization header.
type Seen = (String, String, Option<String>);

#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
}

async fn answer(State(fake): State<Fake>, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or_default().to_string();
    let authorization = request
        .headers()
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_string());
    fake.seen
        .lock()
        .unwrap()
        .push((path.clone(), query, authorization));
    let (status, body) = if path.ends_with("/metrics") && path.contains("/ap/") {
        (500, json!({ "detail": "secret provider detail" }))
    } else if path.ends_with("/metrics") {
        (
            200,
            json!({ "supported": ["failed-to-connect", "coverage", "switch-stc"], "enabled": ["coverage", "failed-to-connect"] }),
        )
    } else if path.ends_with("/summary") && path.contains("/switch/") {
        (200, json!({ "start": 0 }))
    } else if path.ends_with("/summary") {
        (
            200,
            json!({ "start": 100, "sle": { "interval": 600, "samples": { "total": [5], "degraded": [1] } } }),
        )
    } else if path.ends_with("/impact-summary") {
        (
            200,
            json!({ "wlan": [{ "wlan_id": "w1", "name": "Corp", "total": 9, "degraded": 2 }] }),
        )
    } else {
        (404, json!({}))
    };
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn reads() -> (SleReads, Fake) {
    let fake = Fake::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().fallback(answer).with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let endpoint = MistEndpoint {
        base_url_override: Some(format!("http://{address}")),
        retry_unit: Duration::from_millis(1),
        use_proxy: false,
    };
    (
        SleReads::new(
            "read-token-not-a-secret",
            MistCloudRegion::Global01,
            &endpoint,
        )
        .unwrap(),
        fake,
    )
}

#[tokio::test]
async fn the_reads_ask_mist_for_the_right_paths_and_windows() {
    let (reads, fake) = reads().await;
    let metrics = reads.metrics(SITE, &SleTarget::Site).await.unwrap();
    assert_eq!(
        metrics,
        BTreeSet::from(["coverage".to_string(), "failed-to-connect".to_string()])
    );
    let series = reads
        .summary(
            SITE,
            &SleTarget::Gateway("g1".into()),
            "gateway-health",
            10,
            20,
        )
        .await
        .unwrap();
    assert_eq!(
        series.buckets,
        [Bucket {
            start: 100,
            total: 5.0,
            degraded: 1.0
        }]
    );
    let rows = reads
        .impact(SITE, "failed-to-connect", ImpactField::Wlan, 30, 40)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen[0].0,
        format!("/api/v1/sites/{SITE}/sle/site/{SITE}/metrics")
    );
    assert_eq!(seen[0].1, "");
    assert_eq!(
        seen[1].0,
        format!("/api/v1/sites/{SITE}/sle/gateway/g1/metric/gateway-health/summary")
    );
    assert_eq!(seen[1].1, "start=10&end=20");
    assert_eq!(
        seen[2].0,
        format!("/api/v1/sites/{SITE}/sle/site/{SITE}/metric/failed-to-connect/impact-summary")
    );
    assert_eq!(seen[2].1, "start=30&end=40&fields=wlan");
    assert!(
        seen.iter()
            .all(|s| s.2.as_deref() == Some("Token read-token-not-a-secret"))
    );
}

#[tokio::test]
async fn failed_reads_name_the_status_and_path_never_the_body() {
    let (reads, _) = reads().await;
    let error = reads
        .metrics(SITE, &SleTarget::Ap("a1".into()))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        format!("HTTP 500 from /api/v1/sites/{SITE}/sle/ap/a1/metrics")
    );
    let error = reads
        .summary(SITE, &SleTarget::Switch("s1".into()), "switch-stc", 0, 1)
        .await
        .unwrap_err();
    assert!(
        error.starts_with("invalid SLE summary from /api/v1/sites/"),
        "{error}"
    );
    assert!(error.contains("/sle/switch/s1/metric/switch-stc/summary"));
    let error = reads
        .impact(SITE, "coverage", ImpactField::Ap, 0, 1)
        .await
        .unwrap_err();
    assert!(error.starts_with("invalid SLE impact summary"), "{error}");
}

#[tokio::test]
async fn an_unreachable_mist_is_unavailable() {
    let endpoint = MistEndpoint {
        base_url_override: Some("http://127.0.0.1:9".into()),
        retry_unit: Duration::from_millis(1),
        use_proxy: false,
    };
    let reads = SleReads::new("t", MistCloudRegion::Global01, &endpoint).unwrap();
    let error = reads.metrics(SITE, &SleTarget::Site).await.unwrap_err();
    assert_eq!(
        error,
        format!("/api/v1/sites/{SITE}/sle/site/{SITE}/metrics unavailable")
    );
}

// ---------- the collection against a scripted source ----------

/// A site where every bucket and slice holds 100 samples per device or WLAN, `before` and `after` degraded per 100 on
/// the changed scope and 2 per 100 elsewhere. On previous days the changed scope had 3 per 100 at the hours of the
/// window after the push and 7 per 100 at any other time, or no traffic at all when `quiet_past` is set.
struct Script {
    supported: Result<BTreeSet<String>, String>,
    before: f64,
    after: f64,
    quiet_past: bool,
    fail: Option<String>,
    status: u16,
    calls: Mutex<Vec<String>>,
}

impl Script {
    fn new(metrics: &[&str]) -> Self {
        Self {
            supported: Ok(metrics.iter().map(|m| m.to_string()).collect()),
            before: 2.0,
            after: 30.0,
            quiet_past: false,
            fail: None,
            status: 500,
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Samples and degraded samples of the changed scope at a time.
    fn changed_at(&self, at: i64) -> (f64, f64) {
        if at >= PUSH {
            (100.0, self.after)
        } else if at >= PUSH - 3600 {
            (100.0, self.before)
        } else if self.quiet_past {
            (0.0, 0.0)
        } else if (300..3300).contains(&(at - PUSH).rem_euclid(86_400)) {
            (100.0, 3.0)
        } else {
            (100.0, 7.0)
        }
    }

    fn failing(mut self, fragment: impl Into<String>) -> Self {
        self.fail = Some(fragment.into());
        self
    }

    /// Mist refusing the matching reads with HTTP 400, as it does for a metric a device has no series for.
    fn refusing(mut self, fragment: impl Into<String>) -> Self {
        self.fail = Some(fragment.into());
        self.status = 400;
        self
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn check(&self, call: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(call.to_string());
        match &self.fail {
            Some(fragment) if call.contains(fragment.as_str()) => {
                Err(format!("HTTP {} from {call}", self.status))
            }
            _ => Ok(()),
        }
    }
}

impl SleSource for Script {
    async fn metrics(
        &self,
        _site_id: &str,
        _target: &SleTarget,
    ) -> Result<BTreeSet<String>, String> {
        self.check("metrics")?;
        self.supported.clone()
    }

    async fn summary(
        &self,
        _site: &str,
        target: &SleTarget,
        metric: &str,
        start: i64,
        end: i64,
    ) -> Result<Series, String> {
        self.check(&format!("summary {target:?} {metric} {start}..{end}"))?;
        // Ten-minute buckets; the site holds the changed devices plus two untouched peers.
        let site = matches!(target, SleTarget::Site);
        let buckets: Vec<Bucket> = (start..end)
            .step_by(600)
            .map(|at| {
                let (total, degraded) = self.changed_at(at);
                if site {
                    Bucket {
                        start: at,
                        total: total + 200.0,
                        degraded: degraded + 4.0,
                    }
                } else {
                    Bucket {
                        start: at,
                        total,
                        degraded,
                    }
                }
            })
            .collect();
        let classifiers = vec![
            (
                "authorization".to_string(),
                buckets
                    .iter()
                    .map(|b| if b.start >= PUSH { 25.0 } else { 1.0 })
                    .collect(),
            ),
            ("dhcp".to_string(), buckets.iter().map(|_| 1.0).collect()),
        ];
        Ok(Series {
            interval: 600,
            buckets,
            classifiers,
        })
    }

    async fn impact(
        &self,
        _site: &str,
        metric: &str,
        field: ImpactField,
        start: i64,
        end: i64,
    ) -> Result<Vec<ImpactRow>, String> {
        self.check(&format!("impact {metric} {field:?} {start}..{end}"))?;
        let (total, changed) = self.changed_at(start);
        let rows = match field {
            ImpactField::Wlan => vec![
                ImpactRow {
                    id: "w1".into(),
                    name: "Corp".into(),
                    total,
                    degraded: changed,
                },
                ImpactRow {
                    id: "w2".into(),
                    name: "Guest".into(),
                    total: 100.0,
                    degraded: 2.0,
                },
            ],
            ImpactField::Ap => vec![
                ImpactRow {
                    id: "5C:5B:35:00:00:01".into(),
                    name: "AP 1".into(),
                    total,
                    degraded: changed,
                },
                ImpactRow {
                    id: "5c5b35000002".into(),
                    name: "AP 2".into(),
                    total: 100.0,
                    degraded: 2.0,
                },
            ],
        };
        // A scope without traffic is absent from the breakdown.
        Ok(rows.into_iter().filter(|r| r.total > 0.0).collect())
    }
}

fn modified(object_type: &str, before: Document, after: Document) -> Vec<ScopeItem> {
    scope_change(&[ObjectChange {
        object_type,
        event: ObjectEvent::Modified,
        before: Some(&before),
        after: Some(&after),
    }])
}

fn wlan_change() -> Vec<ScopeItem> {
    modified(
        "wlans",
        doc! { "ssid": "Corp", "auth": { "type": "psk" } },
        doc! { "ssid": "Corp", "auth": { "type": "eap" } },
    )
}

fn ap(n: u8) -> Device {
    Device {
        family: Family::Ap,
        id: format!("ap-{n}"),
        mac: format!("5c5b350000{n:02}"),
    }
}

fn switch(n: u8) -> Device {
    Device {
        family: Family::Switch,
        id: format!("sw-{n}"),
        mac: format!("aa00000000{n:02}"),
    }
}

const NOW: i64 = PUSH + 3600;

#[tokio::test]
async fn a_wlan_change_compares_its_ssid_with_the_sites_other_wlans() {
    let source = Script::new(&["failed-to-connect", "coverage"]);
    let got = collect(
        &source,
        SITE,
        &wlan_change(),
        &[ap(1)],
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    assert_eq!(got.len(), 1, "only the supported connect metric");
    let m = &got[0];
    assert_eq!((m.item, m.metric.as_str()), (0, "failed-to-connect"));
    assert_eq!(m.error, None);
    // 3000 s of settled time rounds down to 50 minutes on each side.
    assert_eq!(m.affected.len(), 10);
    assert_eq!(
        m.affected[0],
        Bucket {
            start: PUSH - 3000,
            total: 100.0,
            degraded: 2.0
        }
    );
    assert_eq!(
        m.affected[5],
        Bucket {
            start: PUSH + 300,
            total: 100.0,
            degraded: 30.0
        }
    );
    let control = m.control.as_ref().unwrap();
    assert!(
        control
            .iter()
            .all(|b| b.degraded == 2.0 && b.total == 100.0)
    );
    assert_eq!(
        m.history,
        vec![0.03, 0.03, 0.03],
        "the changed SSID on each of three previous days"
    );
    let auth = m
        .classifiers
        .iter()
        .find(|c| c.name == "authorization")
        .unwrap();
    assert_eq!((auth.before, auth.after), (5.0, 125.0));
    let calls = source.calls();
    assert_eq!(calls[0], "metrics");
    assert_eq!(
        calls[1],
        format!(
            "impact failed-to-connect Wlan {}..{}",
            PUSH - 3000,
            PUSH - 2400
        )
    );
    assert_eq!(
        calls.iter().filter(|c| c.starts_with("impact")).count(),
        10 + 3
    );
    assert_eq!(
        calls.last().unwrap(),
        &format!(
            "summary Site failed-to-connect {}..{}",
            PUSH - 3000,
            PUSH + 3300
        )
    );
}

#[tokio::test]
async fn a_radio_change_compares_the_aps_that_received_it_with_the_others() {
    let scope = modified(
        "rftemplates",
        doc! { "band_5": { "power": 8 } },
        doc! { "band_5": { "power": 17 } },
    );
    let source = Script::new(&["coverage", "capacity"]);
    let got = collect(
        &source,
        SITE,
        &scope,
        &[ap(1), switch(1)],
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    assert_eq!(
        got.iter().map(|m| m.metric.as_str()).collect::<Vec<_>>(),
        ["capacity", "coverage"]
    );
    let m = &got[1];
    assert_eq!(
        m.affected[5].degraded, 30.0,
        "AP 1, whatever the MAC spelling"
    );
    assert!(
        m.control
            .as_ref()
            .unwrap()
            .iter()
            .all(|b| b.degraded == 2.0)
    );
    assert!(
        source
            .calls()
            .iter()
            .any(|c| c.starts_with("impact coverage Ap"))
    );
}

#[tokio::test]
async fn a_switch_change_reads_its_switches_and_the_site_minus_them() {
    let scope = modified(
        "networktemplates",
        doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } } },
        doc! { "port_config": { "ge-0/0/1": { "usage": "iot" } } },
    );
    let source = Script::new(&["switch-stc"]);
    let got = collect(
        &source,
        SITE,
        &scope,
        &[switch(1), ap(1)],
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    assert_eq!(got.len(), 1);
    let m = &got[0];
    assert_eq!(
        m.affected.len(),
        11,
        "one device summary over both windows, settling included"
    );
    assert!(m.affected.iter().all(|b| b.total == 100.0));
    let control = m.control.as_ref().unwrap();
    assert!(
        control
            .iter()
            .all(|b| b.total == 200.0 && b.degraded == 4.0),
        "{control:?}"
    );
    assert_eq!(
        m.history,
        vec![0.03, 0.03, 0.03],
        "the same hours as the window after the push"
    );
    let calls = source.calls();
    assert!(calls.contains(&format!(
        "summary Switch(\"sw-1\") switch-stc {}..{}",
        PUSH - 3000,
        PUSH + 3300
    )));
    assert!(calls.contains(&format!(
        "summary Switch(\"sw-1\") switch-stc {}..{}",
        PUSH + 300 - 3 * 86_400,
        PUSH - 3000
    )));
    assert!(calls.contains(&format!(
        "summary Site switch-stc {}..{}",
        PUSH - 3000,
        PUSH + 3300
    )));
    let auth = m
        .classifiers
        .iter()
        .find(|c| c.name == "authorization")
        .unwrap();
    assert_eq!((auth.before, auth.after), (5.0, 125.0));
}

#[tokio::test]
async fn too_many_devices_read_the_whole_site_without_a_control_group() {
    let scope = modified(
        "networktemplates",
        doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } } },
        doc! { "port_config": { "ge-0/0/1": { "usage": "iot" } } },
    );
    let devices: Vec<Device> = (1..=3).map(switch).collect();
    let plan = Plan {
        max_devices: 2,
        ..Plan::default()
    };
    let source = Script::new(&["switch-stc"]);
    let got = collect(&source, SITE, &scope, &devices, PUSH, NOW, &plan).await;
    assert_eq!(got[0].control, None);
    assert!(got[0].affected.iter().all(|b| b.total == 300.0));
    assert!(source.calls().iter().all(|c| !c.contains("Switch(")));
}

#[tokio::test]
async fn the_same_reading_serves_every_item_that_needs_it() {
    let w1 = doc! { "ssid": "Corp", "auth": { "type": "psk" }, "vlan_id": 1 };
    let w2 = doc! { "ssid": "Corp", "auth": { "type": "eap" }, "vlan_id": 2 };
    let scope = modified("wlans", w1, w2);
    let source = Script::new(&["failed-to-connect", "time-to-connect"]);
    let got = collect(&source, SITE, &scope, &[], PUSH, NOW, &Plan::default()).await;
    assert_eq!(got.len(), 4, "access and network items, two metrics each");
    assert!(
        got.iter()
            .all(|m| m.control == got[0].control && m.control.is_some()),
        "both items split the site by WLAN"
    );
    let impacts = source
        .calls()
        .iter()
        .filter(|c| c.starts_with("impact"))
        .count();
    assert_eq!(
        impacts,
        2 * 13,
        "one set of slices per metric, shared by both items"
    );
}

fn switch_ports_change() -> Vec<ScopeItem> {
    modified(
        "networktemplates",
        doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } } },
        doc! { "port_config": { "ge-0/0/1": { "usage": "iot" } } },
    )
}

#[tokio::test]
async fn any_failed_read_is_that_signals_error() {
    let day = 86_400;
    let wlan_reads = [
        format!("Wlan {}..", PUSH - 3000),
        format!("Wlan {}..", PUSH + 300 - 2 * day),
        "summary Site".to_string(),
    ];
    for fragment in wlan_reads {
        let source = Script::new(&["failed-to-connect"]).failing(fragment.clone());
        let got = collect(
            &source,
            SITE,
            &wlan_change(),
            &[],
            PUSH,
            NOW,
            &Plan::default(),
        )
        .await;
        let error = got[0].error.as_deref().unwrap_or_default();
        assert!(
            error.starts_with("HTTP 500 from ") && error.contains(&fragment),
            "{fragment}: {error}"
        );
        assert!(
            got[0].affected.is_empty() && got[0].control.is_none() && got[0].history.is_empty()
        );
    }
    let switch_reads = [
        format!("Switch(\"sw-1\") switch-stc {}..", PUSH - 3000),
        format!("Switch(\"sw-1\") switch-stc {}..", PUSH + 300 - 3 * day),
        "summary Site".to_string(),
    ];
    for fragment in switch_reads {
        let source = Script::new(&["switch-stc"]).failing(fragment.clone());
        let got = collect(
            &source,
            SITE,
            &switch_ports_change(),
            &[switch(1)],
            PUSH,
            NOW,
            &Plan::default(),
        )
        .await;
        let error = got[0].error.as_deref().unwrap_or_default();
        assert!(
            error.starts_with("HTTP 500 from ") && error.contains(&fragment),
            "{fragment}: {error}"
        );
        assert!(got[0].affected.is_empty() && got[0].control.is_none());
    }
}

#[tokio::test]
async fn up_to_the_device_limit_each_device_is_read_and_their_classifiers_add_up() {
    let plan = Plan {
        max_devices: 2,
        ..Plan::default()
    };
    let source = Script::new(&["switch-stc"]);
    let got = collect(
        &source,
        SITE,
        &switch_ports_change(),
        &[switch(1), switch(2)],
        PUSH,
        NOW,
        &plan,
    )
    .await;
    let m = &got[0];
    assert!(m.affected.iter().all(|b| b.total == 200.0));
    assert!(m.control.as_ref().unwrap().iter().all(|b| b.total == 100.0));
    let auth = m
        .classifiers
        .iter()
        .find(|c| c.name == "authorization")
        .unwrap();
    assert_eq!((auth.before, auth.after), (10.0, 250.0));
}

#[tokio::test]
async fn a_gateway_wan_change_reads_its_gateways() {
    let scope = modified(
        "gatewaytemplates",
        doc! { "path_preferences": { "wan": { "strategy": "ordered" } } },
        doc! { "path_preferences": { "wan": { "strategy": "weighted" } } },
    );
    let gateway = Device {
        family: Family::Gateway,
        id: "gw-1".into(),
        mac: "bb0000000001".into(),
    };
    let source = Script::new(&["wan-link-health", "application-health"]);
    let got = collect(
        &source,
        SITE,
        &scope,
        &[gateway, ap(1), switch(1)],
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|m| m.control.is_some() && m.error.is_none()));
    let calls = source.calls();
    for metric in ["wan-link-health", "application-health"] {
        let window = format!(
            "summary Gateway(\"gw-1\") {metric} {}..{}",
            PUSH - 3000,
            PUSH + 3300
        );
        assert!(calls.contains(&window), "{metric}: {calls:?}");
    }
    assert!(calls.iter().all(|c| !c.starts_with("impact")));
}

#[tokio::test]
async fn a_metric_without_device_series_falls_back_to_the_whole_site() {
    let scope = modified(
        "gatewaytemplates",
        doc! { "path_preferences": { "wan": { "strategy": "ordered" } } },
        doc! { "path_preferences": { "wan": { "strategy": "weighted" } } },
    );
    let gateway = Device {
        family: Family::Gateway,
        id: "gw-1".into(),
        mac: "bb0000000001".into(),
    };
    let source = Script::new(&["wan-link-health", "application-health"])
        .refusing("Gateway(\"gw-1\") application-health");
    let got = collect(
        &source,
        SITE,
        &scope,
        std::slice::from_ref(&gateway),
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    let app = got
        .iter()
        .find(|m| m.metric == "application-health")
        .unwrap();
    assert!(app.error.is_none(), "{:?}", app.error);
    assert!(app.control.is_none(), "the whole site has no control group");
    assert!(!app.affected.is_empty());
    assert!(app.affected.iter().all(|b| b.total == 300.0));
    let wan = got.iter().find(|m| m.metric == "wan-link-health").unwrap();
    assert!(wan.error.is_none() && wan.control.is_some());

    // A server failure is still the signal's error.
    let source =
        Script::new(&["application-health"]).failing("Gateway(\"gw-1\") application-health");
    let got = collect(
        &source,
        SITE,
        &scope,
        &[gateway],
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    assert!(
        got[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .starts_with("HTTP 500 ")
    );
}

#[tokio::test]
async fn a_radio_change_without_reached_aps_or_with_too_many_reads_the_whole_site() {
    let scope = modified(
        "rftemplates",
        doc! { "band_5": { "power": 8 } },
        doc! { "band_5": { "power": 17 } },
    );
    let plan = Plan {
        max_devices: 2,
        ..Plan::default()
    };
    for devices in [vec![switch(1)], (1..=3).map(ap).collect()] {
        let source = Script::new(&["coverage"]);
        let got = collect(&source, SITE, &scope, &devices, PUSH, NOW, &plan).await;
        assert_eq!(got[0].control, None, "{devices:?}");
        assert!(got[0].affected.iter().all(|b| b.total == 300.0));
        assert!(source.calls().iter().all(|c| !c.starts_with("impact")));
    }
}

#[tokio::test]
async fn windows_are_capped_at_an_hour_on_each_side() {
    let source = Script::new(&["failed-to-connect"]);
    let got = collect(
        &source,
        SITE,
        &wlan_change(),
        &[],
        PUSH,
        PUSH + 7200,
        &Plan::default(),
    )
    .await;
    let m = &got[0];
    assert_eq!(m.affected.len(), 12);
    assert_eq!(m.affected[0].start, PUSH - 3600);
    assert_eq!(m.affected[11].start, PUSH + 300 + 3000);
}

#[tokio::test]
async fn days_without_traffic_on_the_scope_give_no_history() {
    for (scope, devices) in [
        (wlan_change(), vec![]),
        (switch_ports_change(), vec![switch(1)]),
    ] {
        let mut source = Script::new(&["failed-to-connect", "switch-stc"]);
        source.quiet_past = true;
        let got = collect(&source, SITE, &scope, &devices, PUSH, NOW, &Plan::default()).await;
        assert!(
            got.iter()
                .all(|m| m.error.is_none() && m.history.is_empty()),
            "{got:?}"
        );
    }
}

#[tokio::test]
async fn failed_metric_discovery_or_a_short_window_fails_every_signal() {
    let mut source = Script::new(&[]);
    source.supported = Err("HTTP 403 from metrics".into());
    let got = collect(
        &source,
        SITE,
        &wlan_change(),
        &[],
        PUSH,
        NOW,
        &Plan::default(),
    )
    .await;
    assert_eq!(got.len(), 3);
    assert!(
        got.iter()
            .all(|m| m.error.as_deref() == Some("HTTP 403 from metrics"))
    );
    let source = Script::new(&["failed-to-connect"]);
    let got = collect(
        &source,
        SITE,
        &wlan_change(),
        &[],
        PUSH,
        PUSH + 800,
        &Plan::default(),
    )
    .await;
    assert!(
        got.iter()
            .all(|m| m.error.as_deref() == Some("the window after the push is still too short"))
    );
    assert!(
        source.calls().is_empty(),
        "nothing is read before the window exists"
    );
}

#[tokio::test]
async fn scopes_without_signals_read_nothing() {
    let source = Script::new(&["failed-to-connect"]);
    let nac = modified("nacrules", doc! { "name": "a" }, doc! { "name": "b" });
    assert!(
        collect(&source, SITE, &nac, &[], PUSH, NOW, &Plan::default())
            .await
            .is_empty()
    );
    let unmapped = modified(
        "wlans",
        doc! { "ssid": "Corp", "band": "both" },
        doc! { "ssid": "Corp", "band": "5" },
    );
    assert!(
        collect(&source, SITE, &unmapped, &[], PUSH, NOW, &Plan::default())
            .await
            .is_empty()
    );
    assert!(source.calls().is_empty());
}

#[tokio::test]
async fn a_collected_change_feeds_the_verdict() {
    use guardian_core::outage_verdict::{Grade, Inputs, Thresholds, judge};
    let scope = wlan_change();
    let source = Script::new(&["failed-to-connect"]);
    let first = collect(
        &source,
        SITE,
        &scope,
        &[],
        PUSH,
        NOW - 900,
        &Plan::default(),
    )
    .await;
    let second = collect(&source, SITE, &scope, &[], PUSH, NOW, &Plan::default()).await;
    fn inputs<'a>(
        scope: &'a [ScopeItem],
        measurements: &'a [guardian_core::outage_verdict::SignalMeasurement],
        now: i64,
        previous: Option<&'a guardian_core::outage_verdict::Verdict>,
    ) -> Inputs<'a> {
        Inputs {
            scope,
            measurements,
            device_events: &[],
            prior_events: &[],
            client_counts: &[],
            pushed_at: PUSH,
            now,
            overlapping_changes: 0,
            previous,
            thresholds: Thresholds::default(),
        }
    }
    let earlier = judge(&inputs(&scope, &first, NOW - 900, None));
    let verdict = judge(&inputs(&scope, &second, NOW, Some(&earlier)));
    assert_eq!(verdict.grade, Grade::Likely, "{:?}", verdict.signals);
}

#[tokio::test]
async fn changed_wlans_share_requests_and_never_serve_as_each_others_control() {
    let mut scope = wlan_change();
    let mut guest = scope[0].clone();
    guest.ssid = Some("Guest".into());
    guest.object = 1;
    scope.push(guest);
    let source = Script::new(&["failed-to-connect"]);
    let got = collect(&source, SITE, &scope, &[], PUSH, NOW, &Plan::default()).await;
    assert_eq!(
        source.calls().len(),
        15,
        "discovery, ten slices, three history reads and one summary"
    );
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].affected[5].degraded, 30.0);
    assert_eq!(got[1].affected[5].degraded, 2.0);
    assert_eq!(got[1].history, [0.02; 3]);
    for signal in &got {
        assert!(
            signal
                .control
                .as_ref()
                .unwrap()
                .iter()
                .all(|b| b.total == 0.0)
        );
    }
    let failed = Script::new(&["failed-to-connect"]).failing("Wlan");
    let got = collect(&failed, SITE, &scope, &[], PUSH, NOW, &Plan::default()).await;
    assert_eq!(failed.calls().len(), 2);
    assert!(
        got.iter()
            .all(|m| m.error.is_some() && m.affected.is_empty())
    );
}

#[tokio::test]
async fn fully_disabled_ports_do_not_spend_sle_reads() {
    let scope = modified(
        "networktemplates",
        doc! { "port_config": { "ge-0/0/1": { "disabled": false } } },
        doc! { "port_config": { "ge-0/0/1": { "disabled": true } } },
    );
    assert!(!scope[0].signals.is_empty());
    let source = Script::new(&["switch-stc"]);
    assert!(
        collect(&source, SITE, &scope, &[], PUSH, NOW, &Plan::default())
            .await
            .is_empty()
    );
    assert!(source.calls().is_empty());
}
