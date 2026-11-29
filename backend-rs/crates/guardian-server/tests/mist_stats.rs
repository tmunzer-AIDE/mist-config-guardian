//! The Mist SLE and device stats clients against a scripted Mist: Python's `test_mist_sle.py` and
//! `test_mist_telemetry.py`, case for case, plus the pagination branches the Python tests leave implicit.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bson::{Bson, DateTime, doc};
use guardian_server::impact::assess_impact;
use guardian_server::mist::MistEndpoint;
use guardian_server::mist_sle::{
    SleClient, SlePayloadError, anchor_value, extract_sle_series, extract_sle_value,
};
use guardian_server::mist_telemetry::{TelemetryClient, device_id};
use guardian_store::documents::monitoring::{
    BaselineWindow, DeviceType, ImpactSeverity, SleObservation, SleScope,
};
use guardian_store::documents::organization::MistCloudRegion;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const AP_METRICS: [&str; 7] = [
    "time-to-connect",
    "successful-connect",
    "throughput",
    "roaming",
    "capacity",
    "coverage",
    "ap-health",
];
const MAC: &str = "aabbccddeeff";
const UUID: &str = "00000000-0000-0000-1000-aabbccddeeff";
const BASE: &str = "/api/v1/sites/site-a";

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    query: HashMap<String, String>,
    raw_query: Option<String>,
    authorization: Option<String>,
}

type Respond = Arc<dyn Fn(&Seen) -> (u16, Value) + Send + Sync>;

#[derive(Clone)]
struct Fake {
    respond: Respond,
    seen: Arc<Mutex<Vec<Seen>>>,
}

async fn answer(State(fake): State<Fake>, request: Request) -> Response {
    let uri = request.uri();
    let seen = Seen {
        path: uri.path().to_string(),
        query: uri
            .query()
            .map(|q| {
                q.split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        raw_query: uri.query().map(str::to_string),
        authorization: request
            .headers()
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_string()),
    };
    fake.seen.lock().unwrap().push(seen.clone());
    let (status, body) = (fake.respond)(&seen);
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

struct Mist {
    endpoint: MistEndpoint,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mist {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn mist(respond: impl Fn(&Seen) -> (u16, Value) + Send + Sync + 'static) -> Mist {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let fake = Fake {
        respond: Arc::new(respond),
        seen: Arc::default(),
    };
    let seen = fake.seen.clone();
    let app = Router::new().fallback(answer).with_state(fake);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Mist {
        endpoint: MistEndpoint {
            base_url_override: Some(origin),
            use_proxy: false,
            ..MistEndpoint::default()
        },
        seen,
    }
}

fn sle(mist: &Mist) -> SleClient {
    SleClient::new("read-token", MistCloudRegion::Global01, &mist.endpoint).unwrap()
}

fn telemetry(mist: &Mist) -> TelemetryClient {
    TelemetryClient::new("read-token", MistCloudRegion::Global01, &mist.endpoint).unwrap()
}

fn noon() -> DateTime {
    DateTime::parse_rfc3339_str("2026-09-09T12:00:00Z").unwrap()
}

fn hours_before(end: DateTime, hours: i64) -> DateTime {
    DateTime::from_millis(end.timestamp_millis() - hours * 3_600_000)
}

fn samples(total: Value, degraded: Value) -> Value {
    json!({ "sle": { "samples": { "total": total, "degraded": degraded } } })
}

fn discovery(metrics: &[&str]) -> (u16, Value) {
    (200, json!({ "supported": metrics, "enabled": metrics }))
}

fn json_of(observation: &SleObservation) -> String {
    serde_json::to_string(&bson::to_bson(observation).unwrap().into_relaxed_extjson()).unwrap()
}

// ------------------------------------------------------------------------------------------------- SLE parsing

#[test]
fn the_mean_of_bucket_rates_is_what_stored_baselines_used() {
    let payload = samples(json!([100, null, 50, 0]), json!([10, null, 10, 0]));
    assert_eq!(extract_sle_value(&payload), Ok(Some(85.0)));
    assert_eq!(
        extract_sle_series(&payload),
        Ok(vec![Some(90.0), None, Some(80.0), None])
    );
    assert_eq!(extract_sle_value(&samples(json!([]), json!([]))), Ok(None));
    assert_eq!(
        extract_sle_value(&json!("invalid")),
        Err(SlePayloadError("Missing SLE object"))
    );
}

#[test]
fn a_malformed_answer_is_not_a_quiet_site() {
    for (payload, message) in [
        (json!({}), "Missing SLE object"),
        (json!({ "sle": {} }), "Missing SLE samples"),
        (json!({ "sle": [] }), "Missing SLE object"),
        (samples(json!([1]), json!([])), "Invalid SLE sample arrays"),
        (samples(json!(1), json!([1])), "Invalid SLE sample arrays"),
        (
            samples(json!([1]), json!([null])),
            "Invalid SLE sample counters",
        ),
        (
            samples(json!([1]), json!([2])),
            "Invalid SLE sample counters",
        ),
        (
            samples(json!([1]), json!([-1])),
            "Invalid SLE sample counters",
        ),
        (
            samples(json!([true]), json!([0])),
            "Invalid SLE sample counters",
        ),
        (
            samples(json!(["1"]), json!([0])),
            "Invalid SLE sample counters",
        ),
        (
            samples(json!([1]), json!([false])),
            "Invalid SLE sample counters",
        ),
    ] {
        assert_eq!(
            extract_sle_series(&payload),
            Err(SlePayloadError(message)),
            "{payload}"
        );
    }
    // A failed count of zero over no total is a gap, as is a null pair.
    assert_eq!(
        extract_sle_series(&samples(json!([0, null, 0.0]), json!([null, null, null]))),
        Ok(vec![None, None, None])
    );
    // A measured total with nothing failed is a 100% bucket, and zero failed over zero is a gap too.
    assert_eq!(
        extract_sle_series(&samples(json!([4, 0]), json!([0, 0]))),
        Ok(vec![Some(100.0), None])
    );
}

#[test]
fn the_anchor_keeps_a_measured_outage_and_widens_over_a_quiet_tail() {
    let end = noon();
    let start = hours_before(end, 24);
    let hour = Some(Duration::from_secs(3600));
    let mut outage = vec![Some(95.0); 23];
    outage.push(Some(0.0));
    assert_eq!(anchor_value(&outage, start, end, hour), Some(0.0));
    let mut quiet = vec![Some(90.0); 23];
    quiet.push(None);
    assert_eq!(anchor_value(&quiet, start, end, hour), Some(90.0));
    // No anchor, an anchor covering the window, or an empty window keep everything.
    let mut mixed = vec![Some(50.0); 23];
    mixed.push(Some(90.0));
    assert_eq!(anchor_value(&mixed, start, end, None), Some(51.67));
    assert_eq!(
        anchor_value(&mixed, start, end, Some(Duration::from_secs(86_400))),
        Some(51.67)
    );
    assert_eq!(anchor_value(&mixed, end, end, hour), Some(51.67));
    // Two buckets per hour: the last hour is the last two.
    let mut halves = vec![Some(50.0); 46];
    halves.extend([Some(80.0), Some(90.0)]);
    assert_eq!(anchor_value(&halves, start, end, hour), Some(85.0));
    // A bucket longer than the anchor still keeps one.
    assert_eq!(
        anchor_value(&[Some(10.0), Some(30.0)], start, end, hour),
        Some(30.0)
    );
    assert_eq!(anchor_value(&[], start, end, hour), None);
    // Sixteen buckets of 90 minutes: a two-hour anchor takes two of them, not one.
    let mut sixteen = vec![Some(50.0); 14];
    sixteen.extend([Some(70.0), Some(90.0)]);
    assert_eq!(
        anchor_value(&sixteen, start, end, Some(Duration::from_secs(7200))),
        Some(80.0)
    );
    // A zero anchor still keeps the last bucket, as Python's `series[-max(1, 0):]` does.
    assert_eq!(
        anchor_value(&sixteen, start, end, Some(Duration::ZERO)),
        Some(90.0)
    );
}

// ------------------------------------------------------------------------------------------------- SLE reads

#[tokio::test]
async fn a_device_baseline_reads_exactly_its_24_hours() {
    let end = noon();
    let start = hours_before(end, 24);
    let mist = mist(|seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&AP_METRICS);
        }
        (200, samples(json!([100]), json!([2])))
    })
    .await;
    let result = sle(&mist)
        .capture(
            "site-1",
            DeviceType::Ap,
            Some(start),
            Some(end),
            Some("aa:bb:cc:dd:ee:ff"),
            None,
        )
        .await;
    assert_eq!(
        (result.window_start, result.window_end),
        (Some(start), Some(end))
    );
    assert_eq!(result.values["coverage"], 98.0);
    assert_eq!(result.sample_counts["coverage"], 100.0);
    assert_eq!(result.scope, SleScope::Device);
    assert_eq!(result.scope_id.as_deref(), Some(UUID));
    // Stored in the family's order, not the order Mist advertised them in.
    assert_eq!(
        result.requested_metrics,
        [
            "time-to-connect",
            "successful-connect",
            "throughput",
            "roaming",
            "capacity",
            "coverage",
            "ap-health"
        ]
    );
    assert_eq!(result.trend["coverage"], [Some(98.0)]);
    assert_eq!(result.baseline_window, BaselineWindow::FullWindow);
    let seen = mist.seen();
    assert_eq!(seen.len(), 8);
    assert_eq!(
        seen[0].path,
        format!("/api/v1/sites/site-1/sle/ap/{UUID}/metrics")
    );
    for request in &seen[1..] {
        assert!(
            request
                .path
                .starts_with(&format!("/api/v1/sites/site-1/sle/ap/{UUID}/metric/"))
                && request.path.ends_with("/summary-trend"),
            "{}",
            request.path
        );
        assert_eq!(
            request.raw_query.as_deref(),
            Some(format!(
                "start={}&end={}",
                start.timestamp_millis() / 1000,
                end.timestamp_millis() / 1000
            ))
            .as_deref()
        );
    }
    assert!(
        seen.iter()
            .all(|r| r.authorization.as_deref() == Some("Token read-token"))
    );
}

#[tokio::test]
async fn a_failed_scope_keeps_the_status_and_never_the_body() {
    let mist = mist(|_| (404, json!({ "private": "do-not-return" }))).await;
    let result = sle(&mist)
        .capture("site-1", DeviceType::Gateway, None, None, Some(MAC), None)
        .await;
    assert_eq!(result.scope, SleScope::Device);
    assert!(result.values.is_empty());
    assert_eq!(
        result.errors,
        [format!(
            "metric discovery: HTTP 404 from the SLE metrics endpoint (/api/v1/sites/site-1/sle/gateway/{UUID}/metrics)"
        )]
    );
    assert!(result.requested_metrics.is_empty());
    assert!(!json_of(&result).contains("do-not-return"));
    // The window defaults to the hour before now.
    let (start, end) = (result.window_start.unwrap(), result.window_end.unwrap());
    assert_eq!(end.timestamp_millis() - start.timestamp_millis(), 3_600_000);
}

#[tokio::test]
async fn a_quiet_site_is_no_data_rather_than_an_error() {
    for (total, degraded) in [
        (json!([]), json!([])),
        (json!([0, 0]), json!([0, 0])),
        (json!([null, null]), json!([null, null])),
        (json!([0, null]), json!([null, null])),
    ] {
        let body = samples(total.clone(), degraded);
        let mist = mist(move |seen| {
            if seen.path.ends_with("/metrics") {
                return discovery(&AP_METRICS);
            }
            (200, body.clone())
        })
        .await;
        let observation = sle(&mist)
            .capture("site-1", DeviceType::Ap, None, None, Some(MAC), None)
            .await;
        assert!(observation.errors.is_empty());
        assert!(observation.values.is_empty(), "no fabricated 100% rates");
        assert_eq!(observation.no_data, AP_METRICS);
        assert_eq!(observation.sample_counts["coverage"], 0.0);
        assert_eq!(
            observation.trend.contains_key("coverage"),
            total != json!([])
        );
        let assessment = assess_impact(Some(&observation), Some(&observation), &[], None, &[]);
        assert_eq!(assessment.severity, ImpactSeverity::Info);
        assert!(assessment.metric_deltas.is_empty());
    }
}

#[tokio::test]
async fn a_malformed_200_stays_a_collection_error() {
    let mist = mist(|seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&["gateway-health", "wan-link-health"]);
        }
        (200, json!({ "unexpected": "body" }))
    })
    .await;
    let observation = sle(&mist)
        .capture("site-1", DeviceType::Gateway, None, None, None, None)
        .await;
    assert!(observation.no_data.is_empty());
    assert!(observation.values.is_empty());
    assert!(observation.sample_counts.is_empty());
    assert_eq!(
        observation.errors,
        [
            "gateway-health: invalid SLE response",
            "wan-link-health: invalid SLE response"
        ]
    );
    assert_eq!(observation.scope, SleScope::Site);
    assert_eq!(observation.scope_id.as_deref(), Some("site-1"));
}

#[tokio::test]
async fn a_body_that_is_not_json_is_unavailable() {
    let mist = mist(|seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&["gateway-health"]);
        }
        (200, Value::String("<html>".into()))
    })
    .await;
    // A JSON string is valid JSON but not an SLE object; the fake cannot send invalid JSON, so the
    // unavailable case is a closed port.
    let observation = sle(&mist)
        .capture("site-1", DeviceType::Gateway, None, None, None, None)
        .await;
    assert_eq!(observation.errors, ["gateway-health: invalid SLE response"]);
    let closed = MistEndpoint {
        base_url_override: Some("http://127.0.0.1:9".into()),
        use_proxy: false,
        ..MistEndpoint::default()
    };
    let observation = SleClient::new("t", MistCloudRegion::Global01, &closed)
        .unwrap()
        .capture("site-1", DeviceType::Gateway, None, None, None, None)
        .await;
    assert_eq!(observation.errors, ["metric discovery: unavailable"]);
}

#[tokio::test]
async fn a_switch_discovers_enabled_metrics_before_reading_them() {
    let metrics = ["switch-throughput", "switch-health", "switch-stc"];
    for device_mac in [None, Some(MAC)] {
        for underscore in [false, true] {
            for supports_new in [false, true] {
                let spellings: Vec<String> = metrics
                    .iter()
                    .map(|m| {
                        if underscore {
                            m.replace('-', "_")
                        } else {
                            m.to_string()
                        }
                    })
                    .collect();
                let root = format!(
                    "/api/v1/sites/site-1/sle/{}",
                    if device_mac.is_some() {
                        format!("switch/{UUID}")
                    } else {
                        "site/site-1".into()
                    }
                );
                let (expected_root, expected) = (root.clone(), spellings.clone());
                let mist =
                    mist(move |seen| {
                        if seen.path == format!("{expected_root}/metrics") {
                            let mut supported = expected.clone();
                            if supports_new {
                                supported.push("switch-stc-new".into());
                            }
                            return (200, json!({ "supported": supported, "enabled": expected }));
                        }
                        assert!(
                            expected.iter().any(|m| seen.path
                                == format!("{expected_root}/metric/{m}/summary-trend"))
                        );
                        (200, samples(json!([100]), json!([2])))
                    })
                    .await;
                let client = sle(&mist);
                let baseline = client
                    .capture("site-1", DeviceType::Switch, None, None, device_mac, None)
                    .await;
                let latest = client
                    .capture("site-1", DeviceType::Switch, None, None, device_mac, None)
                    .await;
                assert!(baseline.errors.is_empty() && latest.errors.is_empty());
                assert_eq!(
                    baseline
                        .values
                        .iter()
                        .map(|(k, v)| (k.as_str(), *v))
                        .collect::<Vec<_>>(),
                    metrics.iter().map(|m| (*m, 98.0)).collect::<Vec<_>>()
                );
                assert!(baseline.no_data.is_empty());
                assert_eq!(
                    assess_impact(Some(&baseline), Some(&latest), &[], None, &[]).severity,
                    ImpactSeverity::None
                );
                assert_eq!(mist.seen().len(), 8);
            }
        }
    }
}

#[tokio::test]
async fn the_hyphenated_spelling_wins_when_both_are_advertised_and_an_empty_mac_reads_the_site() {
    let mist = mist(|seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&["ap_health", "ap-health"]);
        }
        (200, samples(json!([10]), json!([1])))
    })
    .await;
    let observation = sle(&mist)
        .capture("site-1", DeviceType::Ap, None, None, Some(""), None)
        .await;
    assert_eq!(observation.scope, SleScope::Site);
    assert_eq!(
        mist.seen()
            .iter()
            .map(|r| r.path.clone())
            .collect::<Vec<_>>(),
        [
            "/api/v1/sites/site-1/sle/site/site-1/metrics",
            "/api/v1/sites/site-1/sle/site/site-1/metric/ap-health/summary-trend"
        ]
    );
}

#[tokio::test]
async fn an_advertised_stc_new_is_read_and_its_404_is_an_error() {
    let mist = mist(|seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&["switch-stc-new"]);
        }
        assert!(seen.path.ends_with("/metric/switch-stc-new/summary-trend"));
        (404, json!({ "secret": "must-not-be-disclosed" }))
    })
    .await;
    let result = sle(&mist)
        .capture("site-1", DeviceType::Switch, None, None, Some(MAC), None)
        .await;
    let path =
        format!("/api/v1/sites/site-1/sle/switch/{UUID}/metric/switch-stc-new/summary-trend");
    let error = format!("switch-stc-new: HTTP 404 from the SLE endpoint ({path})");
    assert_eq!(result.errors, std::slice::from_ref(&error));
    assert_eq!(result.requested_metrics, ["switch-stc-new"]);
    assert_eq!(
        result.metric_errors.into_iter().collect::<Vec<_>>(),
        [("switch-stc-new".to_string(), error)]
    );
    assert!(result.no_data.is_empty());
    assert!(result.sample_counts.is_empty());
}

#[tokio::test]
async fn a_failed_or_empty_discovery_cannot_imply_health() {
    for (status, payload, message) in [
        (
            404,
            json!({}),
            "metric discovery: HTTP 404 from the SLE metrics endpoint (/api/v1/sites/site-1/sle/site/site-1/metrics)",
        ),
        (
            403,
            json!({ "private": "must-not-be-disclosed" }),
            "metric discovery: HTTP 403 from the SLE metrics endpoint (/api/v1/sites/site-1/sle/site/site-1/metrics)",
        ),
        (
            302,
            json!({}),
            "metric discovery: HTTP 302 from the SLE metrics endpoint (/api/v1/sites/site-1/sle/site/site-1/metrics)",
        ),
        (
            200,
            json!({}),
            "metric discovery: invalid SLE metrics response",
        ),
        (
            200,
            json!([]),
            "metric discovery: invalid SLE metrics response",
        ),
        (
            200,
            json!({ "supported": ["switch-stc"], "enabled": "switch-stc" }),
            "metric discovery: invalid SLE metrics response",
        ),
        (
            200,
            json!({ "supported": [null], "enabled": [] }),
            "metric discovery: invalid SLE metrics response",
        ),
        (
            200,
            json!({ "supported": [], "enabled": [] }),
            "metric discovery: no supported and enabled switch SLE metrics",
        ),
        (
            200,
            json!({ "supported": ["switch-stc"], "enabled": [] }),
            "metric discovery: no supported and enabled switch SLE metrics",
        ),
        (
            200,
            json!({ "supported": ["../../secrets"], "enabled": ["../../secrets"] }),
            "metric discovery: no supported and enabled switch SLE metrics",
        ),
    ] {
        let body = payload.clone();
        let mist = mist(move |_| (status, body.clone())).await;
        let result = sle(&mist)
            .capture("site-1", DeviceType::Switch, None, None, None, None)
            .await;
        assert_eq!(mist.seen().len(), 1);
        assert!(result.values.is_empty() && result.no_data.is_empty());
        assert_eq!(result.errors, [message]);
        assert!(!json_of(&result).contains("must-not-be-disclosed"));
        assert_eq!(
            assess_impact(Some(&result), Some(&result), &[], None, &[]).severity,
            ImpactSeverity::Info
        );
    }
}

#[tokio::test]
async fn every_family_reads_its_metrics_under_its_own_scope_and_spelling() {
    for (family, metric) in [
        (DeviceType::Ap, "ap-health"),
        (DeviceType::Gateway, "gateway-health"),
    ] {
        let spelling = metric.replace('-', "_");
        let expected = spelling.clone();
        let mist = mist(move |seen| {
            if seen.path.ends_with("/metrics") {
                return discovery(&[expected.as_str()]);
            }
            assert!(
                seen.path
                    .ends_with(&format!("/metric/{expected}/summary-trend"))
            );
            (200, samples(json!([10]), json!([1])))
        })
        .await;
        let observation = sle(&mist)
            .capture("site-1", family, None, None, Some(MAC), None)
            .await;
        assert_eq!(
            observation.values.into_iter().collect::<Vec<_>>(),
            [(metric.to_string(), 90.0)]
        );
        assert!(observation.errors.is_empty());
        assert_eq!(mist.seen().len(), 2);
    }
    for (family, scope, metrics) in [
        (
            DeviceType::Ap,
            "ap",
            ["failed-to-connect", "ap-availability"],
        ),
        (
            DeviceType::Switch,
            "switch",
            ["switch-bandwidth", "switch-stc"],
        ),
        (
            DeviceType::Gateway,
            "gateway",
            ["gateway-bandwidth", "application-health"],
        ),
    ] {
        let root = format!("/api/v1/sites/site-1/sle/{scope}/{UUID}");
        let mist = mist(move |seen| {
            if seen.path == format!("{root}/metrics") {
                return discovery(&metrics);
            }
            assert!(
                metrics
                    .iter()
                    .any(|m| seen.path == format!("{root}/metric/{m}/summary-trend"))
            );
            (200, samples(json!([100]), json!([1])))
        })
        .await;
        let result = sle(&mist)
            .capture("site-1", family, None, None, Some(MAC), None)
            .await;
        assert_eq!(
            result.values.into_iter().collect::<Vec<_>>(),
            metrics
                .iter()
                .map(|m| (m.to_string(), 99.0))
                .collect::<Vec<_>>()
        );
        assert!(result.errors.is_empty());
        assert_eq!(result.scope, SleScope::Device);
        assert_eq!(mist.seen().len(), metrics.len() + 1);
    }
}

#[tokio::test]
async fn a_baseline_anchors_on_its_final_hour_and_keeps_the_day_as_trend() {
    let end = noon();
    let mut degraded = vec![json!(50); 23];
    degraded.push(json!(10));
    let quiet_day = samples(json!(vec![100; 24]), Value::Array(degraded));
    let mut day = vec![Some(50.0); 23];
    day.push(Some(90.0));
    for (anchor, value, window, counted) in [
        (
            Some(Duration::from_secs(3600)),
            90.0,
            BaselineWindow::LastHour,
            100.0,
        ),
        (None, 51.67, BaselineWindow::FullWindow, 2400.0),
    ] {
        let body = quiet_day.clone();
        let mist = mist(move |seen| {
            if seen.path.ends_with("/metrics") {
                return discovery(&AP_METRICS);
            }
            (200, body.clone())
        })
        .await;
        let result = sle(&mist)
            .capture(
                "site-1",
                DeviceType::Ap,
                Some(hours_before(end, 24)),
                Some(end),
                Some("aa:bb:cc:dd:ee:ff"),
                anchor,
            )
            .await;
        assert_eq!(result.values["coverage"], value);
        assert_eq!(result.baseline_window, window);
        assert_eq!(result.trend["coverage"], day);
        assert_eq!(result.sample_counts["coverage"], counted);
    }
    // A quiet final hour widens back to the day: its samples count the whole day, and it is not called last-hour.
    let mut tail_quiet_total = vec![json!(100); 23];
    tail_quiet_total.push(json!(0));
    let mut tail_quiet_degraded = vec![json!(50); 23];
    tail_quiet_degraded.push(Value::Null);
    let body = samples(
        Value::Array(tail_quiet_total),
        Value::Array(tail_quiet_degraded),
    );
    let quiet = mist(move |seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&["coverage"]);
        }
        (200, body.clone())
    })
    .await;
    let result = sle(&quiet)
        .capture(
            "site-1",
            DeviceType::Ap,
            Some(hours_before(end, 24)),
            Some(end),
            Some(MAC),
            Some(Duration::from_secs(3600)),
        )
        .await;
    assert_eq!(result.values["coverage"], 50.0);
    assert_eq!(result.sample_counts["coverage"], 2300.0);
    assert_eq!(result.baseline_window, BaselineWindow::FullWindow);

    // A null total is an unsampled bucket: it counts as zero and keeps its place in the anchored tail.
    let body = samples(json!([100, null, 50]), json!([10, null, 10]));
    let nulls = mist(move |seen| {
        if seen.path.ends_with("/metrics") {
            return discovery(&["coverage"]);
        }
        (200, body.clone())
    })
    .await;
    let result = sle(&nulls)
        .capture(
            "site-1",
            DeviceType::Ap,
            Some(hours_before(end, 24)),
            Some(end),
            Some(MAC),
            Some(Duration::from_secs(9 * 3600)),
        )
        .await;
    assert_eq!(result.values["coverage"], 80.0);
    assert_eq!(result.sample_counts["coverage"], 50.0);
    assert_eq!(result.baseline_window, BaselineWindow::LastHour);
}

// ------------------------------------------------------------------------------------------------- device stats

#[tokio::test]
async fn an_ap_keeps_rf_wlans_and_clients_without_configuration_secrets() {
    let mist = mist(|seen| {
        let path = seen.path.as_str();
        if path.ends_with("/clients") {
            return (
                200,
                json!([{ "mac": "client-a", "wlan_id": "wlan-a", "ssid": "Staff", "username": "private", "rssi": -60 }]),
            );
        }
        if path.ends_with("/wlans/derived") {
            return (
                200,
                json!([{ "id": "wlan-a", "ssid": "Staff", "enabled": true, "passphrase": "private" }]),
            );
        }
        assert_eq!(path, format!("{BASE}/stats/devices/{UUID}"));
        (
            200,
            json!({
                "mac": MAC, "status": "connected", "password": "private", "uptime": 5_000_000_000_i64,
                "cpu_util": 12.5, "name": null, "model": ["x"],
                "cpu_stat": { "usage": 12, "secret": "private" },
                "memory_stat": { "usage": 40, "idle": null },
                "radio_stat": { "band_5": { "channel": 36, "num_clients": 12, "util_all": 25, "secret": "private", "band": "x" } },
            }),
        )
    })
    .await;
    let state = telemetry(&mist)
        .capture("site-a", MAC, DeviceType::Ap, None)
        .await;
    assert_eq!(state.available, ["wlans", "clients", "device", "radios"]);
    assert!(state.errors.is_empty());
    // Allowlisted scalar fields only, in allowlist order, integers stored as PyMongo stores them.
    assert_eq!(
        state.device,
        doc! {
            "mac": MAC, "status": "connected", "uptime": Bson::Int64(5_000_000_000), "cpu_util": 12.5,
            "cpu_stat": { "usage": 12 }, "memory_stat": { "usage": 40 },
        }
    );
    assert_eq!(
        state.radios,
        [doc! { "band": "band_5", "channel": 36, "num_clients": 12, "util_all": 25 }]
    );
    assert_eq!(
        state.wlans,
        [doc! { "id": "wlan-a", "ssid": "Staff", "enabled": true }]
    );
    assert_eq!(
        state.clients,
        [doc! { "mac": "client-a", "wlan_id": "wlan-a", "ssid": "Staff", "rssi": -60 }]
    );
    let stored =
        serde_json::to_string(&bson::to_bson(&state).unwrap().into_relaxed_extjson()).unwrap();
    assert!(!stored.contains("private"));
    let seen = mist.seen();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .all(|r| r.authorization.as_deref() == Some("Token read-token"))
    );
    let wlans = seen
        .iter()
        .find(|r| r.path.ends_with("/wlans/derived"))
        .unwrap();
    assert_eq!(wlans.raw_query.as_deref(), Some("limit=1000"));
    let device = seen
        .iter()
        .find(|r| r.path == format!("{BASE}/stats/devices/{UUID}"))
        .unwrap();
    assert_eq!(device.raw_query, None);
}

#[tokio::test]
async fn wired_devices_are_filtered_by_mac_and_a_gateway_asks_for_its_vpn_fields() {
    for kind in [DeviceType::Switch, DeviceType::Gateway] {
        let mist = mist(move |seen| {
            let path = seen.path.as_str();
            if path.contains("/stats/devices/") {
                if kind == DeviceType::Gateway {
                    assert_eq!(seen.query["fields"], "tunnels%2Cvpn_peers");
                } else {
                    assert_eq!(seen.raw_query, None);
                }
                return (
                    200,
                    json!({
                        "mac": MAC, "tunnels": [{ "tunnel_name": "t1", "up": true, "peer": "private" }],
                        "vpn_peers": [], "cpu_stat": { "usage": 12, "secret": "private" },
                    }),
                );
            }
            if path.contains("wired_clients") {
                assert_eq!(seen.query["device_mac"], MAC);
            } else {
                assert_eq!(seen.query["mac"], MAC);
            }
            if !path.ends_with("ports/search") {
                let start: i64 = seen.query["start"].parse().unwrap();
                let end: i64 = seen.query["end"].parse().unwrap();
                assert_eq!(end - start, 300);
            }
            assert_eq!(seen.query["limit"], "1000");
            (200, json!({ "results": [], "total": 0 }))
        })
        .await;
        let state = telemetry(&mist).capture("site-a", MAC, kind, None).await;
        assert!(state.errors.is_empty(), "{:?}", state.errors);
        let mut expected = vec!["ports", "bgp", "ospf"];
        if kind == DeviceType::Switch {
            expected.extend(["clients", "device"]);
        } else {
            expected.extend(["device", "tunnels", "vpn_peers"]);
        }
        assert_eq!(state.available, expected);
        if kind == DeviceType::Gateway {
            assert_eq!(state.tunnels, [doc! { "tunnel_name": "t1", "up": true }]);
        } else {
            assert!(state.tunnels.is_empty());
        }
        let stored =
            serde_json::to_string(&bson::to_bson(&state).unwrap().into_relaxed_extjson()).unwrap();
        assert!(!stored.contains("private"));
        let bgp = mist
            .seen()
            .into_iter()
            .find(|r| r.path.ends_with("bgp_peers/search"))
            .unwrap();
        assert!(
            bgp.raw_query
                .unwrap()
                .starts_with("mac=aabbccddeeff&start=")
        );
    }
}

#[tokio::test]
async fn an_unavailable_or_incomplete_source_is_never_reported_as_empty() {
    let full_page: Vec<Value> = (0..1000).map(|i| json!({ "id": i.to_string() })).collect();
    for (failure, message) in [
        (
            "http",
            "Telemetry unavailable; check Mist permissions, licensing and connectivity.",
        ),
        (
            "missing_identity",
            "Records lack resource identities; collection cannot be compared.",
        ),
        (
            "empty_identity",
            "Records lack resource identities; collection cannot be compared.",
        ),
        (
            "short_truncated",
            "Collection incomplete; missing entries cannot be treated as removed.",
        ),
        (
            "malformed",
            "Unexpected response; this telemetry source is unavailable.",
        ),
        (
            "not_records",
            "Unexpected response; this telemetry source is unavailable.",
        ),
        (
            "foreign_cursor",
            "Unexpected pagination destination; collection incomplete.",
        ),
        (
            "other_path_cursor",
            "Unexpected pagination destination; collection incomplete.",
        ),
        (
            "numeric_cursor",
            "Unexpected pagination destination; collection incomplete.",
        ),
        (
            "truncated",
            "Collection incomplete; missing entries cannot be treated as removed.",
        ),
        (
            "full_page_no_total",
            "Collection incomplete; missing entries cannot be treated as removed.",
        ),
        (
            "list_pages_exhausted",
            "Collection incomplete; missing entries cannot be treated as removed.",
        ),
        (
            "other_host_cursor",
            "Unexpected pagination destination; collection incomplete.",
        ),
        (
            "over_limit",
            "Collection limit reached; missing entries cannot be treated as removed.",
        ),
    ] {
        let page = full_page.clone();
        let mist = mist(move |seen| {
            if seen.path.ends_with("/wlans/derived") {
                return match failure {
                    "http" => (403, json!({ "error": "private" })),
                    "missing_identity" => (200, json!([{ "unsupported_id": "wlan-a" }])),
                    "empty_identity" => (200, json!([{ "id": "" }])),
                    "short_truncated" => {
                        (200, json!({ "results": [{ "id": "a" }], "total": 1001 }))
                    }
                    "malformed" => (200, json!({ "unsupported": [] })),
                    "not_records" => (200, json!([1, 2])),
                    "foreign_cursor" => (
                        200,
                        json!({ "results": [{ "id": "a" }], "next": "https://evil.test/steal" }),
                    ),
                    "other_path_cursor" => (
                        200,
                        json!({ "results": [{ "id": "a" }], "next": "/api/v1/self" }),
                    ),
                    "numeric_cursor" => (200, json!({ "results": [{ "id": "a" }], "next": 2 })),
                    "truncated" => (200, json!({ "results": page.clone(), "total": 1001 })),
                    "full_page_no_total" => (200, json!({ "results": page.clone() })),
                    "other_host_cursor" => (
                        200,
                        json!({ "results": [{ "id": "a" }], "next": format!("http://evil.test{BASE}/wlans/derived") }),
                    ),
                    "over_limit" => {
                        let rows: Vec<Value> = (0..5001).map(|i| json!({ "id": i.to_string() })).collect();
                        (200, json!({ "results": rows, "total": 5001 }))
                    }
                    _ => (200, Value::Array(page.clone())),
                };
            }
            if seen.path.ends_with("/clients") {
                return (200, json!([]));
            }
            (200, json!({ "mac": MAC, "radio_stat": {} }))
        })
        .await;
        let state = telemetry(&mist)
            .capture("site-a", MAC, DeviceType::Ap, None)
            .await;
        assert!(!state.available.contains(&"wlans".to_string()), "{failure}");
        assert_eq!(
            state.errors.get("wlans").map(String::as_str),
            Some(message),
            "{failure}"
        );
        // Over the limit, the first 5,000 are kept but the source is still not complete.
        assert_eq!(
            state.wlans.len(),
            if failure == "over_limit" { 5000 } else { 0 },
            "{failure}"
        );
        assert!(state.available.contains(&"clients".to_string()));
        assert!(
            !serde_json::to_string(&state.errors)
                .unwrap()
                .contains("private")
        );
        let wlan_reads: Vec<Seen> = mist
            .seen()
            .into_iter()
            .filter(|r| r.path.ends_with("/wlans/derived"))
            .collect();
        if failure == "list_pages_exhausted" {
            // A bare list is paged by number, five pages at most.
            assert_eq!(
                wlan_reads
                    .iter()
                    .map(|r| r.raw_query.clone().unwrap())
                    .collect::<Vec<_>>(),
                [
                    "limit=1000",
                    "limit=1000&page=2",
                    "limit=1000&page=3",
                    "limit=1000&page=4",
                    "limit=1000&page=5"
                ]
            );
        } else {
            assert_eq!(wlan_reads.len(), 1, "{failure}");
        }
    }
}

#[tokio::test]
async fn a_same_endpoint_cursor_collects_every_page() {
    let mist = mist(|seen| {
        if seen.path.ends_with("/wlans/derived") {
            if seen.query.contains_key("cursor") {
                return (200, json!({ "results": [{ "id": "b", "ssid": "Guests" }] }));
            }
            return (
                200,
                json!({ "results": [{ "id": "a", "ssid": "Staff" }], "next": format!("{BASE}/wlans/derived?cursor=2") }),
            );
        }
        if seen.path.ends_with("/clients") {
            return (200, json!([]));
        }
        (200, json!({ "mac": MAC }))
    })
    .await;
    let state = telemetry(&mist)
        .capture("site-a", MAC, DeviceType::Ap, None)
        .await;
    assert!(state.available.contains(&"wlans".to_string()));
    let ids: Vec<&str> = state
        .wlans
        .iter()
        .map(|w| w.get_str("id").unwrap())
        .collect();
    assert_eq!(ids, ["a", "b"]);
    // The cursor is followed as given, without the first page's query; an AP without RF stats says so.
    let second = mist
        .seen()
        .into_iter()
        .find(|r| r.query.contains_key("cursor"))
        .unwrap();
    assert_eq!(second.raw_query.as_deref(), Some("cursor=2"));
    assert_eq!(
        state.errors.get("radios").map(String::as_str),
        Some("RF statistics unavailable for this device.")
    );
}

#[tokio::test]
async fn a_full_page_with_a_matching_total_or_a_short_list_completes() {
    let full_page: Vec<Value> = (0..1000).map(|i| json!({ "id": i.to_string() })).collect();
    let first = full_page.clone();
    let mist = mist(move |seen| {
        if seen.path.ends_with("/wlans/derived") {
            return (200, json!({ "results": first.clone(), "total": true }));
        }
        if seen.path.ends_with("/clients") {
            return match seen.query.get("page").map(String::as_str) {
                None => (
                    200,
                    Value::Array((0..1000).map(|i| json!({ "mac": i.to_string() })).collect()),
                ),
                _ => (200, json!([{ "mac": "last" }])),
            };
        }
        (200, json!({ "mac": MAC, "radio_stat": { "band_24": 3 } }))
    })
    .await;
    let state = telemetry(&mist)
        .capture("site-a", MAC, DeviceType::Ap, None)
        .await;
    // A total Python reads as an integer (a boolean counts) not above what was read ends the collection.
    assert!(
        state.available.contains(&"wlans".to_string()),
        "{:?}",
        state.errors
    );
    assert_eq!(state.wlans.len(), 1000);
    // A bare list continues by page number until a short page.
    assert!(
        state.available.contains(&"clients".to_string()),
        "{:?}",
        state.errors
    );
    assert_eq!(state.clients.len(), 1001);
    assert_eq!(
        state.errors.get("radios").map(String::as_str),
        Some("RF statistics unavailable for this device.")
    );
}

#[tokio::test]
async fn a_device_record_without_a_mac_or_that_fails_is_reported() {
    for (status, body, message) in [
        (
            200,
            json!({ "status": "connected" }),
            "Device statistics were not returned.",
        ),
        (
            200,
            json!({ "mac": "" }),
            "Device statistics were not returned.",
        ),
        (
            200,
            json!([{ "mac": MAC }]),
            "Device statistics were not returned.",
        ),
        (
            500,
            json!({}),
            "Device statistics unavailable; check Mist permissions and connectivity.",
        ),
    ] {
        let reply = body.clone();
        let mist = mist(move |_| (status, reply.clone())).await;
        let wanted: BTreeSet<String> = ["device".to_string(), "radios".to_string()].into();
        let state = telemetry(&mist)
            .capture("site-a", MAC, DeviceType::Ap, Some(&wanted))
            .await;
        assert_eq!(
            state.errors.into_iter().collect::<Vec<_>>(),
            [("device".to_string(), message.to_string())]
        );
        assert!(state.available.is_empty() && state.device.is_empty() && state.radios.is_empty());
    }
    // A gateway's embedded list that is not a list of records is an error for that source alone.
    let mist = mist(|_| {
        (
            200,
            json!({ "mac": MAC, "tunnels": {}, "vpn_peers": [{ "peer_mac": "p" }, 3] }),
        )
    })
    .await;
    let wanted: BTreeSet<String> = ["tunnels".to_string(), "vpn_peers".to_string()].into();
    let state = telemetry(&mist)
        .capture("site-a", MAC, DeviceType::Gateway, Some(&wanted))
        .await;
    assert_eq!(state.available, ["device"]);
    assert_eq!(
        state.errors.into_iter().collect::<Vec<_>>(),
        [
            (
                "tunnels".to_string(),
                "This telemetry source did not return a supported list.".to_string()
            ),
            (
                "vpn_peers".to_string(),
                "This telemetry source did not return a supported list.".to_string()
            ),
        ]
    );
    assert_eq!(mist.seen()[0].query["fields"], "tunnels%2Cvpn_peers");
}

#[tokio::test]
async fn only_a_gateway_asks_its_record_for_embedded_lists() {
    let mist = mist(|seen| {
        assert_eq!(seen.raw_query, None);
        (200, json!({ "mac": MAC }))
    })
    .await;
    let wanted: BTreeSet<String> = ["device".to_string(), "tunnels".to_string()].into();
    let state = telemetry(&mist)
        .capture("site-a", MAC, DeviceType::Switch, Some(&wanted))
        .await;
    assert_eq!(state.available, ["device"]);
    assert_eq!(
        state.errors.get("tunnels").map(String::as_str),
        Some("Unsupported source for this device type.")
    );
    assert_eq!(mist.seen().len(), 1);
}

#[tokio::test]
async fn a_selection_reads_only_its_sources() {
    let mist = mist(|seen| {
        assert_eq!(seen.path, format!("{BASE}/stats/ports/search"));
        assert_eq!(
            seen.raw_query.as_deref(),
            Some("mac=aabbccddeeff&limit=1000")
        );
        (
            200,
            json!({ "results": [{ "port_id": "ge-0/0/0", "poe_on": false }], "total": 1 }),
        )
    })
    .await;
    let ports: BTreeSet<String> = ["ports".to_string()].into();
    let state = telemetry(&mist)
        .capture("site-a", MAC, DeviceType::Switch, Some(&ports))
        .await;
    assert_eq!(state.available, ["ports"]);
    assert!(state.errors.is_empty());
    assert_eq!(
        state.ports,
        [doc! { "port_id": "ge-0/0/0", "poe_on": false }]
    );
    assert_eq!(mist.seen().len(), 1);
}

#[tokio::test]
async fn an_empty_selection_reads_nothing_and_an_unsupported_source_stays_visible() {
    let mist = mist(|_| panic!("no request expected")).await;
    let client = telemetry(&mist);
    let empty = client
        .capture("site-a", MAC, DeviceType::Ap, Some(&BTreeSet::new()))
        .await;
    let wanted: BTreeSet<String> = ["bgp".to_string(), "ospf".to_string()].into();
    let unsupported = client
        .capture("site-a", MAC, DeviceType::Ap, Some(&wanted))
        .await;
    assert!(empty.available.is_empty() && empty.errors.is_empty());
    assert_eq!(
        unsupported.errors.into_iter().collect::<Vec<_>>(),
        [
            (
                "bgp".to_string(),
                "Unsupported source for this device type.".to_string()
            ),
            (
                "ospf".to_string(),
                "Unsupported source for this device type.".to_string()
            ),
        ]
    );
    assert!(mist.seen().is_empty());
    assert_eq!(device_id("AA:BB-cc:dd:ee:ff"), UUID);
}
