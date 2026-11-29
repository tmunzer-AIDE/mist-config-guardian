//! Device events into monitoring sessions against scenarios Python's own `MonitoringEventService` ran
//! (`tools/gen_monitoring.py`): the same receipts and Mist answers must leave the same sessions, field by field and in
//! the same order, from the same Mist requests. Needs `GUARDIAN_TEST_MONGODB_URL`.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::vault::{MIST_CREDENTIAL_CONTEXT, Vault};
use guardian_server::mist::MistEndpoint;
use guardian_server::monitoring::MonitoringEvents;
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::webhook::WebhookReceipt;
use reqwest::Url;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TEST_KEY: &str = "golden-test-key-not-a-secret";
const ORG: &str = "8a3e5f2c-1b2d-4c3e-9f40-0000000000bb";
const TOKEN: &str = "monitoring-token-not-a-secret";

fn rows() -> Vec<Value> {
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    std::fs::read_to_string(format!("{dir}/monitoring.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The fake Mist: what each path answers, and every request made.
#[derive(Default)]
struct FakeMist {
    routes: Map<String, Value>,
    log: Vec<String>,
}

async fn answer(State(fake): State<Arc<Mutex<FakeMist>>>, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let url = Url::parse(&format!("http://fake{}", request.uri())).unwrap();
    let stats = !path.contains("/sle/");
    let query: Vec<String> = url
        .query_pairs()
        .map(|(k, v)| {
            let v = if stats && (k == "start" || k == "end") {
                "now".into()
            } else {
                v.to_string()
            };
            format!("{k}={v}")
        })
        .collect();
    let authorized = request
        .headers()
        .get("authorization")
        .is_some_and(|v| v.to_str().ok() == Some(&format!("Token {TOKEN}")));
    let mut fake = fake.lock().unwrap();
    fake.log.push(format!(
        "{path}?{}{}",
        query.join("&"),
        if authorized { "" } else { " unauthorized" }
    ));
    let (status, body) = match fake.routes.get(&path) {
        Some(spec) => (
            spec["status"].as_u64().unwrap() as u16,
            spec["body"].clone(),
        ),
        None => (404, json!({})),
    };
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// A stored value as the Python harness writes it: receipt ids as labels, instants from events and receipts in
/// milliseconds, instants from the clock as minutes from the session's start.
fn normalize(
    value: &Bson,
    receipts: &HashMap<ObjectId, String>,
    anchor: DateTime,
    recent: DateTime,
) -> Value {
    match value {
        Bson::Document(d) => Value::Object(
            d.iter()
                .map(|(k, v)| (k.clone(), normalize(v, receipts, anchor, recent)))
                .collect(),
        ),
        Bson::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| normalize(v, receipts, anchor, recent))
                .collect(),
        ),
        Bson::ObjectId(id) => Value::String(receipts.get(id).cloned().unwrap_or("oid".into())),
        Bson::DateTime(at) => {
            if *at >= recent {
                let minutes = (at.timestamp_millis() - anchor.timestamp_millis()) as f64 / 60_000.0;
                Value::String(format!("now{:+}m", minutes.round_ties_even() as i64))
            } else {
                Value::from(at.timestamp_millis())
            }
        }
        Bson::Null => Value::Null,
        Bson::Boolean(b) => Value::Bool(*b),
        Bson::Int32(i) => Value::from(*i),
        Bson::Int64(i) => Value::from(*i),
        Bson::Double(f) => Value::from(*f),
        Bson::String(s) => Value::String(s.clone()),
        other => Value::String(format!("unexpected {other}")),
    }
}

#[tokio::test]
async fn device_events_open_and_update_the_sessions_python_records() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let fake = Arc::new(Mutex::new(FakeMist::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().fallback(answer).with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let name = format!("guardian_monitoring_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    let vault = Vault::new(TEST_KEY);
    let mist = MistEndpoint {
        base_url_override: Some(format!("http://{address}")),
        retry_unit: Duration::from_millis(1),
        use_proxy: false,
    };
    let events = MonitoringEvents {
        store: &store,
        vault: &vault,
        mist: &mist,
    };
    let recent = DateTime::from_millis(DateTime::now().timestamp_millis() - 86_400_000);
    let rows = rows();
    assert!(rows.len() >= 60, "{} scenarios", rows.len());
    let mut failures = Vec::new();
    let mut sessions_seen = 0;
    for (index, row) in rows.iter().enumerate() {
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        let organization: Organization = bson::from_document(doc! {
            "_id": ObjectId::new(), "mist_org_id": ORG, "name": "Monitoring", "status": "verified",
            "encrypted_service_token": vault.encrypt_for_context(TOKEN, MIST_CREDENTIAL_CONTEXT).unwrap(),
            "service_token_last_four": &TOKEN[TOKEN.len() - 4..],
        })
        .unwrap();
        store
            .collection::<Organization>()
            .insert_one(&organization)
            .await
            .unwrap();
        {
            let mut fake = fake.lock().unwrap();
            fake.routes = row["routes"].as_object().unwrap().clone();
            fake.log.clear();
        }
        let mut receipts: Vec<(ObjectId, Map<String, Value>)> = Vec::new();
        let mut outcomes: Vec<Result<Option<ObjectId>, String>> = Vec::new();
        for step in row["steps"].as_array().unwrap() {
            let (id, payload) = if let Some(data) = step.get("receipt") {
                let id = ObjectId::new();
                let n = receipts.len();
                let receipt: WebhookReceipt = bson::from_document(doc! {
                    "_id": id,
                    "created_at": DateTime::from_millis(data["created_at_ms"].as_i64().unwrap()),
                    "organization_id": organization.id, "topic": data["topic"].as_str().unwrap(),
                    "event_id": format!("evt-{n}"), "audit_id": data["audit_id"].as_str(),
                    "payload_hash": format!("hash-{n}"), "encrypted_payload": "unused", "signature_version": "v2",
                })
                .unwrap();
                store
                    .collection::<WebhookReceipt>()
                    .insert_one(&receipt)
                    .await
                    .unwrap();
                receipts.push((id, data["payload"].as_object().unwrap().clone()));
                receipts.last().unwrap().clone()
            } else {
                receipts[step["again"].as_u64().unwrap() as usize].clone()
            };
            let stored = store
                .collection::<WebhookReceipt>()
                .find_one(doc! { "_id": id })
                .await
                .unwrap()
                .unwrap();
            outcomes.push(
                events
                    .handle(&stored, &payload, &organization)
                    .await
                    .map(|session| session.map(|s| s.id))
                    .map_err(|e| e.to_string()),
            );
        }
        let labels: HashMap<ObjectId, String> = receipts
            .iter()
            .enumerate()
            .map(|(i, (id, _))| (*id, format!("R{i}")))
            .collect();
        let mut raw: Vec<Document> = store
            .database()
            .collection::<Document>("monitoring_sessions")
            .find(doc! {})
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let first_label = |session: &Document| {
            session
                .get_array("receipt_ids")
                .ok()
                .and_then(|ids| ids.first())
                .and_then(Bson::as_object_id)
                .map(|id| labels[&id].clone())
                .unwrap_or_default()
        };
        raw.sort_by_key(|s| first_label(s));
        let session_labels: HashMap<ObjectId, String> = raw
            .iter()
            .enumerate()
            .map(|(i, s)| (s.get_object_id("_id").unwrap(), format!("S{i}")))
            .collect();
        let mut sessions = Vec::new();
        for session in &raw {
            let anchor = session
                .get_datetime("monitoring_started_at")
                .or_else(|_| session.get_datetime("created_at"))
                .copied()
                .unwrap();
            let mut out = Map::new();
            out.insert(
                "fields".into(),
                Value::Array(session.keys().map(|k| Value::String(k.clone())).collect()),
            );
            for (key, value) in session {
                if ["_id", "organization_id", "created_at", "updated_at"].contains(&key.as_str()) {
                    continue;
                }
                let value = if key == "change_token" {
                    Value::Bool(!matches!(value, Bson::Null))
                } else if key == "timeline" {
                    let mut items = normalize(value, &labels, anchor, recent);
                    for item in items.as_array_mut().unwrap() {
                        let key = item["key"].as_str().unwrap().to_string();
                        if let Ok(id) = ObjectId::parse_str(&key)
                            && let Some(label) = labels.get(&id)
                        {
                            item["key"] = Value::String(label.clone());
                        }
                    }
                    items
                } else {
                    normalize(value, &labels, anchor, recent)
                };
                out.insert(key.clone(), value);
            }
            sessions.push(Value::Object(out));
        }
        sessions_seen += sessions.len();
        let mut requests = fake.lock().unwrap().log.clone();
        requests.sort();
        let actual = json!({
            "outcomes": outcomes.iter().map(|o| match o {
                Ok(None) => Value::Null,
                Ok(Some(id)) => Value::String(session_labels[id].clone()),
                Err(e) => json!({ "error": e }),
            }).collect::<Vec<_>>(),
            "sessions": sessions,
            "requests": requests,
        });
        let expected = &row["expected"];
        for part in ["outcomes", "sessions", "requests"] {
            if actual[part] != expected[part] {
                failures.push(format!(
                    "scenario {index} {part}:\n  rust:   {}\n  python: {}",
                    actual[part], expected[part]
                ));
            }
        }
    }
    store.database().drop().await.unwrap();
    assert!(sessions_seen > 50, "{sessions_seen} sessions");
    assert!(
        failures.is_empty(),
        "{} of {} scenarios differ:\n{}",
        failures.len(),
        rows.len(),
        failures
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
