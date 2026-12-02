//! Webhook processing against scenarios Python's own processing service ran (`tools/gen_capture.py`): the same
//! deliveries and Mist answers must leave the same receipts, objects, versions, digests, changed fields, references,
//! change-group memberships and projections, from the same Mist requests. Needs `GUARDIAN_TEST_MONGODB_URL`.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::canonical::{HashKey, canonical_json_bson, legacy_configuration_hash};
use guardian_core::capture::bson_to_json;
use guardian_core::registry::{DEFAULT_IGNORED_FIELDS, get_definition};
use guardian_core::secrets::reveal_configuration;
use guardian_core::vault::{
    LEGACY_MIST_CREDENTIAL_CONTEXT, MIST_CREDENTIAL_CONTEXT, Vault, webhook_signature_context,
};
use guardian_core::webhook::SignatureVersion;
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_server::snapshots::new_manifest;
use guardian_server::webhooks::ingest;
use guardian_store::Store;
use guardian_store::common::StoredDocument;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectIncarnation, ObjectVersion, SnapshotKind, SnapshotManifest, SnapshotStatus,
};
use guardian_store::documents::webhook::{AuditChangeGroup, WebhookReceipt};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TEST_KEY: &str = "golden-test-key-not-a-secret";
const ORG: &str = "8a3e5f2c-1b2d-4c3e-9f40-0000000000aa";
const SECRET: &str = "capture-webhook-secret";
const TOKEN: &str = "capture-token-not-a-secret";

fn rows() -> Vec<Value> {
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    std::fs::read_to_string(format!("{dir}/capture.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The fake Mist API: what each route answers, how often each page was asked for, and every request made.
#[derive(Default)]
struct FakeMist {
    routes: Map<String, Value>,
    calls: HashMap<(String, u64), usize>,
    log: Vec<Value>,
}

async fn answer(
    State(fake): State<Arc<Mutex<FakeMist>>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let path = request.uri().path().to_string();
    let query = request.uri().query().unwrap_or("").to_string();
    let params: Vec<(&str, &str)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    let key = format!(
        "{path}?{}",
        params
            .iter()
            .filter(|(k, _)| *k != "limit" && *k != "page")
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    );
    let page: u64 = params
        .iter()
        .find(|(k, _)| *k == "page")
        .map_or(1, |(_, v)| v.parse().unwrap());
    let mut fake = fake.lock().unwrap();
    let authorized = headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Token {TOKEN}"));
    fake.log
        .push(json!({ "path": path, "query": query, "authorized": authorized }));
    let Some(spec) = fake.routes.get(&key).cloned() else {
        return (StatusCode::NOT_FOUND, "{}").into_response();
    };
    let count = fake.calls.entry((key, page)).or_insert(0);
    *count += 1;
    let count = *count - 1;
    let reply = |spec: &Value, body: &str| {
        let mut response = Response::new(axum::body::Body::from(body.to_string()));
        *response.status_mut() =
            StatusCode::from_u16(spec["status"].as_u64().unwrap() as u16).unwrap();
        for (name, value) in spec["headers"].as_object().unwrap() {
            response.headers_mut().insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.as_str().unwrap().parse().unwrap(),
            );
        }
        response
    };
    let failures = spec["fail_first"].as_array().unwrap();
    if count < failures.len() {
        return reply(&failures[count], "");
    }
    match spec["pages"].as_array().unwrap().get(page as usize - 1) {
        Some(answer) => reply(answer, answer["body"].as_str().unwrap()),
        None => (StatusCode::OK, "[]").into_response(),
    }
}

async fn all<T: StoredDocument + serde::de::DeserializeOwned + Send + Sync>(
    store: &Store,
) -> Vec<T> {
    store
        .collection::<T>()
        .find(doc! {})
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

fn protected_paths(value: &bson::Bson, path: &str, out: &mut Vec<String>) {
    let join = |step: &str| {
        if path.is_empty() {
            step.to_string()
        } else {
            format!("{path}.{step}")
        }
    };
    match value {
        bson::Bson::Document(d) if d.contains_key("$encrypted") => out.push(path.to_string()),
        bson::Bson::Document(d) => d
            .iter()
            .for_each(|(k, v)| protected_paths(v, &join(k), out)),
        bson::Bson::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(i, v)| protected_paths(v, &join(&i.to_string()), out)),
        _ => {}
    }
}

/// A stored change group as it is in MongoDB, every field present, identifiers as labels and clocks by presence.
fn raw_group(
    group: &Document,
    receipt_label: &HashMap<ObjectId, String>,
    logical_label: &HashMap<ObjectId, String>,
    version_label: &HashMap<ObjectId, String>,
    created: &BTreeSet<i64>,
) -> Value {
    let mut fields: Vec<&String> = group.keys().collect();
    fields.sort();
    let mut out = Map::new();
    out.insert("fields".into(), json!(fields));
    let label = |labels: &HashMap<ObjectId, String>, value: &Bson| match value {
        Bson::ObjectId(id) => json!(labels.get(id)),
        _ => Value::Null,
    };
    for (key, value) in group {
        let value = match key.as_str() {
            "_id" | "organization_id" | "created_at" | "updated_at" => continue,
            "projection_updated_at" => json!(!matches!(value, Bson::Null)),
            "occurred_at" => match value {
                Bson::DateTime(t) if created.contains(&t.timestamp_millis()) => json!("receipt"),
                Bson::DateTime(t) if Some(*t) == group.get_datetime("created_at").ok().copied() => {
                    json!("group")
                }
                Bson::DateTime(t) => json!(t.timestamp_millis()),
                _ => Value::Null,
            },
            "receipt_ids" => {
                let mut members: Vec<Value> = value
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| label(receipt_label, r))
                    .collect();
                members.sort_by_key(|m| m.to_string());
                json!(members)
            }
            "changed_objects" => json!(
                value
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| {
                        let r = r.as_document().unwrap();
                        let mut row = bson_to_json(r);
                        row.insert(
                            "logical_object_id".into(),
                            label(logical_label, r.get("logical_object_id").unwrap()),
                        );
                        for field in ["before_version_id", "after_version_id"] {
                            row.insert(
                                field.into(),
                                label(version_label, r.get(field).unwrap_or(&Bson::Null)),
                            );
                        }
                        Value::Object(row)
                    })
                    .collect::<Vec<_>>()
            ),
            _ => bson_to_json_value(value),
        };
        out.insert(key.clone(), value);
    }
    Value::Object(out)
}

fn bson_to_json_value(value: &Bson) -> Value {
    bson_to_json(&doc! { "v": value.clone() })["v"].clone()
}

/// The database in `gen_capture.py`'s form: generated identifiers replaced by labels, clocks by presence.
async fn dump(store: &Store, vault: &Vault, log: Vec<Value>) -> Value {
    let mut receipts: Vec<WebhookReceipt> = all(store).await;
    receipts.sort_by_key(|r| (r.created_at, r.id));
    let receipt_label: HashMap<ObjectId, String> = receipts
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id, format!("R{i}")))
        .collect();
    let created: BTreeSet<i64> = receipts
        .iter()
        .map(|r| r.created_at.timestamp_millis())
        .collect();
    let mut logicals: Vec<LogicalObject> = all(store).await;
    logicals.sort_by(|a, b| {
        (a.scope.as_str(), &a.object_type, &a.source_key).cmp(&(
            b.scope.as_str(),
            &b.object_type,
            &b.source_key,
        ))
    });
    let logical_label: HashMap<ObjectId, String> = logicals
        .iter()
        .enumerate()
        .map(|(i, l)| (l.id, format!("L{i}")))
        .collect();
    let mut incarnations: Vec<ObjectIncarnation> = all(store).await;
    incarnations.sort_by_key(|i| (logical_label[&i.logical_object_id].clone(), i.ordinal));
    let incarnation_label: HashMap<ObjectId, String> = incarnations
        .iter()
        .enumerate()
        .map(|(n, i)| (i.id, format!("I{n}")))
        .collect();
    let mut versions: Vec<ObjectVersion> = all(store).await;
    versions.sort_by_key(|v| (logical_label[&v.logical_object_id].clone(), v.version));
    let version_label: HashMap<ObjectId, String> = versions
        .iter()
        .map(|v| {
            (
                v.id,
                format!("{}@{}", logical_label[&v.logical_object_id], v.version),
            )
        })
        .collect();
    let groups: Vec<Document> = store
        .database()
        .collection::<Document>(AuditChangeGroup::COLLECTION)
        .find(doc! {})
        .sort(doc! { "audit_id": 1 })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let organization = all::<Organization>(store).await.remove(0);
    let mut manifests: Vec<SnapshotManifest> = all(store).await;
    manifests.sort_by_key(|m| (m.created_at, m.id));
    let manifest_label: HashMap<ObjectId, String> = manifests
        .iter()
        .enumerate()
        .map(|(i, m)| (m.id, format!("M{i}")))
        .collect();
    json!({
        "initial_snapshot": organization.initial_snapshot_completed_at.is_some(),
        "manifests": manifests.iter().map(|m| json!({
            "kind": m.kind.as_str(), "status": m.status.as_str(), "active": m.active,
            "started": m.started_at.is_some(), "completed": m.completed_at.is_some(),
            "discovered_objects": m.discovered_objects, "created_versions": m.created_versions,
            "unchanged_objects": m.unchanged_objects, "deleted_objects": m.deleted_objects,
            "errors": m.errors.iter().map(|e| json!({
                "object_type": e.object_type, "scope_id": e.scope_id, "message": e.message, "retryable": e.retryable,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "token_current": vault.decrypt_for_context(&organization.encrypted_service_token, MIST_CREDENTIAL_CONTEXT).is_ok(),
        "requests": log,
        "receipts": receipts.iter().map(|r| json!({
            "label": receipt_label[&r.id], "topic": r.topic, "event_id": r.event_id, "audit_id": r.audit_id,
            "status": r.status.as_str(), "processing_attempts": r.processing_attempts,
            "processing_error": r.processing_error, "processed": r.processed_at.is_some(),
        })).collect::<Vec<_>>(),
        "logical_objects": logicals.iter().map(|l| json!({
            "scope": l.scope.as_str(), "object_type": l.object_type, "source_key": l.source_key,
            "current_mist_id": l.current_mist_id, "site_mist_id": l.site_mist_id, "name": l.name,
            "is_deleted": l.is_deleted, "current_version": l.current_version,
        })).collect::<Vec<_>>(),
        "incarnations": incarnations.iter().map(|i| json!({
            "logical": logical_label[&i.logical_object_id], "mist_object_id": i.mist_object_id,
            "site_mist_id": i.site_mist_id, "ordinal": i.ordinal, "ended": i.ended_at.is_some(),
        })).collect::<Vec<_>>(),
        "versions": versions.iter().map(|v| {
            let mut paths = Vec::new();
            protected_paths(&bson::Bson::Document(v.configuration.clone()), "", &mut paths);
            paths.sort();
            json!({
                "logical": logical_label[&v.logical_object_id], "incarnation": incarnation_label.get(&v.incarnation_id),
                "version": v.version, "event": v.event.as_str(),
                "configuration": bson_to_json(&reveal_configuration(&v.configuration, vault).unwrap()),
                "protected_paths": paths, "configuration_hash": v.configuration_hash,
                "changed_fields": v.changed_fields,
                "references": v.references.iter().map(|r| json!({
                    "target_mist_id": r.target_mist_id, "target_type": r.target_type,
                    "target_logical_object_id": r.target_logical_object_id.map(|o| o.to_hex()), "field_path": r.field_path,
                })).collect::<Vec<_>>(),
                "is_deleted": v.is_deleted, "actor": v.actor, "audit_id": v.audit_id, "snapshot": v.snapshot_id.map(|id| manifest_label[&id].clone()),
            })
        }).collect::<Vec<_>>(),
        "change_groups": groups.iter().map(|g| raw_group(g, &receipt_label, &logical_label, &version_label, &created)).collect::<Vec<_>>(),
    })
}

/// Give each new receipt a creation time at least a millisecond after the previous one, as the generator does: change
/// groups default to their receipt's time, and competing changes are counted over a window that includes its start.
async fn distinct_clock(
    store: &Store,
    ids: &[ObjectId],
    seen: &[ObjectId],
    mut last: Option<DateTime>,
) -> Option<DateTime> {
    let receipts = store.collection::<WebhookReceipt>();
    for id in ids.iter().filter(|id| !seen.contains(id)) {
        let mut created = receipts
            .find_one(doc! { "_id": id })
            .await
            .unwrap()
            .unwrap()
            .created_at;
        if let Some(previous) = last
            && created <= previous
        {
            created = DateTime::from_millis(previous.timestamp_millis() + 1);
            receipts
                .update_one(
                    doc! { "_id": id },
                    doc! { "$set": { "created_at": created } },
                )
                .await
                .unwrap();
        }
        last = Some(created);
    }
    last
}

const PROJECTION_FIELDS: &[&str] = &[
    "changed_objects",
    "affected_devices",
    "monitoring_session_ids",
    "impact_severity",
    "recovery_state",
    "baseline_confidence",
    "deterministic_assessment",
    "evidence",
    "degraded_metrics",
    "summary",
    "projection_updated_at",
    "projection_revision",
    "impact_policy_version",
];

/// Strip projections the way releases before them stored groups, or mark them projected under policy 1: one choice
/// per group, in audit order, repeating.
async fn legacy_groups(store: &Store, choices: &[Value]) {
    let collection = store
        .database()
        .collection::<Document>(AuditChangeGroup::COLLECTION);
    let groups: Vec<Document> = collection
        .find(doc! {})
        .sort(doc! { "audit_id": 1 })
        .projection(doc! { "_id": 1 })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    for (index, group) in groups.iter().enumerate() {
        let update = match choices[index % choices.len()].as_str().unwrap() {
            "unprojected" => {
                let fields: Document = PROJECTION_FIELDS
                    .iter()
                    .map(|f| (f.to_string(), Bson::String(String::new())))
                    .collect();
                doc! { "$unset": fields }
            }
            "policy_1" => doc! { "$set": { "impact_policy_version": 1 } },
            _ => continue,
        };
        collection
            .update_one(doc! { "_id": group.get_object_id("_id").unwrap() }, update)
            .await
            .unwrap();
    }
}

/// Give every live object's newest version the digest an older release wrote for it, or one nothing reproduces.
async fn rewrite_hashes(store: &Store, vault: &Vault, key: &HashKey, kind: &str) {
    let versions = store.collection::<ObjectVersion>();
    for logical in store
        .collection::<LogicalObject>()
        .find(doc! { "is_deleted": false })
        .await
        .unwrap()
        .try_collect::<Vec<_>>()
        .await
        .unwrap()
    {
        let latest = versions
            .find_one(doc! { "logical_object_id": logical.id })
            .sort(doc! { "version": -1 })
            .await
            .unwrap()
            .unwrap();
        let definition = get_definition(logical.scope.as_str(), &logical.object_type).unwrap();
        let plain = reveal_configuration(&latest.configuration, vault).unwrap();
        let older: Vec<String> = DEFAULT_IGNORED_FIELDS
            .iter()
            .map(|s| s.to_string())
            .collect();
        let legacy = |config: &Document, fields: &[String]| {
            legacy_configuration_hash(&canonical_json_bson(config, fields).unwrap())
        };
        let digest = match kind {
            "legacy" => legacy(&plain, &definition.ignored_fields),
            "legacy_older_policy" => legacy(&plain, &older),
            "unknown" => {
                let mut unseen = plain.clone();
                unseen.insert("unseen", true);
                legacy(&unseen, &definition.ignored_fields)
            }
            _ => key.hash(&canonical_json_bson(&plain, &older).unwrap()),
        };
        versions
            .update_one(
                doc! { "_id": latest.id },
                doc! { "$set": { "configuration_hash": digest } },
            )
            .await
            .unwrap();
    }
}

fn first_difference(path: &str, expected: &Value, actual: &Value) -> Option<String> {
    match (expected, actual) {
        (Value::Object(e), Value::Object(a)) => {
            for key in e.keys().chain(a.keys()) {
                let (x, y) = (
                    e.get(key).unwrap_or(&Value::Null),
                    a.get(key).unwrap_or(&Value::Null),
                );
                if let Some(d) = first_difference(&format!("{path}.{key}"), x, y) {
                    return Some(d);
                }
            }
            None
        }
        (Value::Array(e), Value::Array(a)) if e.len() == a.len() => e
            .iter()
            .zip(a)
            .enumerate()
            .find_map(|(i, (x, y))| first_difference(&format!("{path}[{i}]"), x, y)),
        _ if expected == actual => None,
        _ => Some(format!("{path}: Python {expected} / Rust {actual}")),
    }
}

#[tokio::test]
async fn processing_records_what_python_records() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let fake = Arc::new(Mutex::new(FakeMist::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().fallback(answer).with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let name = format!("guardian_capture_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    let vault = Vault::new(TEST_KEY);
    let processor = Processor {
        store: store.clone(),
        vault: vault.clone(),
        hash_key: HashKey::derive(TEST_KEY),
        mist: MistEndpoint {
            base_url_override: Some(format!("http://{address}")),
            retry_unit: Duration::from_millis(1),
            use_proxy: false,
        },
        // What Python records: its deletions only.
        track_deletions: false,
        extended_coverage: false,
        side_content: None,
        guardian_enabled: false,
    };
    let rows = rows();
    assert!(rows.len() >= 60, "{} scenarios", rows.len());
    let mut failures = Vec::new();
    let (mut versions, mut receipts) = (0, 0);
    for row in &rows {
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        let token_context = if row["legacy_token"].as_bool().unwrap() {
            LEGACY_MIST_CREDENTIAL_CONTEXT
        } else {
            MIST_CREDENTIAL_CONTEXT
        };
        let organization: Organization = bson::from_document(doc! {
            "_id": ObjectId::new(), "mist_org_id": ORG, "name": "Capture", "status": "verified",
            "encrypted_service_token": vault.encrypt_for_context(TOKEN, token_context).unwrap(),
            "service_token_last_four": &TOKEN[TOKEN.len() - 4..],
            "encrypted_webhook_secret": vault.encrypt_for_context(SECRET, &webhook_signature_context(ORG)).unwrap(),
            "webhook_secret_last_four": &SECRET[SECRET.len() - 4..],
        })
        .unwrap();
        store
            .collection::<Organization>()
            .insert_one(&organization)
            .await
            .unwrap();
        *fake.lock().unwrap() = FakeMist::default();
        let mut delivered = Vec::new();
        let mut backfilled = Vec::new();
        let mut hashes_migrated = Vec::new();
        let mut clock = None;
        for step in row["steps"].as_array().unwrap() {
            if let Some(routes) = step.get("routes") {
                let mut fake = fake.lock().unwrap();
                fake.routes = routes.as_object().unwrap().clone();
                fake.calls.clear();
            } else if let Some(body) = step.get("body_b64") {
                let body = base64::engine::general_purpose::STANDARD
                    .decode(body.as_str().unwrap())
                    .unwrap();
                let mut mac =
                    <Hmac<sha2::Sha256> as Mac>::new_from_slice(SECRET.as_bytes()).unwrap();
                mac.update(&body);
                let signature = hex::encode(mac.finalize().into_bytes());
                let ingested = ingest(
                    &store,
                    &vault,
                    organization.id,
                    &body,
                    Some(&signature),
                    SignatureVersion::V2,
                    Some("10.0.0.1".into()),
                )
                .await
                .unwrap();
                clock = distinct_clock(&store, &ingested.receipt_ids, &delivered, clock).await;
                for id in ingested.receipt_ids {
                    delivered.push(id);
                    let _ = processor.process(id).await;
                }
            } else if let Some(kind) = step.get("snapshot") {
                let kind = match kind.as_str().unwrap() {
                    "initial" => SnapshotKind::Initial,
                    "manual" => SnapshotKind::Manual,
                    _ => SnapshotKind::Reconciliation,
                };
                let _ = processor.run_snapshot(organization.id, kind, None).await;
            } else if let Some(hours) = step.get("stale_manifest") {
                let then = DateTime::from_millis(
                    DateTime::now().timestamp_millis() - hours.as_i64().unwrap() * 3_600_000,
                );
                let mut manifest = new_manifest(organization.id, SnapshotKind::Manual);
                manifest.status = SnapshotStatus::Running;
                (
                    manifest.started_at,
                    manifest.created_at,
                    manifest.updated_at,
                ) = (Some(then), then, then);
                // Refused while one is already active, as in the generator.
                let _ = store
                    .collection::<SnapshotManifest>()
                    .insert_one(&manifest)
                    .await;
            } else if let Some(choices) = step.get("legacy_groups") {
                legacy_groups(&store, choices.as_array().unwrap()).await;
            } else if step.get("hash_backfill").is_some() {
                hashes_migrated.push(processor.backfill_configuration_hashes().await.unwrap());
            } else if step.get("backfill").is_some() {
                backfilled.push(processor.backfill_projections().await.unwrap());
            } else if step.get("reprocess").is_some() {
                for id in &delivered {
                    let _ = processor.process(*id).await;
                }
            } else {
                rewrite_hashes(
                    &store,
                    &vault,
                    &processor.hash_key,
                    step["rewrite_hashes"].as_str().unwrap(),
                )
                .await;
            }
        }
        let log = std::mem::take(&mut fake.lock().unwrap().log);
        let mut actual = dump(&store, &vault, log).await;
        actual["backfilled"] = json!(backfilled);
        actual["hashes_migrated"] = json!(hashes_migrated);
        let expected = &row["expected"];
        versions += expected["versions"].as_array().unwrap().len();
        receipts += expected["receipts"].as_array().unwrap().len();
        if let Some(difference) = first_difference("", expected, &actual) {
            failures.push(format!("scenario {}: {difference}", row["index"]));
        }
    }
    store.database().drop().await.unwrap();
    assert!(
        failures.is_empty(),
        "{} of {} scenarios differ:\n{}",
        failures.len(),
        rows.len(),
        failures.join("\n")
    );
    assert!(
        versions > 200 && receipts > 400,
        "{versions} versions, {receipts} receipts"
    );
}

#[tokio::test]
async fn retry_sweep_claims_what_python_claims() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    let cases: Vec<Value> = std::fs::read_to_string(format!("{dir}/retry_sweep.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let name = format!("guardian_sweep_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let processor = Processor {
        store: store.clone(),
        vault: Vault::new(TEST_KEY),
        hash_key: HashKey::derive(TEST_KEY),
        mist: MistEndpoint::default(),
        track_deletions: false,
        extended_coverage: false,
        side_content: None,
        guardian_enabled: false,
    };
    let collection = store.raw(WebhookReceipt::COLLECTION);
    let (mut claimed_total, mut differ) = (0, Vec::new());
    for (n, case) in cases.iter().enumerate() {
        collection.delete_many(doc! {}).await.unwrap();
        let documents: Vec<Document> = case["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                doc! {
                    "_id": ObjectId::parse_str(r["_id"].as_str().unwrap()).unwrap(),
                    "topic": "audits", "event_id": r["event_id"].as_str().unwrap(), "payload_hash": "h",
                    "status": r["status"].as_str().unwrap(),
                    "processing_attempts": r["processing_attempts"].as_i64().unwrap() as i32,
                    "created_at": DateTime::from_millis(r["created_at"].as_i64().unwrap()),
                    "updated_at": DateTime::from_millis(r["updated_at"].as_i64().unwrap()),
                }
            })
            .collect();
        if !documents.is_empty() {
            collection.insert_many(documents).await.unwrap();
        }
        let now = DateTime::from_millis(case["now"].as_i64().unwrap());
        let claimed: Vec<String> = processor
            .claim_retryable_receipts(now, case["limit"].as_i64().unwrap())
            .await
            .unwrap()
            .iter()
            .map(|id| id.to_hex())
            .collect();
        let after: Vec<Value> = collection
            .find(doc! {})
            .sort(doc! { "_id": 1 })
            .await
            .unwrap()
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .iter()
            .map(|d| {
                json!({
                    "_id": d.get_object_id("_id").unwrap().to_hex(), "status": d.get_str("status").unwrap(),
                    "updated_at": d.get_datetime("updated_at").unwrap().timestamp_millis(),
                })
            })
            .collect();
        claimed_total += claimed.len();
        if json!(claimed) != case["claimed"] || json!(after) != case["after"] {
            differ.push(format!(
                "case {n}: claimed {claimed:?}, Python {}",
                case["claimed"]
            ));
        }
    }
    store.database().drop().await.unwrap();
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    assert!(claimed_total > 50, "{claimed_total} claimed");
}
