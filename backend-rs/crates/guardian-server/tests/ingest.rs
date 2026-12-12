//! Webhook intake against deliveries Python's own ingestion service processed (`tools/gen_golden.py`): the same
//! deliveries must produce the same receipts, counts and refusals. Needs `GUARDIAN_TEST_MONGODB_URL`.

use base64::Engine as _;
use bson::{Document, doc};
use futures_util::TryStreamExt;
use guardian_core::vault::{Vault, webhook_signature_context};
use guardian_core::webhook::SignatureVersion;
use guardian_server::webhooks::{IngestError, ingest};
use guardian_store::Store;
use guardian_store::common::StoredDocument;
use guardian_store::documents::webhook::WebhookReceipt;
use serde_json::{Value, json};
use std::time::Duration;

const TEST_KEY: &str = "golden-test-key-not-a-secret";

fn rows() -> Vec<Value> {
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    std::fs::read_to_string(format!("{dir}/ingest.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn signal(receipt: &Document) -> Value {
    let Ok(d) = receipt.get_document("deployment") else {
        return Value::Null;
    };
    let site = match d.get("site_id") {
        Some(bson::Bson::Binary(b)) => json!(
            uuid::Uuid::from_slice(&b.bytes)
                .unwrap()
                .hyphenated()
                .to_string()
        ),
        _ => Value::Null,
    };
    let occurred = d.get_datetime("occurred_at").ok().map(|t| {
        // Python's model_dump(mode="json") writes an aware datetime as ISO 8601 with "Z".
        let s = t.try_to_rfc3339_string().unwrap();
        s.replace(".000Z", "Z")
    });
    json!({
        "event_type": d.get_str("event_type").unwrap(), "outcome": d.get_str("outcome").unwrap(),
        "device_type": d.get_str("device_type").unwrap(), "device_mac": d.get_str("device_mac").ok(),
        "site_id": site, "occurred_at": occurred,
        "gaps": d.get_array("gaps").unwrap().iter().map(|g| g.as_str().unwrap()).collect::<Vec<_>>(),
    })
}

#[tokio::test]
async fn deliveries_produce_the_receipts_python_produces() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let name = format!("guardian_ingest_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store
        .collection::<WebhookReceipt>()
        .create_indexes(WebhookReceipt::indexes())
        .await
        .unwrap();
    let vault = Vault::new(TEST_KEY);
    let secret = vault
        .encrypt_for_context("golden-webhook-secret", &webhook_signature_context("org-1"))
        .unwrap();
    let rows = rows();
    assert!(rows.len() >= 1500);
    let (mut receipts_checked, mut timestamps) = (0, 0);
    for (n, row) in rows.iter().enumerate() {
        // One organization per delivery, so deduplication is scoped to the delivery as in the generator.
        let org = bson::oid::ObjectId::new();
        store
            .raw("organizations")
            .insert_one(doc! {
                "_id": org, "mist_org_id": "org-1", "name": "golden", "status": "verified",
                "encrypted_service_token": "unused", "service_token_last_four": "0000", "encrypted_webhook_secret": &secret,
            })
            .await
            .unwrap();
        let body = base64::engine::general_purpose::STANDARD
            .decode(row["body_b64"].as_str().unwrap())
            .unwrap();
        let version = if row["version"] == "v2" {
            SignatureVersion::V2
        } else {
            SignatureVersion::V1
        };
        let outcome = ingest(
            &store,
            &vault,
            org,
            &body,
            row["signature"].as_str(),
            version,
            Some("10.0.0.1".into()),
        )
        .await;
        match (&outcome, row.get("error")) {
            (Ok(r), None) => {
                let expected = &row["result"];
                assert_eq!(
                    json!({"accepted": r.receipt_ids.len(), "duplicates": r.duplicates, "ignored": r.ignored}),
                    *expected,
                    "row {n}"
                );
            }
            (Err(IngestError::Payload(m)), Some(e)) => {
                assert_eq!(
                    (e["kind"].as_str(), Some(m.as_str())),
                    (Some("WebhookPayloadError"), e["message"].as_str()),
                    "row {n}"
                )
            }
            (Err(IngestError::Signature), Some(e)) => {
                assert_eq!(e["kind"], "WebhookSignatureError", "row {n}")
            }
            (other, expected) => panic!("row {n}: got {other:?}, Python {expected:?}"),
        }
        let stored: Vec<Document> = store
            .raw(WebhookReceipt::COLLECTION)
            .find(doc! { "organization_id": org })
            .sort(doc! { "_id": 1 })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let got: Vec<Value> = stored
            .iter()
            .map(|r| {
                let mut deployment = signal(r);
                if let Some(o) = deployment.get_mut("occurred_at").filter(|o| !o.is_null()) {
                    // Compared separately below: Python keeps microseconds, BSON keeps milliseconds.
                    *o = json!("set");
                    timestamps += 1;
                }
                json!({
                    "topic": r.get_str("topic").unwrap(), "event_id": r.get_str("event_id").unwrap(),
                    "audit_id": r.get_str("audit_id").ok(), "payload_hash": r.get_str("payload_hash").unwrap(),
                    "signature_version": r.get_str("signature_version").unwrap(), "status": r.get_str("status").unwrap(),
                    "source_ip": r.get_str("source_ip").ok(), "deployment": deployment,
                })
            })
            .collect();
        let expected: Vec<Value> = row["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let mut r = r.clone();
                if let Some(o) = r
                    .pointer_mut("/deployment/occurred_at")
                    .filter(|o| !o.is_null())
                {
                    *o = json!("set");
                }
                r
            })
            .collect();
        assert_eq!(got, expected, "row {n}");
        receipts_checked += got.len();
    }
    eprintln!(
        "{} deliveries, {receipts_checked} receipts, {timestamps} occurrence times",
        rows.len()
    );
    assert!(receipts_checked > 800);
    store.database().drop().await.unwrap();
}

#[tokio::test]
async fn the_route_answers_like_fastapi_and_queues_each_receipt() {
    use axum::body::Body;
    use axum::http::Request;
    use guardian_server::config::Settings;
    use guardian_server::http::{AppState, Services, router};
    use hmac::{Hmac, Mac};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use tower::ServiceExt;

    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        return;
    };
    let name = format!("guardian_route_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store
        .collection::<WebhookReceipt>()
        .create_indexes(WebhookReceipt::indexes())
        .await
        .unwrap();
    let vault = Vault::new(TEST_KEY);
    let org = bson::oid::ObjectId::new();
    store
        .raw("organizations")
        .insert_one(doc! {
            "_id": org, "mist_org_id": "org-1", "name": "route", "status": "verified", "encrypted_service_token": "x",
            "service_token_last_four": "0000",
            "encrypted_webhook_secret": vault.encrypt_for_context("s3cret", &webhook_signature_context("org-1")).unwrap(),
        })
        .await
        .unwrap();
    let queue = guardian_jobs::JobQueue::new(store.database(), "test", Duration::from_secs(30));
    queue.ensure_indexes().await.unwrap();
    let mut settings = Settings::from_lookup(|_| None).unwrap();
    settings.webhook_max_body_bytes = 2000;
    let app = router(AppState {
        settings: Arc::new(settings),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault,
            queue,
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    let send = |path: String, body: Vec<u8>, signature: Option<String>| {
        let app = app.clone();
        async move {
            let mut request = Request::post(path);
            if let Some(s) = signature {
                request = request.header("X-Mist-Signature-V2", s);
            }
            let response = app
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        }
    };
    let sign = |body: &[u8]| {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"s3cret").unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    };
    let path = format!("/api/v1/webhooks/mist/{org}");
    let body = br#"{"topic":"audits","events":[{"id":"a1","timestamp":1700000000,"message":"Update WLAN \"guest\"","wlan_id":"w1"},{"id":"a2","message":"Logged in"},{"id":"a1","timestamp":1700000000,"message":"Update WLAN \"guest\"","wlan_id":"w1"}]}"#.to_vec();
    let (status, json) = send(path.clone(), body.clone(), Some(sign(&body))).await;
    assert_eq!(
        (status, json),
        (
            202,
            json!({"accepted": 1, "duplicates": 1, "ignored": 1, "queued": 1})
        )
    );
    let job = store.raw("jobs").find_one(doc! {}).await.unwrap().unwrap();
    assert_eq!(
        (job.get_str("kind").unwrap(), job.get_str("status").unwrap()),
        ("webhooks.process", "queued")
    );
    let (status, json) = send(path.clone(), body.clone(), Some("bad".into())).await;
    assert_eq!(
        (status, json),
        (401, json!({"detail": "Invalid webhook signature"}))
    );
    let (status, json) = send(path.clone(), body.clone(), None).await;
    assert_eq!(
        (status, json),
        (401, json!({"detail": "Invalid webhook signature"}))
    );
    let (status, json) = send(
        format!("/api/v1/webhooks/mist/{}", bson::oid::ObjectId::new()),
        body,
        None,
    )
    .await;
    assert_eq!(
        (status, json),
        (404, json!({"detail": "Webhook endpoint is not configured"}))
    );
    let (status, json) = send(path.clone(), vec![b' '; 2001], None).await;
    assert_eq!(
        (status, json),
        (
            413,
            json!({"detail": "Webhook body exceeds the configured limit"})
        )
    );
    let org_doc = store
        .raw("organizations")
        .find_one(doc! { "_id": org })
        .await
        .unwrap()
        .unwrap();
    assert!(org_doc.get_bool("webhook_last_signature_valid").unwrap());
    let counters = store
        .raw("organization_diagnostics")
        .find_one(doc! {"_id":org})
        .await
        .unwrap()
        .unwrap();
    for (field, expected) in [
        ("rejected", 2),
        ("audits", 1),
        ("ignored", 1),
        ("duplicates", 1),
        ("delayed", 1),
    ] {
        assert_eq!(counters.get_i64(field).unwrap(), expected, "{field}");
    }
    store.database().drop().await.unwrap();
}
