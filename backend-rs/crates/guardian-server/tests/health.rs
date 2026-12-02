//! The service health tab against a real database. Its rows are this service's own (README: "Service health"),
//! so there is no Python recording to replay; this checks what each row says as the database changes. Set
//! `GUARDIAN_TEST_MONGODB_URL` to run it.

use axum::body::Body;
use axum::http::Request;
use bson::{DateTime, doc};
use guardian_core::vault::Vault;
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

const VIEWER: &str = "65a1f0000000000000000003";

async fn health(app: &axum::Router, token: &str) -> (u16, Value) {
    let request = Request::get("/api/v1/system/health")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn row<'a>(body: &'a Value, key: &str) -> (&'a str, &'a str) {
    let component = body["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["key"] == key)
        .unwrap_or_else(|| panic!("no {key} row"));
    assert!(component["latency_ms"].is_u64(), "{key} has a latency");
    (
        component["status"].as_str().unwrap(),
        component["detail"].as_str().unwrap(),
    )
}

#[tokio::test]
async fn each_row_reports_what_the_database_shows() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../guardian-core/tests/data/api.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    let settings = Settings::from_lookup(|name| environment.get(name).cloned()).unwrap();
    let name = format!("guardian_health_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    let db = store.database();
    let now = DateTime::now();
    db.collection::<bson::Document>("users")
        .insert_one(doc! {
            "_id": bson::oid::ObjectId::parse_str(VIEWER).unwrap(), "created_at": now, "updated_at": now,
            "email": "viewer@example.net", "display_name": "Viewer", "password_hash": "unused",
            "role": "viewer", "is_active": true, "status": "active",
            "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
        })
        .await
        .unwrap();
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(db, "health-test", Duration::from_secs(30)),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    let token = tokens::encode(
        &tokens::claims(VIEWER, tokens::ISSUER, 3600, None),
        &settings.secret_key,
    );

    let (status, body) = health(&app, "not-a-token").await;
    assert_eq!(status, 401);
    assert_eq!(body["detail"], "Invalid or expired credentials");

    // Nothing has run yet: no runner has taken a slot, so the whole is degraded but not failed.
    let (status, body) = health(&app, &token).await;
    assert_eq!(status, 200);
    let keys: Vec<&str> = body["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        keys,
        ["api", "database", "queue", "workers", "storage", "mist"]
    );
    assert_eq!(body["status"], "degraded");
    assert_eq!(
        row(&body, "api"),
        ("ok", concat!("Serving version ", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(row(&body, "database"), ("ok", "Ping acknowledged"));
    assert_eq!(row(&body, "queue"), ("ok", "0 queued · 0 running"));
    assert_eq!(
        row(&body, "workers"),
        (
            "degraded",
            "No runner has taken a scheduled slot in the last 3 minutes"
        )
    );
    assert_eq!(row(&body, "mist"), ("ok", "No organization configured"));
    let (state, storage) = row(&body, "storage");
    assert_eq!(state, "ok");
    assert!(
        storage.starts_with("0 versions · 0 monitoring sessions · ") && storage.ends_with(" B"),
        "{storage}"
    );

    // A runner took a slot just now; an organization narrows retention, and a region nobody knows is skipped.
    db.collection::<bson::Document>("job_schedules")
        .insert_one(
            doc! { "_id": "webhooks.retry_pending", "slot": 1, "taken_at": DateTime::now() },
        )
        .await
        .unwrap();
    db.collection::<bson::Document>("organizations")
        .insert_many([
            doc! { "name": "a", "cloud_region": "atlantis", "configuration_retention_days": 30 },
            doc! { "name": "b", "cloud_region": "nowhere", "configuration_retention_days": 400 },
        ])
        .await
        .unwrap();
    let (_, body) = health(&app, &token).await;
    assert_eq!(body["status"], "ok");
    let (state, workers) = row(&body, "workers");
    assert_eq!(state, "ok");
    assert!(
        workers.starts_with("Scheduler ran ") && workers.ends_with("s ago"),
        "{workers}"
    );
    assert!(row(&body, "storage").1.ends_with(" · 30-day retention"));
    assert_eq!(row(&body, "mist"), ("ok", "No organization configured"));

    // A due job nobody claimed for over a minute means the runners are missing or saturated.
    let late = DateTime::from_millis(now.timestamp_millis() - 5 * 60_000);
    db.collection::<bson::Document>("jobs")
        .insert_many([
            doc! { "kind": "k", "status": "queued", "run_at": late },
            doc! { "kind": "k", "status": "queued", "run_at": DateTime::now() },
            doc! { "kind": "k", "status": "running", "run_at": late },
        ])
        .await
        .unwrap();
    let (_, body) = health(&app, &token).await;
    assert_eq!(body["status"], "degraded");
    assert_eq!(row(&body, "queue"), ("ok", "2 queued · 1 running"));
    assert_eq!(
        row(&body, "workers"),
        ("degraded", "1 job waiting over a minute for a runner")
    );

    store.database().drop().await.unwrap();
}
