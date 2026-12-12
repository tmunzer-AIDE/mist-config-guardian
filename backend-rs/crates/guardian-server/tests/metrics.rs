//! `GET /metrics` against a real database: off without a token, refused with a wrong one, and the families an
//! operator alerts on. Set `GUARDIAN_TEST_MONGODB_URL` to run it.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use guardian_core::vault::Vault;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

fn settings(token: &str) -> Settings {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../guardian-core/tests/data/api.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let mut environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    environment.insert("METRICS_TOKEN".into(), token.into());
    Settings::from_lookup(|name| environment.get(name).cloned()).unwrap()
}

fn app(settings: Settings, store: &Store) -> axum::Router {
    router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(
                store.database(),
                "metrics-test",
                Duration::from_secs(30),
            ),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    })
}

async fn get(app: &axum::Router, path: &str, token: Option<&str>) -> (u16, String) {
    let mut request = Request::builder().uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn metrics_report_the_queue_the_organizations_and_the_requests() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let store = Store::connect(&url, "guardian_metrics", Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let now = DateTime::now();
    let organization = ObjectId::new();
    let db = store.database();
    db.collection::<Document>("organizations")
        .insert_one(doc! {
            "_id": organization, "created_at": now, "updated_at": now, "mist_org_id": "m", "name": "TM-LAB",
            "status": "verified", "encrypted_service_token": "x", "service_token_last_four": "abcd",
            "credential_verified_at": now, "webhook_last_received_at": DateTime::from_millis(1_700_000_000_000),
            "webhook_last_signature_valid": true,
        })
        .await
        .unwrap();
    db.collection::<Document>("freeze_windows")
        .insert_one(doc! {
            "_id": ObjectId::new(), "created_at": now, "updated_at": now, "name": "Year end", "note": "",
            "starts_at": DateTime::from_millis(now.timestamp_millis() - 60_000),
            "ends_at": DateTime::from_millis(now.timestamp_millis() + 3_600_000),
            "organization_ids": [], "checked_through": null, "pending": [], "created_by": null,
        })
        .await
        .unwrap();
    db.collection::<Document>("snapshot_manifests")
        .insert_one(doc! {
            "_id": ObjectId::new(), "created_at": now, "updated_at": now, "organization_id": organization,
            "kind": "reconciliation", "status": "completed", "completed_at": DateTime::from_millis(1_700_000_100_000),
            "created_versions": 2, "deleted_objects": 1,
        })
        .await
        .unwrap();
    db.collection::<Document>("outage_evaluations")
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": organization, "change_group_id": ObjectId::new(),
            "audit_id": "a", "site_id": "s", "status": "active", "next_check_at": now, "flagged": "likely",
            "recovered_at": null,
        })
        .await
        .unwrap();
    db.collection::<Document>("outage_evaluations")
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": organization, "change_group_id": ObjectId::new(),
            "audit_id": "b", "site_id": "s", "status": "final", "next_check_at": now, "flagged": "likely",
            "recovered_at": null, "verdict":{"grade":"not_enough_data"},
        })
        .await
        .unwrap();
    db.collection::<Document>("git_mirrors")
        .insert_one(doc! {
            "_id": ObjectId::new(), "created_at": now, "updated_at": now, "organization_id": organization,
            "enabled": true, "url": "https://git.example.net/r.git", "branch": "main", "username": "git",
            "encrypted_token": "x", "last_success_at": DateTime::from_millis(1_700_000_200_000),
            "last_error": "the server refused the credentials (HTTP 401)", "commits_pushed": 3, "files": 2,
        })
        .await
        .unwrap();
    for (rule, accepted) in [
        ("wlan-open", false),
        ("wlan-legacy-encryption", false),
        ("webhook-unsigned", true),
    ] {
        db.collection::<Document>("policy_findings")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": organization, "rule_id": rule,
                "logical_object_id": ObjectId::new(), "detail": "x", "first_version": 1, "version": 1,
                "first_seen_at": now, "last_seen_at": now, "resolved_at": null,
                "accepted_at": accepted.then_some(now),
            })
            .await
            .unwrap();
    }
    db.collection::<Document>(guardian_jobs::queue::COLLECTION)
        .insert_one(doc! { "kind": "webhooks.process", "status": "queued", "run_at": DateTime::from_millis(now.timestamp_millis() - 90_000) })
        .await
        .unwrap();

    let off = app(settings(""), &store);
    assert_eq!(get(&off, "/metrics", Some("anything")).await.0, 404);

    let app = app(settings("scrape-token-1234"), &store);
    assert_eq!(get(&app, "/metrics", None).await.0, 401);
    assert_eq!(get(&app, "/metrics", Some("wrong")).await.0, 401);
    // One API request, so the request counter has a series with its route template.
    assert_eq!(get(&app, "/api/v1/health", None).await.0, 200);

    store
        .raw("object_versions")
        .insert_one(doc! {"organization_id":organization,"observed_at":DateTime::now()})
        .await
        .unwrap();
    let (status, text) = get(&app, "/metrics", Some("scrape-token-1234")).await;
    assert!(text.contains(&format!(r#"guardian_records_created_24h{{organization_id="{organization}",collection="object_versions"}} 1"#)), "{text}");
    assert!(text.contains("guardian_mist_reads_total{"));
    assert!(text.contains("guardian_evaluation_seconds_total{"));
    assert_eq!(status, 200, "{text}");
    for expected in [
        "guardian_database_up 1",
        "guardian_jobs{kind=\"webhooks.process\",status=\"queued\"} 1",
        "guardian_organization_info{organization=\"TM-LAB\"",
        "guardian_webhook_last_received_timestamp_seconds{organization=\"TM-LAB\"} 1700000000",
        "guardian_webhook_signature_valid{organization=\"TM-LAB\"} 1",
        "guardian_service_token_ok{organization=\"TM-LAB\"} 1",
        "guardian_change_freeze_active{organization=\"TM-LAB\"} 1",
        "guardian_snapshot_last_finished_timestamp_seconds{organization=\"TM-LAB\",kind=\"reconciliation\"} 1700000100",
        "guardian_snapshot_last_status{organization=\"TM-LAB\",kind=\"reconciliation\",status=\"completed\"} 1",
        "guardian_reconciliation_missed_changes{organization=\"TM-LAB\"} 3",
        "guardian_impact_ongoing{organization=\"TM-LAB\",grade=\"likely\"} 1",
        "guardian_impact_unresolved{organization=\"TM-LAB\",grade=\"likely\"} 1",
        "guardian_changes_last_24h{organization=\"TM-LAB\"} 0",
        "guardian_git_mirror_ok{organization=\"TM-LAB\"} 0",
        "guardian_git_mirror_last_success_timestamp_seconds{organization=\"TM-LAB\"} 1700000200",
        "guardian_config_findings{organization=\"TM-LAB\",severity=\"critical\"} 1",
        "guardian_config_findings{organization=\"TM-LAB\",severity=\"warning\"} 1",
        "guardian_http_requests_total{method=\"GET\",route=\"/api/v1/health\",status=\"2xx\"}",
    ] {
        assert!(text.contains(expected), "missing {expected}\n{text}");
    }
    let waited: f64 = text
        .lines()
        .find(|l| l.starts_with("guardian_jobs_oldest_due_seconds "))
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!((89.0..200.0).contains(&waited), "{waited}");
}
