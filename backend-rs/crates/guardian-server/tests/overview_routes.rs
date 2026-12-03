//! What this backend adds for the redesigned Overview, against a real database: dismissing a failed restore, the
//! object types of each change and the previous period's change count. Python has none of it, so there is no
//! recording to replay. Set `GUARDIAN_TEST_MONGODB_URL` to run it.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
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

const OPERATOR: &str = "65a1f0000000000000000021";
const VIEWER: &str = "65a1f0000000000000000022";
const HOUR: i64 = 3600;

fn at(seconds: i64) -> DateTime {
    DateTime::from_millis(seconds * 1000)
}

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    organization: ObjectId,
    other_organization: ObjectId,
    now: i64,
}

impl World {
    async fn call(
        &self,
        organization: ObjectId,
        method: &str,
        path: &str,
        user: &str,
    ) -> (u16, Value) {
        let token = tokens::encode(
            &tokens::claims(user, tokens::ISSUER, 3600, None),
            &self.settings.secret_key,
        );
        let request = Request::builder()
            .method(method)
            .uri(format!(
                "/api/v1/organizations/{}{path}",
                organization.to_hex()
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// A change group made `ago` seconds before now, changing objects of these types.
    async fn group(&self, audit_id: &str, ago: i64, types: &[&str]) {
        let objects: Vec<Document> = types
            .iter()
            .map(|object_type| {
                doc! {
                    "logical_object_id": ObjectId::new(), "object_type": *object_type, "object_name": "Corp",
                    "scope": "org", "site_mist_id": Bson::Null, "event": "updated",
                }
            })
            .collect();
        self.store
            .raw("audit_change_groups")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": self.organization, "audit_id": audit_id,
                "actor": "admin@example.net", "message": format!("{audit_id} message"),
                "created_at": at(self.now - ago), "updated_at": at(self.now - ago),
                "occurred_at": at(self.now - ago), "affected_site_ids": [], "changed_objects": objects,
            })
            .await
            .unwrap();
    }

    /// A restore operation of `organization` in `status`.
    async fn restore(&self, organization: ObjectId, status: &str) -> ObjectId {
        let id = ObjectId::new();
        self.store
            .raw("restore_operations")
            .insert_one(doc! {
                "_id": id, "created_at": at(self.now - HOUR), "updated_at": at(self.now - HOUR),
                "organization_id": organization, "requested_by": ObjectId::parse_str(OPERATOR).unwrap(),
                "mode": "exact", "include_dependencies": true, "requested_version_ids": [],
                "baseline_snapshot_id": Bson::Null, "superseded_by": Bson::Null,
                "target_at": at(self.now - 2 * HOUR), "status": status, "actions": [],
            })
            .await
            .unwrap();
        id
    }

    async fn overview(&self) -> Value {
        let (status, body) = self
            .call(self.organization, "GET", "/overview?range=24h", VIEWER)
            .await;
        assert_eq!(status, 200, "{body}");
        body
    }
}

async fn world(name: &str) -> Option<World> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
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
    let store = Store::connect(
        &url,
        &format!("guardian_overview_routes_{name}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now().timestamp_millis() / 1000;
    for (user, role) in [(OPERATOR, "operator"), (VIEWER, "viewer")] {
        db.collection::<Document>("users")
            .insert_one(doc! {
                "_id": ObjectId::parse_str(user).unwrap(), "created_at": at(now), "updated_at": at(now),
                "email": format!("{role}@example.net"), "display_name": format!("The {role}"),
                "password_hash": "unused", "role": role, "is_active": true, "status": "active",
                "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
            })
            .await
            .unwrap();
    }
    let organization = ObjectId::new();
    let other_organization = ObjectId::new();
    for (id, mist) in [(organization, "org-1"), (other_organization, "org-2")] {
        db.collection::<Document>("organizations")
            .insert_one(doc! {
                "_id": id, "created_at": at(now), "updated_at": at(now), "mist_org_id": mist, "name": mist,
                "status": "verified", "encrypted_service_token": "unused", "service_token_last_four": "abcd",
            })
            .await
            .unwrap();
    }
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(
                db,
                "overview-routes-test",
                Duration::from_secs(30),
            ),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        organization,
        other_organization,
        now,
    })
}

#[tokio::test]
async fn a_dismissed_failed_restore_leaves_the_overview_until_the_dismissal_is_undone() {
    let Some(world) = world("dismissal").await else {
        return;
    };
    let org = world.organization;
    let failed = world.restore(org, "failed").await;
    let compensable = world.restore(org, "compensation_available").await;
    let succeeded = world.restore(org, "completed").await;
    let elsewhere = world.restore(world.other_organization, "failed").await;
    let overview = world.overview().await;
    assert_eq!(overview["counts"]["failed_restores"], 2);
    assert_eq!(overview["failed_restores"].as_array().unwrap().len(), 2);

    let path = |id: ObjectId| format!("/restores/{}/dismissal", id.to_hex());
    // A viewer cannot dismiss; another organization's restore is not found; only a failed restore can be dismissed.
    let (status, _) = world.call(org, "POST", &path(failed), VIEWER).await;
    assert_eq!(status, 403);
    let (status, body) = world.call(org, "POST", &path(elsewhere), OPERATOR).await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (404, Some("Restore not found"))
    );
    let (status, body) = world.call(org, "POST", &path(succeeded), OPERATOR).await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (409, Some("Only a failed restore can be dismissed"))
    );
    let (status, _) = world
        .call(org, "POST", "/restores/nope/dismissal", OPERATOR)
        .await;
    assert_eq!(status, 422);

    let (status, body) = world.call(org, "POST", &path(failed), OPERATOR).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "failed");
    assert_eq!(body["dismissed_by"], OPERATOR);
    let first = body["dismissed_at"].clone();
    assert!(first.is_string());
    // Dismissing again keeps the first record.
    let (status, body) = world.call(org, "POST", &path(failed), OPERATOR).await;
    assert_eq!((status, &body["dismissed_at"]), (200, &first));

    let overview = world.overview().await;
    assert_eq!(overview["counts"]["failed_restores"], 1);
    let listed: Vec<&str> = overview["failed_restores"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, [compensable.to_hex()]);
    // The restore itself is unchanged: its detail and the restore list still show it, failed.
    let (status, detail) = world
        .call(
            org,
            "GET",
            &format!("/restores/{}", failed.to_hex()),
            OPERATOR,
        )
        .await;
    assert_eq!((status, &detail["status"]), (200, &Value::from("failed")));
    assert_eq!(detail["dismissed_at"], first);
    let (_, undismissed) = world
        .call(
            org,
            "GET",
            &format!("/restores/{}", compensable.to_hex()),
            OPERATOR,
        )
        .await;
    assert!(undismissed.get("dismissed_at").is_none());

    let (status, _) = world.call(org, "DELETE", &path(failed), VIEWER).await;
    assert_eq!(status, 403);
    let (status, _) = world.call(org, "DELETE", &path(elsewhere), OPERATOR).await;
    assert_eq!(status, 404);
    let (status, body) = world.call(org, "DELETE", &path(failed), OPERATOR).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("dismissed_at").is_none());
    let stored = world
        .store
        .raw("restore_operations")
        .find_one(doc! { "_id": failed })
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.contains_key("dismissed_at") && !stored.contains_key("dismissed_by"));
    assert_eq!(world.overview().await["counts"]["failed_restores"], 2);
}

#[tokio::test]
async fn each_change_names_its_object_types_and_the_previous_period_is_counted() {
    let Some(world) = world("object_types").await else {
        return;
    };
    world
        .group("now", HOUR, &["wlans", "networks", "wlans"])
        .await;
    world.group("today", 20 * HOUR, &["sites"]).await;
    // The 24 hours before the window: two changes, one of them on its first instant.
    world.group("yesterday", 30 * HOUR, &["wlans"]).await;
    world.group("edge", 48 * HOUR - 60, &["wlans"]).await;
    // Too old for either window.
    world.group("older", 50 * HOUR, &["wlans"]).await;

    let overview = world.overview().await;
    assert_eq!(overview["counts"]["change_groups"], 2);
    assert_eq!(overview["counts"]["previous_change_groups"], 2);
    let types: Vec<&Value> = overview["change_groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| &row["object_types"])
        .collect();
    assert_eq!(
        types,
        [
            &serde_json::json!(["networks", "wlans"]),
            &serde_json::json!(["sites"])
        ]
    );
    let (status, list) = world
        .call(world.organization, "GET", "/change-groups?range=7d", VIEWER)
        .await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(
        list["items"][0]["object_types"],
        serde_json::json!(["networks", "wlans"])
    );
    assert_eq!(
        list["items"][4]["object_types"],
        serde_json::json!(["wlans"])
    );
    // The badge-only read counts the trend as well.
    let (_, counts) = world
        .call(
            world.organization,
            "GET",
            "/overview?range=24h&counts_only=true",
            VIEWER,
        )
        .await;
    assert_eq!(counts["counts"]["previous_change_groups"], 2);
}
