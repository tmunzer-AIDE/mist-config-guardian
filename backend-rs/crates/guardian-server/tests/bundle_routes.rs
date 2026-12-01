//! The dependency-aware restore routes against a real database: preview, plan, and the plan read back. They are
//! this backend's own, so there is no Python recording to replay. Set `GUARDIAN_TEST_MONGODB_URL` to run it.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_core::canonical::HashKey;
use guardian_core::registry::get_definition;
use guardian_core::vault::Vault;
use guardian_server::api::tokens;
use guardian_server::capture::{CaptureContext, Recorder};
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use guardian_store::documents::restore::{RestoreOperation, RestoreOperationStateRecord};
use guardian_store::documents::side_content::SideContentCapture;
use guardian_store::documents::snapshot::{LogicalObject, VersionEvent};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static WORLDS: AtomicUsize = AtomicUsize::new(0);
use std::time::Duration;
use tower::ServiceExt;

const OPERATOR: &str = "65a1f0000000000000000011";
const VIEWER: &str = "65a1f0000000000000000012";

fn id(n: u32) -> String {
    format!("3c8d1e2f-0000-4000-8000-{n:012x}")
}

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    organization: ObjectId,
}

impl World {
    async fn call(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!(
                "/api/v1/organizations/{}{path}",
                self.organization.to_hex()
            ))
            .header("authorization", format!("Bearer {token}"));
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        let request = request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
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

    fn token(&self, user: &str) -> String {
        tokens::encode(
            &tokens::claims(user, tokens::ISSUER, 3600, None),
            &self.settings.secret_key,
        )
    }

    async fn capture(&self, scope: &str, key: &str, configuration: Value) {
        let vault = Vault::new(&self.settings.credential_encryption_key);
        let hash_key = HashKey::derive(&self.settings.credential_encryption_key);
        let Value::Object(configuration) = configuration else {
            unreachable!()
        };
        Recorder {
            store: &self.store,
            vault: &vault,
            hash_key: &hash_key,
            track_deletions: true,
        }
        .capture_configuration(
            self.organization,
            get_definition(scope, key).unwrap(),
            &configuration,
            &CaptureContext {
                snapshot_id: None,
                site_id: None,
                new_event: VersionEvent::Initial,
                actor: None,
                audit_id: None,
            },
        )
        .await
        .unwrap();
    }

    async fn delete_all(&self, key: &str) {
        let vault = Vault::new(&self.settings.credential_encryption_key);
        let hash_key = HashKey::derive(&self.settings.credential_encryption_key);
        let present: Vec<Map<String, Value>> = Vec::new();
        Recorder {
            store: &self.store,
            vault: &vault,
            hash_key: &hash_key,
            track_deletions: true,
        }
        .tombstone_missing(
            self.organization,
            get_definition("org", key).unwrap(),
            None,
            &present,
            None,
            None,
        )
        .await
        .unwrap();
    }

    async fn logical(&self, object_type: &str, mist_id: &str) -> String {
        self.store
            .collection::<LogicalObject>()
            .find_one(doc! { "object_type": object_type, "current_mist_id": mist_id })
            .await
            .unwrap()
            .unwrap()
            .id
            .to_hex()
    }
}

async fn world() -> Option<World> {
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
    // One database per test, as they run at once.
    let name = format!(
        "guardian_bundle_routes_{}_{}",
        std::process::id(),
        WORLDS.fetch_add(1, Ordering::SeqCst)
    );
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now();
    for (user, role) in [(OPERATOR, "operator"), (VIEWER, "viewer")] {
        db.collection::<bson::Document>("users")
            .insert_one(doc! {
                "_id": ObjectId::parse_str(user).unwrap(), "created_at": now, "updated_at": now,
                "email": format!("{role}@example.net"), "display_name": role, "password_hash": "unused",
                "role": role, "is_active": true, "status": "active",
                "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
            })
            .await
            .unwrap();
    }
    let organization = ObjectId::new();
    db.collection::<bson::Document>("organizations")
        .insert_one(doc! {
            "_id": organization, "created_at": now, "updated_at": now, "mist_org_id": id(999), "name": "Bundles",
            "status": "verified", "encrypted_service_token": "unused", "service_token_last_four": "abcd",
            "approval_policy": { "enabled": true, "require_for_organization_scope": true },
        })
        .await
        .unwrap();
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(db, "bundle-routes-test", Duration::from_secs(30)),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        organization,
    })
}

#[tokio::test]
async fn a_bundle_is_previewed_planned_and_read_back() {
    let Some(world) = world().await else {
        return;
    };
    let operator = world.token(OPERATOR);
    let viewer = world.token(VIEWER);
    let (template, profile) = (id(1), id(2));
    world
        .capture(
            "org",
            "deviceprofiles",
            json!({ "id": profile, "name": "AP profile", "type": "ap" }),
        )
        .await;
    world
        .capture(
            "org",
            "templates",
            json!({ "id": template, "name": "Corp", "deviceprofile_ids": [profile] }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            json!({ "id": id(3), "ssid": "Corp", "template_id": template }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("templates").await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    world
        .capture(
            "org",
            "deviceprofiles",
            json!({ "id": profile, "name": "AP profile", "type": "ap", "radio_config": {} }),
        )
        .await;
    let target = world.logical("templates", &template).await;
    let profile_id = world.logical("deviceprofiles", &profile).await;
    let wlan = world.logical("wlans", &id(3)).await;

    // Viewers may not; a body that is not a request is refused field by field.
    let (status, _) = world
        .call(
            "POST",
            "/restores/bundles/preview",
            &viewer,
            Some(json!({ "logical_object_id": target })),
        )
        .await;
    assert_eq!(status, 403);
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles/preview",
            &operator,
            Some(json!({ "at": "yesterday", "include": "all", "exclude": ["nope", 3] })),
        )
        .await;
    assert_eq!(status, 422);
    let locations: Vec<Value> = body["detail"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| error["loc"].clone())
        .collect();
    assert_eq!(
        locations,
        vec![
            json!(["body", "logical_object_id"]),
            json!(["body", "at"]),
            json!(["body", "include"]),
            json!(["body", "exclude", 0]),
            json!(["body", "exclude", 1]),
        ]
    );
    let many: Vec<String> = (0..501).map(|_| ObjectId::new().to_hex()).collect();
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles/preview",
            &operator,
            Some(json!({ "logical_object_id": target, "include": many })),
        )
        .await;
    assert_eq!(status, 422);
    assert_eq!(body["detail"][0]["type"], "too_long");
    assert_eq!(
        body["detail"][0]["msg"],
        "List should have at most 500 items after validation, not 501"
    );
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles/preview",
            &operator,
            Some(json!({ "logical_object_id": ObjectId::new().to_hex() })),
        )
        .await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (404, Some("Restore target not found"))
    );
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles/preview",
            &operator,
            Some(json!({ "logical_object_id": target, "exclude": [wlan] })),
        )
        .await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (
            422,
            Some("Corp is required by this restore and cannot be left out")
        )
    );

    // The preview shows the groups and the actions, and stores nothing.
    let (status, preview) = world
        .call(
            "POST",
            "/restores/bundles/preview",
            &operator,
            Some(json!({ "logical_object_id": target, "include": [profile_id] })),
        )
        .await;
    assert_eq!(status, 200, "{preview}");
    let names = |group: &str| -> Vec<String> {
        preview["groups"][group]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names("required"), vec!["Corp", "Corp"]);
    assert_eq!(names("optional"), vec!["AP profile"]);
    let optional = &preview["groups"]["optional"][0];
    assert_eq!(optional["selected_by_default"], false);
    assert_eq!(optional["selected"], true);
    assert_eq!(optional["why"]["kind"], "changed_since");
    assert_eq!(optional["why"]["path"], "deviceprofile_ids.0");
    let actions: Vec<(&str, &str)> = preview["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["action"].as_str().unwrap(),
                a["object_type"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        actions,
        vec![
            ("update", "deviceprofiles"),
            ("create", "templates"),
            ("create", "wlans")
        ]
    );
    assert_eq!(preview["approval_required"], true);
    assert_eq!(
        preview["warnings"],
        json!([
            "Approval by a second administrator is required before execution: 3 organization-scope objects are affected"
        ])
    );
    assert_eq!(
        world
            .store
            .collection::<RestoreOperation>()
            .count_documents(doc! {})
            .await
            .unwrap(),
        0
    );

    // The plan is stored as a planned operation, with its plan record and the bundle it came from.
    let (status, created) = world
        .call(
            "POST",
            "/restores/bundles",
            &operator,
            Some(json!({ "logical_object_id": target, "include": [profile_id] })),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["status"], "planned");
    assert_eq!(created["mode"], "non_destructive");
    assert_eq!(created["actions"].as_array().unwrap().len(), 3);
    assert_eq!(created["approval_required"], true);
    assert_eq!(created["bundle"]["logical_object_id"], target);
    assert_eq!(created["bundle"]["at"], Value::Null);
    assert_eq!(created["target_at"], created["bundle"]["instant"]);
    assert_eq!(created["bundle"]["include"], json!([profile_id]));
    assert_eq!(created["bundle"]["items"].as_array().unwrap().len(), 3);
    let operation_id = created["id"].as_str().unwrap().to_string();
    let state = world
        .store
        .collection::<RestoreOperationStateRecord>()
        .find_one(doc! { "operation_id": ObjectId::parse_str(&operation_id).unwrap() })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.triggered_rules.len(), 1);
    assert_eq!(
        state.triggered_rules[0].get_str("rule").unwrap(),
        "organization_scope"
    );
    let operation = world
        .store
        .collection::<RestoreOperation>()
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        state.plan_hash,
        guardian_server::approvals::plan_hash(&operation.actions).unwrap()
    );
    assert_eq!(
        operation.requested_by,
        ObjectId::parse_str(OPERATOR).unwrap()
    );
    assert_eq!(operation.requested_version_ids.len(), 1);

    // Read back as any restore is, with the bundle shown.
    let (status, detail) = world
        .call("GET", &format!("/restores/{operation_id}"), &operator, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(detail, created);
    let (status, list) = world.call("GET", "/restores", &operator, None).await;
    assert_eq!(status, 200);
    assert_eq!(list["items"][0], created);

    // An operation id that is not one still reads as Python answers it.
    let (status, body) = world
        .call("GET", "/restores/bundles", &operator, None)
        .await;
    assert_eq!(status, 422, "{body}");
    let (status, body) = world
        .call("GET", "/restores/bundles/verification", &operator, None)
        .await;
    assert_eq!(status, 422, "{body}");
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_secret_mist_masked_is_typed_at_review_and_kept_encrypted() {
    let Some(world) = world().await else {
        return;
    };
    let operator = world.token(OPERATOR);
    world
        .capture(
            "org",
            "wlans",
            json!({
                "id": id(7), "ssid": "Guest",
                "auth": { "type": "psk", "psk": "********" },
                "auth_servers": [{ "host": "10.0.0.1", "secret": "real" }, { "host": "10.0.0.2", "Secret": "***" }],
            }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("wlans").await;
    let wlan = world.logical("wlans", &id(7)).await;
    let preview = |secrets: Value| {
        world.call(
            "POST",
            "/restores/bundles/preview",
            &operator,
            Some(json!({ "logical_object_id": wlan, "secrets": secrets })),
        )
    };

    // Review names each masked value, by the path a secret is typed for.
    let (status, body) = preview(json!([])).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["preflight_errors"],
        json!(["Guest requires unavailable secret values: auth.psk, auth_servers.1.Secret"])
    );
    assert_eq!(
        body["secrets_needed"],
        json!([
            { "logical_object_id": wlan, "name": "Guest", "path": "auth.psk" },
            { "logical_object_id": wlan, "name": "Guest", "path": "auth_servers.1.Secret" },
        ])
    );

    // One typed leaves the other needed; both typed clear the plan, and the values are never shown back.
    let psk = json!({ "logical_object_id": wlan, "path": "auth.psk", "value": "typed-psk" });
    let radius = json!({ "logical_object_id": wlan, "path": "auth_servers.1.Secret", "value": "typed-radius" });
    let (status, body) = preview(json!([psk])).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["preflight_errors"],
        json!(["Guest requires unavailable secret values: auth_servers.1.Secret"])
    );
    let (status, body) = preview(json!([psk, radius])).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["preflight_errors"], json!([]));
    assert_eq!(body["secrets_needed"], json!([]));
    assert_eq!(
        body["secrets_typed"],
        json!([
            { "logical_object_id": wlan, "path": "auth.psk" },
            { "logical_object_id": wlan, "path": "auth_servers.1.Secret" },
        ])
    );
    assert!(!body.to_string().contains("typed-"), "{body}");

    // A secret for a value that is not masked, or for an object the plan does not write, is refused.
    for (path, object) in [
        ("auth_servers.0.secret", wlan.clone()),
        ("auth.psk", ObjectId::new().to_hex()),
    ] {
        let (status, body) =
            preview(json!([{ "logical_object_id": object, "path": path, "value": "x" }])).await;
        assert_eq!(status, 422, "{body}");
        let name = if object == wlan {
            "Guest"
        } else {
            "an object not in this restore"
        };
        assert_eq!(
            body["detail"],
            format!(
                "A secret was typed for {path} of {name}, which this plan does not write masked"
            )
        );
    }
    // Each entry is validated as a model, and a value is never echoed.
    let (status, body) = preview(json!("auth.psk")).await;
    assert_eq!(
        (status, body["detail"][0]["type"].as_str()),
        (422, Some("list_type"))
    );
    let (status, body) =
        preview(json!(["auth.psk", { "logical_object_id": wlan, "path": "", "value": "" }])).await;
    assert_eq!(status, 422);
    let errors: Vec<(String, Value, Value)> = body["detail"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["type"].as_str().unwrap().to_string(),
                e["loc"].clone(),
                e["input"].clone(),
            )
        })
        .collect();
    assert_eq!(
        errors,
        vec![
            (
                "model_type".into(),
                json!(["body", "secrets", 0]),
                json!("auth.psk")
            ),
            (
                "string_too_short".into(),
                json!(["body", "secrets", 1, "path"]),
                json!("")
            ),
            (
                "too_short".into(),
                json!(["body", "secrets", 1, "value"]),
                json!("**********")
            ),
        ]
    );
    let many: Vec<Value> = (0..201).map(|_| psk.clone()).collect();
    let (status, body) = preview(json!(many)).await;
    assert_eq!(
        (status, body["detail"][0]["type"].as_str()),
        (422, Some("too_long"))
    );

    // The plan replays them protected, and keeps them encrypted beside it for the plan prepared from it.
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles",
            &operator,
            Some(json!({ "logical_object_id": wlan, "secrets": [psk, radius] })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["preflight_errors"], json!([]));
    let operation = ObjectId::parse_str(body["id"].as_str().unwrap()).unwrap();
    let vault = Vault::new(&world.settings.credential_encryption_key);
    let stored = world
        .store
        .collection::<RestoreOperation>()
        .find_one(doc! { "_id": operation })
        .await
        .unwrap()
        .unwrap();
    let configuration = &stored.actions[0].protected_configuration;
    let auth = configuration.get_document("auth").unwrap();
    assert!(auth.get_document("psk").is_ok(), "{configuration}");
    let revealed = guardian_core::secrets::reveal_configuration(configuration, &vault).unwrap();
    assert_eq!(
        revealed
            .get_document("auth")
            .unwrap()
            .get_str("psk")
            .unwrap(),
        "typed-psk"
    );
    let servers = revealed.get_array("auth_servers").unwrap();
    let secret = |n: usize, key: &str| {
        servers[n]
            .as_document()
            .unwrap()
            .get_str(key)
            .unwrap()
            .to_string()
    };
    // A sensitive field is matched whatever its case, as Mist's masks are.
    assert_eq!(
        (secret(0, "secret"), secret(1, "Secret")),
        ("real".to_string(), "typed-radius".to_string())
    );
    let record = world
        .store
        .collection::<RestoreOperationStateRecord>()
        .find_one(doc! { "operation_id": operation })
        .await
        .unwrap()
        .unwrap();
    let typed: Vec<(String, String)> = record
        .bundle
        .unwrap()
        .secrets
        .iter()
        .map(|typed| {
            assert!(!typed.encrypted.contains("typed-"));
            // Each is bound to its object and path.
            let context = format!("restore-secret:{wlan}:{}", typed.path);
            (
                typed.path.clone(),
                vault
                    .decrypt_for_context(&typed.encrypted, &context)
                    .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        typed,
        vec![
            ("auth.psk".into(), "typed-psk".into()),
            ("auth_servers.1.Secret".into(), "typed-radius".into()),
        ]
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn side_content_is_reviewed_left_out_by_slot_and_kept_with_the_plan() {
    let Some(world) = world().await else {
        return;
    };
    let operator = world.token(OPERATOR);
    world
        .capture("org", "wlans", json!({ "id": id(8), "ssid": "Lobby" }))
        .await;
    let wlan = world.logical("wlans", &id(8)).await;
    let long_ago = DateTime::from_millis(DateTime::now().timestamp_millis() - 3_600_000);
    world
        .store
        .collection::<SideContentCapture>()
        .insert_one(SideContentCapture {
            id: ObjectId::new(),
            organization_id: world.organization,
            logical_object_id: ObjectId::parse_str(&wlan).unwrap(),
            slot: "portal_image".into(),
            source: Some("https://files.example.com/lobby.png".into()),
            sha256: Some("lobby-sha".into()),
            content_type: Some("image/png".into()),
            size: Some(1234),
            snapshot_id: None,
            captured_at: long_ago,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("wlans").await;
    let preview =
        |body: Value| world.call("POST", "/restores/bundles/preview", &operator, Some(body));

    // Review lists the piece with its object, and the step the plan takes after the object's write.
    let (status, body) = preview(json!({ "logical_object_id": wlan })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["side_content"],
        json!([{
            "logical_object_id": wlan, "name": "Lobby", "slot": "portal_image", "content_type": "image/png",
            "size": 1234, "captured_at": guardian_server::api::iso(long_ago), "selected": true,
        }])
    );
    assert_eq!(
        body["side_content_steps"],
        json!([{
            "logical_object_id": wlan, "name": "Lobby", "slot": "portal_image", "content_type": "image/png",
            "size": 1234, "after_order": body["actions"][0]["order"],
        }])
    );
    let left_out = json!([{ "logical_object_id": wlan, "slot": "portal_image" }]);
    let (status, body) =
        preview(json!({ "logical_object_id": wlan, "exclude_side_content": left_out })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["side_content"][0]["selected"], false);
    assert_eq!(body["side_content_steps"], json!([]));

    // What is not in the restore cannot be left out, and each entry is validated as a model.
    let (status, body) = preview(json!({
        "logical_object_id": wlan,
        "exclude_side_content": [{ "logical_object_id": wlan, "slot": "image" }],
    }))
    .await;
    assert_eq!(
        (status, body["detail"].as_str()),
        (422, Some("Side content left out is not in this restore"))
    );
    let (status, body) = preview(json!({
        "logical_object_id": wlan,
        "exclude_side_content": ["portal_image", { "logical_object_id": wlan, "slot": "" }],
    }))
    .await;
    assert_eq!(status, 422, "{body}");
    let errors: Vec<(Value, Value)> = body["detail"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["type"].clone(), e["loc"].clone()))
        .collect();
    assert_eq!(
        errors,
        vec![
            (
                json!("model_type"),
                json!(["body", "exclude_side_content", 0])
            ),
            (
                json!("string_too_short"),
                json!(["body", "exclude_side_content", 1, "slot"])
            ),
        ]
    );
    let many: Vec<Value> = (0..501).map(|_| left_out[0].clone()).collect();
    let (status, body) =
        preview(json!({ "logical_object_id": wlan, "exclude_side_content": many })).await;
    assert_eq!(
        (status, body["detail"][0]["type"].as_str()),
        (422, Some("too_long"))
    );

    // The plan keeps the step beside it, pending, and a plan that leaves it out keeps that choice.
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles",
            &operator,
            Some(json!({ "logical_object_id": wlan })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let store = world.store.clone();
    let stored = |body: Value| {
        let store = store.clone();
        async move {
            let operation = ObjectId::parse_str(body["id"].as_str().unwrap()).unwrap();
            store
                .collection::<RestoreOperationStateRecord>()
                .find_one(doc! { "operation_id": operation })
                .await
                .unwrap()
                .unwrap()
                .bundle
                .unwrap()
        }
    };
    let record = stored(body).await;
    assert_eq!(record.side_content.len(), 1);
    assert_eq!(record.side_content[0].sha256, "lobby-sha");
    assert_eq!(record.side_content[0].after_order, Some(0));
    assert!(record.exclude_side_content.is_empty());
    let (status, body) = world
        .call(
            "POST",
            "/restores/bundles",
            &operator,
            Some(json!({ "logical_object_id": wlan, "exclude_side_content": left_out })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    assert!(
        body["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|w| w != guardian_server::bundle::SIDE_CONTENT_WARNING),
        "{body}"
    );
    let record = stored(body).await;
    assert!(record.side_content.is_empty());
    assert_eq!(record.exclude_side_content.len(), 1);
    assert_eq!(record.exclude_side_content[0].slot, "portal_image");
}
