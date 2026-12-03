//! Preparing and executing a restore against a real database and a scripted Mist: the fresh backup taken with the
//! administrator's own identity, the plan built over it, the session it retains, the approval that follows it, and
//! the reservation that queues it. Set `GUARDIAN_TEST_MONGODB_URL` to run it.

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, Uri};
use axum::response::IntoResponse;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use guardian_core::canonical::HashKey;
use guardian_core::registry::get_definition;
use guardian_core::vault::{Vault, restore_context};
use guardian_server::api::tokens;
use guardian_server::capture::{CaptureContext, Recorder};
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_server::mist::MistEndpoint;
use guardian_server::restore_authorization::Authorization;
use guardian_store::Store;
use guardian_store::documents::approval::{ApprovalStatus, RestoreApproval};
use guardian_store::documents::restore::{RestoreOperation, RestoreStatus};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectVersion, SnapshotKind, SnapshotManifest, SnapshotStatus, VersionEvent,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "65a1f0000000000000000021";
const OTHER_ADMIN: &str = "65a1f0000000000000000022";
const OPERATOR: &str = "65a1f0000000000000000023";
const ENROLLED_ADMIN: &str = "65a1f0000000000000000024";
const GOOD_TOKEN: &str = "write-token";
const READ_TOKEN: &str = "read-token";
const MIST_EMAIL: &str = "admin@example.net";

static WORLDS: AtomicU32 = AtomicU32::new(0);

fn id(n: u32) -> String {
    format!("4d9e2f30-0000-4000-8000-{n:012x}")
}

/// A scripted Mist: live objects by (type, id), who signed in, and every request it received.
#[derive(Default)]
struct MistState {
    org_id: String,
    live: Mutex<HashMap<(String, String), Value>>,
    requests: Mutex<Vec<String>>,
    logouts: AtomicU32,
}

fn identity(org_id: &str, role: &str) -> Value {
    json!({
        "email": MIST_EMAIL,
        "name": "Mist Admin",
        "privileges": [{ "scope": "org", "org_id": org_id, "role": role, "name": "Lab" }],
    })
}

async fn mist(
    state: Arc<MistState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    let path = uri.path().to_string();
    state
        .requests
        .lock()
        .unwrap()
        .push(format!("{method} {path}"));
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let signed_in = header("authorization") == format!("Token {GOOD_TOKEN}")
        || header("cookie").contains("sessionid=s1");
    match (method.as_str(), path.as_str()) {
        ("POST", "/api/v1/login") => {
            let login: Value = serde_json::from_str(&body).unwrap_or_default();
            let mut response = if login["password"] == "needs-mfa" {
                axum::Json(json!({ "two_factor_required": true, "two_factor_passed": false }))
                    .into_response()
            } else if login["password"] == "right" {
                axum::Json(json!({})).into_response()
            } else {
                return StatusCode::UNAUTHORIZED.into_response();
            };
            let cookies = response.headers_mut();
            cookies.append("set-cookie", "csrftoken=c1; Path=/".parse().unwrap());
            cookies.append("set-cookie", "sessionid=s1; Path=/".parse().unwrap());
            response
        }
        ("POST", "/api/v1/logout") => {
            state.logouts.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK.into_response()
        }
        ("GET", "/api/v1/self") if header("authorization") == format!("Token {READ_TOKEN}") => {
            axum::Json(identity(&state.org_id, "read")).into_response()
        }
        ("GET", "/api/v1/self") if signed_in => {
            axum::Json(identity(&state.org_id, "admin")).into_response()
        }
        ("GET", _) if signed_in => {
            let segments: Vec<&str> = path.trim_end_matches('/').rsplit('/').collect();
            let key = (segments[1].to_string(), segments[0].to_string());
            match state.live.lock().unwrap().get(&key) {
                Some(object) => axum::Json(object.clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        ("PUT", _) if signed_in => {
            let segments: Vec<&str> = path.trim_end_matches('/').rsplit('/').collect();
            let key = (segments[1].to_string(), segments[0].to_string());
            let mut written: Value = serde_json::from_str(&body).unwrap_or_default();
            written["id"] = json!(segments[0]);
            state.live.lock().unwrap().insert(key, written.clone());
            axum::Json(written).into_response()
        }
        _ => StatusCode::UNAUTHORIZED.into_response(),
    }
}

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    vault: Vault,
    organization: ObjectId,
    mist: Arc<MistState>,
    endpoint: MistEndpoint,
}

impl World {
    async fn call(
        &self,
        method: &str,
        path: &str,
        user: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let token = tokens::encode(
            &tokens::claims(user, tokens::ISSUER, 3600, None),
            &self.settings.secret_key,
        );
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

    fn recorder(&self) -> (Vault, HashKey) {
        (
            Vault::new(&self.settings.credential_encryption_key),
            HashKey::derive(&self.settings.credential_encryption_key),
        )
    }

    async fn capture(&self, key: &str, configuration: Value) {
        let (vault, hash_key) = self.recorder();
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
            get_definition("org", key).unwrap(),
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

    async fn capture_site(&self, site: &str, key: &str, configuration: Value) {
        let (vault, hash_key) = self.recorder();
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
            get_definition("site", key).unwrap(),
            &configuration,
            &CaptureContext {
                snapshot_id: None,
                site_id: Some(site),
                new_event: VersionEvent::Initial,
                actor: None,
                audit_id: None,
            },
        )
        .await
        .unwrap();
    }

    async fn delete_all(&self, key: &str) {
        let (vault, hash_key) = self.recorder();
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

    async fn logical(&self, object_type: &str, mist_id: &str) -> LogicalObject {
        self.store
            .collection::<LogicalObject>()
            .find_one(doc! { "organization_id": self.organization, "object_type": object_type, "current_mist_id": mist_id })
            .await
            .unwrap()
            .unwrap()
    }

    fn live(&self, key: &str, object: Value) {
        let mist_id = object["id"].as_str().unwrap().to_string();
        self.mist
            .live
            .lock()
            .unwrap()
            .insert((key.to_string(), mist_id), object);
    }

    fn requests(&self) -> Vec<String> {
        self.mist.requests.lock().unwrap().clone()
    }

    async fn operation(&self, id: &str) -> RestoreOperation {
        self.store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": ObjectId::parse_str(id).unwrap() })
            .await
            .unwrap()
            .unwrap()
    }

    /// A WLAN changed after the instant it is restored to; Mist still holds the change.
    async fn changed_wlan(&self) -> (String, String) {
        let wlan = id(2);
        self.capture("wlans", json!({ "id": wlan, "ssid": "Corp", "vlan_id": 1 }))
            .await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        let at = DateTime::now().try_to_rfc3339_string().unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        self.capture("wlans", json!({ "id": wlan, "ssid": "Corp", "vlan_id": 2 }))
            .await;
        self.live("wlans", json!({ "id": wlan, "ssid": "Corp", "vlan_id": 2 }));
        (self.logical("wlans", &wlan).await.id.to_hex(), at)
    }

    /// A stored bundle plan restoring the WLAN, as an administrator asks for it.
    async fn draft(&self) -> String {
        let (target, at) = self.changed_wlan().await;
        let (status, created) = self
            .call(
                "POST",
                "/restores/bundles",
                ADMIN,
                Some(json!({ "logical_object_id": target, "at": at })),
            )
            .await;
        assert_eq!(status, 201, "{created}");
        assert_eq!(created["actions"].as_array().unwrap().len(), 1, "{created}");
        created["id"].as_str().unwrap().to_string()
    }

    async fn prepare(&self, draft: &str, body: Value) -> (u16, Value) {
        self.call(
            "POST",
            &format!("/restores/{draft}/prepare"),
            ADMIN,
            Some(body),
        )
        .await
    }

    async fn prepared(&self) -> String {
        let draft = self.draft().await;
        let (status, plan) = self
            .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
            .await;
        assert_eq!(status, 201, "{plan}");
        plan["id"].as_str().unwrap().to_string()
    }

    fn authorization<'a>(&'a self, hash: &'a HashKey) -> Authorization<'a> {
        Authorization {
            store: &self.store,
            vault: &self.vault,
            hash,
            mist: &self.endpoint,
            ttl_minutes: 15,
        }
    }
}

async fn world_with(approval_required: bool) -> Option<World> {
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
    let name = format!(
        "guardian_restore_execution_{}_{}",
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
    for (user, role, email) in [
        (ADMIN, "administrator", "admin@example.net"),
        (OTHER_ADMIN, "administrator", "other@example.net"),
        (OPERATOR, "operator", "operator@example.net"),
        (ENROLLED_ADMIN, "administrator", "enrolled@example.net"),
    ] {
        db.collection::<bson::Document>("users")
            .insert_one(doc! {
                "_id": ObjectId::parse_str(user).unwrap(), "created_at": now, "updated_at": now,
                "email": email, "display_name": role, "password_hash": "unused",
                "role": role, "is_active": true, "status": "active",
                "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
            })
            .await
            .unwrap();
    }
    db.collection::<bson::Document>("users")
        .update_one(
            doc! { "_id": ObjectId::parse_str(ENROLLED_ADMIN).unwrap() },
            doc! { "$set": { "totp": {
                "encrypted_secret": "unused", "confirmed_at": now, "recovery_code_hashes": [],
                "recovery_codes_viewed_at": null,
            } } },
        )
        .await
        .unwrap();
    let organization = ObjectId::new();
    let mist_org_id = format!(
        "5e0f3a41-0000-4000-8000-{:012x}",
        WORLDS.load(Ordering::SeqCst)
    );
    db.collection::<bson::Document>("organizations")
        .insert_one(doc! {
            "_id": organization, "created_at": now, "updated_at": now, "mist_org_id": &mist_org_id,
            "name": "Lab", "status": "verified", "encrypted_service_token": "unused",
            "service_token_last_four": "abcd",
            "approval_policy": { "enabled": approval_required, "require_for_organization_scope": true },
        })
        .await
        .unwrap();
    let state = Arc::new(MistState {
        org_id: mist_org_id,
        ..Default::default()
    });
    let fake = axum::Router::new().fallback({
        let state = state.clone();
        move |method: Method, uri: Uri, headers: HeaderMap, body: String| {
            mist(state.clone(), method, uri, headers, body)
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, fake).await.unwrap() });
    let endpoint = MistEndpoint {
        base_url_override: Some(origin),
        retry_unit: Duration::from_millis(1),
        use_proxy: false,
    };
    let vault = Vault::new(&settings.credential_encryption_key);
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: vault.clone(),
            queue: guardian_jobs::JobQueue::new(
                db,
                "restore-execution-test",
                Duration::from_secs(30),
            ),
            mist: endpoint.clone(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        vault,
        organization,
        mist: state,
        endpoint,
    })
}

async fn world() -> Option<World> {
    world_with(false).await
}

fn locations(body: &Value) -> Vec<(Value, String)> {
    body["detail"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| {
            (
                error["loc"].clone(),
                error["msg"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn the_credential_is_at_most_one_token_or_one_mist_sign_in() {
    let Some(world) = world().await else {
        return;
    };
    let draft = ObjectId::new().to_hex();
    let exactly_one = "Value error, Supply exactly one of administrator_token or mist_login";
    let (status, refused) = world
        .prepare(
            &draft,
            json!({ "administrator_token": GOOD_TOKEN, "mist_login": { "email": MIST_EMAIL, "password": "x" } }),
        )
        .await;
    assert_eq!(status, 422);
    assert_eq!(
        locations(&refused),
        vec![(json!(["body"]), exactly_one.into())]
    );
    let (status, refused) = world
        .prepare(&draft, json!({ "administrator_token": "mist-session:{}" }))
        .await;
    assert_eq!(status, 422);
    assert_eq!(
        locations(&refused),
        vec![(
            json!(["body"]),
            "Value error, Supply an API token, not an encoded session".into()
        )]
    );
    let (_, refused) = world
        .prepare(
            &draft,
            json!({ "administrator_token": "", "mist_login": "me" }),
        )
        .await;
    assert_eq!(
        locations(&refused),
        vec![
            (
                json!(["body", "administrator_token"]),
                "Value should have at least 1 item after validation, not 0".into()
            ),
            (
                json!(["body", "mist_login"]),
                "Input should be a valid dictionary or instance of MistLoginCredentials".into()
            ),
        ]
    );
    let (_, refused) = world
        .prepare(
            &draft,
            json!({ "mist_login": { "email": MIST_EMAIL, "two_factor": "" } }),
        )
        .await;
    let found: Vec<Value> = locations(&refused)
        .into_iter()
        .map(|(loc, _)| loc)
        .collect();
    assert_eq!(
        found,
        vec![
            json!(["body", "mist_login", "password"]),
            json!(["body", "mist_login", "two_factor"])
        ]
    );
    // A bad plan id is reported with the body's errors; a missing plan is a 404 once the request is valid.
    let (_, refused) = world
        .call("POST", "/restores/nope/prepare", ADMIN, Some(json!({})))
        .await;
    let found: Vec<Value> = locations(&refused)
        .into_iter()
        .map(|(loc, _)| loc)
        .collect();
    // Neither credential is a valid body: the stored service token is used then.
    assert_eq!(found, vec![json!(["path", "operation_id"])]);
    let (status, missing) = world
        .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(
        (status, missing["detail"].as_str()),
        (404, Some("Restore not found"))
    );
    // Only an administrator prepares or executes, before anything else is looked at.
    let (status, _) = world
        .call(
            "POST",
            &format!("/restores/{draft}/prepare"),
            OPERATOR,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, 403);
    let (status, _) = world
        .call(
            "POST",
            &format!("/restores/{draft}/execute"),
            OPERATOR,
            None,
        )
        .await;
    assert_eq!(status, 403);
    // An administrator enrolled in a second factor confirms it again first.
    for route in ["prepare", "execute"] {
        let (status, refused) = world
            .call(
                "POST",
                &format!("/restores/{draft}/{route}"),
                ENROLLED_ADMIN,
                Some(json!({})),
            )
            .await;
        assert_eq!(
            (status, refused["detail"].as_str()),
            (
                403,
                Some("Confirm your authenticator code again before continuing")
            )
        );
    }
    assert!(world.requests().is_empty());
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn preparing_backs_up_live_state_and_retains_the_session_on_the_new_plan() {
    let Some(world) = world().await else {
        return;
    };
    let draft = world.draft().await;
    let before = world.operation(&draft).await;
    // Mist now holds a WLAN that differs from history.
    world.live(
        "wlans",
        json!({ "id": id(2), "ssid": "Corp", "vlan_id": 2, "hide_ssid": true }),
    );
    let (status, plan) = world
        .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(status, 201, "{plan}");
    assert_eq!(plan["status"], "planned");
    assert_ne!(plan["id"].as_str().unwrap(), draft);
    assert_eq!(plan["credential_actor"], MIST_EMAIL);
    assert!(plan["prepared_until"].is_string());
    assert_eq!(
        plan["warnings"].as_array().unwrap().last().unwrap(),
        "A fresh pre-restore backup was captured. Review this new plan before executing it."
    );
    assert_eq!(
        plan["bundle"]["logical_object_id"],
        before
            .actions
            .iter()
            .find(|a| a.object_type == "wlans")
            .unwrap()
            .logical_object_id
            .to_hex()
    );

    // The backup is a closed manual manifest, with one new version for the WLAN that changed.
    let manifest = world
        .store
        .collection::<SnapshotManifest>()
        .find_one(doc! { "organization_id": world.organization })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan["baseline_snapshot_id"], manifest.id.to_hex());
    assert_eq!(
        (manifest.kind, manifest.status, manifest.active),
        (SnapshotKind::Manual, SnapshotStatus::Completed, false)
    );
    assert_eq!(
        (
            manifest.discovered_objects,
            manifest.created_versions,
            manifest.unchanged_objects
        ),
        (1, 1, 0)
    );
    let wlan = world.logical("wlans", &id(2)).await;
    let captured = world
        .store
        .collection::<ObjectVersion>()
        .find_one(doc! { "snapshot_id": manifest.id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(captured.logical_object_id, wlan.id);
    assert_eq!(captured.event, VersionEvent::Updated);
    assert_eq!(captured.version, 3);
    assert_eq!(captured.changed_fields, vec!["hide_ssid".to_string()]);
    assert_eq!(captured.actor.as_deref(), Some(MIST_EMAIL));
    assert_eq!(wlan.current_version, 3);

    // The new plan is judged against that backup, the draft is retired, and only the plan holds the session.
    let prepared = world.operation(plan["id"].as_str().unwrap()).await;
    let wlan_action = prepared
        .actions
        .iter()
        .find(|a| a.object_type == "wlans")
        .unwrap();
    assert_eq!(
        wlan_action.expected_current_hash.as_deref(),
        Some(captured.configuration_hash.as_str())
    );
    assert_eq!(prepared.requested_by, ObjectId::parse_str(ADMIN).unwrap());
    let retained = world
        .vault
        .decrypt_for_context(
            prepared.encrypted_delegated_credential.as_deref().unwrap(),
            &restore_context(&prepared.id.to_hex()),
        )
        .unwrap();
    assert_eq!(retained, GOOD_TOKEN);
    let retired = world.operation(&draft).await;
    assert_eq!(retired.status, RestoreStatus::Superseded);
    assert_eq!(retired.superseded_by, Some(prepared.id));
    assert!(retired.encrypted_delegated_credential.is_none());
    // Mist was read, never written, and the token's session was not signed out.
    assert!(
        world.requests().iter().all(|r| r.starts_with("GET ")),
        "{:?}",
        world.requests()
    );
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 0);

    // An unchanged object reuses its version, so preparing again moves no ids; a retired draft cannot be prepared.
    let (status, again) = world
        .prepare(
            plan["id"].as_str().unwrap(),
            json!({ "administrator_token": GOOD_TOKEN }),
        )
        .await;
    assert_eq!(status, 201, "{again}");
    let again = world.operation(again["id"].as_str().unwrap()).await;
    let second = world
        .store
        .collection::<SnapshotManifest>()
        .find_one(doc! { "_id": again.baseline_snapshot_id.unwrap() })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            second.discovered_objects,
            second.created_versions,
            second.unchanged_objects
        ),
        (1, 0, 1)
    );
    assert_eq!(
        world
            .store
            .collection::<ObjectVersion>()
            .count_documents(doc! { "logical_object_id": wlan.id })
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        guardian_server::approvals::plan_hash(&again.actions).unwrap(),
        guardian_server::approvals::plan_hash(&prepared.actions).unwrap()
    );
    let (status, refused) = world
        .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some("This plan was replaced by a newer prepared plan; open that plan instead")
        )
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_backup_that_cannot_be_trusted_refuses_and_signs_the_session_out() {
    let Some(world) = world().await else {
        return;
    };
    let draft = world.draft().await;
    let login = json!({ "mist_login": { "email": MIST_EMAIL, "password": "right" } });

    // The WLAN was deleted in Mist since the last backup.
    world.mist.live.lock().unwrap().clear();
    let (status, refused) = world.prepare(&draft, login.clone()).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some(
                "An object was created or deleted since backup; refresh organization history and rebuild the plan"
            )
        )
    );
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 1);
    let manifest = world
        .store
        .collection::<SnapshotManifest>()
        .find_one(doc! { "organization_id": world.organization })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (manifest.status, manifest.active),
        (SnapshotStatus::Failed, false)
    );
    assert_eq!(world.operation(&draft).await.status, RestoreStatus::Planned);
    assert_eq!(
        world
            .store
            .collection::<RestoreOperation>()
            .count_documents(doc! {})
            .await
            .unwrap(),
        1
    );

    // Mist masked a secret the administrator should see.
    world.live(
        "wlans",
        json!({ "id": id(2), "ssid": "Corp", "vlan_id": 2, "auth": { "type": "psk", "psk": "********" } }),
    );
    let (status, refused) = world.prepare(&draft, login.clone()).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some(
                "The administrator response contains unavailable secrets; a recoverable backup cannot be made"
            )
        )
    );
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 2);

    // A read-only credential, a refused sign-in and an owed second factor never back anything up.
    let (status, refused) = world
        .prepare(&draft, json!({ "administrator_token": READ_TOKEN }))
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some("A Mist administrator credential with write access is required")
        )
    );
    let (status, refused) = world
        .prepare(
            &draft,
            json!({ "mist_login": { "email": MIST_EMAIL, "password": "wrong" } }),
        )
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (422, Some("Mist rejected the login or multi-factor code"))
    );
    let (status, refused) = world
        .prepare(
            &draft,
            json!({ "mist_login": { "email": MIST_EMAIL, "password": "needs-mfa" } }),
        )
        .await;
    assert_eq!(status, 409);
    assert_eq!(refused["detail"]["code"], "mist_mfa_required");
    assert_eq!(
        world
            .store
            .collection::<SnapshotManifest>()
            .count_documents(doc! {})
            .await
            .unwrap(),
        2
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn only_a_bundle_plan_that_is_not_running_and_alone_is_prepared() {
    let Some(world) = world().await else {
        return;
    };
    let draft = world.draft().await;
    let token = json!({ "administrator_token": GOOD_TOKEN });

    // Another restore of the organization is queued: refused before Mist is asked anything.
    let other = ObjectId::new();
    let mut queued = world.operation(&draft).await;
    queued.id = other;
    queued.status = RestoreStatus::Queued;
    world
        .store
        .collection::<RestoreOperation>()
        .insert_one(&queued)
        .await
        .unwrap();
    let (status, refused) = world.prepare(&draft, token.clone()).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("Another restore is running for this organization")
        )
    );
    assert!(world.requests().is_empty());
    world
        .store
        .collection::<RestoreOperation>()
        .delete_one(doc! { "_id": other })
        .await
        .unwrap();

    // A plan Python's planner built has no bundle to rebuild here.
    world
        .store
        .raw("restore_operation_state")
        .update_one(
            doc! { "operation_id": ObjectId::parse_str(&draft).unwrap() },
            doc! { "$unset": { "bundle": "" } },
        )
        .await
        .unwrap();
    let (status, refused) = world.prepare(&draft, token.clone()).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some(
                "This plan was not built from a restore bundle; plan the restore again to prepare it here"
            )
        )
    );

    // A compensation plan keeps its original safety backup.
    world
        .store
        .raw("restore_operation_state")
        .update_one(
            doc! { "operation_id": ObjectId::parse_str(&draft).unwrap() },
            doc! { "$set": { "compensates_operation_id": ObjectId::new() } },
        )
        .await
        .unwrap();
    let (status, refused) = world.prepare(&draft, token.clone()).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("Compensation must use its original safety backup")
        )
    );

    // A running or applied plan cannot be prepared.
    for status_now in [RestoreStatus::Running, RestoreStatus::Completed] {
        world
            .store
            .raw("restore_operations")
            .update_one(
                doc! { "_id": ObjectId::parse_str(&draft).unwrap() },
                doc! { "$set": { "status": status_now.as_str() } },
            )
            .await
            .unwrap();
        world
            .store
            .raw("restore_operation_state")
            .update_one(
                doc! { "operation_id": ObjectId::parse_str(&draft).unwrap() },
                doc! { "$set": { "compensates_operation_id": null } },
            )
            .await
            .unwrap();
        let (status, refused) = world.prepare(&draft, token.clone()).await;
        assert_eq!(
            (status, refused["detail"].as_str()),
            (
                422,
                Some("This restore cannot be prepared while it is running or already applied")
            )
        );
    }
    assert!(world.requests().is_empty());
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn an_approval_follows_the_prepared_plan_only_when_the_backup_changed_nothing() {
    let Some(world) = world_with(true).await else {
        return;
    };
    let token = json!({ "administrator_token": GOOD_TOKEN });
    let draft = world.draft().await;
    let (status, first) = world.prepare(&draft, token.clone()).await;
    assert_eq!(status, 201, "{first}");
    let first = first["id"].as_str().unwrap().to_string();
    // Without an approval in force the prepared plan does not execute.
    let (status, refused) = world
        .call("POST", &format!("/restores/{first}/execute"), ADMIN, None)
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("This restore requires approval by a second administrator before execution")
        )
    );
    let (status, asked) = world
        .call(
            "POST",
            "/approvals",
            ADMIN,
            Some(json!({ "restore_operation_id": first })),
        )
        .await;
    assert_eq!(status, 201, "{asked}");
    let approval = ObjectId::parse_str(asked["id"].as_str().unwrap()).unwrap();
    let (status, decided) = world
        .call(
            "POST",
            &format!("/approvals/{approval}/approve"),
            OTHER_ADMIN,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, 200, "{decided}");

    // A backup that changes nothing the plan does: the approval moves to the new plan.
    let (status, second) = world.prepare(&first, token.clone()).await;
    assert_eq!(status, 201, "{second}");
    assert_eq!(second["approval"]["id"], approval.to_hex());
    assert_eq!(second["approval"]["status"], "approved");
    let carried = world
        .store
        .collection::<RestoreApproval>()
        .find_one(doc! { "_id": approval })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        carried.restore_operation_id.to_hex(),
        second["id"].as_str().unwrap()
    );

    // Mist already holds the restored WLAN: nothing is left to write, so the approval does not apply, and a plan
    // with nothing to run keeps no session.
    world.live(
        "wlans",
        json!({ "id": id(2), "ssid": "Corp", "vlan_id": 1 }),
    );
    let (status, third) = world
        .prepare(second["id"].as_str().unwrap(), token.clone())
        .await;
    assert_eq!(status, 201, "{third}");
    assert_eq!(third["actions"], json!([]));
    assert_eq!(third["approval"], Value::Null);
    assert_eq!(
        third["warnings"].as_array().unwrap().last().unwrap(),
        "The fresh backup changed what this restore would do, so the approval of the earlier plan does not apply; request approval for this plan"
    );
    let invalidated = world
        .store
        .collection::<RestoreApproval>()
        .find_one(doc! { "_id": approval })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(invalidated.status, ApprovalStatus::Invalidated);
    let third = world.operation(third["id"].as_str().unwrap()).await;
    assert!(third.encrypted_delegated_credential.is_none());
    assert!(third.delegated_credential_expires_at.is_none());
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn executing_queues_the_prepared_plan_with_the_session_its_backup_retained() {
    let Some(world) = world().await else {
        return;
    };
    let draft = world.draft().await;
    let (status, refused) = world
        .call("POST", &format!("/restores/{draft}/execute"), ADMIN, None)
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("Prepare a fresh backup of this plan before executing it")
        )
    );
    let (_, plan) = world
        .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    let plan = plan["id"].as_str().unwrap().to_string();
    let (status, refused) = world
        .call(
            "POST",
            &format!("/restores/{plan}/execute"),
            OTHER_ADMIN,
            None,
        )
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            403,
            Some("Only the administrator who prepared this plan can use its session")
        )
    );
    let before = world.operation(&plan).await;
    let (status, queued) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!(status, 202, "{queued}");
    assert_eq!(queued["status"], "queued");
    let task_id = queued["task_id"].as_str().unwrap().to_string();
    assert_eq!(
        uuid::Uuid::parse_str(&task_id).unwrap().get_version_num(),
        4
    );
    let reserved = world.operation(&plan).await;
    assert_eq!(reserved.status, RestoreStatus::Queued);
    // The prepared session keeps its expiry; it is encrypted again for this plan.
    assert_eq!(
        reserved.delegated_credential_expires_at,
        before.delegated_credential_expires_at
    );
    assert_eq!(
        world
            .vault
            .decrypt_for_context(
                reserved.encrypted_delegated_credential.as_deref().unwrap(),
                &restore_context(&plan),
            )
            .unwrap(),
        GOOD_TOKEN
    );
    let job = world
        .store
        .raw(guardian_jobs::queue::COLLECTION)
        .find_one(doc! { "kind": "restores.execute" })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        job.get_document("payload").unwrap(),
        &doc! { "operation_id": &plan, "task_id": &task_id }
    );
    assert_eq!(job.get_i32("max_attempts").unwrap(), 1);

    // A plan already queued is not authorized again.
    let (status, refused) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (422, Some("Restore operation is not awaiting execution"))
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn execution_refuses_an_expired_session_and_a_plan_changed_after_review() {
    let Some(world) = world().await else {
        return;
    };
    let plan = world.prepared().await;
    let plan_id = ObjectId::parse_str(&plan).unwrap();
    world
        .store
        .raw("restore_operations")
        .update_one(doc! { "_id": plan_id }, doc! { "$set": { "delegated_credential_expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() - 1000) } })
        .await
        .unwrap();
    let (status, refused) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some("The prepared session expired; capture a fresh backup and review a new plan")
        )
    );

    let plan = world.prepared().await;
    let plan_id = ObjectId::parse_str(&plan).unwrap();
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": plan_id },
            doc! { "$set": { "actions.0.protected_configuration.vlan_id": 7 } },
        )
        .await
        .unwrap();
    let (status, refused) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("This restore plan changed after it was reviewed; create a new plan")
        )
    );
    world
        .store
        .raw("restore_operation_state")
        .delete_one(doc! { "operation_id": plan_id })
        .await
        .unwrap();
    let (status, refused) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("This restore plan has no reviewed plan record; create a new plan")
        )
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_reservation_is_one_conditional_update_and_release_takes_only_its_own_task() {
    let Some(world) = world().await else {
        return;
    };
    let plan = world.prepared().await;
    let hash = HashKey::derive(&world.settings.credential_encryption_key);
    let authorization = world.authorization(&hash);
    let organization = world
        .store
        .collection::<guardian_store::documents::organization::Organization>()
        .find_one(doc! { "_id": world.organization })
        .await
        .unwrap()
        .unwrap();
    let operation = world.operation(&plan).await;
    let credential = authorization.prepared_credential(&operation).unwrap();
    let reserved = authorization
        .reserve(&organization, &operation, &credential, "task-1", true)
        .await
        .unwrap();
    assert_eq!(
        (reserved.status, reserved.task_id.as_deref()),
        (RestoreStatus::Queued, Some("task-1"))
    );
    // The same plan, read before the first reservation, loses the race.
    let lost = authorization
        .reserve(&organization, &operation, &credential, "task-2", true)
        .await
        .unwrap_err();
    assert_eq!(
        lost.to_string(),
        "Restore operation was authorized by another request"
    );
    // A prepared session that expired after it was read is not used.
    authorization.release(operation.id, "task-1").await.unwrap();
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": operation.id },
            doc! { "$set": {
                "encrypted_delegated_credential": operation.encrypted_delegated_credential.as_deref(),
                "delegated_credential_expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() - 1000),
            } },
        )
        .await
        .unwrap();
    let expired = authorization
        .reserve(&organization, &operation, &credential, "task-9", true)
        .await
        .unwrap_err();
    assert_eq!(
        expired.to_string(),
        "Restore operation was authorized by another request"
    );
    authorization
        .reserve(&organization, &operation, &credential, "task-1", false)
        .await
        .unwrap();
    // Another task's release changes nothing; this task's puts the plan back without its credential.
    authorization.release(operation.id, "task-2").await.unwrap();
    assert_eq!(world.operation(&plan).await.status, RestoreStatus::Queued);
    authorization.release(operation.id, "task-1").await.unwrap();
    let released = world.operation(&plan).await;
    assert_eq!(released.status, RestoreStatus::Planned);
    assert!(released.encrypted_delegated_credential.is_none());
    assert!(released.delegated_credential_expires_at.is_none());
    assert!(released.task_id.is_none());

    // A fresh credential gets its own expiry.
    let session = "mist-session:{\"cookie\": \"csrftoken=c1; sessionid=s1\", \"csrf\": \"c1\", \"origin\": \"x\"}";
    let fresh = authorization
        .reserve(&organization, &operation, session, "task-3", false)
        .await
        .unwrap();
    assert_eq!(fresh.status, RestoreStatus::Queued);
    let ttl = fresh
        .delegated_credential_expires_at
        .unwrap()
        .timestamp_millis()
        - DateTime::now().timestamp_millis();
    assert!((14 * 60_000..=15 * 60_000).contains(&ttl), "{ttl}");
    // A fresh session a failed reservation was given is signed out; the prepared one is not.
    let refused = authorization
        .reserve(&organization, &operation, session, "task-4", false)
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Restore operation was authorized by another request"
    );
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 1);
    authorization
        .reserve(&organization, &operation, &credential, "task-5", true)
        .await
        .unwrap_err();
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 1);
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_plan_with_a_masked_secret_or_preflight_errors_is_never_authorized() {
    let Some(world) = world().await else {
        return;
    };
    let plan = world.prepared().await;
    let hash = HashKey::derive(&world.settings.credential_encryption_key);
    let authorization = world.authorization(&hash);
    let mut operation = world.operation(&plan).await;
    let wlan = operation
        .actions
        .iter()
        .position(|a| a.object_type == "wlans")
        .unwrap();
    operation.actions[wlan]
        .protected_configuration
        .insert("auth", doc! { "type": "psk", "psk": "*****" });
    let refused = authorization
        .check_authorizable(&operation)
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Corp requires unavailable secret values: auth.psk"
    );
    // A delete sends no configuration, so its mask never reaches Mist; a type the registry lacks is refused.
    let mut deleting = operation.clone();
    deleting.actions[wlan].action = guardian_store::documents::restore::RestoreActionType::Delete;
    authorization.check_authorizable(&deleting).await.unwrap();
    deleting.actions[wlan].object_type = "nonsense".into();
    deleting.actions[wlan].action = guardian_store::documents::restore::RestoreActionType::Update;
    let refused = authorization
        .check_authorizable(&deleting)
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Unsupported restore type: org:nonsense"
    );
    operation.preflight_errors.push("Corp: something".into());
    let refused = authorization
        .check_authorizable(&operation)
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Restore plan has unresolved preflight errors"
    );
    operation.status = RestoreStatus::Failed;
    let refused = authorization
        .check_authorizable(&operation)
        .await
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "Restore operation is not awaiting execution"
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn the_execution_job_runs_the_reserved_plan_once() {
    let Some(world) = world().await else {
        return;
    };
    let plan = world.prepared().await;
    let (status, queued) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!(status, 202, "{queued}");
    let job = world
        .store
        .raw(guardian_jobs::queue::COLLECTION)
        .find_one(doc! { "kind": "restores.execute" })
        .await
        .unwrap()
        .unwrap();
    let handler = guardian_server::restore_executor::execute_handler(
        guardian_server::restore_executor::ExecuteJob {
            store: world.store.clone(),
            vault: world.vault.clone(),
            hash: HashKey::derive(&world.settings.credential_encryption_key),
            endpoint: world.endpoint.clone(),
            queue: guardian_jobs::JobQueue::new(
                world.store.database(),
                "restore-execution-test",
                Duration::from_secs(30),
            ),
            lease_ttl: Duration::from_secs(900),
        },
    );
    let claimed = |payload: bson::Document| guardian_jobs::queue::ClaimedJob {
        id: job.get_object_id("_id").unwrap(),
        kind: "restores.execute".into(),
        payload,
        attempts: 1,
        max_attempts: 1,
    };
    let cancel = tokio_util::sync::CancellationToken::new;
    handler(
        claimed(job.get_document("payload").unwrap().clone()),
        cancel(),
    )
    .await
    .unwrap();
    let ran = world.operation(&plan).await;
    assert!(
        !matches!(
            ran.status,
            RestoreStatus::Queued | RestoreStatus::Running | RestoreStatus::Failed
        ),
        "{:?} {:?}",
        ran.status,
        ran.actions
    );
    assert!(ran.encrypted_delegated_credential.is_none());
    assert_eq!(
        world.mist.live.lock().unwrap()[&("wlans".to_string(), id(2))]["vlan_id"],
        1
    );
    // A second delivery finds nothing queued and writes nothing; a payload without a plan is refused.
    let writes = || {
        world
            .requests()
            .iter()
            .filter(|r| r.starts_with("PUT "))
            .count()
    };
    assert_eq!(writes(), 1);
    let again = handler(
        claimed(job.get_document("payload").unwrap().clone()),
        cancel(),
    )
    .await;
    assert!(again.is_err());
    assert_eq!(writes(), 1);
    let refused = handler(claimed(doc! {}), cancel()).await.unwrap_err();
    assert_eq!(refused.message, "job payload has no operation_id");
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_mist_sign_in_session_is_kept_only_for_a_plan_that_can_run() {
    let Some(world) = world().await else {
        return;
    };
    let login = json!({ "mist_login": { "email": MIST_EMAIL, "password": "right" } });
    let draft = world.draft().await;
    let (status, plan) = world.prepare(&draft, login.clone()).await;
    assert_eq!(status, 201, "{plan}");
    let plan = world.operation(plan["id"].as_str().unwrap()).await;
    let retained = world
        .vault
        .decrypt_for_context(
            plan.encrypted_delegated_credential.as_deref().unwrap(),
            &restore_context(&plan.id.to_hex()),
        )
        .unwrap();
    assert!(
        retained.starts_with("mist-session:{\"cookie\": \""),
        "a session, never the password"
    );
    assert!(!retained.contains("right"));
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 0);
    // Preparing again retires the plan and signs the session it held out.
    let (status, _) = world
        .prepare(
            &plan.id.to_hex(),
            json!({ "administrator_token": GOOD_TOKEN }),
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 1);
    assert!(
        world
            .operation(&plan.id.to_hex())
            .await
            .encrypted_delegated_credential
            .is_none()
    );

    // A prepared session is not signed out when its reservation fails, but is when a queued task is released.
    let (_, plan) = world.prepare(&draft_of(&world).await, login.clone()).await;
    let plan = world.operation(plan["id"].as_str().unwrap()).await;
    let hash = HashKey::derive(&world.settings.credential_encryption_key);
    let authorization = world.authorization(&hash);
    let organization = organization_of(&world).await;
    let session = authorization.prepared_credential(&plan).unwrap();
    let reserved = authorization
        .reserve(&organization, &plan, &session, "task-1", true)
        .await
        .unwrap();
    assert_eq!(reserved.credential_actor.as_deref(), Some(MIST_EMAIL));
    authorization
        .reserve(&organization, &plan, &session, "task-2", true)
        .await
        .unwrap_err();
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 1);
    authorization.release(plan.id, "task-1").await.unwrap();
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 2);

    // A plan with a preflight error cannot run, so the session it was prepared with is signed out.
    let Some(world) = world_with(false).await else {
        return;
    };
    let wlan = id(2);
    world
        .capture(
            "wlans",
            json!({ "id": wlan, "ssid": "Corp", "auth": { "type": "psk", "psk": "********" } }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let at = DateTime::now().try_to_rfc3339_string().unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    world
        .capture(
            "wlans",
            json!({ "id": wlan, "ssid": "Corp", "auth": { "type": "open" } }),
        )
        .await;
    world.live(
        "wlans",
        json!({ "id": wlan, "ssid": "Corp", "auth": { "type": "open" } }),
    );
    let target = world.logical("wlans", &wlan).await.id.to_hex();
    let (status, draft) = world
        .call(
            "POST",
            "/restores/bundles",
            ADMIN,
            Some(json!({ "logical_object_id": target, "at": at })),
        )
        .await;
    assert_eq!(status, 201, "{draft}");
    let (status, plan) = world.prepare(draft["id"].as_str().unwrap(), login).await;
    assert_eq!(status, 201, "{plan}");
    assert_eq!(
        plan["preflight_errors"],
        json!(["Corp requires unavailable secret values: auth.psk"])
    );
    let plan = world.operation(plan["id"].as_str().unwrap()).await;
    assert!(plan.encrypted_delegated_credential.is_none());
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 1);
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn nothing_under_a_deleted_site_is_read_back() {
    let Some(world) = world().await else {
        return;
    };
    let site = id(10);
    world
        .capture("sites", json!({ "id": site, "name": "Paris" }))
        .await;
    world
        .capture_site(&site, "wlans", json!({ "id": id(11), "ssid": "Shop" }))
        .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("sites").await;
    let target = world.logical("sites", &site).await.id.to_hex();
    let (status, draft) = world
        .call(
            "POST",
            "/restores/bundles",
            ADMIN,
            Some(json!({ "logical_object_id": target })),
        )
        .await;
    assert_eq!(status, 201, "{draft}");
    let (status, plan) = world
        .prepare(
            draft["id"].as_str().unwrap(),
            json!({ "administrator_token": GOOD_TOKEN }),
        )
        .await;
    assert_eq!(status, 201, "{plan}");
    let manifest = world
        .store
        .collection::<SnapshotManifest>()
        .find_one(doc! { "organization_id": world.organization })
        .await
        .unwrap()
        .unwrap();
    assert!(manifest.discovered_objects >= 2, "{manifest:?}");
    assert_eq!(manifest.unchanged_objects, manifest.discovered_objects);
    // The site itself is read, at its own path, to confirm it is still deleted; nothing under it is.
    let reads: Vec<String> = world
        .requests()
        .into_iter()
        .filter(|request| request.contains("/sites/"))
        .collect();
    assert_eq!(reads, [format!("GET /api/v1/sites/{site}")]);
    world.store.database().drop().await.unwrap();
}

async fn organization_of(world: &World) -> guardian_store::documents::organization::Organization {
    world
        .store
        .collection::<guardian_store::documents::organization::Organization>()
        .find_one(doc! { "_id": world.organization })
        .await
        .unwrap()
        .unwrap()
}

/// A new bundle draft restoring the WLAN captured earlier in this world.
async fn draft_of(world: &World) -> String {
    let target = world.logical("wlans", &id(2)).await.id.to_hex();
    let first = world
        .store
        .collection::<ObjectVersion>()
        .find_one(doc! { "logical_object_id": ObjectId::parse_str(&target).unwrap(), "version": 1 })
        .await
        .unwrap()
        .unwrap();
    let at = DateTime::from_millis(first.observed_at.timestamp_millis() + 1)
        .try_to_rfc3339_string()
        .unwrap();
    let (status, created) = world
        .call(
            "POST",
            "/restores/bundles",
            ADMIN,
            Some(json!({ "logical_object_id": target, "at": at })),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    created["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_restore_that_started_is_never_retired_by_a_preparation() {
    let Some(world) = world().await else {
        return;
    };
    let draft = world.draft().await;
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": ObjectId::parse_str(&draft).unwrap() },
            doc! { "$set": { "status": "failed", "started_at": DateTime::now() } },
        )
        .await
        .unwrap();
    let (status, plan) = world
        .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(status, 201, "{plan}");
    let failed = world.operation(&draft).await;
    assert_eq!(
        (failed.status, failed.superseded_by),
        (RestoreStatus::Failed, None)
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn every_masked_secret_of_an_action_is_named_in_order() {
    let Some(world) = world().await else {
        return;
    };
    let plan = world.prepared().await;
    let mut operation = world.operation(&plan).await;
    let servers: Vec<bson::Document> = (0..11).map(|_| doc! { "secret": "***" }).collect();
    operation.actions[0]
        .protected_configuration
        .insert("auth_servers", servers);
    let errors = guardian_server::restore_authorization::unavailable_secret_errors(
        &operation.actions,
        &world.vault,
    );
    // Sorted as text, as Python sorts the formatted paths: 10 comes before 2.
    let mut paths: Vec<String> = (0..11)
        .map(|i| format!("auth_servers.{i}.secret"))
        .collect();
    paths.sort();
    assert_eq!(
        errors,
        vec![format!(
            "Corp requires unavailable secret values: {}",
            paths.join(", ")
        )]
    );
    world.store.database().drop().await.unwrap();
}

// ------------------------------------------------------------------------------------------- compensation

use guardian_store::documents::restore::{
    RestoreAction, RestoreActionReason, RestoreActionStatus, RestoreActionType,
    RestoreOperationStateRecord, SafetySnapshotEntry,
};
use guardian_store::documents::snapshot::ObjectScope;

/// One action of a failed restore, as the executor left it.
fn applied(
    logical: &LogicalObject,
    source: ObjectId,
    order: i64,
    action: RestoreActionType,
    configuration: bson::Document,
) -> RestoreAction {
    RestoreAction {
        logical_object_id: logical.id,
        source_version_id: source,
        baseline_version_id: None,
        order,
        action,
        scope: ObjectScope::Org,
        object_type: logical.object_type.clone(),
        object_name: logical.name.clone(),
        current_mist_id: logical.current_mist_id.clone(),
        site_mist_id: None,
        protected_configuration: configuration,
        expected_current_hash: None,
        depends_on: Vec::new(),
        reference_remap: Default::default(),
        reason: RestoreActionReason::Restore,
        status: RestoreActionStatus::Completed,
        resulting_mist_id: None,
        error: None,
        outcome_unknown: false,
        compensates_action_order: None,
        applied_hash: Some(format!("applied-{order}")),
        written_configuration: None,
        resulting_site_mist_id: None,
    }
}

fn entry(
    action: &RestoreAction,
    existed: bool,
    configuration: bson::Document,
    pre_version_id: Option<ObjectId>,
) -> SafetySnapshotEntry {
    SafetySnapshotEntry {
        logical_object_id: action.logical_object_id,
        order: action.order,
        action: action.action,
        scope: action.scope,
        object_type: action.object_type.clone(),
        object_name: action.object_name.clone(),
        mist_object_id: action.current_mist_id.clone(),
        site_mist_id: None,
        existed,
        configuration,
        configuration_hash: None,
        pre_version_id,
    }
}

impl World {
    async fn version(&self, logical: &LogicalObject, version: i64) -> ObjectVersion {
        self.store
            .collection::<ObjectVersion>()
            .find_one(doc! { "logical_object_id": logical.id, "version": version })
            .await
            .unwrap()
            .unwrap()
    }

    /// A restore that failed after writing: it recreated a template under a new id, put a WLAN back on it and
    /// deleted a device profile; its last action never ran.
    async fn failed_restore(&self) -> (String, Vec<RestoreAction>) {
        self.changed_wlan().await;
        self.capture("templates", json!({ "id": id(5), "name": "Corp" }))
            .await;
        self.capture(
            "deviceprofiles",
            json!({ "id": id(6), "name": "AP", "type": "ap" }),
        )
        .await;
        let (wlan, template, profile) = (
            self.logical("wlans", &id(2)).await,
            self.logical("templates", &id(5)).await,
            self.logical("deviceprofiles", &id(6)).await,
        );
        let (wlan_v1, wlan_v2) = (self.version(&wlan, 1).await, self.version(&wlan, 2).await);
        let profile_v1 = self.version(&profile, 1).await;
        let template_v1 = self.version(&template, 1).await;
        let mut created = applied(
            &template,
            template_v1.id,
            0,
            RestoreActionType::Create,
            doc! { "name": "Corp" },
        );
        created.resulting_mist_id = Some("new-template".into());
        let updated = applied(
            &wlan,
            wlan_v1.id,
            1,
            RestoreActionType::Update,
            doc! { "id": id(2), "ssid": "Corp", "vlan_id": 1, "template_id": id(5) },
        );
        let deleted = applied(
            &profile,
            profile_v1.id,
            2,
            RestoreActionType::Delete,
            doc! {},
        );
        let mut never = applied(&wlan, wlan_v1.id, 3, RestoreActionType::Update, doc! {});
        never.status = RestoreActionStatus::Failed;
        never.applied_hash = None;
        let actions = vec![created, updated, deleted, never];
        let snapshot = vec![
            entry(&actions[0], false, doc! { "name": "Corp" }, None),
            entry(
                &actions[1],
                true,
                doc! { "id": id(2), "ssid": "Corp", "vlan_id": 2 },
                Some(wlan_v2.id),
            ),
            entry(
                &actions[2],
                true,
                doc! { "id": id(6), "name": "AP", "type": "ap" },
                Some(profile_v1.id),
            ),
        ];
        self.store_failed(actions, snapshot).await
    }

    async fn store_failed(
        &self,
        actions: Vec<RestoreAction>,
        snapshot: Vec<SafetySnapshotEntry>,
    ) -> (String, Vec<RestoreAction>) {
        let now = DateTime::now();
        let operation = RestoreOperation {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            organization_id: self.organization,
            requested_by: ObjectId::parse_str(OTHER_ADMIN).unwrap(),
            mode: guardian_store::documents::restore::RestoreMode::NonDestructive,
            include_dependencies: true,
            requested_version_ids: Vec::new(),
            baseline_snapshot_id: Some(ObjectId::new()),
            superseded_by: None,
            target_at: now,
            status: RestoreStatus::CompensationAvailable,
            actions: actions.clone(),
            warnings: Vec::new(),
            preflight_errors: Vec::new(),
            credential_actor: None,
            encrypted_delegated_credential: None,
            delegated_credential_expires_at: None,
            started_at: Some(now),
            completed_at: Some(now),
            failure_action_order: Some(3),
            task_id: None,
            dismissed_at: None,
            dismissed_by: None,
        };
        self.store
            .collection::<RestoreOperation>()
            .insert_one(&operation)
            .await
            .unwrap();
        self.store
            .collection::<RestoreOperationStateRecord>()
            .insert_one(&RestoreOperationStateRecord {
                id: ObjectId::new(),
                created_at: now,
                updated_at: now,
                organization_id: self.organization,
                operation_id: operation.id,
                plan_hash: guardian_server::approvals::plan_hash(&actions).unwrap(),
                triggered_rules: Vec::new(),
                safety_snapshot: snapshot
                    .iter()
                    .map(|e| bson::to_document(e).unwrap())
                    .collect(),
                verification: None,
                compensates_operation_id: None,
                compensation_operation_id: None,
                bundle: None,
            })
            .await
            .unwrap();
        (operation.id.to_hex(), actions)
    }

    async fn compensate(&self, restore: &str) -> (u16, Value) {
        self.call(
            "POST",
            &format!("/restores/{restore}/compensation"),
            ADMIN,
            None,
        )
        .await
    }

    async fn record_of(&self, operation: &str) -> RestoreOperationStateRecord {
        self.store
            .collection::<RestoreOperationStateRecord>()
            .find_one(doc! { "operation_id": ObjectId::parse_str(operation).unwrap() })
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn a_compensation_reverses_every_applied_write_newest_first() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, original) = world.failed_restore().await;
    let (status, _) = world
        .call(
            "POST",
            &format!("/restores/{restore}/compensation"),
            OPERATOR,
            None,
        )
        .await;
    assert_eq!(status, 403);
    let (status, missing) = world.compensate(&ObjectId::new().to_hex()).await;
    assert_eq!(
        (status, missing["detail"].as_str()),
        (404, Some("Restore not found"))
    );

    let (status, plan) = world.compensate(&restore).await;
    assert_eq!(status, 201, "{plan}");
    assert_eq!(plan["status"], "planned");
    assert_eq!(plan["include_dependencies"], false);
    assert_eq!(plan["compensation_available"], false);
    assert_eq!(
        plan["warnings"],
        json!([format!(
            "Compensating plan for restore {restore}: reverses 3 applied actions in reverse dependency order"
        )])
    );
    let compensation = world.operation(plan["id"].as_str().unwrap()).await;
    assert_eq!(
        compensation.requested_by,
        ObjectId::parse_str(ADMIN).unwrap()
    );
    // Order, action, target, the action it reverses, and the hash it expects to find.
    type Step<'a> = (
        i64,
        RestoreActionType,
        &'a str,
        Option<i64>,
        Option<&'a str>,
    );
    let steps: Vec<Step> = compensation
        .actions
        .iter()
        .map(|a| {
            (
                a.order,
                a.action,
                a.current_mist_id.as_str(),
                a.compensates_action_order,
                a.expected_current_hash.as_deref(),
            )
        })
        .collect();
    let (wlan_id, profile_id) = (id(2), id(6));
    assert_eq!(
        steps,
        vec![
            (
                0,
                RestoreActionType::Create,
                profile_id.as_str(),
                Some(2),
                None
            ),
            (
                1,
                RestoreActionType::Update,
                wlan_id.as_str(),
                Some(1),
                Some("applied-1")
            ),
            (
                2,
                RestoreActionType::Delete,
                "new-template",
                Some(0),
                Some("applied-0")
            ),
        ]
    );
    // The WLAN goes back to the version the snapshot describes, the profile is recreated as it was, and the
    // recreated template is deleted with nothing to send.
    let wlan = world.logical("wlans", &id(2)).await;
    let wlan_v2 = world.version(&wlan, 2).await;
    assert_eq!(compensation.actions[1].source_version_id, wlan_v2.id);
    assert_eq!(
        compensation.actions[1].protected_configuration,
        wlan_v2.configuration
    );
    assert_eq!(compensation.actions[2].protected_configuration, doc! {});
    assert_eq!(
        compensation.actions[2].source_version_id,
        original[0].source_version_id
    );
    assert!(
        compensation
            .actions
            .iter()
            .all(|a| !a.outcome_unknown && a.depends_on.is_empty())
    );
    assert!(compensation.preflight_errors.is_empty());
    // Both plans name each other, and the plan is reviewed like any other.
    let record = world.record_of(&compensation.id.to_hex()).await;
    assert_eq!(
        record.compensates_operation_id.map(|id| id.to_hex()),
        Some(restore.clone())
    );
    assert_eq!(
        record.plan_hash,
        guardian_server::approvals::plan_hash(&compensation.actions).unwrap()
    );
    assert_eq!(
        world.record_of(&restore).await.compensation_operation_id,
        Some(compensation.id)
    );

    // Asked again, the plan still awaiting review is returned rather than planned twice.
    let (status, again) = world.compensate(&restore).await;
    assert_eq!(status, 201);
    assert_eq!(again["id"], plan["id"]);
    assert_eq!(
        world
            .store
            .collection::<RestoreOperation>()
            .count_documents(doc! { "organization_id": world.organization })
            .await
            .unwrap(),
        2
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn only_a_restore_with_applied_writes_and_a_snapshot_is_compensated() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, mut actions) = world.failed_restore().await;
    let id_of = |text: &str| ObjectId::parse_str(text).unwrap();
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": id_of(&restore) },
            doc! { "$set": { "status": "completed" } },
        )
        .await
        .unwrap();
    let (status, refused) = world.compensate(&restore).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (409, Some("This restore has nothing to compensate"))
    );

    let entries = world.record_of(&restore).await.safety_snapshot;
    for action in &mut actions {
        action.status = RestoreActionStatus::Failed;
    }
    let (nothing, _) = world
        .store_failed(
            actions.clone(),
            entries
                .iter()
                .map(|e| bson::from_document(e.clone()).unwrap())
                .collect(),
        )
        .await;
    let (status, refused) = world.compensate(&nothing).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("This restore applied no changes, so there is nothing to reverse")
        )
    );
    let (unsnapshotted, _) = world.store_failed(actions, Vec::new()).await;
    let (status, refused) = world.compensate(&unsnapshotted).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some(
                "No safety snapshot was captured for this restore, so it cannot be reversed automatically"
            )
        )
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_write_mist_never_confirmed_is_reversed_with_care_or_left_to_a_person() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, mut actions) = world.failed_restore().await;
    let snapshot: Vec<SafetySnapshotEntry> = world
        .record_of(&restore)
        .await
        .safety_snapshot
        .iter()
        .map(|e| bson::from_document(e.clone()).unwrap())
        .collect();
    // The template create and the WLAN update may have reached Mist without an answer.
    for index in [0, 1] {
        actions[index].status = RestoreActionStatus::Failed;
        actions[index].outcome_unknown = true;
        actions[index].resulting_mist_id = None;
    }
    let (unsure, _) = world.store_failed(actions.clone(), snapshot.clone()).await;
    let (status, plan) = world.compensate(&unsure).await;
    assert_eq!(status, 201, "{plan}");
    assert_eq!(
        plan["warnings"],
        json!([
            format!(
                "Compensating plan for restore {unsure}: reverses 2 actions in reverse dependency order; 1 of them may never have been applied"
            ),
            "Corp was not confirmed, so its reversal cannot check for changes made since",
            "Corp may have been created in Mist before the worker lost contact; check for it and delete it manually if it exists",
        ])
    );
    let compensation = world.operation(plan["id"].as_str().unwrap()).await;
    let update = &compensation.actions[1];
    assert_eq!(
        (
            update.action,
            update.outcome_unknown,
            update.expected_current_hash.as_deref()
        ),
        (RestoreActionType::Update, true, None)
    );

    // A restore whose only write is an unconfirmed create leaves nothing to plan, only the follow-up.
    let mut lone = actions[0].clone();
    lone.order = 0;
    let (only, _) = world
        .store_failed(vec![lone], vec![snapshot[0].clone()])
        .await;
    let (status, refused) = world.compensate(&only).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some(
                "Corp may have been created in Mist before the worker lost contact; check for it and delete it manually if it exists"
            )
        )
    );
    // An applied write without its snapshot entry cannot be reversed.
    let (unrecorded, _) = world
        .store_failed(vec![actions[2].clone()], vec![snapshot[0].clone()])
        .await;
    let (status, refused) = world.compensate(&unrecorded).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("AP has no safety snapshot entry, so it cannot be reversed")
        )
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_write_never_read_back_is_held_to_the_payload_it_sent() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, mut actions) = world.failed_restore().await;
    let snapshot: Vec<SafetySnapshotEntry> = world
        .record_of(&restore)
        .await
        .safety_snapshot
        .iter()
        .map(|e| bson::from_document(e.clone()).unwrap())
        .collect();
    actions[1].applied_hash = None;
    actions[1]
        .reference_remap
        .insert("old-profile".into(), id(6));
    actions[1]
        .protected_configuration
        .insert("profile", "old-profile");
    actions[1].protected_configuration.insert(
        "auth",
        doc! { "psk": { "$encrypted": id(5), "$fingerprint": "f" }, "note": id(5) },
    );
    actions[1].protected_configuration.insert(
        "tags",
        vec![Bson::String(id(5)), Bson::String("later-id".into())],
    );
    // A create later in the plan had not happened when this write was sent, and a delete sends nothing.
    let mut later = actions[3].clone();
    later.order = 4;
    later.action = RestoreActionType::Create;
    later.current_mist_id = "later-id".into();
    later.resulting_mist_id = Some("later-new".into());
    actions.push(later);
    actions[2].applied_hash = None;
    let (unread, _) = world.store_failed(actions, snapshot).await;
    let (status, plan) = world.compensate(&unread).await;
    assert_eq!(status, 201, "{plan}");
    let compensation = world.operation(plan["id"].as_str().unwrap()).await;
    // The executor dropped Mist's own fields and rewrote the recreated template's id and the remapped one; a
    // protected secret is kept as stored.
    assert_eq!(
        compensation.actions[1].written_configuration,
        Some(doc! {
            "ssid": "Corp", "vlan_id": 1, "template_id": "new-template", "profile": id(6),
            "auth": { "psk": { "$encrypted": id(5), "$fingerprint": "f" }, "note": "new-template" },
            "tags": ["new-template", "later-id"],
        })
    );
    assert_eq!(compensation.actions[1].expected_current_hash, None);
    assert!(
        compensation
            .actions
            .iter()
            .filter(|a| a.order != 1)
            .all(|a| a.written_configuration.is_none())
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_masked_secret_comes_from_the_stored_version_only_when_it_holds_one() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, actions) = world.failed_restore().await;
    world
        .capture("wlans", json!({ "id": id(2), "ssid": "Corp", "vlan_id": 2, "auth": { "type": "psk", "psk": "real-key" } }))
        .await;
    let wlan = world.logical("wlans", &id(2)).await;
    let keyed = world.version(&wlan, 3).await;
    let mut snapshot: Vec<SafetySnapshotEntry> = world
        .record_of(&restore)
        .await
        .safety_snapshot
        .iter()
        .map(|e| bson::from_document(e.clone()).unwrap())
        .collect();
    snapshot[1].configuration = doc! { "id": id(2), "ssid": "Corp", "vlan_id": 2, "auth": { "type": "psk", "psk": "********" } };
    snapshot[1].pre_version_id = Some(keyed.id);
    let (masked, _) = world.store_failed(actions.clone(), snapshot.clone()).await;
    let (status, plan) = world.compensate(&masked).await;
    assert_eq!(status, 201, "{plan}");
    let compensation = world.operation(plan["id"].as_str().unwrap()).await;
    assert_eq!(
        compensation.actions[1].protected_configuration,
        keyed.configuration
    );
    assert!(
        compensation.preflight_errors.is_empty(),
        "{:?}",
        compensation.preflight_errors
    );

    // A stored version without that secret, one holding an empty, masked or null one, or one that differs
    // elsewhere, is not the object the snapshot saw: the mask is kept, and the plan says it cannot run.
    let variant = |number: i64, change: fn(&mut bson::Document)| {
        let mut version = keyed.clone();
        version.id = ObjectId::new();
        version.version = number;
        change(&mut version.configuration);
        version
    };
    let variants = [
        variant(10, |c| {
            c.get_document_mut("auth").unwrap().insert("psk", "");
        }),
        variant(11, |c| {
            c.get_document_mut("auth").unwrap().insert("psk", "****");
        }),
        variant(12, |c| {
            c.get_document_mut("auth")
                .unwrap()
                .insert("psk", Bson::Null);
        }),
        variant(13, |c| {
            c.insert("vlan_id", 3);
        }),
    ];
    world
        .store
        .collection::<ObjectVersion>()
        .insert_many(&variants)
        .await
        .unwrap();
    let mut stored: Vec<ObjectId> = vec![
        world.version(&wlan, 2).await.id,
        world.version(&wlan, 1).await.id,
    ];
    stored.extend(variants.iter().map(|v| v.id));
    for stored in stored {
        snapshot[1].pre_version_id = Some(stored);
        let (kept, _) = world.store_failed(actions.clone(), snapshot.clone()).await;
        let (_, plan) = world.compensate(&kept).await;
        let compensation = world.operation(plan["id"].as_str().unwrap()).await;
        assert_eq!(
            compensation.actions[1].protected_configuration,
            snapshot[1].configuration
        );
        assert_eq!(
            compensation.preflight_errors,
            vec!["Corp requires unavailable secret values: auth.psk".to_string()]
        );
    }
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn earlier_compensations_are_reused_retired_or_built_upon() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, _) = world.failed_restore().await;
    let (_, first) = world.compensate(&restore).await;
    let first = first["id"].as_str().unwrap().to_string();
    let set = |id: String, fields: bson::Document| {
        let world = &world;
        async move {
            world
                .store
                .raw("restore_operations")
                .update_one(
                    doc! { "_id": ObjectId::parse_str(&id).unwrap() },
                    doc! { "$set": fields },
                )
                .await
                .unwrap();
        }
    };
    set(first.clone(), doc! { "status": "queued" }).await;
    let (status, refused) = world.compensate(&restore).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("A compensation of this restore is already queued or running")
        )
    );
    // The first compensation failed after recreating the profile: only the other two reversals are planned again.
    set(
        first.clone(),
        doc! { "status": "failed", "actions.0.status": "completed" },
    )
    .await;
    let (status, second) = world.compensate(&restore).await;
    assert_eq!(status, 201, "{second}");
    let second = world.operation(second["id"].as_str().unwrap()).await;
    let reversed: Vec<Option<i64>> = second
        .actions
        .iter()
        .map(|a| a.compensates_action_order)
        .collect();
    assert_eq!(reversed, vec![Some(1), Some(0)]);
    assert_eq!(world.operation(&first).await.status, RestoreStatus::Failed);

    // A planned one that no longer hashes as reviewed is stale: it is retired, with its approval, for a new plan.
    world
        .store
        .raw("restore_approvals")
        .insert_one(doc! {
            "_id": ObjectId::new(), "created_at": DateTime::now(), "updated_at": DateTime::now(),
            "organization_id": world.organization, "restore_operation_id": second.id, "status": "approved",
            "requested_by": ObjectId::parse_str(OTHER_ADMIN).unwrap(), "requested_by_email": "other@example.net",
            "triggered_rules": [], "plan_hash": "x", "summary": "s", "object_count": 2, "delete_count": 1,
            "expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() + 3_600_000),
        })
        .await
        .unwrap();
    set(
        second.id.to_hex(),
        doc! { "actions.0.object_name": "Changed", "actions.0.protected_configuration.vlan_id": 9 },
    )
    .await;
    let (status, third) = world.compensate(&restore).await;
    assert_eq!(status, 201, "{third}");
    let third = third["id"].as_str().unwrap();
    let retired = world.operation(&second.id.to_hex()).await;
    assert_eq!(retired.status, RestoreStatus::Superseded);
    assert_eq!(
        retired.superseded_by.map(|id| id.to_hex()).as_deref(),
        Some(third)
    );
    let approval = world
        .store
        .collection::<RestoreApproval>()
        .find_one(doc! { "restore_operation_id": second.id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approval.status, ApprovalStatus::Invalidated);
    assert_eq!(
        world
            .record_of(&restore)
            .await
            .compensation_operation_id
            .map(|id| id.to_hex())
            .as_deref(),
        Some(third)
    );

    // Once every applied write was reversed there is nothing left to plan.
    set(third.to_string(), doc! { "status": "failed", "actions.0.status": "completed", "actions.1.status": "completed" }).await;
    let (status, refused) = world.compensate(&restore).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("Every change this restore applied has already been reversed")
        )
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_compensation_executes_with_a_fresh_administrator_credential() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, _) = world.failed_restore().await;
    let execute = |body: Value| {
        let world = &world;
        let restore = restore.clone();
        async move {
            world
                .call(
                    "POST",
                    &format!("/restores/{restore}/compensation/execute"),
                    ADMIN,
                    Some(body),
                )
                .await
        }
    };
    let (status, refused) = execute(json!({ "administrator_token": GOOD_TOKEN })).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("No compensating plan has been created for this restore")
        )
    );
    let (_, plan) = world.compensate(&restore).await;
    let plan = plan["id"].as_str().unwrap().to_string();
    // Without a credential the stored service token is used, which here cannot even be decrypted.
    let (status, refused) = execute(json!({})).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some("The stored service token could not be decrypted; replace it")
        ),
    );
    // A refused credential, and a sign-in that cannot be kept, change nothing; a session it opened is signed out.
    let (status, refused) = execute(json!({ "administrator_token": READ_TOKEN })).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some("A Mist administrator credential with write access is required")
        )
    );
    assert_eq!(world.operation(&plan).await.status, RestoreStatus::Planned);

    let (status, queued) =
        execute(json!({ "mist_login": { "email": MIST_EMAIL, "password": "right" } })).await;
    assert_eq!(status, 202, "{queued}");
    assert_eq!(queued["id"], plan);
    let reserved = world.operation(&plan).await;
    assert_eq!(reserved.status, RestoreStatus::Queued);
    assert_eq!(reserved.credential_actor.as_deref(), Some(MIST_EMAIL));
    let ttl = reserved
        .delegated_credential_expires_at
        .unwrap()
        .timestamp_millis()
        - DateTime::now().timestamp_millis();
    assert!((14 * 60_000..=15 * 60_000).contains(&ttl), "{ttl}");
    assert!(
        world
            .vault
            .decrypt_for_context(
                reserved.encrypted_delegated_credential.as_deref().unwrap(),
                &restore_context(&plan)
            )
            .unwrap()
            .starts_with("mist-session:")
    );
    assert_eq!(world.mist.logouts.load(Ordering::SeqCst), 0);
    let job = world
        .store
        .raw(guardian_jobs::queue::COLLECTION)
        .find_one(doc! { "kind": "restores.execute" })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        job.get_document("payload")
            .unwrap()
            .get_str("operation_id")
            .unwrap(),
        plan
    );

    // Queued once: asking again opens a session only to sign it out.
    let (status, refused) =
        execute(json!({ "mist_login": { "email": MIST_EMAIL, "password": "right" } })).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (422, Some("Restore operation is not awaiting execution"))
    );
    assert_eq!(
        world.mist.logouts.load(Ordering::SeqCst),
        0,
        "refused before any sign-in"
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_compensation_clears_the_same_approval_policy_and_secret_checks() {
    let Some(world) = world_with(true).await else {
        return;
    };
    let (restore, _) = world.failed_restore().await;
    let (_, plan) = world.compensate(&restore).await;
    let plan = plan["id"].as_str().unwrap().to_string();
    let path = format!("/restores/{restore}/compensation/execute");
    let token = json!({ "administrator_token": GOOD_TOKEN });
    let (status, refused) = world.call("POST", &path, ADMIN, Some(token.clone())).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("This restore requires approval by a second administrator before execution")
        )
    );
    world
        .store
        .raw("organizations")
        .update_one(
            doc! { "_id": world.organization },
            doc! { "$set": { "approval_policy.enabled": false } },
        )
        .await
        .unwrap();
    // A reversal whose plan changed since review, or that still carries an error, never runs.
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": ObjectId::parse_str(&plan).unwrap() },
            doc! { "$set": { "preflight_errors": ["AP: something"] } },
        )
        .await
        .unwrap();
    let (status, refused) = world.call("POST", &path, ADMIN, Some(token.clone())).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (422, Some("Restore plan has unresolved preflight errors"))
    );
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": ObjectId::parse_str(&plan).unwrap() },
            doc! { "$set": { "actions.0.order": 7 } },
        )
        .await
        .unwrap();
    let (status, refused) = world.call("POST", &path, ADMIN, Some(token)).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            409,
            Some("This restore plan changed after it was reviewed; create a new plan")
        )
    );
    assert!(
        world.requests().iter().all(|r| !r.contains("/self")),
        "{:?}",
        world.requests()
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_reversal_the_registry_cannot_write_is_a_preflight_error() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, mut actions) = world.failed_restore().await;
    let snapshot: Vec<SafetySnapshotEntry> = world
        .record_of(&restore)
        .await
        .safety_snapshot
        .iter()
        .map(|e| bson::from_document(e.clone()).unwrap())
        .collect();
    // Organization settings are only ever updated: a create of them cannot be undone by a delete.
    actions[0].object_type = "settings".into();
    let mut entries = snapshot.clone();
    entries[0].object_type = "settings".into();
    let (settings, _) = world.store_failed(actions, entries).await;
    let (status, plan) = world.compensate(&settings).await;
    assert_eq!(status, 201, "{plan}");
    let compensation = world.operation(plan["id"].as_str().unwrap()).await;
    assert_eq!(
        compensation.preflight_errors,
        vec!["Corp: delete is not supported for org:settings".to_string()]
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_reused_compensation_still_retires_the_stale_ones_not_yet_started() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, _) = world.failed_restore().await;
    let (_, first) = world.compensate(&restore).await;
    let first = ObjectId::parse_str(first["id"].as_str().unwrap()).unwrap();
    let operations = world.store.raw("restore_operations");
    operations
        .update_one(
            doc! { "_id": first },
            doc! { "$set": { "actions.0.protected_configuration.vlan_id": 9 } },
        )
        .await
        .unwrap();
    let (_, second) = world.compensate(&restore).await;
    let second = second["id"].as_str().unwrap().to_string();
    // The stale one is back awaiting review, but a worker already started it: it is left alone.
    operations
        .update_one(
            doc! { "_id": first },
            doc! { "$set": { "status": "planned", "superseded_by": Bson::Null, "started_at": DateTime::now() } },
        )
        .await
        .unwrap();
    let (status, again) = world.compensate(&restore).await;
    assert_eq!((status, again["id"].as_str()), (201, Some(second.as_str())));
    assert_eq!(
        world.operation(&first.to_hex()).await.status,
        RestoreStatus::Planned
    );
    // Not started, it is retired in favour of the plan returned.
    operations
        .update_one(
            doc! { "_id": first },
            doc! { "$set": { "started_at": Bson::Null } },
        )
        .await
        .unwrap();
    let (status, again) = world.compensate(&restore).await;
    assert_eq!((status, again["id"].as_str()), (201, Some(second.as_str())));
    let retired = world.operation(&first.to_hex()).await;
    assert_eq!(retired.status, RestoreStatus::Superseded);
    assert_eq!(retired.superseded_by.map(|id| id.to_hex()), Some(second));
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn the_linked_compensation_runs_else_the_newest_one() {
    let Some(world) = world().await else {
        return;
    };
    let (restore, _) = world.failed_restore().await;
    let (_, linked) = world.compensate(&restore).await;
    let linked = linked["id"].as_str().unwrap().to_string();
    // Another compensation of the same restore, planned later and never linked.
    let mut other = world.operation(&linked).await;
    other.id = ObjectId::new();
    world
        .store
        .collection::<RestoreOperation>()
        .insert_one(&other)
        .await
        .unwrap();
    let mut record = world.record_of(&linked).await;
    record.id = ObjectId::new();
    record.operation_id = other.id;
    record.created_at = DateTime::from_millis(DateTime::now().timestamp_millis() + 3_600_000);
    world
        .store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(&record)
        .await
        .unwrap();
    let path = format!("/restores/{restore}/compensation/execute");
    let execute = || {
        world.call(
            "POST",
            &path,
            ADMIN,
            Some(json!({ "administrator_token": GOOD_TOKEN })),
        )
    };
    let (status, queued) = execute().await;
    assert_eq!(
        (status, queued["id"].as_str()),
        (202, Some(linked.as_str()))
    );
    // Without a link, the newest one is taken.
    let id_of = |text: &str| ObjectId::parse_str(text).unwrap();
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": id_of(&linked) },
            doc! { "$set": { "status": "failed" } },
        )
        .await
        .unwrap();
    world
        .store
        .raw("restore_operation_state")
        .update_one(
            doc! { "operation_id": id_of(&restore) },
            doc! { "$set": { "compensation_operation_id": Bson::Null } },
        )
        .await
        .unwrap();
    let (status, queued) = execute().await;
    let other = other.id.to_hex();
    assert_eq!((status, queued["id"].as_str()), (202, Some(other.as_str())));
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn secrets_typed_at_review_follow_the_plan_through_preparation() {
    let Some(world) = world().await else {
        return;
    };
    world
        .capture(
            "wlans",
            json!({ "id": id(8), "ssid": "Guest", "auth": { "type": "psk", "psk": "********" } }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("wlans").await;
    let wlan = world.logical("wlans", &id(8)).await.id.to_hex();
    let draft = |secrets: Value| {
        let world = &world;
        let wlan = wlan.clone();
        async move {
            let (status, created) = world
                .call(
                    "POST",
                    "/restores/bundles",
                    ADMIN,
                    Some(json!({ "logical_object_id": wlan, "secrets": secrets })),
                )
                .await;
            assert_eq!(status, 201, "{created}");
            created["id"].as_str().unwrap().to_string()
        }
    };
    let typed = json!([{ "logical_object_id": wlan, "path": "auth.psk", "value": "typed-psk" }]);
    let first = draft(typed.clone()).await;
    let (status, plan) = world
        .prepare(&first, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(status, 201, "{plan}");
    assert_eq!(plan["preflight_errors"], json!([]));
    let prepared = world.operation(plan["id"].as_str().unwrap()).await;
    let revealed = guardian_core::secrets::reveal_configuration(
        &prepared.actions[0].protected_configuration,
        &world.vault,
    )
    .unwrap();
    assert_eq!(
        revealed
            .get_document("auth")
            .unwrap()
            .get_str("psk")
            .unwrap(),
        "typed-psk"
    );
    // The prepared plan keeps them too, for a later preparation, and runs.
    let carried = world
        .record_of(&prepared.id.to_hex())
        .await
        .bundle
        .unwrap()
        .secrets;
    assert_eq!(carried.len(), 1);
    assert_eq!(carried[0].path, "auth.psk");
    let (status, queued) = world
        .call(
            "POST",
            &format!("/restores/{}/execute", prepared.id.to_hex()),
            ADMIN,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, 202, "{queued}");

    // Secrets that no longer decrypt refuse the preparation before any sign-in.
    world
        .store
        .raw("restore_operations")
        .update_one(
            doc! { "_id": prepared.id },
            doc! { "$set": { "status": "failed" } },
        )
        .await
        .unwrap();
    let second = draft(typed).await;
    world
        .store
        .raw("restore_operation_state")
        .update_one(
            doc! { "operation_id": ObjectId::parse_str(&second).unwrap() },
            doc! { "$set": { "bundle.secrets.0.encrypted": "v2:broken" } },
        )
        .await
        .unwrap();
    let before = world.requests().len();
    let (status, refused) = world
        .prepare(&second, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some(
                "The secrets typed for this plan cannot be decrypted with the current key; plan the restore again"
            )
        )
    );
    assert_eq!(world.requests().len(), before);
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn side_content_left_out_at_review_stays_out_through_preparation() {
    let Some(world) = world().await else {
        return;
    };
    world
        .capture("wlans", json!({ "id": id(9), "ssid": "Lobby" }))
        .await;
    let logical = world.logical("wlans", &id(9)).await;
    let long_ago = DateTime::from_millis(DateTime::now().timestamp_millis() - 3_600_000);
    for (slot, sha) in [
        ("portal_image", "lobby-image"),
        ("portal_template", "lobby-template"),
    ] {
        world
            .store
            .collection::<guardian_store::documents::side_content::SideContentCapture>()
            .insert_one(
                guardian_store::documents::side_content::SideContentCapture {
                    id: ObjectId::new(),
                    organization_id: world.organization,
                    logical_object_id: logical.id,
                    slot: slot.into(),
                    source: Some(format!("https://files.example.com/{sha}")),
                    sha256: Some(sha.into()),
                    content_type: Some("image/png".into()),
                    size: Some(10),
                    snapshot_id: None,
                    captured_at: long_ago,
                },
            )
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("wlans").await;
    let wlan = logical.id.to_hex();
    let (status, created) = world
        .call(
            "POST",
            "/restores/bundles",
            ADMIN,
            Some(json!({
                "logical_object_id": wlan,
                "exclude_side_content": [{ "logical_object_id": wlan, "slot": "portal_template" }],
            })),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    let (status, plan) = world
        .prepare(
            created["id"].as_str().unwrap(),
            json!({ "administrator_token": GOOD_TOKEN }),
        )
        .await;
    assert_eq!(status, 201, "{plan}");
    let bundle = world
        .record_of(plan["id"].as_str().unwrap())
        .await
        .bundle
        .unwrap();
    assert_eq!(
        bundle
            .exclude_side_content
            .iter()
            .map(|key| key.slot.as_str())
            .collect::<Vec<_>>(),
        vec!["portal_template"]
    );
    assert_eq!(
        bundle
            .side_content
            .iter()
            .map(|step| step.sha256.as_str())
            .collect::<Vec<_>>(),
        vec!["lobby-image"]
    );
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn an_object_left_out_at_review_is_not_backed_up() {
    let Some(world) = world().await else {
        return;
    };
    let (group, site) = (id(40), id(41));
    world
        .capture("sitegroups", json!({ "id": group, "name": "Stores" }))
        .await;
    let paris = json!({ "id": site, "name": "Paris", "sitegroup_ids": [group] });
    world.capture("sites", paris.clone()).await;
    world.capture_site(&site, "info", paris).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    world.delete_all("sitegroups").await;
    // The site is gone from Mist too: backing it up would refuse the whole preparation.
    let group_id = world.logical("sitegroups", &group).await.id.to_hex();
    let left_out = [
        world.logical("sites", &site).await.id.to_hex(),
        world.logical("info", &site).await.id.to_hex(),
    ];
    let (status, created) = world
        .call(
            "POST",
            "/restores/bundles",
            ADMIN,
            Some(json!({ "logical_object_id": group_id, "exclude": left_out })),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    let (status, plan) = world
        .prepare(
            created["id"].as_str().unwrap(),
            json!({ "administrator_token": GOOD_TOKEN }),
        )
        .await;
    assert_eq!(status, 201, "{plan}");
    let written: Vec<&str> = plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|action| action["object_type"].as_str().unwrap())
        .collect();
    assert_eq!(written, ["sitegroups"]);
    let reads: Vec<String> = world
        .requests()
        .into_iter()
        .filter(|request| {
            request.starts_with("GET /api/v1/sites/") || request.contains("/sitegroups/")
        })
        .collect();
    assert_eq!(
        reads,
        [format!(
            "GET /api/v1/orgs/{}/sitegroups/{group}",
            world.mist.org_id
        )]
    );
    world.store.database().drop().await.unwrap();
}

/// Store `token` as the organization's service token, sealed as onboarding seals it.
async fn store_service_token(world: &World, token: &str) {
    world
        .store
        .database()
        .collection::<bson::Document>("organizations")
        .update_one(
            doc! { "_id": world.organization },
            doc! { "$set": { "encrypted_service_token": world.vault.encrypt(token).unwrap() } },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_writable_stored_token_is_accepted_and_restores_with_no_credential_given() {
    let Some(world) = world().await else {
        return;
    };
    // Replacing and re-verifying the stored token accept one that can write.
    let (status, replaced) = world
        .call(
            "PUT",
            "/service-token",
            ADMIN,
            Some(json!({ "service_token": GOOD_TOKEN })),
        )
        .await;
    assert_eq!(status, 200, "{replaced}");
    assert_eq!(replaced["discovered_privileges"], json!(["admin", "org"]));
    let (status, verified) = world.call("POST", "/verify", ADMIN, None).await;
    assert_eq!(
        (status, verified["status"].as_str()),
        (200, Some("verified"))
    );
    // Preparing and executing without a credential back up and write with it.
    let draft = world.draft().await;
    let (status, plan) = world.prepare(&draft, json!({})).await;
    assert_eq!(status, 201, "{plan}");
    assert_eq!(plan["credential_actor"], MIST_EMAIL);
    let plan = plan["id"].as_str().unwrap().to_string();
    let (status, queued) = world
        .call("POST", &format!("/restores/{plan}/execute"), ADMIN, None)
        .await;
    assert_eq!((status, queued["status"].as_str()), (202, Some("queued")));
    world.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_read_only_stored_token_asks_for_the_administrators_credential() {
    let Some(world) = world().await else {
        return;
    };
    store_service_token(&world, READ_TOKEN).await;
    let draft = world.draft().await;
    let (status, refused) = world.prepare(&draft, json!({})).await;
    assert_eq!(
        (status, refused["detail"].as_str()),
        (
            422,
            Some(guardian_server::api::restore_execution::STORED_TOKEN_READ_ONLY)
        )
    );
    // The draft is left as it was, and a credential given still prepares it.
    assert_eq!(world.operation(&draft).await.status, RestoreStatus::Planned);
    let (status, plan) = world
        .prepare(&draft, json!({ "administrator_token": GOOD_TOKEN }))
        .await;
    assert_eq!(status, 201, "{plan}");
    world.store.database().drop().await.unwrap();
}
