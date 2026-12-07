//! Alerts that leave the application, against a real database and a local receiver: managing channels, the test
//! send, dispatching notifications to deliveries exactly once, delivering with retries, the webhook signature, and
//! the safety-net watch. This backend's own, so there is no recording to replay. Set `GUARDIAN_TEST_MONGODB_URL`.

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use guardian_core::vault::Vault;
use guardian_server::alerts::{self, Sender};
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_server::notifications::{self, Emit};
use guardian_store::Store;
use guardian_store::documents::alert::{AlertDelivery, AlertDeliveryStatus};
use guardian_store::documents::notification::{
    NotificationKind, NotificationSeverity, NotificationTarget,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "65a1f0000000000000000031";
const VIEWER: &str = "65a1f0000000000000000032";

/// One request the receiver saw: its headers and body.
type Seen = (HeaderMap, Vec<u8>);

/// What the local receiver saw, and the status it answers with.
#[derive(Clone, Default)]
struct Receiver {
    seen: Arc<Mutex<Vec<Seen>>>,
    status: Arc<AtomicU16>,
}

impl Receiver {
    fn bodies(&self) -> Vec<Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, b)| serde_json::from_slice(b).unwrap())
            .collect()
    }
}

async fn receive(
    State(receiver): State<Receiver>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, &'static str) {
    receiver.seen.lock().unwrap().push((headers, body.to_vec()));
    let status = StatusCode::from_u16(receiver.status.load(Ordering::SeqCst)).unwrap();
    (
        status,
        if status.is_success() {
            "ok"
        } else {
            "invalid_token"
        },
    )
}

async fn start_receiver() -> (Receiver, String) {
    let receiver = Receiver::default();
    receiver.status.store(200, Ordering::SeqCst);
    let app = axum::Router::new()
        .route("/hook", axum::routing::post(receive))
        .with_state(receiver.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (receiver, format!("http://{address}/hook"))
}

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    queue: guardian_jobs::JobQueue,
    organization: ObjectId,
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
            .uri(format!("/api/v1{path}"))
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn sender(&self) -> Sender {
        Sender {
            store: self.store.clone(),
            vault: Vault::new(&self.settings.credential_encryption_key),
            settings: Arc::new(self.settings.clone()),
        }
    }

    async fn emit(&self, severity: NotificationSeverity, key: &str) {
        notifications::emit(
            &self.store,
            Emit {
                organization_id: self.organization,
                user_id: None,
                kind: NotificationKind::Impact,
                severity,
                title: "A change likely caused impact".into(),
                body: "HQ degraded after admin changed the WLAN Corp.".into(),
                target: NotificationTarget::Impact,
                target_params: vec![("change_group", "g1".into())],
                dedupe_key: Some(key.into()),
            },
        )
        .await
        .unwrap();
    }

    async fn deliveries(&self) -> Vec<AlertDelivery> {
        use futures_util::TryStreamExt;
        self.store
            .collection::<AlertDelivery>()
            .find(doc! {})
            .sort(doc! { "created_at": 1 })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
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
    let mut environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    environment.insert(
        "PUBLIC_BASE_URL".into(),
        "https://guardian.example.net".into(),
    );
    let settings = Settings::from_lookup(|name| environment.get(name).cloned()).unwrap();
    let store = Store::connect(
        &url,
        &format!("guardian_alerts_{name}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now();
    for (user, role) in [(ADMIN, "administrator"), (VIEWER, "viewer")] {
        db.collection::<Document>("users")
            .insert_one(doc! {
                "_id": ObjectId::parse_str(user).unwrap(), "created_at": now, "updated_at": now,
                "email": format!("{role}@example.net"), "display_name": format!("The {role}"),
                "password_hash": "unused", "role": role, "is_active": true, "status": "active",
                "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
            })
            .await
            .unwrap();
    }
    let organization = ObjectId::new();
    db.collection::<Document>("organizations")
        .insert_one(doc! {
            "_id": organization, "created_at": now, "updated_at": now, "mist_org_id": "org-1", "name": "Lab",
            "status": "verified", "encrypted_service_token": "unused", "service_token_last_four": "abcd",
        })
        .await
        .unwrap();
    let queue = guardian_jobs::JobQueue::new(db, "alerts-test", Duration::from_secs(30));
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: queue.clone(),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        queue,
        organization,
    })
}

#[tokio::test]
async fn administrators_manage_channels_and_their_secrets_stay_sealed() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let Some(world) = world("routes").await else {
        return;
    };
    let (receiver, url) = start_receiver().await;
    let (status, _) = world
        .call("GET", "/settings/alert-channels", VIEWER, None)
        .await;
    assert_eq!(status, 403);

    for (body, detail) in [
        (
            json!({ "name": "x", "kind": "pager" }),
            "kind must be email, slack, teams or webhook",
        ),
        (
            json!({ "name": "x", "kind": "email" }),
            "An email channel needs at least one recipient",
        ),
        (
            json!({ "name": "x", "kind": "email", "recipients": ["nope"] }),
            "Not a valid email address: nope",
        ),
        (
            json!({ "name": "x", "kind": "slack" }),
            "This channel needs its webhook URL",
        ),
        (
            json!({ "name": "x", "kind": "slack", "url": "ftp://x/y" }),
            "The URL must start with https://",
        ),
        (
            json!({ "name": "x", "kind": "slack", "url": url, "kinds": ["bogus"] }),
            "Unknown notification kind: bogus",
        ),
        (
            json!({ "name": "", "kind": "slack", "url": url }),
            "A channel needs a name",
        ),
    ] {
        let (status, body) = world
            .call("POST", "/settings/alert-channels", ADMIN, Some(body))
            .await;
        assert_eq!((status, body["detail"].as_str()), (422, Some(detail)));
    }

    let (status, created) = world
        .call(
            "POST",
            "/settings/alert-channels",
            ADMIN,
            Some(json!({ "name": "Ops Slack", "kind": "slack", "url": url, "minimum_severity": "crit" })),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["url_set"], true);
    assert_eq!(created["url_host"], "127.0.0.1");
    assert!(
        !created.to_string().contains("/hook"),
        "the URL is never shown: {created}"
    );
    let id = created["id"].as_str().unwrap().to_string();
    let stored = world
        .store
        .raw("alert_channels")
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.get_str("encrypted_url").unwrap().contains("/hook"));

    // A test send reaches the receiver; a refusal is reported with the receiver's answer.
    let (status, test) = world
        .call(
            "POST",
            &format!("/settings/alert-channels/{id}/test"),
            ADMIN,
            None,
        )
        .await;
    assert_eq!((status, test["ok"].as_bool()), (200, Some(true)), "{test}");
    let sent = receiver.bodies();
    assert_eq!(
        sent[0]["text"],
        "[Config Guardian] Test alert from Config Guardian"
    );
    receiver.status.store(403, Ordering::SeqCst);
    let (_, test) = world
        .call(
            "POST",
            &format!("/settings/alert-channels/{id}/test"),
            ADMIN,
            None,
        )
        .await;
    assert_eq!(test["ok"], false);
    assert_eq!(test["detail"], "HTTP 403: invalid_token");

    // An update without a URL keeps the stored one.
    let (status, updated) = world
        .call(
            "PUT",
            &format!("/settings/alert-channels/{id}"),
            ADMIN,
            Some(json!({ "name": "Ops", "enabled": false })),
        )
        .await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(
        (
            updated["name"].as_str(),
            updated["enabled"].as_bool(),
            updated["url_set"].as_bool()
        ),
        (Some("Ops"), Some(false), Some(true))
    );
    assert_eq!(updated["last_delivery_ok"], false);

    let (status, list) = world
        .call("GET", "/settings/alert-channels", ADMIN, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["links_enabled"], true);
    assert_eq!(list["email_enabled"], false);

    let (status, _) = world
        .call(
            "DELETE",
            &format!("/settings/alert-channels/{id}"),
            ADMIN,
            None,
        )
        .await;
    assert_eq!(status, 204);
    let (status, _) = world
        .call(
            "DELETE",
            &format!("/settings/alert-channels/{id}"),
            ADMIN,
            None,
        )
        .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn each_notification_is_delivered_once_per_matching_channel_with_retries() {
    let Some(world) = world("delivery").await else {
        return;
    };
    let (receiver, url) = start_receiver().await;
    world
        .call(
            "POST",
            "/settings/alert-channels",
            ADMIN,
            Some(
                json!({ "name": "Pager", "kind": "teams", "url": url, "minimum_severity": "crit" }),
            ),
        )
        .await;
    world
        .call(
            "POST",
            "/settings/alert-channels",
            ADMIN,
            Some(json!({ "name": "Hook", "kind": "webhook", "url": url, "minimum_severity": "warn", "signing_secret": "s3cret" })),
        )
        .await;
    world
        .emit(NotificationSeverity::Warning, "impact:g1:possibly")
        .await;
    world
        .emit(NotificationSeverity::Critical, "impact:g1:likely")
        .await;

    let queued = alerts::dispatch(&world.store, &world.queue, DateTime::now())
        .await
        .unwrap();
    assert_eq!(
        queued, 3,
        "the warning goes to the webhook only, the critical one to both"
    );
    assert_eq!(
        alerts::dispatch(&world.store, &world.queue, DateTime::now())
            .await
            .unwrap(),
        0
    );
    let jobs = world
        .store
        .raw(guardian_jobs::queue::COLLECTION)
        .count_documents(doc! { "kind": alerts::DELIVER_JOB })
        .await
        .unwrap();
    assert_eq!(jobs, 3);

    let deliveries = world.deliveries().await;
    for delivery in &deliveries {
        alerts::deliver(&world.sender(), delivery.id, 1, false)
            .await
            .unwrap();
    }
    let deliveries = world.deliveries().await;
    assert!(
        deliveries
            .iter()
            .all(|d| d.status == AlertDeliveryStatus::Sent)
    );
    let seen = receiver.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    let teams: Vec<_> = seen
        .iter()
        .filter(|(_, b)| String::from_utf8_lossy(b).contains("AdaptiveCard"))
        .collect();
    assert_eq!(teams.len(), 1);
    let card: Value = serde_json::from_slice(&teams[0].1).unwrap();
    assert_eq!(
        card["attachments"][0]["content"]["actions"][0]["url"],
        "https://guardian.example.net/impact/g1"
    );
    for (headers, body) in seen
        .iter()
        .filter(|(_, b)| String::from_utf8_lossy(b).contains("config_guardian.notification"))
    {
        let timestamp: i64 = headers["x-config-guardian-timestamp"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            headers["x-config-guardian-signature"].to_str().unwrap(),
            alerts::webhook_signature("s3cret", timestamp, body)
        );
    }

    // A failing destination is retried while attempts remain, then the delivery fails and the channel says why.
    receiver.status.store(503, Ordering::SeqCst);
    world
        .emit(NotificationSeverity::Critical, "impact:g2:likely")
        .await;
    assert_eq!(
        alerts::dispatch(&world.store, &world.queue, DateTime::now())
            .await
            .unwrap(),
        2
    );
    let pending: Vec<_> = world
        .deliveries()
        .await
        .into_iter()
        .filter(|d| d.status == AlertDeliveryStatus::Queued)
        .collect();
    assert_eq!(pending.len(), 2);
    let target = &pending[0];
    assert!(
        alerts::deliver(&world.sender(), target.id, 1, false)
            .await
            .is_err()
    );
    let after = world
        .deliveries()
        .await
        .into_iter()
        .find(|d| d.id == target.id)
        .unwrap();
    assert_eq!(
        (after.status, after.attempts),
        (AlertDeliveryStatus::Queued, 1)
    );
    alerts::deliver(&world.sender(), target.id, 6, true)
        .await
        .unwrap();
    let after = world
        .deliveries()
        .await
        .into_iter()
        .find(|d| d.id == target.id)
        .unwrap();
    assert_eq!(after.status, AlertDeliveryStatus::Failed);
    assert!(after.last_error.as_deref().unwrap().starts_with("HTTP 503"));
    let channel_id = target.channel_id.to_hex();
    let (_, list) = world
        .call("GET", "/settings/alert-channels", ADMIN, None)
        .await;
    let channel = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == channel_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(channel["last_delivery_ok"], false);

    // A 4xx is not worth retrying.
    receiver.status.store(404, Ordering::SeqCst);
    alerts::deliver(&world.sender(), pending[1].id, 1, false)
        .await
        .unwrap();
    let after = world
        .deliveries()
        .await
        .into_iter()
        .find(|d| d.id == pending[1].id)
        .unwrap();
    assert_eq!(after.status, AlertDeliveryStatus::Failed);

    let (status, history) = world
        .call(
            "GET",
            &format!("/settings/alert-channels/{channel_id}/deliveries"),
            ADMIN,
            None,
        )
        .await;
    assert_eq!(status, 200, "{history}");
    let first = &history["items"][0];
    assert_eq!(first["status"], "failed");
    assert_eq!(first["link"], "/impact/g1");
}

#[tokio::test]
async fn a_channel_hears_only_of_what_happened_after_it_was_set_up() {
    let Some(world) = world("late_channel").await else {
        return;
    };
    let (_, url) = start_receiver().await;
    world.emit(NotificationSeverity::Critical, "before").await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    world
        .call(
            "POST",
            "/settings/alert-channels",
            ADMIN,
            Some(json!({ "name": "Hook", "kind": "slack", "url": url })),
        )
        .await;
    assert_eq!(
        alerts::dispatch(&world.store, &world.queue, DateTime::now())
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn the_watch_announces_each_safety_net_problem_once() {
    let Some(world) = world("watch").await else {
        return;
    };
    let first = alerts::watch(&world.store).await.unwrap();
    // No snapshot, no webhook secret, a token never verified.
    assert_eq!(first, 3);
    assert_eq!(alerts::watch(&world.store).await.unwrap(), 0);
    let titles: Vec<String> = world
        .store
        .raw("notifications")
        .find(doc! {})
        .await
        .unwrap()
        .try_collect_titles()
        .await;
    assert!(
        titles.contains(&"No snapshot recorded".to_string()),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"Webhook not configured".to_string()),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"Token not verified".to_string()),
        "{titles:?}"
    );

    // A token check that fails later is a new cause.
    world
        .store
        .raw("organizations")
        .update_one(
            doc! { "_id": world.organization },
            doc! { "$set": { "credential_verified_at": DateTime::now(), "credential_error": "401" } },
        )
        .await
        .unwrap();
    assert_eq!(alerts::watch(&world.store).await.unwrap(), 1);
}

trait Titles {
    async fn try_collect_titles(self) -> Vec<String>;
}

impl Titles for mongodb::Cursor<Document> {
    async fn try_collect_titles(self) -> Vec<String> {
        use futures_util::TryStreamExt;
        self.try_collect::<Vec<Document>>()
            .await
            .unwrap()
            .iter()
            .map(|d| d.get_str("title").unwrap().to_string())
            .collect()
    }
}
