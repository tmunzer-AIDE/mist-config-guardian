//! Change freeze windows against a real database: what the watch announces and when, and the API. This backend's
//! own, so there is no recording to replay. Set `GUARDIAN_TEST_MONGODB_URL`.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::vault::Vault;
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::freeze;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use guardian_store::documents::freeze::FreezeWindow;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "65a1f0000000000000000081";
const OPERATOR: &str = "65a1f0000000000000000082";
const VIEWER: &str = "65a1f0000000000000000083";
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;

fn ago(millis: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() - millis)
}

fn iso(at: DateTime) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(at.timestamp_millis())
        .unwrap()
        .to_rfc3339()
}

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    lab: ObjectId,
    other: ObjectId,
}

impl World {
    async fn api(&self, method: &str, path: &str, user: &str, body: Option<Value>) -> (u16, Value) {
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

    /// A freeze the watch has not looked at yet.
    async fn window(
        &self,
        name: &str,
        starts_at: DateTime,
        ends_at: DateTime,
        organizations: &[ObjectId],
    ) -> ObjectId {
        let window = FreezeWindow {
            id: ObjectId::new(),
            name: name.into(),
            note: String::new(),
            starts_at,
            ends_at,
            organization_ids: organizations.to_vec(),
            checked_through: None,
            pending: Vec::new(),
            created_by: None,
            created_at: starts_at,
            updated_at: starts_at,
        };
        self.store
            .collection::<FreezeWindow>()
            .insert_one(&window)
            .await
            .unwrap();
        window.id
    }

    /// A change Guardian recorded at `recorded`, made at `made`, to the named WLANs.
    async fn change(
        &self,
        organization: ObjectId,
        actor: &str,
        made: DateTime,
        recorded: DateTime,
        wlans: &[&str],
    ) -> ObjectId {
        let id = ObjectId::new();
        let objects: Vec<Document> = wlans
            .iter()
            .map(|name| {
                doc! {
                    "logical_object_id": ObjectId::new(), "object_type": "wlans", "object_name": *name,
                    "scope": "org", "site_mist_id": null, "event": "updated",
                    "before_version_id": null, "after_version_id": null,
                }
            })
            .collect();
        self.store
            .raw("audit_change_groups")
            .insert_one(doc! {
                "_id": id, "created_at": recorded, "updated_at": recorded, "organization_id": organization,
                "audit_id": id.to_hex(), "actor": actor, "method": "PUT", "message": "Update WLAN",
                "source": "webhook", "occurred_at": made, "changed_objects": objects,
            })
            .await
            .unwrap();
        id
    }

    async fn notifications(&self) -> Vec<Document> {
        self.store
            .raw("notifications")
            .find(doc! {})
            .sort(doc! { "created_at": 1, "_id": 1 })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    }

    async fn stored(&self, window: ObjectId) -> FreezeWindow {
        self.store
            .collection::<FreezeWindow>()
            .find_one(doc! { "_id": window })
            .await
            .unwrap()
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
    let environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    let settings = Settings::from_lookup(|name| environment.get(name).cloned()).unwrap();
    let store = Store::connect(
        &url,
        &format!("guardian_freeze_{name}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now();
    for (user, role) in [
        (ADMIN, "administrator"),
        (OPERATOR, "operator"),
        (VIEWER, "viewer"),
    ] {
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
    let lab = ObjectId::new();
    let other = ObjectId::new();
    for (id, name) in [(lab, "Lab"), (other, "Other")] {
        db.collection::<Document>("organizations")
            .insert_one(doc! {
                "_id": id, "created_at": now, "updated_at": now, "mist_org_id": format!("org-{name}"),
                "name": name, "status": "verified", "encrypted_service_token": "unused",
                "service_token_last_four": "abcd",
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
            queue: guardian_jobs::JobQueue::new(db, "freeze-test", Duration::from_secs(30)),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        lab,
        other,
    })
}

#[tokio::test]
async fn a_change_inside_a_freeze_is_announced_once_and_the_others_are_not() {
    let Some(world) = world("announce").await else {
        return;
    };
    let window = world
        .window("Year end", ago(2 * HOUR), ago(-HOUR), &[world.lab])
        .await;
    let inside = world
        .change(
            world.lab,
            "ada@example.net",
            ago(HOUR),
            ago(HOUR),
            &["Guest"],
        )
        .await;
    // Made before the freeze began, in an organization it does not cover, and touching nothing Guardian backs up.
    world
        .change(
            world.lab,
            "ada@example.net",
            ago(3 * HOUR),
            ago(3 * HOUR),
            &["Guest"],
        )
        .await;
    world
        .change(
            world.other,
            "bob@example.net",
            ago(HOUR),
            ago(HOUR),
            &["Guest"],
        )
        .await;
    world
        .change(world.lab, "cy@example.net", ago(HOUR), ago(HOUR), &[])
        .await;

    assert_eq!(freeze::watch(&world.store).await.unwrap(), 1);
    let notifications = world.notifications().await;
    assert_eq!(notifications.len(), 1, "{notifications:?}");
    let told = &notifications[0];
    assert_eq!(told.get_object_id("organization_id").unwrap(), world.lab);
    assert_eq!(told.get_str("kind").unwrap(), "freeze");
    assert_eq!(told.get_str("severity").unwrap(), "crit");
    assert_eq!(told.get_str("title").unwrap(), "Change during a freeze");
    assert_eq!(told.get_str("target").unwrap(), "changes");
    assert_eq!(
        told.get_document("target_params")
            .unwrap()
            .get_str("change_group")
            .unwrap(),
        inside.to_hex()
    );
    let body = told.get_str("body").unwrap();
    assert!(
        body.starts_with("ada@example.net changed the wlans Guest during the freeze \"Year end\", which runs until "),
        "{body}"
    );

    // Nothing is said twice, and what was read is not read again.
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 0);
    assert_eq!(world.notifications().await.len(), 1);
    let stored = world.stored(window).await;
    assert!(stored.checked_through.is_some());
    assert!(stored.pending.is_empty());

    // Everyone sees the freeze on the organization it covers, with its changes; the other organization has none.
    let (status, view) = world
        .api(
            "GET",
            &format!("/organizations/{}/freeze-windows", world.lab.to_hex()),
            VIEWER,
            None,
        )
        .await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["items"].as_array().unwrap().len(), 1);
    assert_eq!(view["items"][0]["name"], "Year end");
    assert_eq!(view["items"][0]["phase"], "active");
    assert_eq!(view["items"][0]["changes"], 1);
    let (status, view) = world
        .api(
            "GET",
            &format!("/organizations/{}/freeze-windows", world.other.to_hex()),
            VIEWER,
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(view["items"], json!([]));
}

#[tokio::test]
async fn a_change_waits_for_its_objects_and_a_late_one_is_still_told() {
    let Some(world) = world("pending").await else {
        return;
    };
    let window = world.window("Peak", ago(2 * HOUR), ago(-HOUR), &[]).await;
    let waiting = world
        .change(
            world.lab,
            "ada@example.net",
            ago(2 * MINUTE),
            ago(2 * MINUTE),
            &[],
        )
        .await;
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 0);
    assert_eq!(world.stored(window).await.pending, vec![waiting]);

    // Capture catches up: the change now names what it touched.
    world
        .store
        .raw("audit_change_groups")
        .update_one(
            doc! { "_id": waiting },
            doc! { "$set": { "changed_objects": [{
                "logical_object_id": ObjectId::new(), "object_type": "wlans", "object_name": "Corp",
                "scope": "org", "site_mist_id": null, "event": "updated",
                "before_version_id": null, "after_version_id": null,
            }] } },
        )
        .await
        .unwrap();
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 1);
    assert!(world.stored(window).await.pending.is_empty());
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 0);

    // A freeze that ended two hours ago: a change made inside it, which Guardian only recorded a minute ago, is told.
    // One that ended more than a day ago is no longer looked at.
    let ended = world
        .window("Last night", ago(5 * HOUR), ago(2 * HOUR), &[world.other])
        .await;
    world
        .window("Last week", ago(100 * HOUR), ago(30 * HOUR), &[world.other])
        .await;
    world
        .change(
            world.other,
            "bob@example.net",
            ago(3 * HOUR),
            ago(MINUTE),
            &["Guest"],
        )
        .await;
    world
        .change(
            world.other,
            "bob@example.net",
            ago(40 * HOUR),
            ago(MINUTE),
            &["Guest"],
        )
        .await;
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 1);
    let notifications = world.notifications().await;
    let last = notifications.last().unwrap();
    assert_eq!(last.get_object_id("organization_id").unwrap(), world.other);
    assert!(last.get_str("body").unwrap().contains("\"Last night\""));
    assert!(world.stored(ended).await.checked_through.is_some());
}

#[tokio::test]
async fn many_changes_in_one_read_make_one_notification_per_organization() {
    let Some(world) = world("many").await else {
        return;
    };
    world
        .window("Everything", ago(2 * HOUR), ago(-HOUR), &[])
        .await;
    for n in 0..5 {
        world
            .change(
                world.lab,
                ["ada@example.net", "bob@example.net"][n % 2],
                ago(HOUR - n as i64 * MINUTE),
                ago(HOUR - n as i64 * MINUTE),
                &["Guest"],
            )
            .await;
    }
    world
        .change(
            world.other,
            "cy@example.net",
            ago(HOUR),
            ago(HOUR),
            &["Corp"],
        )
        .await;
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 2);
    let notifications = world.notifications().await;
    let lab: Vec<&Document> = notifications
        .iter()
        .filter(|n| n.get_object_id("organization_id").unwrap() == world.lab)
        .collect();
    assert_eq!(lab.len(), 1);
    assert_eq!(
        lab[0].get_str("title").unwrap(),
        "5 changes during a freeze"
    );
    assert!(
        lab[0].get_str("body").unwrap().starts_with(
            "5 changes were made by ada@example.net and bob@example.net during the freeze"
        ),
        "{}",
        lab[0].get_str("body").unwrap()
    );
    assert!(lab[0].get_document("target_params").unwrap().is_empty());
    assert_eq!(freeze::watch(&world.store).await.unwrap(), 0);

    // The administrators' list counts the changes of every organization the freeze covers.
    let (status, list) = world
        .api("GET", "/settings/freeze-windows", ADMIN, None)
        .await;
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["items"][0]["changes"], 6);
    assert_eq!(list["items"][0]["organization_ids"], json!([]));
}

#[tokio::test]
async fn administrators_declare_change_and_delete_freezes() {
    let Some(world) = world("api").await else {
        return;
    };
    let lab = world.lab.to_hex();
    let starts = iso(ago(HOUR));
    let ends = iso(ago(-2 * HOUR));
    let draft = json!({ "name": " Black Friday ", "note": "Stores are busy", "starts_at": starts, "ends_at": ends,
        "organization_ids": [lab] });

    // Only administrators read the list or write to it.
    for user in [VIEWER, OPERATOR] {
        assert_eq!(
            world
                .api("GET", "/settings/freeze-windows", user, None)
                .await
                .0,
            403
        );
        assert_eq!(
            world
                .api(
                    "POST",
                    "/settings/freeze-windows",
                    user,
                    Some(draft.clone())
                )
                .await
                .0,
            403
        );
    }

    // What is refused, and why.
    for (body, why) in [
        (json!({ "name": "x" }), "starts_at and ends_at are required"),
        (
            json!({ "starts_at": starts, "ends_at": ends }),
            "name is required",
        ),
        (
            json!({ "name": "x", "starts_at": ends, "ends_at": starts }),
            "The freeze must end in the future",
        ),
        (
            json!({ "name": "x", "starts_at": ends, "ends_at": ends }),
            "The freeze must end after it starts",
        ),
        (
            json!({ "name": "x", "starts_at": starts, "ends_at": iso(ago(-400 * 24 * HOUR)) }),
            "A freeze can last a year at most",
        ),
        (
            json!({ "name": "x", "starts_at": "tomorrow", "ends_at": ends }),
            "starts_at must be a date and time with its offset, such as 2026-12-24T18:00:00Z",
        ),
        (
            json!({ "name": "x", "starts_at": starts, "ends_at": ends, "organization_ids": [ObjectId::new().to_hex()] }),
            "An organization in organization_ids does not exist",
        ),
        (
            json!({ "name": "x".repeat(81), "starts_at": starts, "ends_at": ends }),
            "name is too long",
        ),
    ] {
        let (status, answer) = world
            .api(
                "POST",
                "/settings/freeze-windows",
                ADMIN,
                Some(body.clone()),
            )
            .await;
        assert_eq!(status, 422, "{body} {answer}");
        assert_eq!(answer["detail"], why, "{body}");
    }

    // A change made before the freeze was declared is not announced; one made after is.
    world
        .change(
            world.lab,
            "ada@example.net",
            ago(10 * MINUTE),
            ago(10 * MINUTE),
            &["Guest"],
        )
        .await;
    let (status, created) = world
        .api("POST", "/settings/freeze-windows", ADMIN, Some(draft))
        .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["name"], "Black Friday");
    assert_eq!(created["note"], "Stores are busy");
    assert_eq!(created["phase"], "active");
    assert_eq!(created["organization_ids"], json!([lab]));
    assert_eq!(created["changes"], 1);
    let id = created["id"].as_str().unwrap().to_string();
    let later = DateTime::from_millis(DateTime::now().timestamp_millis() + 5 * MINUTE);
    assert_eq!(freeze::watch_at(&world.store, later).await.unwrap(), 0);
    world
        .change(
            world.lab,
            "ada@example.net",
            ago(-6 * MINUTE),
            ago(-6 * MINUTE),
            &["Guest"],
        )
        .await;
    let later = DateTime::from_millis(DateTime::now().timestamp_millis() + 10 * MINUTE);
    assert_eq!(freeze::watch_at(&world.store, later).await.unwrap(), 1);

    // Ending it early is changing its end; the rest is kept.
    let (status, changed) = world
        .api(
            "PUT",
            &format!("/settings/freeze-windows/{id}"),
            ADMIN,
            Some(json!({ "ends_at": iso(ago(MINUTE)) })),
        )
        .await;
    assert_eq!(status, 200, "{changed}");
    assert_eq!(changed["phase"], "ended");
    assert_eq!(changed["name"], "Black Friday");
    assert_eq!(changed["organization_ids"], json!([lab]));
    let (status, answer) = world
        .api(
            "PUT",
            &format!("/settings/freeze-windows/{id}"),
            ADMIN,
            Some(json!({ "ends_at": iso(ago(2 * HOUR)) })),
        )
        .await;
    assert_eq!(status, 422);
    assert_eq!(answer["detail"], "The freeze must end after it starts");
    // An empty list of organizations covers them all.
    let (_, changed) = world
        .api(
            "PUT",
            &format!("/settings/freeze-windows/{id}"),
            ADMIN,
            Some(json!({ "organization_ids": [] })),
        )
        .await;
    assert_eq!(changed["organization_ids"], json!([]));
    let (_, view) = world
        .api(
            "GET",
            &format!("/organizations/{}/freeze-windows", world.other.to_hex()),
            VIEWER,
            None,
        )
        .await;
    assert_eq!(view["items"][0]["phase"], "ended");

    // Unknown ids are not found, and a deleted freeze is gone.
    for path in [
        "/settings/freeze-windows/nope".to_string(),
        format!("/settings/freeze-windows/{}", ObjectId::new().to_hex()),
    ] {
        assert_eq!(
            world
                .api("PUT", &path, ADMIN, Some(json!({ "name": "y" })))
                .await
                .0,
            404
        );
        assert_eq!(world.api("DELETE", &path, ADMIN, None).await.0, 404);
    }
    assert_eq!(
        world
            .api(
                "DELETE",
                &format!("/settings/freeze-windows/{id}"),
                OPERATOR,
                None
            )
            .await
            .0,
        403
    );
    assert_eq!(
        world
            .api(
                "DELETE",
                &format!("/settings/freeze-windows/{id}"),
                ADMIN,
                None
            )
            .await
            .0,
        204
    );
    let (_, list) = world
        .api("GET", "/settings/freeze-windows", ADMIN, None)
        .await;
    assert_eq!(list["items"], json!([]));
    assert_eq!(
        world
            .api("GET", "/organizations/nope/freeze-windows", VIEWER, None)
            .await
            .0,
        404
    );
}
