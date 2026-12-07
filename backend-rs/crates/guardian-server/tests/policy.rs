//! Configuration checks against a real database: the evaluation's bookkeeping, what is announced, and the API.
//! This backend's own, so there is no recording to replay. Set `GUARDIAN_TEST_MONGODB_URL`.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::vault::Vault;
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_server::policy::{self, Outcome, Run};
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "65a1f0000000000000000071";
const OPERATOR: &str = "65a1f0000000000000000072";
const VIEWER: &str = "65a1f0000000000000000073";

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    lab: ObjectId,
}

impl World {
    async fn api(&self, method: &str, path: &str, user: &str, body: Option<Value>) -> (u16, Value) {
        let token = tokens::encode(
            &tokens::claims(user, tokens::ISSUER, 3600, None),
            &self.settings.secret_key,
        );
        let mut request = Request::builder()
            .method(method)
            .uri(format!(
                "/api/v1/organizations/{}/policy{path}",
                self.lab.to_hex()
            ))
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

    async fn organization(&self) -> Organization {
        self.store
            .collection::<Organization>()
            .find_one(doc! { "_id": self.lab })
            .await
            .unwrap()
            .unwrap()
    }

    async fn evaluate(&self, run: Run) -> Outcome {
        policy::evaluate(&self.store, &self.organization().await, run)
            .await
            .unwrap()
    }

    /// An object and its first version.
    async fn object(
        &self,
        kind: &str,
        scope: &str,
        name: &str,
        configuration: Document,
    ) -> ObjectId {
        let id = ObjectId::new();
        let now = DateTime::now();
        let mist_id = format!("{}-0000-4000-8000-000000000000", &id.to_hex()[16..]);
        self.store
            .raw("logical_objects")
            .insert_one(doc! {
                "_id": id, "created_at": now, "updated_at": now, "organization_id": self.lab,
                "scope": scope, "object_type": kind, "source_key": mist_id.clone(),
                "current_mist_id": mist_id, "site_mist_id": (scope == "site").then_some("site-hq"),
                "name": name, "is_deleted": false, "current_version": 0,
            })
            .await
            .unwrap();
        self.version(id, configuration, None).await;
        id
    }

    /// A new version of an object, made by `actor`.
    async fn version(&self, object: ObjectId, configuration: Document, actor: Option<&str>) {
        let objects = self.store.raw("logical_objects");
        let current = objects
            .find_one(doc! { "_id": object })
            .await
            .unwrap()
            .unwrap();
        let number = current
            .get_i64("current_version")
            .or_else(|_| current.get_i32("current_version").map(i64::from))
            .unwrap()
            + 1;
        let newest = self
            .store
            .raw("object_versions")
            .count_documents(doc! {})
            .await
            .unwrap() as i64;
        self.store
            .raw("object_versions")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": self.lab, "logical_object_id": object,
                "incarnation_id": ObjectId::new(), "snapshot_id": null, "version": number,
                "event": if number == 1 { "initial" } else { "updated" },
                "configuration": configuration, "configuration_hash": format!("h{number}"),
                "changed_fields": [], "references": [], "is_deleted": false,
                "observed_at": DateTime::from_millis(1_765_000_000_000 + newest * 60_000),
                "actor": actor, "audit_id": actor.map(|_| format!("audit-{newest}")),
            })
            .await
            .unwrap();
        objects
            .update_one(
                doc! { "_id": object },
                doc! { "$set": { "current_version": number } },
            )
            .await
            .unwrap();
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

    async fn view(&self) -> Value {
        let (status, view) = self.api("GET", "", VIEWER, None).await;
        assert_eq!(status, 200, "{view}");
        view
    }
}

fn rule_ids(view: &Value) -> Vec<&str> {
    view["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect()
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
        &format!("guardian_policy_{name}"),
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
    db.collection::<Document>("organizations")
        .insert_one(doc! {
            "_id": lab, "created_at": now, "updated_at": now, "mist_org_id": "org-lab",
            "name": "Lab", "status": "verified", "encrypted_service_token": "unused",
            "service_token_last_four": "abcd",
        })
        .await
        .unwrap();
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(db, "policy-test", Duration::from_secs(30)),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        lab,
    })
}

fn safe_settings() -> Document {
    doc! {
        "password_policy": { "enabled": true, "requires_two_factor_auth": true },
        "ui_idle_timeout": 30,
    }
}

fn safe_wlan(ssid: &str) -> Document {
    doc! { "ssid": ssid, "auth": { "type": "psk", "pairwise": ["wpa3", "wpa2-ccmp"], "psk": { "$encrypted": "x" } } }
}

#[tokio::test]
async fn the_first_evaluation_is_a_baseline_and_later_findings_are_announced_once() {
    let Some(world) = world("lifecycle").await else {
        return;
    };
    // Before any evaluation there is nothing to show.
    let view = world.view().await;
    assert_eq!(view["evaluated_at"], Value::Null);
    assert_eq!(view["findings"], json!([]));
    assert_eq!(view["rules"].as_array().unwrap().len(), 11);

    world
        .object("settings", "org", "Lab", safe_settings())
        .await;
    let corp = world
        .object("wlans", "org", "Corp", safe_wlan("Corp"))
        .await;
    world
        .object(
            "wlans",
            "site",
            "Lobby",
            doc! { "ssid": "Lobby", "auth": { "type": "open" }, "isolation": true },
        )
        .await;
    world
        .object(
            "webhooks",
            "org",
            "siem",
            doc! { "url": "https://siem.example.net", "secret": { "$encrypted": "x" } },
        )
        .await;
    world
        .store
        .raw("logical_objects")
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": world.lab, "scope": "org", "object_type": "sites",
            "source_key": "site-hq", "current_mist_id": "site-hq", "site_mist_id": null, "name": "HQ Paris",
            "is_deleted": false, "current_version": 1,
        })
        .await
        .unwrap();

    // What is there on the first evaluation is where the organization starts: listed, never announced.
    let outcome = world.evaluate(Run::Scheduled).await;
    assert_eq!(
        (outcome.skipped, outcome.opened, outcome.open),
        (false, 1, 1)
    );
    assert!(world.notifications().await.is_empty());
    let view = world.view().await;
    assert_eq!(rule_ids(&view), ["wlan-open"]);
    let finding = &view["findings"][0];
    assert_eq!(finding["baseline"], true);
    assert_eq!(finding["severity"], "warning");
    assert_eq!(finding["object"]["name"], "Lobby");
    assert_eq!(finding["object"]["type"], "wlans");
    assert_eq!(finding["object"]["site_name"], "HQ Paris");
    assert_eq!(
        view["counts"],
        json!({ "critical": 0, "warning": 1, "info": 0, "accepted": 0 })
    );
    assert!(view["evaluated_at"].is_string());

    // Nothing new stored: the job reads nothing.
    assert!(world.evaluate(Run::Scheduled).await.skipped);

    // Someone weakens Corp. The job sees a new version, opens the finding and announces it, with their name.
    world
        .version(
            corp,
            doc! { "ssid": "Corp", "auth": { "type": "psk", "pairwise": ["wpa3", "wpa1-tkip"] } },
            Some("Ada Lovelace ada@example.net"),
        )
        .await;
    let outcome = world.evaluate(Run::Scheduled).await;
    assert_eq!((outcome.opened, outcome.resolved, outcome.open), (1, 0, 2));
    let sent = world.notifications().await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].get_str("kind").unwrap(), "policy");
    assert_eq!(sent[0].get_str("severity").unwrap(), "crit");
    assert_eq!(sent[0].get_str("title").unwrap(), "WLAN uses WEP or TKIP");
    assert_eq!(sent[0].get_str("target").unwrap(), "checks");
    let body = sent[0].get_str("body").unwrap();
    assert!(body.starts_with("Found in WLAN Corp."), "{body}");
    assert!(
        body.ends_with("Last changed by Ada Lovelace ada@example.net."),
        "{body}"
    );
    let view = world.view().await;
    // The most serious first.
    assert_eq!(rule_ids(&view), ["wlan-legacy-encryption", "wlan-open"]);
    assert_eq!(view["findings"][0]["baseline"], false);
    assert_eq!(
        view["findings"][0]["changed_by"],
        "Ada Lovelace ada@example.net"
    );
    assert_eq!(view["findings"][0]["detail"], "Allows wpa1-tkip.");

    // Read again by hand: nothing new, nothing announced twice.
    let outcome = world.evaluate(Run::Forced).await;
    assert_eq!(
        (outcome.skipped, outcome.opened, outcome.resolved),
        (false, 0, 0)
    );
    assert_eq!(world.notifications().await.len(), 1);

    // Put right, the finding is resolved and leaves the list.
    world
        .version(corp, safe_wlan("Corp"), Some("bob@example.net"))
        .await;
    let outcome = world.evaluate(Run::Scheduled).await;
    assert_eq!((outcome.opened, outcome.resolved, outcome.open), (0, 1, 1));
    assert_eq!(rule_ids(&world.view().await), ["wlan-open"]);

    // Back again, it is a new finding and is announced again.
    world
        .version(
            corp,
            doc! { "ssid": "Corp", "auth": { "type": "wep" } },
            Some("bob@example.net"),
        )
        .await;
    assert_eq!(world.evaluate(Run::Scheduled).await.opened, 1);
    assert_eq!(world.notifications().await.len(), 2);
    assert_eq!(
        world.view().await["findings"][0]["detail"],
        "Security is WEP."
    );
    let stored = world
        .store
        .raw("policy_findings")
        .count_documents(doc! {})
        .await
        .unwrap();
    assert_eq!(stored, 2, "the reopened finding is the same document");

    // A deleted object takes its findings with it.
    world
        .store
        .raw("logical_objects")
        .update_one(
            doc! { "_id": corp },
            doc! { "$set": { "is_deleted": true } },
        )
        .await
        .unwrap();
    assert_eq!(world.evaluate(Run::Forced).await.resolved, 1);

    // Notes are listed, never announced.
    world
        .version(
            corp,
            doc! { "ssid": "Corp", "auth": { "type": "psk", "pairwise": ["wpa2-ccmp"] } },
            None,
        )
        .await;
    world
        .store
        .raw("logical_objects")
        .update_one(
            doc! { "_id": corp },
            doc! { "$set": { "is_deleted": false } },
        )
        .await
        .unwrap();
    assert_eq!(world.evaluate(Run::Scheduled).await.opened, 1);
    assert_eq!(world.notifications().await.len(), 2);
    assert_eq!(world.view().await["counts"]["info"], 1);
}

#[tokio::test]
async fn several_findings_from_one_evaluation_are_one_notification() {
    let Some(world) = world("several").await else {
        return;
    };
    let settings = world
        .object("settings", "org", "Lab", safe_settings())
        .await;
    assert_eq!(world.evaluate(Run::Scheduled).await.open, 0);
    world
        .version(settings, doc! {}, Some("carol@example.net"))
        .await;
    world
        .object(
            "webhooks",
            "org",
            "siem",
            doc! { "url": "http://siem.example.net" },
        )
        .await;
    let outcome = world.evaluate(Run::Scheduled).await;
    // No password policy, no idle timeout (a note), an unsigned webhook over http.
    assert_eq!(outcome.opened, 4);
    let sent = world.notifications().await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].get_str("severity").unwrap(), "warn");
    assert_eq!(
        sent[0].get_str("title").unwrap(),
        "3 new configuration findings"
    );
    let body = sent[0].get_str("body").unwrap();
    assert!(
        body.contains("No password policy for Mist administrators: the organization's settings, last changed by carol@example.net"),
        "{body}"
    );
    assert!(
        body.contains("Webhook has no secret: webhook siem"),
        "{body}"
    );
    assert!(!body.contains("time out"), "{body}");
}

#[tokio::test]
async fn roles_decide_who_reads_accepts_and_switches_rules() {
    let Some(world) = world("api").await else {
        return;
    };
    world
        .object(
            "wlans",
            "org",
            "Lobby",
            doc! { "ssid": "Lobby", "auth": { "type": "open" } },
        )
        .await;
    world.object("settings", "org", "Lab", doc! {}).await;

    // Viewers read; they do not run, accept or switch.
    assert_eq!(world.api("POST", "/evaluate", VIEWER, None).await.0, 403);
    let (status, view) = world.api("POST", "/evaluate", OPERATOR, None).await;
    assert_eq!(status, 200, "{view}");
    let mut found = rule_ids(&view);
    // The warnings come before the note.
    assert_eq!(found.pop(), Some("org-idle-timeout"));
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "org-password-policy",
            "wlan-guest-not-isolated",
            "wlan-open"
        ]
    );
    assert_eq!(
        view["counts"],
        json!({ "critical": 0, "warning": 3, "info": 1, "accepted": 0 })
    );
    let open = view["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "wlan-open")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let acceptance = format!("/findings/{open}/acceptance");
    assert_eq!(world.api("PUT", &acceptance, VIEWER, None).await.0, 403);
    assert_eq!(world.api("DELETE", &acceptance, VIEWER, None).await.0, 403);
    assert_eq!(
        world
            .api(
                "PUT",
                "/rules/wlan-open",
                OPERATOR,
                Some(json!({ "enabled": false }))
            )
            .await
            .0,
        403
    );

    // An operator accepts a finding, with a note. It is listed apart and no longer counted as open.
    let unknown = format!("/findings/{}/acceptance", ObjectId::new().to_hex());
    assert_eq!(world.api("PUT", &unknown, OPERATOR, None).await.0, 404);
    assert_eq!(
        world
            .api("PUT", "/findings/nonsense/acceptance", OPERATOR, None)
            .await
            .0,
        404
    );
    let long = "x".repeat(501);
    assert_eq!(
        world
            .api("PUT", &acceptance, OPERATOR, Some(json!({ "note": long })))
            .await
            .0,
        422
    );
    assert_eq!(
        world
            .api("PUT", &acceptance, OPERATOR, Some(json!({ "note": 3 })))
            .await
            .0,
        422
    );
    let (status, view) = world
        .api(
            "PUT",
            &acceptance,
            OPERATOR,
            Some(json!({ "note": " The lobby kiosk needs it. " })),
        )
        .await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(
        view["counts"],
        json!({ "critical": 0, "warning": 2, "info": 1, "accepted": 1 })
    );
    let last = view["findings"].as_array().unwrap().last().unwrap();
    assert_eq!(last["rule_id"], "wlan-open");
    assert_eq!(last["accepted"]["by"], "The operator");
    assert_eq!(last["accepted"]["note"], "The lobby kiosk needs it.");
    let open_rule = view["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "wlan-open")
        .unwrap();
    assert_eq!(
        (&open_rule["enabled"], &open_rule["open"]),
        (&json!(true), &json!(0))
    );
    // An evaluation leaves the acceptance alone.
    world.evaluate(Run::Forced).await;
    assert_eq!(world.view().await["counts"]["accepted"], 1);
    // Without a body it is accepted without a note; withdrawn, it is open again.
    let (_, view) = world.api("PUT", &acceptance, OPERATOR, None).await;
    assert_eq!(
        view["findings"].as_array().unwrap().last().unwrap()["accepted"]["note"],
        Value::Null
    );
    let (status, view) = world.api("DELETE", &acceptance, OPERATOR, None).await;
    assert_eq!(status, 200);
    assert_eq!(view["counts"]["accepted"], 0);

    // An administrator switches a rule off: its findings go at once, and nothing is announced either way.
    assert_eq!(
        world
            .api(
                "PUT",
                "/rules/nope",
                ADMIN,
                Some(json!({ "enabled": false }))
            )
            .await
            .0,
        404
    );
    assert_eq!(
        world
            .api(
                "PUT",
                "/rules/wlan-open",
                ADMIN,
                Some(json!({ "enabled": "no" }))
            )
            .await
            .0,
        422
    );
    let (status, view) = world
        .api(
            "PUT",
            "/rules/wlan-open",
            ADMIN,
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(status, 200, "{view}");
    assert!(!rule_ids(&view).contains(&"wlan-open"));
    let rule = view["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "wlan-open")
        .unwrap();
    assert_eq!(rule["enabled"], false);
    assert_eq!(view["counts"]["warning"], 2);
    // The job does not bring it back.
    world.evaluate(Run::Forced).await;
    assert!(!rule_ids(&world.view().await).contains(&"wlan-open"));
    let (_, view) = world
        .api(
            "PUT",
            "/rules/wlan-open",
            ADMIN,
            Some(json!({ "enabled": true })),
        )
        .await;
    assert!(rule_ids(&view).contains(&"wlan-open"));
    let back = view["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "wlan-open")
        .unwrap();
    assert_eq!(
        back["baseline"], true,
        "switching a rule on announces nothing"
    );
    assert!(world.notifications().await.is_empty());

    // An unknown organization.
    let token = tokens::encode(
        &tokens::claims(VIEWER, tokens::ISSUER, 3600, None),
        &world.settings.secret_key,
    );
    let response = world
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{}/policy",
                    ObjectId::new().to_hex()
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 404);
}

#[tokio::test]
async fn the_job_reads_every_organization_that_is_not_disabled() {
    let Some(world) = world("job").await else {
        return;
    };
    world.object("settings", "org", "Lab", doc! {}).await;
    let now = DateTime::now();
    world
        .store
        .raw("organizations")
        .insert_one(doc! {
            "_id": ObjectId::new(), "created_at": now, "updated_at": now, "mist_org_id": "org-off",
            "name": "Off", "status": "disabled", "encrypted_service_token": "unused",
            "service_token_last_four": "abcd",
        })
        .await
        .unwrap();
    assert_eq!(policy::evaluate_all(&world.store).await.unwrap(), 1);
    assert_eq!(
        policy::evaluate_all(&world.store).await.unwrap(),
        0,
        "nothing new"
    );
    let states = world
        .store
        .raw("policy_states")
        .count_documents(doc! {})
        .await
        .unwrap();
    assert_eq!(states, 1);
    assert_eq!(world.view().await["counts"]["warning"], 1);
}
