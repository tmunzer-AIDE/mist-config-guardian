//! The outage routes against a real database: the list of changes that need attention, one change's detail, and
//! feedback. They are this backend's own, so there is no Python recording to replay. Set
//! `GUARDIAN_TEST_MONGODB_URL` to run it.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::change_scope::ClientEvidence;
use guardian_core::outage_verdict::{
    DeviceEvidence, Discount, Grade, MatchRule, Outcome, SignalVerdict, Test, Unmonitored, Verdict,
};
use guardian_core::vault::Vault;
use guardian_server::api::outages::reason;
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

const OPERATOR: &str = "65a1f0000000000000000021";
const VIEWER: &str = "65a1f0000000000000000022";
const ADMIN: &str = "65a1f0000000000000000023";
const SITE_A: &str = "5f1c0b2e-7a3d-4e5f-8a6b-00000000000a";
const SITE_B: &str = "5f1c0b2e-7a3d-4e5f-8a6b-00000000000b";
const SITE_C: &str = "5f1c0b2e-7a3d-4e5f-8a6b-00000000000c";
const HOUR: i64 = 3600;

fn at(seconds: i64) -> DateTime {
    DateTime::from_millis(seconds * 1000)
}

fn iso(seconds: i64) -> String {
    guardian_server::api::iso(at(seconds))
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
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        self.call_in(self.organization, method, path, token, body)
            .await
    }

    async fn call_in(
        &self,
        organization: ObjectId,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = Request::builder().method(method).uri(format!(
            "/api/v1/organizations/{}{path}",
            organization.to_hex()
        ));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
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

    /// A change group made `ago` seconds before now at `sites`, with one changed WLAN.
    async fn group(
        &self,
        organization: ObjectId,
        audit_id: &str,
        ago: i64,
        sites: &[&str],
    ) -> ObjectId {
        let id = ObjectId::new();
        self.store
            .raw("audit_change_groups")
            .insert_one(doc! {
                "_id": id, "organization_id": organization, "audit_id": audit_id, "actor": "admin@example.net",
                "message": format!("{audit_id} message"), "summary": format!("{audit_id} summary"),
                "created_at": at(self.now - ago), "updated_at": at(self.now - ago),
                "occurred_at": at(self.now - ago),
                "affected_site_ids": sites.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "changed_objects": [{
                    "logical_object_id": ObjectId::new(), "object_type": "wlans", "object_name": "Corp",
                    "scope": "org", "site_mist_id": Bson::Null, "event": "updated",
                }],
            })
            .await
            .unwrap();
        id
    }

    /// The evaluation of `group` at `site`, opened a minute after the change.
    async fn evaluation(
        &self,
        organization: ObjectId,
        group: ObjectId,
        site: &str,
        ago: i64,
        fields: Document,
    ) {
        let mut evaluation = doc! {
            "_id": ObjectId::new(), "organization_id": organization, "change_group_id": group,
            "audit_id": "unused", "site_id": site, "status": "final", "checks": 5,
            "next_check_at": at(self.now - ago + 3900), "pushed_at": at(self.now - ago),
            "devices": [{ "device_type": "ap", "device_mac": "5c5b35000001" }],
            "scope": [wlan_scope()], "verdict": Bson::Null, "last_error": Bson::Null,
            "created_at": at(self.now - ago + 60), "updated_at": at(self.now),
        };
        evaluation.extend(fields);
        self.store
            .raw("outage_evaluations")
            .insert_one(evaluation)
            .await
            .unwrap();
    }
}

fn wlan_scope() -> Document {
    doc! {
        "object": 0_i64, "effect": "wlan_access", "families": ["ap"], "ssid": "Corp", "ports": [],
        "disabled_ports": [], "port_profiles": [], "bands": [], "signals": [], "device_events": [],
        "client_evidence": [], "expected": Bson::Null, "confidence": "direct", "paths": ["auth.type"],
    }
}

fn signal(
    metric: &str,
    grade: Grade,
    rates: Option<(f64, f64)>,
    tests: &[(Test, Outcome)],
) -> SignalVerdict {
    SignalVerdict {
        item: 0,
        metric: metric.into(),
        grade,
        before: rates.map(|r| r.0),
        after: rates.map(|r| r.1),
        tests: tests.to_vec(),
        degraded_since: None,
        classifier: None,
        error: None,
    }
}

fn verdict(grade: Grade) -> Verdict {
    Verdict {
        grade,
        signals: Vec::new(),
        device_evidence: Vec::new(),
        client_evidence: Vec::new(),
        expected: Vec::new(),
        overlapping: false,
        unmonitored: None,
        discounted_evidence: Vec::new(),
        evidence_ended_at: None,
    }
}

fn stored(verdict: &Verdict) -> Bson {
    Bson::Document(bson::to_document(verdict).unwrap())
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
    // One database per test, named after it, dropped first.
    let store = Store::connect(
        &url,
        &format!("guardian_outage_routes_{name}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now().timestamp_millis() / 1000;
    for (user, role) in [
        (OPERATOR, "operator"),
        (VIEWER, "viewer"),
        (ADMIN, "administrator"),
    ] {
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
    db.collection::<Document>("logical_objects")
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": organization, "object_type": "sites",
            "current_mist_id": SITE_A, "name": "HQ",
        })
        .await
        .unwrap();
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(db, "outage-routes-test", Duration::from_secs(30)),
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

/// The changes the list tests read, by name.
struct Changes {
    likely: ObjectId,
    recovered: ObjectId,
    healthy: ObjectId,
    pending: ObjectId,
    old: ObjectId,
    yesterday: ObjectId,
    unevaluated: ObjectId,
    before: ObjectId,
    later: ObjectId,
    elsewhere: ObjectId,
}

async fn changes(world: &World) -> Changes {
    let org = world.organization;
    let now = world.now;
    let likely = world
        .group(org, "audit-likely", 2 * HOUR, &[SITE_A, SITE_B])
        .await;
    let mut broken = verdict(Grade::Likely);
    broken.signals = vec![SignalVerdict {
        degraded_since: Some(now - 2 * HOUR + 900),
        classifier: Some("authorization".into()),
        ..signal(
            "failed-to-connect",
            Grade::Likely,
            Some((0.03, 0.31)),
            &[
                (Test::Magnitude, Outcome::Passed),
                (Test::ControlGroup, Outcome::Passed),
            ],
        )
    }];
    broken.device_evidence = Vec::new();
    // Degraded once, no longer: no onset at a site that is not flagged.
    let mut cleared = verdict(Grade::NoImpact);
    cleared.signals = vec![SignalVerdict {
        degraded_since: Some(now - 2 * HOUR + 1200),
        ..signal("coverage", Grade::NoImpact, Some((0.01, 0.01)), &[])
    }];
    world
        .evaluation(
            org,
            likely,
            SITE_A,
            2 * HOUR,
            doc! {
                "status": "active", "verdict": stored(&broken), "flagged": "likely",
                "flagged_at": at(now - 2 * HOUR + 900),
                "devices": [
                    { "device_type": "ap", "device_mac": "5c5b35000001" },
                    { "device_type": "ap", "device_mac": "5c5b35000002" },
                ],
            },
        )
        .await;
    world
        .evaluation(
            org,
            likely,
            SITE_B,
            2 * HOUR,
            doc! {
                "verdict": stored(&cleared), "pushed_at": at(now - 2 * HOUR + 600),
                "updated_at": at(now - 30 * 60),
            },
        )
        .await;

    let recovered = world
        .group(org, "audit-recovered", 3 * HOUR, &[SITE_A])
        .await;
    world
        .evaluation(
            org,
            recovered,
            SITE_A,
            3 * HOUR,
            doc! {
                "verdict": stored(&verdict(Grade::NoImpact)), "flagged": "possibly",
                "flagged_at": at(now - 3 * HOUR + 900), "recovered_at": at(now - 3 * HOUR + 2700),
            },
        )
        .await;

    let healthy = world.group(org, "audit-healthy", 4 * HOUR, &[SITE_A]).await;
    world
        .evaluation(
            org,
            healthy,
            SITE_A,
            4 * HOUR,
            doc! { "verdict": stored(&verdict(Grade::NoImpact)) },
        )
        .await;

    let pending = world.group(org, "audit-pending", HOUR, &[SITE_A]).await;
    world
        .evaluation(
            org,
            pending,
            SITE_A,
            HOUR,
            doc! { "status": "active", "checks": 0 },
        )
        .await;

    let old = world
        .group(org, "audit-old", 10 * 24 * HOUR, &[SITE_A])
        .await;
    world
        .evaluation(
            org,
            old,
            SITE_A,
            10 * 24 * HOUR,
            doc! {
                "verdict": stored(&verdict(Grade::Likely)), "flagged": "likely",
            },
        )
        .await;

    let yesterday = world
        .group(org, "audit-yesterday", 2 * 24 * HOUR, &[SITE_A])
        .await;
    let mut maybe = verdict(Grade::Possibly);
    maybe.signals = vec![signal("coverage", Grade::Possibly, Some((0.1, 0.2)), &[])];
    world
        .evaluation(
            org,
            yesterday,
            SITE_A,
            2 * 24 * HOUR,
            doc! {
                "verdict": stored(&maybe), "flagged": "possibly", "flagged_at": at(now - 2 * 24 * HOUR + 900),
            },
        )
        .await;

    // Changes nothing evaluated: at another site in the likely change's window, at its sites just inside and
    // outside it.
    let unevaluated = world
        .group(org, "audit-unevaluated", 90 * 60, &[SITE_C])
        .await;
    let before = world
        .group(org, "audit-before", 3 * HOUR - 300, &[SITE_B])
        .await;
    let later = world.group(org, "audit-later", 10 * 60, &[SITE_A]).await;
    world.group(org, "audit-future", -600, &[SITE_A]).await;

    let elsewhere = world
        .group(world.other_organization, "audit-elsewhere", HOUR, &[SITE_A])
        .await;
    world
        .evaluation(
            world.other_organization,
            elsewhere,
            SITE_A,
            HOUR,
            doc! {
                "verdict": stored(&verdict(Grade::Likely)), "flagged": "likely",
            },
        )
        .await;
    Changes {
        likely,
        recovered,
        healthy,
        pending,
        old,
        yesterday,
        unevaluated,
        before,
        later,
        elsewhere,
    }
}

fn ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["change_group_id"].as_str().unwrap().to_string())
        .collect()
}

fn hex(ids: &[ObjectId]) -> Vec<String> {
    ids.iter().map(|id| id.to_hex()).collect()
}

#[tokio::test]
async fn the_list_shows_flagged_changes_newest_first_by_default() {
    let Some(world) = world("list_default").await else {
        return;
    };
    let c = changes(&world).await;
    let viewer = world.token(VIEWER);
    let (status, page) = world.call("GET", "/outages", Some(&viewer), None).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(ids(&page), hex(&[c.likely, c.recovered, c.yesterday]));
    assert_eq!(page["total"], 3);
    let likely = &page["items"][0];
    let now = world.now;
    assert_eq!(
        likely,
        &json!({
            "change_group_id": c.likely.to_hex(),
            "audit_id": "audit-likely",
            "actor": "admin@example.net",
            "occurred_at": iso(now - 2 * HOUR),
            "summary": "audit-likely summary",
            "objects": [{ "object_type": "wlans", "object_name": "Corp" }],
            "grade": "likely",
            "flagged": "likely",
            "state": "ongoing",
            "since": iso(now - 2 * HOUR + 900),
            "status": "active",
            "sites": 2,
            "affected_sites": 1,
            "devices": 3,
            "reason": "failed-to-connect rose from 3.0% to 31.0% of samples, mostly authorization, after the push.",
            "feedback": { "related": 0, "not_related": 0, "mine": null },
        })
    );
    let recovered = &page["items"][1];
    assert_eq!(
        (
            &recovered["grade"],
            &recovered["flagged"],
            &recovered["state"],
            &recovered["since"],
            &recovered["status"],
            &recovered["affected_sites"],
        ),
        (
            &json!("no_impact"),
            &json!("possibly"),
            &json!("recovered"),
            &json!(iso(now - 3 * HOUR + 2700)),
            &json!("final"),
            &json!(0),
        )
    );
    assert_eq!(
        recovered["reason"],
        "The signals this change can move did not degrade."
    );
    assert_eq!(
        page["items"][2]["since"],
        iso(now - 2 * 24 * HOUR + 900),
        "no degraded instant or event: since it was flagged"
    );
    assert_eq!(page["feedback"], json!({}));
    // When the first change was evaluated: anything older was never looked at.
    assert!(page["detection_since"].is_string(), "{page}");

    // Not signed in.
    let (status, _) = world.call("GET", "/outages", None, None).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn the_list_filters_by_grade_and_window_and_pages() {
    let Some(world) = world("list_filters").await else {
        return;
    };
    let c = changes(&world).await;
    let viewer = world.token(VIEWER);
    let list = |query: &'static str| {
        let world = &world;
        let viewer = viewer.clone();
        async move {
            let (status, page) = world
                .call("GET", &format!("/outages{query}"), Some(&viewer), None)
                .await;
            assert_eq!(status, 200, "{query}: {page}");
            page
        }
    };
    let all = list("?grade=all").await;
    assert_eq!(
        ids(&all),
        hex(&[c.pending, c.likely, c.recovered, c.healthy, c.yesterday])
    );
    assert_eq!(all["items"][0]["grade"], Value::Null, "not checked yet");
    assert_eq!(all["items"][0]["state"], Value::Null);
    assert_eq!(all["items"][0]["reason"], Value::Null);
    assert_eq!(all["items"][3]["state"], Value::Null, "never flagged");
    assert_eq!(
        ids(&list("?grade=no_impact").await),
        hex(&[c.recovered, c.healthy])
    );
    assert_eq!(ids(&list("?grade=pending").await), hex(&[c.pending]));
    assert_eq!(ids(&list("?grade=likely").await), hex(&[c.likely]));
    assert_eq!(ids(&list("?grade=possibly").await), hex(&[c.yesterday]));
    assert_eq!(
        ids(&list("?grade=likely&range=30d").await),
        hex(&[c.likely, c.old])
    );
    assert_eq!(
        ids(&list("?range=24h").await),
        hex(&[c.likely, c.recovered])
    );
    let page = list("?grade=all&skip=1&limit=2").await;
    assert_eq!(ids(&page), hex(&[c.likely, c.recovered]));
    assert_eq!(page["total"], 5);

    let (status, body) = world
        .call("GET", "/outages?grade=worse&limit=0", Some(&viewer), None)
        .await;
    assert_eq!(status, 422);
    let fields: Vec<&Value> = body["detail"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["loc"][1])
        .collect();
    assert_eq!(fields, [&json!("grade"), &json!("limit")]);
    let (status, _) = world
        .call_in(ObjectId::new(), "GET", "/outages", Some(&viewer), None)
        .await;
    assert_eq!(status, 404);
    // The other organization sees only its own.
    let (_, theirs) = world
        .call_in(
            world.other_organization,
            "GET",
            "/outages",
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(ids(&theirs), hex(&[c.elsewhere]));
}

#[tokio::test]
async fn the_detail_shows_each_site_with_its_evidence_and_overlaps() {
    let Some(world) = world("detail").await else {
        return;
    };
    let c = changes(&world).await;
    let viewer = world.token(VIEWER);
    let now = world.now;
    let (status, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", c.likely.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(detail["grade"], "likely");
    assert_eq!(detail["message"], "audit-likely message");
    assert_eq!(
        detail["overlapping_change_group_ids"],
        json!(hex(&[c.before, c.pending, c.later])),
        "from an hour before the earliest push, exclusive, to the latest check; not at another site"
    );
    let sites = detail["site_details"].as_array().unwrap();
    assert_eq!(sites.len(), 2);
    let a = &sites[0];
    assert_eq!(
        (
            &a["site_id"],
            &a["site_name"],
            &a["status"],
            &a["checks"],
            &a["grade"]
        ),
        (
            &json!(SITE_A),
            &json!("HQ"),
            &json!("active"),
            &json!(5),
            &json!("likely")
        )
    );
    assert_eq!(a["next_check_at"], iso(now - 2 * HOUR + 3900));
    assert_eq!(a["pushed_at"], iso(now - 2 * HOUR));
    assert_eq!(a["onset"], iso(now - 2 * HOUR + 900));
    assert_eq!(a["flagged_at"], iso(now - 2 * HOUR + 900));
    assert_eq!(a["recovered_at"], Value::Null);
    assert_eq!(a["overlapping"], false);
    assert_eq!(a["devices"].as_array().unwrap().len(), 2);
    assert_eq!(a["scope"][0]["effect"], "wlan_access");
    assert_eq!(a["scope"][0]["object"]["object_type"], "wlans");
    assert_eq!(a["scope"][0]["object"]["object_name"], "Corp");
    assert!(a["scope"][0]["object"]["logical_object_id"].is_string());
    assert_eq!(
        a["signals"],
        json!([{
            "metric": "failed-to-connect", "effect": "wlan_access", "grade": "likely",
            "before": 0.03, "after": 0.31, "classifier": "authorization",
            "degraded_since": iso(now - 2 * HOUR + 900), "error": null,
            "tests": [
                { "test": "magnitude", "outcome": "passed" },
                { "test": "control_group", "outcome": "passed" },
            ],
        }])
    );
    let b = &sites[1];
    assert_eq!(
        (
            &b["site_name"],
            &b["status"],
            &b["next_check_at"],
            &b["grade"],
            &b["onset"]
        ),
        (
            &json!(SITE_B),
            &json!("final"),
            &Value::Null,
            &json!("no_impact"),
            &Value::Null
        ),
        "a site with no name keeps its id; a final evaluation has no next check"
    );
    assert_eq!(
        b["reason"],
        "The signals this change can move did not degrade."
    );

    let (_, recovered) = world
        .call(
            "GET",
            &format!("/outages/{}", c.recovered.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    let site = &recovered["site_details"][0];
    assert_eq!(
        (&site["onset"], &site["flagged_at"], &site["recovered_at"]),
        (
            &Value::Null,
            &json!(iso(now - 3 * HOUR + 900)),
            &json!(iso(now - 3 * HOUR + 2700))
        ),
        "a recovered site has no onset"
    );

    // A change nothing evaluated, and another organization's.
    for (organization, group) in [
        (world.organization, c.unevaluated),
        (world.organization, c.elsewhere),
        (world.other_organization, c.likely),
    ] {
        let (status, body) = world
            .call_in(
                organization,
                "GET",
                &format!("/outages/{}", group.to_hex()),
                Some(&viewer),
                None,
            )
            .await;
        assert_eq!(
            (status, &body["detail"]),
            (404, &json!("Outage evaluation not found"))
        );
    }
    let (status, _) = world
        .call("GET", "/outages/not-an-id", Some(&viewer), None)
        .await;
    assert_eq!(status, 422);
}

#[tokio::test]
async fn each_device_event_names_the_changed_object_it_is_held_against_or_why_it_is_not() {
    let Some(world) = world("detail_matched").await else {
        return;
    };
    let org = world.organization;
    let now = world.now;
    let group = world.group(org, "audit-port", HOUR, &[SITE_A]).await;
    let port_down = |port: &str, rule, discount, ended_at| DeviceEvidence {
        event_type: "SW_PORT_DOWN".into(),
        device_mac: "34c515513120".into(),
        at: now - HOUR + 80,
        port: Some(port.into()),
        device_name: Some("YYZ-6200".into()),
        item: Some(0),
        rule: Some(rule),
        discount,
        ended_at,
    };
    let mut held = verdict(Grade::Likely);
    held.device_evidence = vec![port_down(
        "1/1/11",
        MatchRule::ChangedPort,
        None,
        Some(now - HOUR + 500),
    )];
    held.discounted_evidence = vec![port_down(
        "1/1/12",
        MatchRule::AnyPort,
        Some(Discount::PortNotChanged),
        None,
    )];
    held.evidence_ended_at = Some(now - HOUR + 500);
    let mut ports = wlan_scope();
    ports.insert("effect", "switch_ports");
    ports.insert("paths", vec!["port_config.1/1/11.usage"]);
    world
        .evaluation(
            org,
            group,
            SITE_A,
            HOUR,
            doc! {
                "verdict": stored(&held), "flagged": "likely", "flagged_at": at(now - HOUR + 900),
                "recovered_at": at(now - HOUR + 500), "scope": [ports],
            },
        )
        .await;
    let viewer = world.token(VIEWER);
    let (status, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", group.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    // Still graded likely, and over since the port came back up.
    assert_eq!(
        (&detail["grade"], &detail["flagged"], &detail["state"]),
        (&json!("likely"), &json!("likely"), &json!("recovered"))
    );
    let site = &detail["site_details"][0];
    let event = &site["device_evidence"][0];
    assert_eq!(
        (&event["rule"], &event["discount"], &event["effect"]),
        (&json!("changed_port"), &Value::Null, &json!("switch_ports"))
    );
    assert_eq!(event["object"]["object_name"], "Corp");
    assert_eq!(event["paths"], json!(["port_config.1/1/11.usage"]));
    assert_eq!(event["ended_at"], iso(now - HOUR + 500));
    let seen = &site["discounted_evidence"][0];
    assert_eq!(
        (
            &seen["port"],
            &seen["rule"],
            &seen["discount"],
            &seen["ended_at"]
        ),
        (
            &json!("1/1/12"),
            &json!("any_port"),
            &json!("port_not_changed"),
            &Value::Null
        )
    );
    assert_eq!(seen["object"]["object_name"], "Corp");
}

#[tokio::test]
async fn a_flag_that_was_taken_back_is_not_listed_as_impact_and_says_so() {
    let Some(world) = world("withdrawn").await else {
        return;
    };
    let org = world.organization;
    let now = world.now;
    let group = world.group(org, "audit-template", HOUR, &[SITE_A]).await;
    let mut quiet = verdict(Grade::NoImpact);
    quiet.discounted_evidence = vec![DeviceEvidence {
        event_type: "SW_PORT_DOWN".into(),
        device_mac: "d4e053b1a800".into(),
        at: now - HOUR + 833,
        port: Some("1/3/3".into()),
        device_name: Some("CX6405".into()),
        item: Some(0),
        rule: Some(MatchRule::AnyPort),
        discount: Some(Discount::PortNotChanged),
        ended_at: None,
    }];
    world
        .evaluation(
            org,
            group,
            SITE_A,
            HOUR,
            doc! {
                "verdict": stored(&quiet), "flagged": Bson::Null, "withdrawn": "likely",
                "withdrawn_at": at(now - 600), "rules_version": 2_i64,
            },
        )
        .await;
    let viewer = world.token(VIEWER);
    let (status, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", group.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(
        (
            &detail["grade"],
            &detail["flagged"],
            &detail["state"],
            &detail["since"]
        ),
        (
            &json!("no_impact"),
            &Value::Null,
            &json!("withdrawn"),
            &json!(iso(now - 600))
        )
    );
    assert_eq!(
        detail["reason"],
        "The signals this change can move did not degrade. SW_PORT_DOWN on CX6405 (port 1/3/3) followed the push, \
         but not on a port this change set."
    );
    let site = &detail["site_details"][0];
    assert_eq!(
        (&site["withdrawn"], &site["withdrawn_at"]),
        (&json!("likely"), &json!(iso(now - 600)))
    );
    // Not among the changes that need attention.
    let (_, page) = world
        .call("GET", "/outages?grade=attention", Some(&viewer), None)
        .await;
    assert_eq!(page["total"], 0, "{page}");
}

#[tokio::test]
async fn evidence_of_a_pushed_failure_and_expected_effects_are_listed() {
    let Some(world) = world("detail_evidence").await else {
        return;
    };
    let org = world.organization;
    let now = world.now;
    let group = world.group(org, "audit-failed", HOUR, &[SITE_A]).await;
    let mut failed = verdict(Grade::Likely);
    failed.device_evidence = vec![DeviceEvidence {
        event_type: "AP_CONFIG_FAILED".into(),
        device_mac: "5c5b35000001".into(),
        at: now - HOUR + 30,
        port: None,
        device_name: None,
        ..Default::default()
    }];
    failed.client_evidence = vec![(0, ClientEvidence::AuthFailures, 2, 40)];
    failed.expected = vec![1];
    failed.overlapping = true;
    let mut removed = wlan_scope();
    removed.insert("effect", "wlan_removed");
    removed.insert("expected", "clients_leave_ssid");
    removed.insert("ssid", "Guest");
    world
        .evaluation(
            org,
            group,
            SITE_A,
            HOUR,
            doc! {
                "verdict": stored(&failed), "flagged": "likely", "scope": [wlan_scope(), removed],
                "last_error": "HTTP 503 from Mist",
            },
        )
        .await;
    let (status, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", group.to_hex()),
            Some(&world.token(VIEWER)),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    let site = &detail["site_details"][0];
    assert_eq!(
        site["device_evidence"],
        json!([{
            "event_type": "AP_CONFIG_FAILED", "device_mac": "5c5b35000001", "device_name": null, "port": null,
            "at": iso(now - HOUR + 30),
            // Stored before events were tied to a changed object.
            "ended_at": null, "rule": null, "discount": null, "object": null, "effect": null, "paths": null,
        }])
    );
    assert_eq!(
        site["client_evidence"],
        json!([{ "effect": "wlan_access", "kind": "auth_failures", "before": 2, "after": 40 }])
    );
    assert_eq!(
        site["expected"],
        json!([{ "effect": "wlan_removed", "expected": "clients_leave_ssid", "ssid": "Guest" }])
    );
    assert_eq!(
        site["onset"],
        iso(now - HOUR + 30),
        "the event that settled it"
    );
    assert_eq!(site["overlapping"], true);
    assert_eq!(site["last_error"], "HTTP 503 from Mist");
    assert_eq!(
        detail["reason"],
        "AP_CONFIG_FAILED on 1 device after the push. Other changes at the site overlap."
    );
    // The failed final read leaves the previous evidence intact, but cannot prove it persists.
    assert_eq!(detail["state"], "unresolved");
    assert_eq!(detail["since"], iso(now - HOUR + 30));
}

#[tokio::test]
async fn operators_say_whether_a_change_caused_it() {
    let Some(world) = world("feedback").await else {
        return;
    };
    let c = changes(&world).await;
    let (operator, viewer, admin) = (
        world.token(OPERATOR),
        world.token(VIEWER),
        world.token(ADMIN),
    );
    let path = format!("/outages/{}/feedback", c.likely.to_hex());

    let (status, _) = world
        .call(
            "PUT",
            &path,
            Some(&viewer),
            Some(json!({ "verdict": "related" })),
        )
        .await;
    assert_eq!(status, 403, "viewers only read");
    let (status, body) = world
        .call(
            "PUT",
            &path,
            Some(&operator),
            Some(json!({ "verdict": "maybe", "note": "x".repeat(1001) })),
        )
        .await;
    assert_eq!(status, 422);
    let fields: Vec<&Value> = body["detail"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["loc"][1])
        .collect();
    assert_eq!(fields, [&json!("verdict"), &json!("note")]);
    let (status, _) = world
        .call(
            "PUT",
            &format!("/outages/{}/feedback", c.unevaluated.to_hex()),
            Some(&operator),
            Some(json!({ "verdict": "related" })),
        )
        .await;
    assert_eq!(status, 404);

    let (status, given) = world
        .call(
            "PUT",
            &path,
            Some(&operator),
            Some(json!({ "verdict": "related" })),
        )
        .await;
    assert_eq!(status, 200, "{given}");
    assert_eq!(
        (&given["verdict"], &given["grade"], &given["note"]),
        (&json!("related"), &json!("likely"), &Value::Null)
    );
    let (status, _) = world
        .call(
            "PUT",
            &path,
            Some(&admin),
            Some(json!({ "verdict": "not_related", "note": "RADIUS was down" })),
        )
        .await;
    assert_eq!(status, 200);
    // Asked again, the operator's answer replaces the first.
    world
        .call(
            "PUT",
            &path,
            Some(&operator),
            Some(json!({ "verdict": "not_related" })),
        )
        .await;
    assert_eq!(
        world
            .store
            .raw("outage_feedback")
            .count_documents(doc! {})
            .await
            .unwrap(),
        2
    );
    for group in [c.healthy, c.pending] {
        world
            .call(
                "PUT",
                &format!("/outages/{}/feedback", group.to_hex()),
                Some(&operator),
                Some(json!({ "verdict": "related" })),
            )
            .await;
    }

    let (_, page) = world
        .call("GET", "/outages?grade=all", Some(&operator), None)
        .await;
    let row = |id: ObjectId| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["change_group_id"] == id.to_hex())
            .unwrap()
            .clone()
    };
    assert_eq!(page["quality"]["unrelated"], 1);
    assert_eq!(page["quality"]["confirmed"], 0);
    assert_eq!(
        row(c.likely)["feedback"],
        json!({ "related": 0, "not_related": 2, "mine": "not_related" })
    );
    assert_eq!(
        page["feedback"],
        json!({
            "likely": { "related": 0, "not_related": 2 },
                        "no_impact": { "related": 1, "not_related": 0 },
            "pending": { "related": 1, "not_related": 0 },
        })
    );
    let (_, theirs) = world.call("GET", "/outages", Some(&viewer), None).await;
    assert_eq!(theirs["items"][0]["feedback"]["mine"], Value::Null);

    let (_, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", c.likely.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    let entries = detail["feedback_entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let admin_entry = entries.iter().find(|e| e["user_id"] == ADMIN).unwrap();
    assert_eq!(
        (
            &admin_entry["display_name"],
            &admin_entry["email"],
            &admin_entry["note"],
            &admin_entry["grade"]
        ),
        (
            &json!("The administrator"),
            &json!("administrator@example.net"),
            &json!("RADIUS was down"),
            &json!("likely")
        )
    );

    let (status, _) = world.call("DELETE", &path, Some(&viewer), None).await;
    assert_eq!(status, 403);
    let (status, _) = world.call("DELETE", &path, Some(&operator), None).await;
    assert_eq!(status, 204);
    let (status, body) = world.call("DELETE", &path, Some(&operator), None).await;
    assert_eq!(
        (status, &body["detail"]),
        (404, &json!("Feedback not found"))
    );
    let (_, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", c.likely.to_hex()),
            Some(&operator),
            None,
        )
        .await;
    assert_eq!(
        detail["feedback"],
        json!({ "related": 0, "not_related": 1, "mine": null })
    );
}

#[tokio::test]
async fn a_change_at_several_sites_takes_the_worst_of_them() {
    let Some(world) = world("several_sites").await else {
        return;
    };
    let org = world.organization;
    let now = world.now;
    let ongoing = world
        .group(org, "audit-ongoing", HOUR, &[SITE_A, SITE_B, SITE_C])
        .await;
    let degraded = |metric: &str, grade, since| {
        let mut v = verdict(grade);
        v.signals = vec![SignalVerdict {
            degraded_since: Some(since),
            ..signal(metric, grade, Some((0.0, 0.5)), &[])
        }];
        stored(&v)
    };
    let mut mixed = verdict(Grade::Possibly);
    mixed.signals = vec![
        SignalVerdict {
            degraded_since: Some(now - 3000),
            ..signal("coverage", Grade::Possibly, Some((0.0, 0.5)), &[])
        },
        // Degraded long ago, no longer: not the onset.
        SignalVerdict {
            degraded_since: Some(now - 9000),
            ..signal("capacity", Grade::NoImpact, Some((0.0, 0.0)), &[])
        },
    ];
    world
        .evaluation(
            org,
            ongoing,
            SITE_A,
            HOUR,
            doc! { "verdict": stored(&mixed), "flagged": "likely" },
        )
        .await;
    world
        .evaluation(
            org,
            ongoing,
            SITE_C,
            HOUR,
            doc! {
                "verdict": degraded("capacity", Grade::Likely, now - 2000), "flagged": "likely",
            },
        )
        .await;
    world
        .evaluation(
            org,
            ongoing,
            SITE_B,
            HOUR,
            doc! {
                "verdict": degraded("roaming", Grade::Likely, now - 2500), "flagged": "likely",
            },
        )
        .await;
    let recovered = world
        .group(org, "audit-recovered", 2 * HOUR, &[SITE_A, SITE_B])
        .await;
    world
        .evaluation(
            org,
            recovered,
            SITE_A,
            2 * HOUR,
            doc! {
                "verdict": stored(&verdict(Grade::NoImpact)), "flagged": "possibly",
                "recovered_at": at(now - 5000),
            },
        )
        .await;
    world
        .evaluation(
            org,
            recovered,
            SITE_B,
            2 * HOUR,
            doc! {
                "verdict": stored(&verdict(Grade::NoImpact)), "flagged": "likely",
                "recovered_at": at(now - 4000),
            },
        )
        .await;
    let (_, page) = world
        .call("GET", "/outages", Some(&world.token(VIEWER)), None)
        .await;
    let first = &page["items"][0];
    assert_eq!(
        (
            &first["grade"],
            &first["since"],
            &first["affected_sites"],
            &first["reason"]
        ),
        (
            &json!("likely"),
            &json!(iso(now - 3000)),
            &json!(3),
            &json!("roaming rose from 0.0% to 50.0% of samples, after the push."),
        ),
        "the earliest onset; the reason of the first site, by id, among the worst"
    );
    let second = &page["items"][1];
    assert_eq!(
        (&second["flagged"], &second["state"], &second["since"]),
        (
            &json!("likely"),
            &json!("recovered"),
            &json!(iso(now - 4000))
        ),
        "recovered when the last site did"
    );
}

#[test]
fn each_grade_reads_as_one_sentence() {
    let scope = [wlan_scope()];
    let mut events = verdict(Grade::Likely);
    events.device_evidence = ["5c5b35000001", "5c5b35000002"]
        .iter()
        .map(|mac| DeviceEvidence {
            event_type: "AP_CONFIG_FAILED".into(),
            device_mac: mac.to_string(),
            at: 1,
            port: None,
            device_name: None,
            ..Default::default()
        })
        .chain([
            DeviceEvidence {
                event_type: "AP_DISCONNECTED".into(),
                device_mac: "5c5b35000001".into(),
                at: 2,
                port: None,
                device_name: None,
                ..Default::default()
            },
            DeviceEvidence {
                event_type: "AP_DISCONNECTED".into(),
                device_mac: "5c5b35000001".into(),
                at: 3,
                port: None,
                device_name: None,
                ..Default::default()
            },
        ])
        .collect();
    assert_eq!(
        reason(&events, &scope),
        "AP_CONFIG_FAILED on 2 devices and AP_DISCONNECTED on 1 device after the push."
    );

    // Port events name their ports while they are on one device and few enough to read.
    let port_down = |mac: &str, port: &str| DeviceEvidence {
        event_type: "SW_PORT_DOWN".into(),
        device_mac: mac.into(),
        at: 4,
        port: Some(port.into()),
        device_name: Some("YYZ-6200".into()),
        ..Default::default()
    };
    let mut ports = verdict(Grade::Likely);
    ports.device_evidence = vec![port_down("34c515513120", "1/1/11")];
    assert_eq!(
        reason(&ports, &scope),
        "SW_PORT_DOWN on 1 device (port 1/1/11) after the push."
    );
    ports
        .device_evidence
        .push(port_down("34c515513120", "1/1/12"));
    ports
        .device_evidence
        .push(port_down("34c515513120", "1/1/12"));
    assert_eq!(
        reason(&ports, &scope),
        "SW_PORT_DOWN on 1 device (ports 1/1/11, 1/1/12) after the push."
    );
    ports
        .device_evidence
        .push(port_down("34c515519999", "1/1/12"));
    assert_eq!(
        reason(&ports, &scope),
        "SW_PORT_DOWN on 2 devices after the push."
    );
    ports.device_evidence = (1..=4)
        .map(|n| port_down("34c515513120", &format!("1/1/{n}")))
        .collect();
    assert_eq!(
        reason(&ports, &scope),
        "SW_PORT_DOWN on 1 device after the push."
    );

    // Events the scope watches that are not held against the change follow the verdict's own sentence.
    let mut quiet = verdict(Grade::NoImpact);
    quiet.discounted_evidence = vec![
        DeviceEvidence {
            discount: Some(Discount::PortNotChanged),
            ..port_down("d4e053b1a800", "1/3/3")
        },
        DeviceEvidence {
            discount: Some(Discount::PortNotChanged),
            ..port_down("d4e053b1a800", "1/3/2")
        },
    ];
    assert_eq!(
        reason(&quiet, &scope),
        "The signals this change can move did not degrade. SW_PORT_DOWN on YYZ-6200 (ports 1/3/2, 1/3/3) followed \
         the push, but not on a port this change set."
    );
    quiet.discounted_evidence.push(DeviceEvidence {
        event_type: "AP_DISCONNECTED".into(),
        device_mac: "5c5b35000001".into(),
        discount: Some(Discount::AlreadyHappening),
        ..Default::default()
    });
    quiet.discounted_evidence.push(DeviceEvidence {
        event_type: "AP_DISCONNECTED".into(),
        device_mac: "5c5b35000002".into(),
        discount: Some(Discount::AlreadyHappening),
        ..Default::default()
    });
    assert_eq!(
        reason(&quiet, &scope),
        "The signals this change can move did not degrade. SW_PORT_DOWN on YYZ-6200 (ports 1/3/2, 1/3/3) followed \
         the push, but not on a port this change set. AP_DISCONNECTED on 2 devices followed the push, but was \
         already happening before it."
    );

    let mut clients = verdict(Grade::Possibly);
    clients.client_evidence = vec![
        (0, ClientEvidence::AuthFailures, 2, 40),
        (0, ClientEvidence::DnsFailures, 0, 9),
    ];
    assert_eq!(
        reason(&clients, &scope),
        "Auth failures rose from 2 to 40 and dns failures rose from 0 to 9 after the push."
    );

    let mut possibly = verdict(Grade::Possibly);
    possibly.signals = vec![
        signal("coverage", Grade::NoImpact, Some((0.0, 0.0)), &[]),
        signal(
            "time-to-connect",
            Grade::Possibly,
            Some((0.1, 0.2)),
            &[
                (Test::Magnitude, Outcome::Passed),
                (Test::ControlGroup, Outcome::NotMeasured),
                (Test::Exclusivity, Outcome::Failed),
            ],
        ),
    ];
    assert_eq!(
        reason(&possibly, &scope),
        "time-to-connect rose from 10.0% to 20.0% of samples; not confirmed by the control group and exclusivity."
    );
    possibly.signals[1].tests = vec![(Test::Magnitude, Outcome::Passed)];
    possibly.overlapping = true;
    assert_eq!(
        reason(&possibly, &scope),
        "time-to-connect rose from 10.0% to 20.0% of samples. Other changes at the site overlap."
    );

    let mut unrelated = verdict(Grade::Unrelated);
    unrelated.signals = vec![signal(
        "capacity",
        Grade::Unrelated,
        None,
        &[
            (Test::Magnitude, Outcome::Passed),
            (Test::ControlGroup, Outcome::Failed),
        ],
    )];
    assert_eq!(
        reason(&unrelated, &scope),
        "capacity degraded; ruled out by the control group."
    );
    assert_eq!(
        reason(&verdict(Grade::Likely), &scope),
        "A signal the change can move degraded."
    );

    let mut removed = wlan_scope();
    removed.insert("expected", "clients_leave_ssid");
    removed.insert("ssid", "Guest");
    let mut unnamed = wlan_scope();
    unnamed.insert("expected", "clients_leave_ssid");
    unnamed.remove("ssid");
    let mut ports = wlan_scope();
    ports.insert("expected", "ports_disabled");
    let scope = [removed, unnamed, ports, wlan_scope()];
    let mut expected = verdict(Grade::ExpectedEffect);
    expected.expected = vec![0];
    assert_eq!(
        reason(&expected, &scope),
        "Clients leaving SSID \"Guest\": the intended effect of the change."
    );
    expected.expected = vec![1, 2, 3, 9];
    assert_eq!(
        reason(&expected, &scope),
        "Clients leaving the removed SSID, losing what was behind the disabled ports and the change's own effect: \
         the intended effect of the change."
    );
    expected.expected = Vec::new();
    assert_eq!(
        reason(&expected, &scope),
        "The change's own effect: the intended effect of the change."
    );
    assert_eq!(
        reason(&verdict(Grade::NotEnoughData), &scope),
        "Too little traffic, or a failed read, to judge."
    );
    assert_eq!(
        reason(&verdict(Grade::NotMonitored), &scope),
        "Nothing this change touched reaches a device."
    );
    let mut reached_nothing = verdict(Grade::NotMonitored);
    reached_nothing.unmonitored = Some(Unmonitored::NothingReached);
    assert_eq!(
        reason(&reached_nothing, &scope),
        "Nothing this change touched reaches a device."
    );
    let mut unmeasured = verdict(Grade::NotMonitored);
    unmeasured.unmonitored = Some(Unmonitored::NoSignal);
    assert_eq!(
        reason(&unmeasured, &scope),
        "No service level covers what this change touched; nothing was measured."
    );
    // Hard evidence watched by an item that is pushed is what was looked for; by one that is not, it is not.
    let mut ports = wlan_scope();
    ports.insert("device_events", vec!["SW_PORT_DOWN"]);
    let mut auth = wlan_scope();
    auth.insert("client_evidence", vec!["auth_failures"]);
    let mut unpushed = ports.clone();
    unpushed.insert("effect", "not_pushed");
    for watched in [ports, auth] {
        assert_eq!(
            reason(&unmeasured, &[wlan_scope(), watched]),
            "No service level covers what this change touched, and no device or client failure followed; nothing \
             was measured."
        );
    }
    assert_eq!(
        reason(&unmeasured, &[unpushed]),
        "No service level covers what this change touched; nothing was measured."
    );
}

#[tokio::test]
async fn a_site_says_why_it_is_not_monitored_and_overlaps_include_changes_named_by_their_objects() {
    let Some(world) = world("unmonitored").await else {
        return;
    };
    let org = world.organization;
    let viewer = world.token(VIEWER);
    let change = world
        .group(org, "audit-quiet", HOUR, &[SITE_A, SITE_B])
        .await;
    let mut unmeasured = verdict(Grade::NotMonitored);
    unmeasured.unmonitored = Some(Unmonitored::NoSignal);
    world
        .evaluation(
            org,
            change,
            SITE_A,
            HOUR,
            doc! { "verdict": stored(&unmeasured) },
        )
        .await;
    // Stored before the reason existed.
    world
        .evaluation(
            org,
            change,
            SITE_B,
            HOUR,
            doc! { "verdict": stored(&verdict(Grade::NotMonitored)) },
        )
        .await;
    // A site-level object names the site, though the change lists no site.
    let by_object = ObjectId::new();
    world
        .store
        .raw("audit_change_groups")
        .insert_one(doc! {
            "_id": by_object, "organization_id": org, "audit_id": "audit-by-object",
            "created_at": at(world.now - 1800), "updated_at": at(world.now - 1800),
            "occurred_at": at(world.now - 1800), "affected_site_ids": [],
            "changed_objects": [{
                "logical_object_id": ObjectId::new(), "object_type": "sites", "object_name": "A",
                "scope": "site", "site_mist_id": SITE_B, "event": "updated",
            }],
        })
        .await
        .unwrap();
    // Named at a site this change was not evaluated at.
    world
        .store
        .raw("audit_change_groups")
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": org, "audit_id": "audit-elsewhere",
            "created_at": at(world.now - 1800), "updated_at": at(world.now - 1800),
            "occurred_at": at(world.now - 1800), "affected_site_ids": [],
            "changed_objects": [{
                "logical_object_id": ObjectId::new(), "object_type": "sites", "object_name": "C",
                "scope": "site", "site_mist_id": SITE_C, "event": "updated",
            }],
        })
        .await
        .unwrap();
    let (status, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", change.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(
        detail["overlapping_change_group_ids"],
        json!(hex(&[by_object]))
    );
    let sites = detail["site_details"].as_array().unwrap();
    let site = |id: &str| sites.iter().find(|s| s["site_id"] == id).unwrap();
    assert_eq!(site(SITE_A)["grade"], "not_monitored");
    assert_eq!(site(SITE_A)["unmonitored"], "no_signal");
    assert_eq!(
        site(SITE_A)["reason"],
        "No service level covers what this change touched; nothing was measured."
    );
    assert_eq!(
        site(SITE_B)["unmonitored"],
        "nothing_reached",
        "the only meaning it had"
    );
    // Monitored sites carry none.
    let likely = world.group(org, "audit-likely", HOUR, &[SITE_A]).await;
    world
        .evaluation(
            org,
            likely,
            SITE_A,
            HOUR,
            doc! { "verdict": stored(&verdict(Grade::Likely)) },
        )
        .await;
    let (_, detail) = world
        .call(
            "GET",
            &format!("/outages/{}", likely.to_hex()),
            Some(&viewer),
            None,
        )
        .await;
    assert_eq!(detail["site_details"][0]["unmonitored"], Value::Null);
}

#[tokio::test]
async fn lost_coverage_does_not_close_an_incident_even_with_a_healthy_peer_site() {
    let Some(world) = world("lost_coverage").await else {
        return;
    };
    let org = world.organization;
    let group = world.group(org, "gap", HOUR, &[SITE_A, SITE_B]).await;
    let flagged = world.now - 1800;
    world
        .evaluation(
            org,
            group,
            SITE_A,
            HOUR,
            doc! {
                "flagged": "likely", "flagged_at": at(flagged),
                "verdict": stored(&verdict(Grade::NotEnoughData)),
            },
        )
        .await;
    world
        .evaluation(
            org,
            group,
            SITE_B,
            HOUR,
            doc! {
                "verdict": stored(&verdict(Grade::NoImpact)),
            },
        )
        .await;
    let (status, page) = world
        .call("GET", "/outages", Some(&world.token(VIEWER)), None)
        .await;
    assert_eq!(status, 200);
    let row = &page["items"][0];
    assert_eq!(row["state"], "unresolved");
    assert_eq!(page["quality"]["unresolved"], 1);
    assert_eq!(row["since"], iso(flagged));
    assert_eq!(row["grade"], "not_enough_data");
    assert_eq!(row["affected_sites"], 1);
    let evals = world.store.raw("outage_evaluations");
    for (status, error, expected) in [
        ("active", false, "ongoing"),
        ("final", false, "ongoing"),
        ("final", true, "unresolved"),
    ] {
        evals
            .update_one(
                doc! {"change_group_id":group,"site_id":SITE_B},
                doc! {"$set":{
                    "status":status,"flagged":"possibly","flagged_at":at(flagged),
                    "verdict":stored(&verdict(Grade::Possibly)),
                    "last_error": error.then_some("timeout")
                }},
            )
            .await
            .unwrap();
        let (_, page) = world
            .call("GET", "/outages", Some(&world.token(VIEWER)), None)
            .await;
        assert_eq!(page["items"][0]["state"], expected);
    }
}

/// Opt-in local load test. Use a disposable test database, as for the other route tests.
#[tokio::test]
#[ignore = "synthetic list benchmark"]
async fn impact_list_benchmark() {
    let world = world("list_bench")
        .await
        .expect("set GUARDIAN_TEST_MONGODB_URL");
    let org = world.organization;
    let viewer = world.token(VIEWER);
    let groups: i64 = std::env::var("BENCH_GROUPS")
        .unwrap_or_else(|_| "500".into())
        .parse()
        .unwrap();
    assert!((10..=10000).contains(&groups));
    for n in 0..groups {
        let group = world
            .group(org, &format!("audit-{n}"), HOUR + n, &[SITE_A, SITE_B])
            .await;
        for site in [SITE_A, SITE_B] {
            let mut fields = if n % 5 == 0 && site == SITE_A {
                doc! {"flagged":"likely","flagged_at":at(world.now-HOUR), "verdict":stored(&verdict(Grade::Likely))}
            } else {
                doc! {"verdict":stored(&verdict(Grade::NoImpact))}
            };
            fields.insert("scope", vec![wlan_scope(); 10]);
            world.evaluation(org, group, site, HOUR + n, fields).await;
        }
    }
    for (grade, total) in [("attention", (groups + 4) / 5), ("all", groups)] {
        let mut times = Vec::new();
        for _ in 0..11 {
            let start = std::time::Instant::now();
            let (status, page) = world
                .call(
                    "GET",
                    &format!("/outages?grade={grade}&limit=10"),
                    Some(&viewer),
                    None,
                )
                .await;
            times.push(start.elapsed().as_micros());
            assert_eq!(status, 200);
            assert_eq!(page["total"], total);
            assert_eq!(ids(&page).len(), total.min(10) as usize);
        }
        times.remove(0);
        times.sort_unstable();
        println!(
            "groups={groups} grade={grade} median_us={} max_us={}",
            (times[4] + times[5]) / 2,
            times[9]
        );
    }
}
