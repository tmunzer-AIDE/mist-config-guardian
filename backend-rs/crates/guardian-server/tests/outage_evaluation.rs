//! The per-change outage evaluation against stored change groups, versions and device events, with a scripted Mist.
//! Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB. Each test uses its own database, since a sweep
//! reads every recent change group.

use axum::Router;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::outage_verdict::{Discount, Grade, MatchRule, Verdict};
use guardian_core::vault::{Vault, webhook_payload_context};
use guardian_server::mist::MistEndpoint;
use guardian_server::outage_evaluation::{
    EVALUATE_JOB, Evaluator, RULES_VERSION, Sweep, device_id,
};
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::outage::{OutageEvaluation, OutageEvaluationStatus};
use guardian_store::documents::webhook::{
    AuditChangeGroup, DeploymentDeviceType, DeploymentOutcome, DeploymentSignal, WebhookReceipt,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY: &str = "test-key";
const PUSH: i64 = 1_800_000_000;
const SITE: &str = "5f1c0b2e-7a3d-4e5f-8a6b-000000000001";
const OTHER_SITE: &str = "5f1c0b2e-7a3d-4e5f-8a6b-000000000002";
const AP: &str = "5c5b35000001";
const OTHER_AP: &str = "5c5b35000002";

fn at(seconds: i64) -> DateTime {
    DateTime::from_millis(seconds * 1000)
}

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    // One database per test, named after it and emptied first, so reruns reuse the same few databases.
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    let digest = test.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let name = format!("guardian_outage_test_{digest:016x}");
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

// ---------- a scripted Mist ----------

/// A site with two WLANs, Corp (the changed one) and Guest, 100 samples each per ten minutes. Corp has 2 degraded
/// samples per 100 before the push, 30 after it once `broken`, and 3 at the same hours on previous days.
#[derive(Clone, Default)]
struct Mist {
    broken: Arc<AtomicBool>,
    /// Every read fails.
    down: Arc<AtomicBool>,
    tokens: Arc<Mutex<Vec<String>>>,
}

impl Mist {
    fn corp_degraded(&self, start: i64) -> f64 {
        if start >= PUSH && self.broken.load(Ordering::SeqCst) {
            30.0
        } else if start >= PUSH - 3600 {
            2.0
        } else {
            3.0
        }
    }
}

async fn answer(State(mist): State<Mist>, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let query: BTreeMap<String, String> = request
        .uri()
        .query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if let Some(token) = request.headers().get("authorization") {
        mist.tokens
            .lock()
            .unwrap()
            .push(token.to_str().unwrap().to_string());
    }
    let number = |key: &str| {
        query
            .get(key)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
    };
    let (start, end) = (number("start"), number("end"));
    if mist.down.load(Ordering::SeqCst) {
        return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "").into_response();
    }
    let body = if path.ends_with("/metrics") {
        json!({ "supported": ["failed-to-connect"], "enabled": ["failed-to-connect"] })
    } else if path.ends_with("/impact-summary") {
        json!({ "wlan": [
            { "wlan_id": "w1", "name": "Corp", "total": 100, "degraded": mist.corp_degraded(start) },
            { "wlan_id": "w2", "name": "Guest", "total": 100, "degraded": 2 },
        ] })
    } else if path.ends_with("/summary") {
        let starts: Vec<i64> = (start..end).step_by(600).collect();
        json!({
            "start": start,
            "sle": { "interval": 600, "samples": {
                "total": starts.iter().map(|_| 200).collect::<Vec<_>>(),
                "degraded": starts.iter().map(|s| mist.corp_degraded(*s) + 2.0).collect::<Vec<_>>(),
            } },
            "classifiers": [
                { "name": "authorization", "samples": { "degraded": starts.iter().map(|s| mist.corp_degraded(*s) - 1.0).collect::<Vec<_>>() } },
                { "name": "dhcp", "samples": { "degraded": starts.iter().map(|_| 1).collect::<Vec<_>>() } },
            ],
        })
    } else {
        return (axum::http::StatusCode::NOT_FOUND, "").into_response();
    };
    ([("content-type", "application/json")], body.to_string()).into_response()
}

async fn mist() -> (Mist, MistEndpoint) {
    let mist = Mist::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().fallback(answer).with_state(mist.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let endpoint = MistEndpoint {
        base_url_override: Some(format!("http://{address}")),
        retry_unit: Duration::from_millis(1),
        use_proxy: false,
    };
    (mist, endpoint)
}

// ---------- stored records ----------

struct Lab {
    store: Store,
    mist: Mist,
    evaluator: Evaluator,
    organization: Organization,
}

impl Lab {
    async fn new() -> Option<Self> {
        let store = store().await?;
        let (mist, endpoint) = mist().await;
        let vault = Vault::new(KEY);
        let organization: Organization = bson::from_document(doc! {
            "_id": ObjectId::new(), "mist_org_id": "org-1", "name": "Lab", "status": "verified",
            "encrypted_service_token": vault.encrypt("lab-read-token").unwrap(), "service_token_last_four": "oken",
        })
        .unwrap();
        store
            .collection::<Organization>()
            .insert_one(&organization)
            .await
            .unwrap();
        let evaluator = Evaluator::new(store.clone(), Vault::new(KEY), endpoint);
        Some(Self {
            store,
            mist,
            evaluator,
            organization,
        })
    }

    async fn version(&self, configuration: Document) -> ObjectId {
        let id = ObjectId::new();
        self.store
            .raw("object_versions")
            .insert_one(doc! {
                "_id": id, "organization_id": self.organization.id, "logical_object_id": ObjectId::new(),
                "incarnation_id": ObjectId::new(), "snapshot_id": Bson::Null, "version": 2, "event": "updated",
                "configuration": configuration, "configuration_hash": "hash",
            })
            .await
            .unwrap();
        id
    }

    /// A change group for one modified object, created when it occurred.
    async fn change(
        &self,
        audit_id: &str,
        occurred: i64,
        sites: &[&str],
        object: (&str, Option<&str>, Document, Document),
    ) -> ObjectId {
        let (object_type, site, before, after) = object;
        let before = self.version(before).await;
        let after = self.version(after).await;
        let id = ObjectId::new();
        let group: AuditChangeGroup = bson::from_document(doc! {
            "_id": id, "organization_id": self.organization.id, "audit_id": audit_id,
            "created_at": at(occurred), "occurred_at": at(occurred),
            "affected_site_ids": sites.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "changed_objects": [{
                "logical_object_id": ObjectId::new(), "object_type": object_type, "object_name": "Corp",
                "scope": if site.is_some() { "site" } else { "org" },
                "site_mist_id": site.map(Bson::from).unwrap_or(Bson::Null), "event": "updated",
                "before_version_id": before, "after_version_id": after,
            }],
        })
        .unwrap();
        self.store
            .collection::<AuditChangeGroup>()
            .insert_one(&group)
            .await
            .unwrap();
        id
    }

    async fn wlan_change(&self, audit_id: &str) -> ObjectId {
        self.change(
            audit_id,
            PUSH - 60,
            &[SITE],
            (
                "wlans",
                Some(SITE),
                doc! { "ssid": "Corp", "auth": { "type": "psk" } },
                doc! { "ssid": "Corp", "auth": { "type": "eap" } },
            ),
        )
        .await
    }

    /// A device event received two seconds after it occurred.
    async fn device_event(
        &self,
        audit_id: Option<&str>,
        event_type: &str,
        mac: &str,
        site: &str,
        when: i64,
    ) {
        self.received_event(audit_id, event_type, mac, site, when, when + 2, false)
            .await;
    }

    /// A device event, with its deployment signal when it carries one, its time in epoch seconds or milliseconds.
    #[allow(clippy::too_many_arguments)]
    async fn received_event(
        &self,
        audit_id: Option<&str>,
        event_type: &str,
        mac: &str,
        site: &str,
        when: i64,
        received: i64,
        millis: bool,
    ) {
        let outcome = match event_type {
            t if t.ends_with("_CONFIGURED") => Some(DeploymentOutcome::Configured),
            t if t.ends_with("_CONFIG_FAILED") => Some(DeploymentOutcome::Failed),
            t if t.ends_with("_CONFIG_REVERTED") => Some(DeploymentOutcome::Reverted),
            t if t.contains("_CONFIG_CHANGED_BY_") => Some(DeploymentOutcome::Pending),
            _ => None,
        };
        let device_type = match &event_type[..2] {
            "AP" => DeploymentDeviceType::Ap,
            "SW" => DeploymentDeviceType::Switch,
            _ => DeploymentDeviceType::Gateway,
        };
        let timestamp = if millis { when * 1000 } else { when };
        let payload = json!({ "type": event_type, "mac": mac, "site_id": site, "timestamp": timestamp, "audit_id": audit_id });
        let deployment = outcome.map(|outcome| DeploymentSignal {
            event_type: event_type.into(),
            outcome,
            device_type,
            device_mac: Some(mac.into()),
            site_id: Some(Bson::Binary(bson::Binary {
                subtype: bson::spec::BinarySubtype::Uuid,
                bytes: uuid::Uuid::parse_str(site).unwrap().as_bytes().to_vec(),
            })),
            occurred_at: Some(at(when)),
            gaps: Vec::new(),
        });
        self.receipt(audit_id, payload, received, deployment).await;
    }

    /// A port going down on a switch, as Mist delivers it: with the port in `port_id`, or only in its text.
    async fn port_down(&self, mac: &str, when: i64, port: Value) {
        let mut payload = json!({ "type": "SW_PORT_DOWN", "mac": mac, "device_name": "YYZ-6200", "site_id": SITE, "timestamp": when });
        payload
            .as_object_mut()
            .unwrap()
            .extend(port.as_object().unwrap().clone());
        self.receipt(None, payload, when + 2, None).await;
    }

    async fn receipt(
        &self,
        audit_id: Option<&str>,
        payload: Value,
        received: i64,
        deployment: Option<DeploymentSignal>,
    ) {
        let encrypted = Vault::new(KEY)
            .encrypt_for_context(
                &payload.to_string(),
                &webhook_payload_context(&self.organization.mist_org_id),
            )
            .unwrap();
        let receipt = WebhookReceipt {
            id: ObjectId::new(),
            created_at: at(received),
            updated_at: at(received),
            organization_id: self.organization.id,
            topic: "device-events".into(),
            event_id: ObjectId::new().to_hex(),
            audit_id: audit_id.map(str::to_string),
            payload_hash: ObjectId::new().to_hex(),
            encrypted_payload: encrypted,
            signature_version: "v2".into(),
            signature_valid: true,
            source_ip: None,
            status: bson::from_bson(Bson::String("processed".into())).unwrap(),
            processing_attempts: 1,
            processing_error: None,
            processed_at: None,
            deployment_normalized: true,
            deployment,
        };
        self.store
            .collection::<WebhookReceipt>()
            .insert_one(&receipt)
            .await
            .unwrap();
    }

    async fn sweep(&self, seconds: i64) -> Sweep {
        self.evaluator.sweep(at(seconds)).await.unwrap()
    }

    async fn evaluations(&self) -> Vec<OutageEvaluation> {
        use futures_util::TryStreamExt;
        self.store
            .collection::<OutageEvaluation>()
            .find(doc! {})
            .sort(doc! { "site_id": 1 })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    }

    /// A change to a site's own settings, which reaches no device.
    async fn site_change(&self, audit_id: &str, occurred: i64, site: &str) {
        self.change(
            audit_id,
            occurred,
            &[site],
            (
                "sites",
                Some(site),
                doc! { "name": "a" },
                doc! { "name": "b" },
            ),
        )
        .await;
    }

    async fn of(&self, audit_id: &str) -> OutageEvaluation {
        self.evaluations()
            .await
            .into_iter()
            .find(|e| e.audit_id == audit_id)
            .unwrap()
    }

    async fn only(&self) -> OutageEvaluation {
        let mut all = self.evaluations().await;
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }
}

fn verdict(evaluation: &OutageEvaluation) -> Verdict {
    bson::from_document(evaluation.verdict.clone().expect("a verdict")).unwrap()
}

// ---------- the evaluation ----------

#[tokio::test]
async fn a_wlan_change_that_breaks_connections_becomes_likely_and_final() {
    let Some(lab) = Lab::new().await else { return };
    lab.mist.broken.store(true, Ordering::SeqCst);
    let group = lab.wlan_change("audit-1").await;
    lab.device_event(
        Some("audit-1"),
        "AP_CONFIG_CHANGED_BY_USER",
        AP,
        SITE,
        PUSH - 30,
    )
    .await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.device_event(
        Some("audit-1"),
        "AP_CONFIGURED",
        "5c5b35000003",
        SITE,
        PUSH + 60,
    )
    .await;
    // Another change's push at the same site, and at another site.
    lab.device_event(Some("audit-9"), "AP_CONFIGURED", OTHER_AP, SITE, PUSH - 120)
        .await;
    lab.device_event(
        Some("audit-9"),
        "AP_CONFIGURED",
        OTHER_AP,
        OTHER_SITE,
        PUSH - 120,
    )
    .await;

    assert_eq!(
        lab.sweep(PUSH + 60).await,
        Sweep {
            opened: 1,
            checked: 0,
            failed: 0
        }
    );
    let opened = lab.only().await;
    assert_eq!(
        (
            opened.change_group_id,
            opened.audit_id.as_str(),
            opened.site_id.as_str()
        ),
        (group, "audit-1", SITE)
    );
    assert_eq!(
        opened.next_check_at,
        at(PUSH - 60 + 900),
        "fifteen minutes after the change"
    );

    assert_eq!(lab.sweep(PUSH + 900).await.checked, 1);
    let first = lab.only().await;
    assert_eq!(first.checks, 1);
    assert_eq!(
        first.pushed_at,
        Some(at(PUSH)),
        "the first configured event, not the earlier pending one"
    );
    assert_eq!(
        first
            .devices
            .iter()
            .map(|d| (d.device_type.as_str(), d.device_mac.as_str()))
            .collect::<Vec<_>>(),
        [("ap", AP), ("ap", "5c5b35000003")],
        "not the devices of another change"
    );
    assert_eq!(first.scope.len(), 1);
    assert_eq!(first.scope[0].get_str("effect").unwrap(), "wlan_access");
    let grade = verdict(&first).grade;
    assert_eq!(
        grade,
        Grade::Possibly,
        "a single degraded check is not persistent yet"
    );
    assert_eq!(first.next_check_at, at(PUSH + 1800));
    assert_eq!(first.status, OutageEvaluationStatus::Active);
    assert_eq!(
        (
            first.flagged.as_deref(),
            first.flagged_at,
            first.recovered_at
        ),
        (Some("possibly"), Some(at(PUSH + 900)), None)
    );

    assert_eq!(lab.sweep(PUSH + 1800).await.checked, 1);
    let second = lab.only().await;
    let verdict_now = verdict(&second);
    assert_eq!(
        verdict_now.grade,
        Grade::Likely,
        "{:?}",
        verdict_now.signals
    );
    assert_eq!(
        verdict_now.signals[0].degraded_since,
        Some(PUSH + 900),
        "kept from the first check"
    );
    assert_eq!(
        (second.flagged.as_deref(), second.flagged_at),
        (Some("likely"), Some(at(PUSH + 900))),
        "the worst grade, flagged since the first check"
    );

    for seconds in [PUSH + 2700, PUSH + 3600] {
        assert_eq!(lab.sweep(seconds).await.checked, 1);
    }
    assert_eq!(
        lab.only().await.next_check_at,
        at(PUSH + 3900),
        "the last check is never skipped"
    );
    assert_eq!(lab.sweep(PUSH + 3900).await.checked, 1);
    let last = lab.only().await;
    assert_eq!(
        (last.checks, last.status),
        (5, OutageEvaluationStatus::Final)
    );
    assert_eq!(verdict(&last).grade, Grade::Likely);
    assert_eq!(
        lab.sweep(PUSH + 7000).await,
        Sweep::default(),
        "a final evaluation is not checked again"
    );
    let tokens = lab.mist.tokens.lock().unwrap().clone();
    assert!(!tokens.is_empty() && tokens.iter().all(|t| t == "Token lab-read-token"));
}

#[tokio::test]
async fn a_healthy_change_has_no_impact() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    lab.sweep(PUSH + 1800).await;
    let evaluation = lab.only().await;
    assert_eq!(verdict(&evaluation).grade, Grade::NoImpact);
    assert_eq!(evaluation.last_error, None);
    assert_eq!(
        (
            evaluation.flagged,
            evaluation.flagged_at,
            evaluation.recovered_at
        ),
        (None, None, None)
    );
}

#[tokio::test]
async fn an_outage_that_clears_is_recorded_as_recovered() {
    let Some(lab) = Lab::new().await else { return };
    lab.mist.broken.store(true, Ordering::SeqCst);
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    lab.sweep(PUSH + 1800).await;
    lab.mist.broken.store(false, Ordering::SeqCst);
    lab.sweep(PUSH + 2700).await;
    let cleared = lab.only().await;
    assert_ne!(verdict(&cleared).grade, Grade::Likely);
    assert_eq!(
        (
            cleared.flagged.as_deref(),
            cleared.flagged_at,
            cleared.recovered_at
        ),
        (Some("likely"), Some(at(PUSH + 900)), Some(at(PUSH + 2700)))
    );
    lab.sweep(PUSH + 3600).await;
    assert_eq!(
        lab.only().await.recovered_at,
        Some(at(PUSH + 2700)),
        "since the first clear check"
    );
}

#[test]
fn a_flag_keeps_the_worst_grade_and_clears_its_recovery_when_raised_again() {
    use guardian_server::outage_evaluation::{Flag, grade_name, parse_grade};
    let none = Flag {
        grade: None,
        at: None,
        recovered_at: None,
    };
    assert_eq!(none.next(Grade::NoImpact, at(1)), none);
    let possibly = none.next(Grade::Possibly, at(2));
    assert_eq!(
        possibly,
        Flag {
            grade: Some(Grade::Possibly),
            at: Some(at(2)),
            recovered_at: None
        }
    );
    let likely = possibly.next(Grade::Likely, at(3));
    assert_eq!(
        likely,
        Flag {
            grade: Some(Grade::Likely),
            at: Some(at(2)),
            recovered_at: None
        }
    );
    assert_eq!(
        likely.next(Grade::Possibly, at(4)).grade,
        Some(Grade::Likely)
    );
    for grade in [Grade::NotEnoughData, Grade::NotMonitored] {
        assert_eq!(
            likely.next(grade, at(4)),
            likely,
            "missing evidence is not recovery"
        );
    }
    let cleared = likely
        .next(Grade::NoImpact, at(5))
        .next(Grade::NotEnoughData, at(6));
    assert_eq!(
        cleared,
        Flag {
            recovered_at: Some(at(5)),
            ..likely
        }
    );
    assert_eq!(
        cleared.next(Grade::Possibly, at(7)),
        Flag {
            recovered_at: None,
            ..likely
        }
    );
    // Taken back: only a flag that never rose above possibly, is still open, and is now placed elsewhere.
    assert!(possibly.withdrawn_by(Grade::Unrelated));
    assert!(!possibly.withdrawn_by(Grade::NoImpact));
    assert!(!likely.withdrawn_by(Grade::Unrelated));
    assert!(!none.withdrawn_by(Grade::Unrelated));
    assert!(
        !possibly
            .next(Grade::NoImpact, at(5))
            .withdrawn_by(Grade::Unrelated)
    );
    // Over when its device events all ended, at the time the last one did.
    assert_eq!(likely.ended(None), likely);
    assert_eq!(none.ended(Some(9)), none);
    assert_eq!(
        likely.ended(Some(9)),
        Flag {
            recovered_at: Some(at(9)),
            ..likely
        }
    );
    for grade in [Grade::Likely, Grade::ExpectedEffect, Grade::NotMonitored] {
        assert_eq!(parse_grade(&grade_name(grade)), Some(grade));
    }
    assert_eq!(grade_name(Grade::NoImpact), "no_impact");
    assert_eq!(parse_grade("worse"), None);
}

#[tokio::test]
async fn a_failed_push_makes_the_change_likely_at_once() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIG_FAILED", AP, SITE, PUSH)
        .await;
    lab.device_event(
        Some("audit-1"),
        "AP_CONFIG_CHANGED_BY_USER",
        AP,
        SITE,
        PUSH - 30,
    )
    .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let evaluation = lab.only().await;
    assert_eq!(
        evaluation.pushed_at,
        Some(at(PUSH - 30)),
        "no configured event: the first event"
    );
    let verdict = verdict(&evaluation);
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(verdict.device_evidence.len(), 1);
    assert_eq!(verdict.device_evidence[0].event_type, "AP_CONFIG_FAILED");
}

#[tokio::test]
async fn only_the_reached_devices_own_outages_after_the_push_count() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.device_event(None, "AP_DISCONNECTED", OTHER_AP, SITE, PUSH + 120)
        .await;
    lab.device_event(None, "AP_DISCONNECTED", AP, OTHER_SITE, PUSH + 120)
        .await;
    lab.device_event(None, "AP_RESTARTED", AP, SITE, PUSH + 120)
        .await;
    // Stamped in milliseconds, with the MAC in upper case.
    lab.received_event(
        None,
        "AP_DISCONNECTED",
        &AP.to_uppercase(),
        SITE,
        PUSH + 240,
        PUSH + 242,
        true,
    )
    .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let verdict = verdict(&lab.only().await);
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(
        verdict.device_evidence.len(),
        1,
        "{:?}",
        verdict.device_evidence
    );
    let held = &verdict.device_evidence[0];
    assert_eq!((held.device_mac.as_str(), held.at), (AP, PUSH + 240));
    assert_eq!(
        (held.item, held.rule, held.discount),
        (Some(0), Some(MatchRule::ReceivedPush), None)
    );
}

#[tokio::test]
async fn an_outage_the_device_already_had_before_the_push_is_not_held_against_the_change() {
    for (occurred, received) in [
        // The evening before, and just before the push but delivered after it.
        (PUSH - 40_000, PUSH - 39_998),
        (PUSH - 60, PUSH + 30),
    ] {
        let Some(lab) = Lab::new().await else { return };
        lab.wlan_change("audit-1").await;
        lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
            .await;
        lab.received_event(None, "AP_DISCONNECTED", AP, SITE, occurred, received, false)
            .await;
        // Another access point's history says nothing about this one.
        lab.device_event(None, "AP_DISCONNECTED", OTHER_AP, SITE, PUSH - 500)
            .await;
        lab.device_event(None, "AP_DISCONNECTED", AP, SITE, PUSH + 240)
            .await;
        lab.sweep(PUSH).await;
        lab.sweep(PUSH + 900).await;
        let evaluation = lab.only().await;
        let verdict = verdict(&evaluation);
        assert!(
            verdict.device_evidence.is_empty(),
            "{:?}",
            verdict.device_evidence
        );
        assert!(!matches!(verdict.grade, Grade::Likely | Grade::Possibly));
        assert_eq!(evaluation.flagged, None);
        assert_eq!(verdict.discounted_evidence.len(), 1);
        let seen = &verdict.discounted_evidence[0];
        assert_eq!(
            (seen.at, seen.discount),
            (PUSH + 240, Some(Discount::AlreadyHappening))
        );
    }
}

const SWITCH: &str = "34c515513120";

impl Lab {
    /// Port 1/1/11 of one switch is given a configuration, and the switch applies it.
    async fn port_change(&self) {
        self.change(
            "audit-1",
            PUSH - 60,
            &[SITE],
            (
                "devices",
                Some(SITE),
                doc! { "type": "switch", "mac": SWITCH, "port_config": {} },
                doc! { "type": "switch", "mac": SWITCH, "port_config": { "1/1/11": { "usage": "ap", "description": "lobby" } } },
            ),
        )
        .await;
        self.device_event(Some("audit-1"), "SW_CONFIGURED", SWITCH, SITE, PUSH)
            .await;
    }
}

impl Lab {
    /// One switch gains a network nothing uses yet, which reaches every port, and applies it.
    async fn network_change(&self) {
        self.change(
            "audit-1",
            PUSH - 60,
            &[SITE],
            (
                "devices",
                Some(SITE),
                doc! { "type": "switch", "mac": SWITCH, "networks": {} },
                doc! { "type": "switch", "mac": SWITCH, "networks": { "test": { "vlan_id": "20" } } },
            ),
        )
        .await;
        self.device_event(Some("audit-1"), "SW_CONFIGURED", SWITCH, SITE, PUSH)
            .await;
    }

    /// A port coming back up.
    async fn port_up(&self, mac: &str, when: i64, port: &str) {
        let payload = json!({ "type": "SW_PORT_UP", "mac": mac, "site_id": SITE, "timestamp": when, "port_id": port });
        self.receipt(None, payload, when + 2, None).await;
    }

    /// Rewrite the one evaluation as the rules before [`RULES_VERSION`] stored it: flagged likely on these events.
    async fn as_stored_before(&self, events: &[(&str, i64)]) {
        let evidence: Vec<Document> = events
            .iter()
            .map(|(port, when)| doc! { "event_type": "SW_PORT_DOWN", "device_mac": SWITCH, "at": *when, "port": *port })
            .collect();
        self.store
            .raw("outage_evaluations")
            .update_one(
                doc! {},
                doc! {
                    "$set": {
                        "verdict.grade": "likely", "verdict.device_evidence": evidence,
                        "flagged": "likely", "flagged_at": at(PUSH + 900), "recovered_at": Bson::Null,
                        "status": "final",
                    },
                    "$unset": { "rules_version": "", "verdict.discounted_evidence": "", "verdict.unmonitored": "" },
                },
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_port_the_change_did_not_set_is_seen_but_not_held_against_a_change_to_every_port() {
    let Some(lab) = Lab::new().await else { return };
    lab.network_change().await;
    for when in [PUSH + 833, PUSH + 869] {
        lab.port_down(SWITCH, when, json!({ "port_id": "1/3/3" }))
            .await;
    }
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let evaluation = lab.only().await;
    let verdict = verdict(&evaluation);
    assert!(!matches!(verdict.grade, Grade::Likely | Grade::Possibly));
    assert_eq!(evaluation.flagged, None);
    assert_eq!(evaluation.rules_version, Some(RULES_VERSION));
    assert!(verdict.device_evidence.is_empty());
    assert_eq!(verdict.discounted_evidence.len(), 2);
    let seen = &verdict.discounted_evidence[0];
    assert_eq!(
        (seen.item, seen.rule, seen.discount, seen.port.as_deref()),
        (
            Some(0),
            Some(MatchRule::AnyPort),
            Some(Discount::PortNotChanged),
            Some("1/3/3")
        )
    );
}

#[tokio::test]
async fn a_changed_port_that_came_back_up_ends_the_outage() {
    let Some(lab) = Lab::new().await else { return };
    lab.port_change().await;
    lab.port_down(SWITCH, PUSH + 80, json!({ "port_id": "1/1/11" }))
        .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let open = lab.only().await;
    assert_eq!(open.flagged.as_deref(), Some("likely"));
    assert_eq!(open.recovered_at, None);
    // Another port coming up answers nothing; the changed one does.
    lab.port_up(SWITCH, PUSH + 1000, "1/1/12").await;
    lab.port_up(SWITCH, PUSH + 1100, "1/1/11").await;
    lab.sweep(PUSH + 1800).await;
    let over = lab.only().await;
    let judged = verdict(&over);
    assert_eq!(judged.grade, Grade::Likely);
    assert_eq!(judged.device_evidence[0].ended_at, Some(PUSH + 1100));
    assert_eq!(over.flagged.as_deref(), Some("likely"));
    assert_eq!(over.recovered_at, Some(at(PUSH + 1100)));
    // It went down again: open again.
    lab.port_down(SWITCH, PUSH + 2000, json!({ "port_id": "1/1/11" }))
        .await;
    lab.sweep(PUSH + 2700).await;
    assert_eq!(lab.only().await.recovered_at, None);
}

#[tokio::test]
async fn a_flag_stored_under_the_older_rules_is_taken_back_when_its_events_no_longer_count() {
    let Some(lab) = Lab::new().await else { return };
    lab.network_change().await;
    lab.port_down(SWITCH, PUSH + 833, json!({ "port_id": "1/3/3" }))
        .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    lab.as_stored_before(&[("1/3/3", PUSH + 833)]).await;
    assert_eq!(lab.only().await.flagged.as_deref(), Some("likely"));
    assert_eq!(lab.evaluator.regrade(at(PUSH + 90_000)).await.unwrap(), 1);
    let evaluation = lab.only().await;
    assert_eq!(evaluation.flagged, None);
    assert_eq!(evaluation.flagged_at, None);
    assert_eq!(evaluation.withdrawn.as_deref(), Some("likely"));
    assert_eq!(evaluation.withdrawn_at, Some(at(PUSH + 90_000)));
    assert_eq!(evaluation.rules_version, Some(RULES_VERSION));
    let judged = verdict(&evaluation);
    assert!(!matches!(judged.grade, Grade::Likely | Grade::Possibly));
    assert!(judged.device_evidence.is_empty());
    assert_eq!(
        judged.discounted_evidence[0].discount,
        Some(Discount::PortNotChanged)
    );
    // Weighed once.
    assert_eq!(lab.evaluator.regrade(at(PUSH + 90_300)).await.unwrap(), 0);
}

#[tokio::test]
async fn a_flag_stored_under_the_older_rules_stands_when_its_event_is_on_the_changed_port() {
    let Some(lab) = Lab::new().await else { return };
    lab.port_change().await;
    lab.port_down(SWITCH, PUSH + 80, json!({ "port_id": "1/1/11" }))
        .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    // The older rules also counted a port the change did not set.
    lab.as_stored_before(&[("1/1/11", PUSH + 80), ("1/1/12", PUSH + 90)])
        .await;
    // The sweep weighs stored verdicts again before anything else.
    lab.sweep(PUSH + 90_000).await;
    let evaluation = lab.only().await;
    assert_eq!(evaluation.flagged.as_deref(), Some("likely"));
    assert_eq!(evaluation.flagged_at, Some(at(PUSH + 900)));
    assert_eq!(evaluation.withdrawn, None);
    let judged = verdict(&evaluation);
    assert_eq!(judged.grade, Grade::Likely);
    assert_eq!(judged.device_evidence.len(), 1);
    assert_eq!(judged.device_evidence[0].rule, Some(MatchRule::ChangedPort));
    assert_eq!(judged.discounted_evidence.len(), 0, "1/1/12 names no item");
    assert_eq!(evaluation.recovered_at, None);
}

#[tokio::test]
async fn another_port_of_the_switch_going_down_is_not_held_against_a_port_change() {
    let Some(lab) = Lab::new().await else { return };
    lab.port_change().await;
    lab.port_down(SWITCH, PUSH + 73, json!({ "port_id": "1/1/12" }))
        .await;
    lab.port_down(
        SWITCH,
        PUSH + 80,
        json!({ "text": "ifIndex 530, ifAdminStatus up(1), ifOperStatus down(2), ifName 1/1/13" }),
    )
    .await;
    // No port at all: nothing ties it to the one that was changed.
    lab.port_down(SWITCH, PUSH + 90, json!({})).await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let verdict = verdict(&lab.only().await);
    assert!(
        verdict.device_evidence.is_empty(),
        "{:?}",
        verdict.device_evidence
    );
    assert!(!matches!(verdict.grade, Grade::Likely | Grade::Possibly));
}

#[tokio::test]
async fn the_changed_port_going_down_is_held_against_the_change_and_named() {
    let Some(lab) = Lab::new().await else { return };
    lab.port_change().await;
    lab.port_down(SWITCH, PUSH + 73, json!({ "port_id": "1/1/12" }))
        .await;
    lab.port_down(
        SWITCH,
        PUSH + 80,
        json!({ "text": "ifIndex 528, ifAdminStatus up(1), ifOperStatus down(2), ifName 1/1/11" }),
    )
    .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let evaluation = lab.only().await;
    let verdict = verdict(&evaluation);
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(
        verdict.device_evidence.len(),
        1,
        "{:?}",
        verdict.device_evidence
    );
    let event = &verdict.device_evidence[0];
    assert_eq!(event.port.as_deref(), Some("1/1/11"));
    assert_eq!(event.device_name.as_deref(), Some("YYZ-6200"));
    assert_eq!(event.at, PUSH + 80);
    // The stored scope says which device and ports the change answers for.
    let item = &evaluation.scope[0];
    assert_eq!(
        item.get_array("devices").unwrap(),
        &vec![Bson::from(SWITCH)]
    );
    assert_eq!(
        item.get_array("ports").unwrap(),
        &vec![Bson::from("1/1/11")]
    );
}

#[tokio::test]
async fn an_organization_template_is_evaluated_at_each_site_its_devices_report() {
    let Some(lab) = Lab::new().await else { return };
    lab.change(
        "audit-1",
        PUSH - 60,
        &[""],
        (
            "rftemplates",
            None,
            doc! { "band_5": { "power": 8 } },
            doc! { "band_5": { "power": 17 } },
        ),
    )
    .await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.device_event(
        Some("audit-1"),
        "AP_CONFIGURED",
        OTHER_AP,
        OTHER_SITE,
        PUSH + 30,
    )
    .await;
    assert_eq!(lab.sweep(PUSH + 60).await.opened, 2);
    lab.sweep(PUSH + 960).await;
    let all = lab.evaluations().await;
    assert_eq!(
        all.iter()
            .map(|e| (e.site_id.as_str(), e.devices[0].device_mac.as_str()))
            .collect::<Vec<_>>(),
        [(SITE, AP), (OTHER_SITE, OTHER_AP)]
    );
    assert_eq!(all[1].pushed_at, Some(at(PUSH + 30)));
    assert!(
        all.iter()
            .all(|e| e.scope[0].get_str("effect").unwrap() == "radio")
    );
}

#[tokio::test]
async fn a_change_at_another_site_is_left_out_of_the_scope() {
    let Some(lab) = Lab::new().await else { return };
    lab.change(
        "audit-1",
        PUSH - 60,
        &[SITE],
        (
            "wlans",
            Some(OTHER_SITE),
            doc! { "ssid": "Corp", "auth": { "type": "psk" } },
            doc! { "ssid": "Corp", "auth": { "type": "eap" } },
        ),
    )
    .await;
    // An object before it that the scope cannot read.
    lab.store
        .raw("audit_change_groups")
        .update_one(
            doc! {},
            doc! { "$push": { "changed_objects": { "$each": [{
                "logical_object_id": ObjectId::new(), "object_type": "wlans", "object_name": "Old",
                "scope": "org", "site_mist_id": Bson::Null, "event": "unknown",
            }], "$position": 0 } } },
        )
        .await
        .unwrap();
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let all = lab.evaluations().await;
    assert_eq!(all.len(), 2, "the named site and the object's site");
    let at_site = all.iter().find(|e| e.site_id == SITE).unwrap();
    assert!(at_site.scope.is_empty());
    assert_eq!(verdict(at_site).grade, Grade::NotMonitored);
    let elsewhere = all.iter().find(|e| e.site_id == OTHER_SITE).unwrap();
    assert_eq!(elsewhere.scope.len(), 1);
    assert_eq!(
        elsewhere.scope[0].get_i64("object").unwrap(),
        1,
        "its place in the change group"
    );
    assert_eq!(
        elsewhere.pushed_at,
        Some(at(PUSH - 60)),
        "no device events: the change itself"
    );
}

#[tokio::test]
async fn a_push_received_later_moves_the_next_check() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH + 1200)
        .await;
    lab.sweep(PUSH).await;
    // Nothing received yet: the change itself is the push.
    assert_eq!(lab.sweep(PUSH + 900).await.checked, 1);
    let first = lab.only().await;
    assert_eq!(
        (first.checks, first.pushed_at, first.devices.len()),
        (1, Some(at(PUSH - 60)), 0)
    );
    // The configured event has arrived: the next check waits for its first full slice.
    assert_eq!(lab.sweep(PUSH + 1800).await.checked, 1);
    let waiting = lab.only().await;
    assert_eq!(waiting.checks, 1);
    assert_eq!(waiting.pushed_at, Some(at(PUSH + 1200)));
    assert_eq!(waiting.next_check_at, at(PUSH + 2100));
    assert_eq!(waiting.devices.len(), 1);
    assert_eq!(lab.sweep(PUSH + 2000).await.checked, 0);
    assert_eq!(lab.sweep(PUSH + 2100).await.checked, 1);
    assert_eq!(lab.only().await.checks, 2);
}

#[tokio::test]
async fn a_push_received_just_before_the_limit_ends_the_evaluation_unchecked() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(
        Some("audit-1"),
        "AP_CONFIGURED",
        AP,
        SITE,
        PUSH + 5 * 3600 + 50 * 60,
    )
    .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 5 * 3600 + 55 * 60).await;
    let waiting = lab.only().await;
    assert_eq!(
        (waiting.status, waiting.checks),
        (OutageEvaluationStatus::Active, 0)
    );
    assert_eq!(
        waiting.next_check_at,
        at(PUSH + 6 * 3600),
        "capped at the six-hour limit"
    );
    lab.sweep(PUSH + 6 * 3600).await;
    let ended = lab.only().await;
    assert_eq!(
        (ended.status, ended.checks),
        (OutageEvaluationStatus::Final, 0)
    );
}

#[tokio::test]
async fn other_changes_at_the_site_in_the_window_lower_likely_to_possibly() {
    let Some(lab) = Lab::new().await else { return };
    lab.mist.broken.store(true, Ordering::SeqCst);
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    // At another site, before the window, and later than the checks.
    lab.site_change("audit-2", PUSH + 600, OTHER_SITE).await;
    lab.site_change("audit-3", PUSH - 3700, SITE).await;
    lab.site_change("audit-4", PUSH + 3000, SITE).await;
    for seconds in [PUSH, PUSH + 900, PUSH + 1800] {
        lab.sweep(seconds).await;
    }
    let alone = verdict(&lab.of("audit-1").await);
    assert_eq!((alone.grade, alone.overlapping), (Grade::Likely, false));
    // An earlier change at the site, within the window before the push.
    lab.site_change("audit-5", PUSH - 1800, SITE).await;
    lab.sweep(PUSH + 2700).await;
    let overlapped = verdict(&lab.of("audit-1").await);
    assert_eq!(
        (overlapped.grade, overlapped.overlapping),
        (Grade::Possibly, true)
    );
}

#[tokio::test]
async fn device_outages_with_another_change_at_the_site_are_only_possibly() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.device_event(None, "AP_DISCONNECTED", AP, SITE, PUSH + 240)
        .await;
    // It lists no site: only the site of the object it changed ties it to this one.
    lab.change(
        "audit-2",
        PUSH + 200,
        &[],
        (
            "sites",
            Some(SITE),
            doc! { "name": "a" },
            doc! { "name": "b" },
        ),
    )
    .await;
    lab.sweep(PUSH).await;
    lab.sweep(PUSH + 900).await;
    let verdict = verdict(&lab.of("audit-1").await);
    assert_eq!(verdict.device_evidence.len(), 1);
    assert_eq!(
        (verdict.grade, verdict.overlapping),
        (Grade::Possibly, true)
    );
}

#[tokio::test]
async fn the_six_hour_limit_ends_an_evaluation_between_checks() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH + 5 * 3600)
        .await;
    lab.sweep(PUSH).await;
    for minutes in [15, 30, 45] {
        lab.sweep(PUSH + 5 * 3600 + minutes * 60).await;
    }
    assert_eq!(lab.only().await.status, OutageEvaluationStatus::Active);
    lab.sweep(PUSH + 6 * 3600).await;
    let ended = lab.only().await;
    assert_eq!(
        (ended.status, ended.checks),
        (OutageEvaluationStatus::Final, 4),
        "before the last regular check"
    );
}

#[tokio::test]
async fn a_token_that_cannot_be_read_is_recorded_and_retried() {
    let Some(lab) = Lab::new().await else { return };
    lab.store
        .collection::<Organization>()
        .update_one(
            doc! { "_id": lab.organization.id },
            doc! { "$set": { "encrypted_service_token": "v1:not-a-ciphertext" } },
        )
        .await
        .unwrap();
    lab.wlan_change("audit-1").await;
    lab.sweep(PUSH).await;
    assert_eq!(lab.sweep(PUSH + 900).await.checked, 1);
    let failed = lab.only().await;
    assert!(failed.last_error.is_some());
    assert_eq!(
        (failed.status, failed.checks),
        (OutageEvaluationStatus::Active, 0)
    );
    assert_eq!(failed.next_check_at, at(PUSH + 1800));
    assert!(lab.mist.tokens.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_change_group_that_disappears_ends_its_evaluation() {
    let Some(lab) = Lab::new().await else { return };
    let group = lab.wlan_change("audit-1").await;
    lab.sweep(PUSH).await;
    lab.store
        .collection::<AuditChangeGroup>()
        .delete_one(doc! { "_id": group })
        .await
        .unwrap();
    lab.sweep(PUSH + 900).await;
    let ended = lab.only().await;
    assert_eq!(ended.status, OutageEvaluationStatus::Final);
    assert_eq!(
        ended.last_error.as_deref(),
        Some("The change group no longer exists.")
    );
}

impl Lab {
    /// An object of the organization's current configuration, with the ids it refers to.
    async fn holder(
        &self,
        object_type: &str,
        mist_id: &str,
        site: Option<&str>,
        references: &[&str],
        configuration: Document,
    ) -> ObjectId {
        let logical = ObjectId::new();
        self.store
            .raw("logical_objects")
            .insert_one(doc! {
                "_id": logical, "organization_id": self.organization.id,
                "scope": if site.is_some() { "site" } else { "org" }, "object_type": object_type,
                "source_key": mist_id, "current_mist_id": mist_id,
                "site_mist_id": site.map(Bson::from).unwrap_or(Bson::Null), "name": mist_id,
                "is_deleted": false, "current_version": 1,
            })
            .await
            .unwrap();
        let references: Vec<Document> = references
            .iter()
            .map(|r| doc! { "target_mist_id": *r, "target_type": Bson::Null, "target_logical_object_id": Bson::Null, "field_path": "x" })
            .collect();
        self.store
            .raw("object_versions")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": self.organization.id, "logical_object_id": logical,
                "incarnation_id": ObjectId::new(), "snapshot_id": Bson::Null, "version": 1, "event": "created",
                "configuration": configuration, "configuration_hash": "hash", "references": references,
            })
            .await
            .unwrap();
        logical
    }
}

#[tokio::test]
async fn an_organization_object_is_evaluated_at_the_sites_that_hold_it() {
    let Some(lab) = Lab::new().await else { return };
    // The gateway template is assigned to SITE, which has a gateway; OTHER_SITE uses another template.
    let template = lab
        .holder(
            "gatewaytemplates",
            "gt1",
            None,
            &[],
            doc! { "name": "branch", "service_policies": [{ "services": ["echo"] }] },
        )
        .await;
    lab.holder("sites", SITE, None, &["gt1"], doc! { "name": "branch" })
        .await;
    lab.holder("sites", OTHER_SITE, None, &["gt2"], doc! { "name": "hub" })
        .await;
    lab.holder(
        "devices",
        "gw1",
        Some(SITE),
        &[],
        doc! { "type": "gateway" },
    )
    .await;
    lab.holder(
        "devices",
        "gw2",
        Some(OTHER_SITE),
        &[],
        doc! { "type": "gateway" },
    )
    .await;
    let service = lab
        .holder("services", "svc1", None, &[], doc! { "name": "echo" })
        .await;
    for (audit_id, object_type, logical, name) in [
        ("audit-1", "gatewaytemplates", template, "branch"),
        ("audit-2", "services", service, "echo"),
    ] {
        let before = lab
            .version(doc! { "name": name, "dns_servers": ["10.0.0.53"] })
            .await;
        let after = lab
            .version(doc! { "name": name, "dns_servers": ["10.0.0.54"] })
            .await;
        let group: AuditChangeGroup = bson::from_document(doc! {
            "_id": ObjectId::new(), "organization_id": lab.organization.id, "audit_id": audit_id,
            "created_at": at(PUSH - 60), "occurred_at": at(PUSH - 60),
            "changed_objects": [{
                "logical_object_id": logical, "object_type": object_type, "object_name": name,
                "scope": "org", "site_mist_id": Bson::Null, "event": "updated",
                "before_version_id": before, "after_version_id": after,
            }],
        })
        .unwrap();
        lab.store
            .collection::<AuditChangeGroup>()
            .insert_one(&group)
            .await
            .unwrap();
    }
    // No device event names a site: the configuration does.
    assert_eq!(lab.sweep(PUSH).await.opened, 2);
    let all = lab.evaluations().await;
    assert!(all.iter().all(|e| e.site_id == SITE));
    // The next sweep reuses what it found.
    assert_eq!(lab.sweep(PUSH + 60).await.opened, 0);
    lab.sweep(PUSH + 960).await;
    let checked = lab.of("audit-2").await;
    assert_eq!(checked.scope[0].get_str("effect").unwrap(), "wan");
    assert_eq!(checked.pushed_at, Some(at(PUSH - 60)));
}

#[tokio::test]
async fn discovery_skips_old_changes_and_opens_each_evaluation_once() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    assert_eq!(
        lab.sweep(PUSH + 2 * 3600 + 120).await.opened,
        0,
        "created more than two hours ago"
    );
    assert_eq!(lab.sweep(PUSH).await.opened, 1);
    assert_eq!(lab.sweep(PUSH + 60).await.opened, 0);
    assert_eq!(lab.evaluations().await.len(), 1);
}

#[tokio::test]
async fn an_evaluation_another_sweep_claimed_is_skipped() {
    let Some(lab) = Lab::new().await else { return };
    lab.wlan_change("audit-1").await;
    lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
        .await;
    lab.sweep(PUSH).await;
    let stale = lab.evaluator.due(at(PUSH + 900)).await.unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!(
        lab.evaluator
            .run(stale.clone(), at(PUSH + 900))
            .await
            .unwrap()
            .checked,
        1
    );
    assert_eq!(
        lab.evaluator
            .run(stale, at(PUSH + 900))
            .await
            .unwrap()
            .checked,
        0,
        "read before the first sweep claimed it"
    );
    assert_eq!(lab.only().await.checks, 1);
}

#[test]
fn device_ids_follow_mists_convention() {
    assert_eq!(device_id(AP), "00000000-0000-0000-1000-5c5b35000001");
}

#[test]
fn the_sweep_is_scheduled_only_once_registered() {
    use guardian_server::schedules::enabled;
    assert!(enabled(&[]).iter().all(|s| s.kind != EVALUATE_JOB));
    let on = enabled(&[EVALUATE_JOB.to_string()]);
    assert_eq!(on.len(), 1);
    assert!(
        matches!(on[0].when, guardian_jobs::scheduler::When::Every(d) if d == Duration::from_secs(300))
    );
}

// ---------- the replay ----------

mod replay {
    use super::*;
    use guardian_core::outage_verdict::{Test, Thresholds, Unmonitored};
    use guardian_server::outage_replay::{MeasurementCache, ReplayOptions, replay};

    fn options(thresholds: Thresholds) -> ReplayOptions {
        ReplayOptions {
            since: at(PUSH - 3600),
            until: at(PUSH + 7200),
            organization: None,
            thresholds,
        }
    }

    async fn python_session(lab: &Lab, severity: &str, site: &str) {
        lab.store
            .raw("monitoring_sessions")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": lab.organization.id, "audit_ids": ["audit-1"],
                "site_id": site, "device_mac": AP, "device_type": "ap", "impact_severity": severity,
            })
            .await
            .unwrap();
    }

    async fn broken_change(lab: &Lab) {
        lab.mist.broken.store(true, Ordering::SeqCst);
        lab.wlan_change("audit-1").await;
        lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
            .await;
    }

    #[tokio::test]
    async fn past_changes_are_graded_as_the_job_grades_them_and_nothing_is_written() {
        let Some(lab) = Lab::new().await else { return };
        broken_change(&lab).await;
        python_session(&lab, "info", SITE).await;
        python_session(&lab, "warning", SITE).await;
        python_session(&lab, "critical", OTHER_SITE).await;
        let organization_before = lab
            .store
            .raw("organizations")
            .find_one(doc! {})
            .await
            .unwrap();
        let mut cache = MeasurementCache::default();
        let report = replay(&lab.evaluator, &options(Thresholds::default()), &mut cache)
            .await
            .unwrap();
        assert_eq!(report.rows.len(), 1);
        let row = &report.rows[0];
        assert_eq!(
            (row.audit_id.as_str(), row.site_id.as_str()),
            ("audit-1", SITE)
        );
        assert_eq!(
            (row.occurred_at, row.pushed_at, row.devices),
            (PUSH - 60, PUSH, 1)
        );
        assert_eq!(
            row.checks
                .iter()
                .map(|c| (c.after_push, c.grade))
                .collect::<Vec<_>>(),
            [
                (900, Grade::Possibly),
                (1800, Grade::Likely),
                (2700, Grade::Likely),
                (3600, Grade::Likely),
                (3900, Grade::Likely)
            ]
        );
        assert_eq!(row.grade, Some(Grade::Likely));
        assert_eq!(
            row.python.as_deref(),
            Some("warning"),
            "the worst session at the site"
        );
        assert!(!row.overlapping);
        assert!(row.errors.is_empty(), "{:?}", row.errors);
        assert_eq!(row.signals[0].metric, "failed-to-connect");
        assert_eq!(row.signals[0].classifier.as_deref(), Some("authorization"));
        assert_eq!(report.grades, BTreeMap::from([("likely".to_string(), 1)]));
        assert_eq!(
            report.versus_python,
            BTreeMap::from([(
                "warning".to_string(),
                BTreeMap::from([("likely".to_string(), 1)])
            )])
        );
        assert_eq!(cache.entries.len(), 5, "one reading per check");
        let rendered = report.render();
        assert!(
            rendered.contains(
                "audit-1 at 5f1c0b2e-7a3d-4e5f-8a6b-000000000001: likely (Python: warning)"
            ),
            "{rendered}"
        );
        assert_eq!(row.unmonitored, None);
        assert!(!rendered.contains("not monitored because"), "{rendered}");
        let mut unmeasured = report.clone();
        unmeasured.rows[0].grade = Some(Grade::NotMonitored);
        unmeasured.rows[0].unmonitored = Some(Unmonitored::NoSignal);
        let rendered = unmeasured.render();
        assert!(
            rendered.contains("\n  not monitored because: no_signal 1\n"),
            "{rendered}"
        );

        // Read only: no evaluation, and the organization untouched.
        assert!(lab.evaluations().await.is_empty());
        let organization_after = lab
            .store
            .raw("organizations")
            .find_one(doc! {})
            .await
            .unwrap();
        assert_eq!(organization_before, organization_after);

        // The job, run at the same instants, reaches the same verdict.
        for seconds in [
            PUSH,
            PUSH + 900,
            PUSH + 1800,
            PUSH + 2700,
            PUSH + 3600,
            PUSH + 3900,
        ] {
            lab.sweep(seconds).await;
        }
        let job = verdict(&lab.only().await);
        assert_eq!(Some(job.grade), row.grade);
        assert_eq!(job.signals[0].before, row.signals[0].before);
        assert_eq!(job.signals[0].after, row.signals[0].after);
    }

    #[tokio::test]
    async fn kept_measurements_are_graded_again_without_mist() {
        let Some(lab) = Lab::new().await else { return };
        broken_change(&lab).await;
        let mut cache = MeasurementCache::default();
        replay(&lab.evaluator, &options(Thresholds::default()), &mut cache)
            .await
            .unwrap();
        let group = lab
            .store
            .raw("audit_change_groups")
            .find_one(doc! {"audit_id":"audit-1"})
            .await
            .unwrap()
            .unwrap();
        for _ in 0..2 {
            lab.store.raw("outage_feedback").insert_one(doc!{
                "organization_id":lab.organization.id, "change_group_id": group.get_object_id("_id").unwrap(),
                "user_id":ObjectId::new(), "verdict":"related"
            }).await.unwrap();
        }
        lab.mist.down.store(true, Ordering::SeqCst);
        let strict = Thresholds {
            min_rise: 0.5,
            ..Thresholds::default()
        };
        let regraded = replay(&lab.evaluator, &options(strict), &mut cache)
            .await
            .unwrap();
        assert_eq!(
            regraded.rows[0].grade,
            Some(Grade::NoImpact),
            "a 28-point rise is below 50"
        );
        assert_eq!(regraded.calibration.baseline.related_flagged, 1);
        assert_eq!(regraded.calibration.candidate.related_clear, 1);
        assert!(regraded.rows[0].errors.is_empty());
        assert_eq!(
            regraded.rows[0].signals[0].failed,
            [Test::Magnitude],
            "graded from the kept readings"
        );
        let mut empty = MeasurementCache::default();
        let unread = replay(&lab.evaluator, &options(strict), &mut empty)
            .await
            .unwrap();
        assert_eq!(unread.calibration.candidate.inconclusive, 1);
        assert_eq!(unread.rows[0].grade, Some(Grade::NotEnoughData));
        assert!(
            unread.rows[0]
                .errors
                .iter()
                .all(|e| e.starts_with("HTTP 503 from ")),
            "{:?}",
            unread.rows[0].errors
        );
    }

    #[tokio::test]
    async fn an_unreadable_token_fails_every_signal() {
        let Some(lab) = Lab::new().await else { return };
        broken_change(&lab).await;
        lab.store
            .collection::<Organization>()
            .update_one(
                doc! { "_id": lab.organization.id },
                doc! { "$set": { "encrypted_service_token": "v1:not-a-ciphertext" } },
            )
            .await
            .unwrap();
        let report = replay(
            &lab.evaluator,
            &options(Thresholds::default()),
            &mut MeasurementCache::default(),
        )
        .await
        .unwrap();
        assert_eq!(report.rows[0].grade, Some(Grade::NotEnoughData));
        assert_eq!(report.rows[0].errors.len(), 1);
        assert!(lab.mist.tokens.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_changes_of_the_window_and_organization_are_replayed() {
        let Some(lab) = Lab::new().await else { return };
        lab.wlan_change("audit-1").await;
        lab.site_change("audit-old", PUSH - 7200, SITE).await;
        lab.site_change("audit-new", PUSH + 7200, SITE).await;
        let report = replay(
            &lab.evaluator,
            &options(Thresholds::default()),
            &mut MeasurementCache::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            report
                .rows
                .iter()
                .map(|r| r.audit_id.as_str())
                .collect::<Vec<_>>(),
            ["audit-1"]
        );
        assert_eq!(report.rows[0].python, None);
        assert_eq!(
            report.versus_python.keys().collect::<Vec<_>>(),
            ["not_monitored"]
        );
        let elsewhere = ReplayOptions {
            organization: Some("org-2".into()),
            ..options(Thresholds::default())
        };
        let none = replay(&lab.evaluator, &elsewhere, &mut MeasurementCache::default())
            .await
            .unwrap();
        assert!(none.rows.is_empty());
        let mine = ReplayOptions {
            organization: Some("org-1".into()),
            ..options(Thresholds::default())
        };
        assert_eq!(
            replay(&lab.evaluator, &mine, &mut MeasurementCache::default())
                .await
                .unwrap()
                .rows
                .len(),
            1
        );
    }

    fn defaults() -> ReplayOptions {
        options(Thresholds::default())
    }

    #[tokio::test]
    async fn each_check_sees_only_what_had_been_received() {
        let Some(lab) = Lab::new().await else { return };
        lab.wlan_change("audit-1").await;
        lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH)
            .await;
        lab.device_event(None, "AP_DISCONNECTED", AP, SITE, PUSH + 3000)
            .await;
        let report = replay(
            &lab.evaluator,
            &defaults(),
            &mut MeasurementCache::default(),
        )
        .await
        .unwrap();
        let row = &report.rows[0];
        let grades: Vec<_> = row.checks.iter().map(|c| c.grade).collect();
        assert_eq!(
            grades,
            [
                Grade::NoImpact,
                Grade::NoImpact,
                Grade::NoImpact,
                Grade::Likely,
                Grade::Likely
            ],
            "the disconnect counts from the check after it arrived"
        );
        assert_eq!(row.evidence.len(), 1);
    }

    #[tokio::test]
    async fn the_replay_starts_where_the_job_starts_and_flags_overlaps() {
        let Some(lab) = Lab::new().await else { return };
        lab.mist.broken.store(true, Ordering::SeqCst);
        lab.wlan_change("audit-1").await;
        // Applied before the change was recorded, as clock skew can make it look.
        lab.device_event(Some("audit-1"), "AP_CONFIGURED", AP, SITE, PUSH - 100)
            .await;
        lab.site_change("audit-2", PUSH - 1800, SITE).await;
        let report = replay(
            &lab.evaluator,
            &defaults(),
            &mut MeasurementCache::default(),
        )
        .await
        .unwrap();
        let row = report
            .rows
            .iter()
            .find(|r| r.audit_id == "audit-1")
            .unwrap();
        assert_eq!(
            row.checks[0].after_push, 940,
            "fifteen minutes after the change, as the job opens it"
        );
        assert!(row.overlapping);
    }

    #[tokio::test]
    async fn a_push_dated_past_the_limit_is_not_checked() {
        let Some(lab) = Lab::new().await else { return };
        lab.wlan_change("audit-1").await;
        // A device clock hours ahead: received at once, dated almost six hours later.
        lab.received_event(
            Some("audit-1"),
            "AP_CONFIGURED",
            AP,
            SITE,
            PUSH + 6 * 3600 - 300,
            PUSH + 10,
            false,
        )
        .await;
        let report = replay(
            &lab.evaluator,
            &defaults(),
            &mut MeasurementCache::default(),
        )
        .await
        .unwrap();
        let row = &report.rows[0];
        assert_eq!((row.grade, row.checks.len()), (None, 0));
        assert_eq!(report.grades.keys().collect::<Vec<_>>(), ["not_checked"]);
    }

    #[tokio::test]
    async fn a_token_that_is_not_a_header_value_is_reported() {
        let Some(lab) = Lab::new().await else { return };
        broken_change(&lab).await;
        let token = Vault::new(KEY).encrypt("bad\ntoken").unwrap();
        lab.store
            .collection::<Organization>()
            .update_one(
                doc! { "_id": lab.organization.id },
                doc! { "$set": { "encrypted_service_token": token } },
            )
            .await
            .unwrap();
        let report = replay(
            &lab.evaluator,
            &defaults(),
            &mut MeasurementCache::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            report.rows[0].errors,
            ["The service token is not a valid header value."]
        );
    }

    #[test]
    fn a_thresholds_file_keeps_the_defaults_it_leaves_out() {
        let read: Thresholds = serde_json::from_str(r#"{ "min_rise": 0.1 }"#).unwrap();
        assert_eq!(
            read,
            Thresholds {
                min_rise: 0.1,
                ..Thresholds::default()
            }
        );
        assert!(
            serde_json::from_str::<Thresholds>(r#"{ "min_raise": 0.1 }"#).is_err(),
            "a misspelled field"
        );
    }

    #[test]
    fn a_cache_file_round_trips() {
        let dir = std::env::temp_dir().join(format!("outage-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.json");
        assert_eq!(
            MeasurementCache::load(&path).unwrap(),
            MeasurementCache::default(),
            "missing: empty"
        );
        let mut cache = MeasurementCache::default();
        cache.entries.insert(
            "a|b|1".into(),
            vec![guardian_core::outage_verdict::SignalMeasurement {
                metric: "coverage".into(),
                history: vec![0.1],
                ..Default::default()
            }],
        );
        cache.save(&path).unwrap();
        assert_eq!(MeasurementCache::load(&path).unwrap(), cache);
        std::fs::write(&path, "not json").unwrap();
        assert!(MeasurementCache::load(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[tokio::test]
async fn only_closed_old_evidence_is_pruned_and_history_survives() {
    let Some(mut lab) = Lab::new().await else {
        return;
    };
    let now = DateTime::now();
    let old = DateTime::from_millis(now.timestamp_millis() - 40 * 86_400_000_i64);
    let col = lab.store.raw("outage_evaluations");
    for name in ["old", "open", "active", "recent"] {
        col.insert_one(
            doc! {"organization_id":lab.organization.id,"change_group_id":ObjectId::new(),
                "site_id":name,"status":if name=="active"{"active"}else{"final"},
                "updated_at":if name=="recent"{now}else{old},
                "flagged":"likely","flagged_at":old,"recovered_at":(name!="open").then_some(old),
                "devices":["device"],"scope":[{"object":0}],
                "verdict":{"signals":[1],"grade":"no_impact","expected":[0],"overlapping":false}
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(lab.evaluator.trim_evidence(now).await.unwrap(), 0);
    lab.evaluator.evidence_days = 31;
    assert_eq!(lab.evaluator.trim_evidence(now).await.unwrap(), 1);
    assert_eq!(lab.evaluator.trim_evidence(now).await.unwrap(), 0);
    let row = col.find_one(doc! {"site_id":"old"}).await.unwrap().unwrap();
    assert_eq!(row.get_str("flagged").unwrap(), "likely");
    assert_eq!(*row.get_datetime("recovered_at").unwrap(), old);
    assert!(row.get_array("devices").unwrap().is_empty());
    let verdict = row.get_document("verdict").unwrap();
    assert_eq!(verdict.get_str("grade").unwrap(), "no_impact");
    assert_eq!(verdict.get_i32("device_count").unwrap(), 1);
    assert!(verdict.get_array("signals").unwrap().is_empty());
    assert_eq!(
        col.count_documents(doc! {"devices":"device"})
            .await
            .unwrap(),
        3
    );
    lab.store.database().drop().await.unwrap();
}
