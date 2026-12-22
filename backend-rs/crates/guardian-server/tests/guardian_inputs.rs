//! One attempt's database inputs read from MongoDB: net changes, device-event receipts and outage evaluations, and an
//! attempt run over them. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB. Each test uses its
//! own database.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::diffing::{ENCRYPTED_MARKER, FINGERPRINT_MARKER};
use guardian_core::guardian::agent::NO_RUNTIME;
use guardian_core::guardian::attempt::{AttemptOutcome, AttemptTools, execute_attempt};
use guardian_core::guardian::contracts::Band;
use guardian_core::guardian::outage::EvaluationStatus;
use guardian_core::guardian::repository::RUN_OUTCOME_FIELDS;
use guardian_core::outage_verdict::{Grade, Outcome, SignalVerdict, Test, Verdict};
use guardian_core::vault::Vault;
use guardian_server::config::Settings;
use guardian_server::guardian_inputs::{load_attempt_inputs, moment};
use guardian_server::guardian_runner::{GuardianAttempts, stored_fields};
use guardian_server::guardian_tools::TOKEN_UNAVAILABLE;
use guardian_server::mist::MistEndpoint;
use guardian_store::Store;
use guardian_store::documents::guardian::GuardianInvestigation;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

const AUDIT: &str = "audit-1";
const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const AP: &str = "5c5b35000001";
const OTHER_AP: &str = "5c5b35000002";
const MIST_ID: &str = "8c1a7c3e-0000-4000-8000-000000000001";

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    let digest = test.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let name = format!("guardian_inputs_test_{digest:016x}");
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    Some(store)
}

/// Minutes from the change.
fn at(minutes: f64) -> DateTime {
    DateTime::from_millis(1_764_583_200_000 + (minutes * 60_000.0) as i64)
}

fn root(organization_id: ObjectId, anchor_known: bool) -> GuardianInvestigation {
    bson::from_document(doc! {
        "_id": ObjectId::new(),
        "organization_id": organization_id,
        "audit_id": AUDIT,
        "changed_at": at(0.0),
        "anchor_known": anchor_known,
    })
    .unwrap()
}

async fn logical(
    store: &Store,
    org: ObjectId,
    object_type: &str,
    scope: &str,
    name: &str,
) -> ObjectId {
    let id = ObjectId::new();
    store
        .raw("logical_objects")
        .insert_one(doc! {
            "_id": id, "organization_id": org, "scope": scope, "object_type": object_type,
            "source_key": format!("{object_type}:{name}"), "current_mist_id": MIST_ID,
            "site_mist_id": SITE, "name": name,
        })
        .await
        .unwrap();
    id
}

async fn incarnation(
    store: &Store,
    org: ObjectId,
    logical_id: ObjectId,
    mist_id: &str,
) -> ObjectId {
    let id = ObjectId::new();
    store
        .raw("object_incarnations")
        .insert_one(doc! {
            "_id": id, "organization_id": org, "logical_object_id": logical_id, "mist_object_id": mist_id,
            "site_mist_id": SITE, "ordinal": 1,
        })
        .await
        .unwrap();
    id
}

#[allow(clippy::too_many_arguments)]
fn version(
    org: ObjectId,
    logical_id: ObjectId,
    incarnation_id: ObjectId,
    number: i64,
    configuration: Document,
    changed: &[&str],
    audit: Option<&str>,
) -> Document {
    doc! {
        "_id": ObjectId::new(), "organization_id": org, "logical_object_id": logical_id,
        "incarnation_id": incarnation_id, "snapshot_id": Bson::Null, "version": number, "event": "updated",
        "configuration": configuration, "configuration_hash": "h", "changed_fields": changed,
        "is_deleted": false, "observed_at": at(0.0), "actor": Bson::Null,
        "audit_id": audit.map_or(Bson::Null, |a| Bson::String(a.into())),
    }
}

fn receipt(
    org: ObjectId,
    mac: &str,
    event_type: &str,
    minutes: f64,
    audit: Option<&str>,
    valid: bool,
) -> Document {
    doc! {
        "_id": ObjectId::new(), "created_at": at(minutes), "updated_at": at(minutes), "organization_id": org,
        "topic": "device-events", "event_id": ObjectId::new().to_hex(),
        "audit_id": audit.map_or(Bson::Null, |a| Bson::String(a.into())),
        "payload_hash": "p", "encrypted_payload": "never read", "signature_version": "v2", "signature_valid": valid,
        "status": "processed", "processing_attempts": 1,
        "deployment": {
            "event_type": event_type, "outcome": "configured", "device_type": "ap", "device_mac": mac,
            "site_id": Bson::Binary(bson::Binary {
                subtype: bson::spec::BinarySubtype::Uuid,
                bytes: uuid::Uuid::parse_str(SITE).unwrap().as_bytes().to_vec(),
            }),
            "occurred_at": at(minutes),
        },
    }
}

fn verdict(grade: Grade) -> Document {
    bson::to_document(&Verdict {
        grade,
        signals: vec![SignalVerdict {
            item: 0,
            metric: "successful-connect".into(),
            grade,
            before: Some(0.01),
            after: Some(0.4),
            tests: vec![(Test::EnoughTraffic, Outcome::Passed)],
            degraded_since: None,
            classifier: None,
            error: None,
        }],
        device_evidence: Vec::new(),
        client_evidence: Vec::new(),
        expected: Vec::new(),
        overlapping: false,
        unmonitored: None,
        discounted_evidence: Vec::new(),
        evidence_ended_at: None,
    })
    .unwrap()
}

fn evaluation(org: ObjectId, grade: Option<Grade>) -> Document {
    doc! {
        "_id": ObjectId::new(), "organization_id": org, "change_group_id": ObjectId::new(), "audit_id": AUDIT,
        "site_id": SITE, "status": "final", "checks": 6, "next_check_at": at(60.0), "pushed_at": at(0.5),
        "devices": [{"device_type": "ap", "device_mac": AP}],
        "verdict": grade.map_or(Bson::Null, |g| Bson::Document(verdict(g))),
        "flagged": "possibly", "flagged_at": at(10.0), "last_error": Bson::Null,
        "created_at": at(5.0), "updated_at": at(65.0),
    }
}

/// A WLAN changed twice by the audit, from version 1, with a plaintext PSK stored by mistake.
async fn wlan_changed_twice(store: &Store, org: ObjectId) -> ObjectId {
    let id = logical(store, org, "wlans", "site", "Corp").await;
    let inc = incarnation(store, org, id, MIST_ID).await;
    store
        .raw("object_versions")
        .insert_many([
            version(
                org,
                id,
                inc,
                1,
                doc! {"ssid": "Corp", "enabled": true, "vlan_id": 10},
                &[],
                None,
            ),
            version(
                org,
                id,
                inc,
                2,
                doc! {"ssid": "Corp", "enabled": false, "vlan_id": 20},
                &["enabled", "vlan_id"],
                Some(AUDIT),
            ),
            version(
                org,
                id,
                inc,
                3,
                doc! {"ssid": "Corp", "enabled": false, "vlan_id": 10, "psk": "hunter2"},
                &["vlan_id", "psk"],
                Some(AUDIT),
            ),
        ])
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn the_audit_s_net_change_is_loaded_with_its_superseded_attributes() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    let id = wlan_changed_twice(&store, org).await;
    let inputs = load_attempt_inputs(&store, &root(org, true), None, at(120.0))
        .await
        .unwrap();
    assert_eq!(inputs.mist_org_id, "");
    assert_eq!(inputs.audit_time, Some(moment(at(0.0))));
    assert_eq!(inputs.changes.len(), 1);
    let change = &inputs.changes[0];
    assert_eq!(change.logical_object_id, id.to_hex());
    assert_eq!(change.version, 3);
    assert_eq!(change.before.get_i32("vlan_id").unwrap(), 10);
    assert!(change.before.get_bool("enabled").unwrap());
    assert!(!change.after.get_bool("enabled").unwrap());
    let psk = change.after.get_document("psk").unwrap();
    assert_eq!(psk.get_str(ENCRYPTED_MARKER).unwrap(), "");
    assert!(psk.get_str(FINGERPRINT_MARKER).is_ok());
    assert_eq!(change.site_id.as_deref(), Some(SITE));
    assert_eq!(change.mist_id.as_deref(), Some(MIST_ID));
    assert_eq!(change.device_mac, None);
    assert_eq!(inputs.superseded.len(), 1);
    assert_eq!(inputs.superseded[0].versions, 2);
    assert_eq!(
        inputs.superseded[0].attributes,
        vec!["enabled", "psk", "vlan_id"]
    );
    assert!(inputs.gaps.is_empty(), "{:?}", inputs.gaps);
}

#[tokio::test]
async fn a_new_incarnation_drops_the_provider_identity_and_a_missing_identity_is_a_gap() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    let id = logical(&store, org, "wlans", "site", "Guest").await;
    let old = incarnation(&store, org, id, MIST_ID).await;
    let new = incarnation(&store, org, id, "8c1a7c3e-0000-4000-8000-000000000009").await;
    let orphan = ObjectId::new();
    store
        .raw("object_versions")
        .insert_many([
            version(org, id, old, 1, doc! {"ssid": "Guest"}, &[], None),
            version(
                org,
                id,
                new,
                2,
                doc! {"ssid": "Guest2"},
                &["ssid"],
                Some(AUDIT),
            ),
            version(
                org,
                orphan,
                new,
                4,
                doc! {"ssid": "x"},
                &["ssid"],
                Some(AUDIT),
            ),
        ])
        .await
        .unwrap();
    let inputs = load_attempt_inputs(&store, &root(org, true), None, at(120.0))
        .await
        .unwrap();
    assert_eq!(inputs.changes.len(), 1);
    assert_eq!(inputs.changes[0].mist_id, None);
    assert_eq!(
        inputs.gaps,
        vec![
            "1 object version(s) this audit changed have no stored identity and were not examined"
        ]
    );
}

#[tokio::test]
async fn a_device_object_names_its_device_from_the_configuration() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    let id = logical(&store, org, "devices", "site", "ap-1").await;
    let inc = incarnation(&store, org, id, MIST_ID).await;
    store
        .raw("object_versions")
        .insert_one(version(
            org,
            id,
            inc,
            1,
            doc! {"name": "ap-1", "mac": "5C:5B:35:00:00:01", "site_id": SITE},
            &["name"],
            Some(AUDIT),
        ))
        .await
        .unwrap();
    let inputs = load_attempt_inputs(&store, &root(org, true), None, at(120.0))
        .await
        .unwrap();
    assert_eq!(inputs.changes[0].device_mac.as_deref(), Some(AP));
    assert!(inputs.changes[0].before.is_empty());
}

#[tokio::test]
async fn the_version_cap_drops_a_cut_object_whole_and_says_so() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    let first = logical(&store, org, "wlans", "site", "A").await;
    let second = logical(&store, org, "wlans", "site", "B").await;
    let inc = incarnation(&store, org, first, MIST_ID).await;
    let mut rows = Vec::new();
    for n in 1..=150 {
        rows.push(version(
            org,
            first,
            inc,
            n,
            doc! {"n": n},
            &["n"],
            Some(AUDIT),
        ));
    }
    for n in 1..=60 {
        rows.push(version(
            org,
            second,
            inc,
            n,
            doc! {"n": n},
            &["n"],
            Some(AUDIT),
        ));
    }
    store
        .raw("object_versions")
        .insert_many(rows)
        .await
        .unwrap();
    let inputs = load_attempt_inputs(&store, &root(org, true), None, at(120.0))
        .await
        .unwrap();
    let names: Vec<&str> = inputs.changes.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["A"]);
    assert_eq!(
        inputs.gaps,
        vec![
            "This audit changed more than 200 object versions; the changed objects beyond that limit were not examined"
        ]
    );
}

#[tokio::test]
async fn receipts_are_the_audit_s_own_and_its_devices_events_in_the_pairing_window() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    store
        .raw("webhook_receipts")
        .insert_many([
            receipt(org, AP, "AP_CONFIG_CHANGED_BY_USER", 0.2, Some(AUDIT), true),
            receipt(org, AP, "AP_CONFIGURED", 0.8, None, true),
            receipt(org, AP, "AP_CONFIGURED", -40.0, None, true),
            receipt(org, AP, "AP_CONFIGURED", 130.0, None, true),
            receipt(org, AP, "AP_CONFIGURED", 1.0, None, false),
            receipt(org, OTHER_AP, "AP_CONFIGURED", 1.0, None, true),
            receipt(ObjectId::new(), AP, "AP_CONFIGURED", 1.0, None, true),
        ])
        .await
        .unwrap();
    let inputs = load_attempt_inputs(&store, &root(org, true), None, at(120.0))
        .await
        .unwrap();
    let seen: Vec<(String, String)> = inputs
        .receipts
        .iter()
        .map(|r| (r.event_type.clone(), r.device_mac.clone()))
        .collect();
    assert_eq!(
        seen,
        vec![
            ("AP_CONFIG_CHANGED_BY_USER".to_string(), AP.to_string()),
            ("AP_CONFIGURED".to_string(), AP.to_string()),
        ]
    );
    assert_eq!(inputs.receipts[0].site_id, SITE);
    assert_eq!(inputs.receipts[0].audit_id.as_deref(), Some(AUDIT));
    assert_eq!(inputs.receipts[1].audit_id, None);
}

#[tokio::test]
async fn outage_evaluations_are_read_with_their_verdicts_and_an_attempt_runs_over_them() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    wlan_changed_twice(&store, org).await;
    store
        .raw("outage_evaluations")
        .insert_one(evaluation(org, Some(Grade::Likely)))
        .await
        .unwrap();
    store
        .raw("webhook_receipts")
        .insert_many([
            receipt(org, AP, "AP_CONFIG_CHANGED_BY_USER", 0.2, Some(AUDIT), true),
            receipt(org, AP, "AP_CONFIGURED", 0.8, None, true),
        ])
        .await
        .unwrap();
    let inputs = load_attempt_inputs(&store, &root(org, false), None, at(120.0))
        .await
        .unwrap();
    assert_eq!(inputs.audit_time, None);
    assert_eq!(inputs.outages.len(), 1);
    let record = &inputs.outages[0];
    assert_eq!(record.status, EvaluationStatus::Final);
    assert_eq!(
        record.verdict.as_ref().map(|v| v.grade),
        Some(Grade::Likely)
    );
    assert_eq!(record.flagged, Some(Grade::Possibly));
    assert_eq!(record.devices[0].device_mac, AP);

    let outcome = execute_attempt(
        &inputs,
        AttemptTools::none(NO_RUNTIME),
        moment(at(120.0)),
        0.0,
        Arc::new(|| 0.0),
    )
    .await;
    let AttemptOutcome::Succeeded(fields) = outcome else {
        panic!("the attempt failed: {outcome:?}");
    };
    assert_eq!(fields.verdict.peak, Band::Critical);
    assert!(
        fields
            .verdict
            .gaps
            .iter()
            .any(|gap| gap.text.contains("Object Corp was changed 2 times")),
        "{:?}",
        fields.verdict.gaps
    );
}

fn attempts(store: &Store) -> GuardianAttempts {
    let settings = Settings::from_lookup(|_| None).unwrap();
    GuardianAttempts {
        store: store.clone(),
        vault: Vault::new(&settings.credential_encryption_key),
        settings: Arc::new(settings),
        mist: MistEndpoint {
            // Nothing listens here, so every rule read fails as its own gap.
            base_url_override: Some("http://127.0.0.1:9".into()),
            ..MistEndpoint::default()
        },
    }
}

async fn organization(store: &Store, org: ObjectId, encrypted_token: &str) {
    store
        .raw("organizations")
        .insert_one(doc! {
            "_id": org, "mist_org_id": "4ac1dcf4-9d8b-7211-65c4-057819f0862b", "name": "Lab",
            "encrypted_service_token": encrypted_token, "service_token_last_four": "abcd",
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn an_attempt_with_a_readable_token_and_no_ai_runs_the_rules_alone() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    let runner = attempts(&store);
    organization(
        &store,
        org,
        &runner.vault.encrypt("token-value-1234").unwrap(),
    )
    .await;
    wlan_changed_twice(&store, org).await;
    store
        .raw("outage_evaluations")
        .insert_one(evaluation(org, Some(Grade::NoImpact)))
        .await
        .unwrap();
    let outcome = runner.attempt(&root(org, true), Instant::now()).await;
    let AttemptOutcome::Succeeded(fields) = outcome else {
        panic!("the attempt failed: {outcome:?}");
    };
    let agent = fields.agent.as_ref().unwrap();
    assert_eq!(agent.reason.as_deref(), Some(NO_RUNTIME));
    let stored = stored_fields(&fields);
    // Without an agent report there is nothing for the decision model to judge, so no `second_opinion`.
    assert_eq!(
        stored.keys().map(String::as_str).collect::<Vec<_>>(),
        RUN_OUTCOME_FIELDS[..RUN_OUTCOME_FIELDS.len() - 1].to_vec()
    );
    assert!(
        !serde_json::to_string(&stored)
            .unwrap()
            .contains("token-value-1234")
    );
}

#[tokio::test]
async fn an_unreadable_token_skips_the_agent_with_the_reason_and_still_composes() {
    let Some(store) = store().await else { return };
    let org = ObjectId::new();
    organization(&store, org, "not-a-ciphertext").await;
    wlan_changed_twice(&store, org).await;
    let outcome = attempts(&store)
        .attempt(&root(org, true), Instant::now())
        .await;
    let AttemptOutcome::Succeeded(fields) = outcome else {
        panic!("the attempt failed: {outcome:?}");
    };
    let reason = fields.agent.as_ref().unwrap().reason.clone().unwrap();
    let prefix = TOKEN_UNAVAILABLE.split("{detail}").next().unwrap();
    assert!(reason.starts_with(prefix), "{reason}");
    assert_eq!(fields.budget.rule_reads, 0);
}
