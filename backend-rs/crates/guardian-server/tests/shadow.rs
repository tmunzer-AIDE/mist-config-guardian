//! The shadow-run seed and comparison against MongoDB. Needs `GUARDIAN_TEST_MONGODB_URL`.

use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use guardian_core::vault::{Vault, webhook_signature_context};
use guardian_server::shadow::{compare, seed};
use guardian_store::Store;
use std::time::Duration;

const MIST_ORG: &str = "8a3e5f2c-1b2d-4c3e-9f40-0000000000aa";

async fn store(url: &str, suffix: &str) -> Store {
    let name = format!("guardian_shadow_test_{suffix}_{}", std::process::id());
    let store = Store::connect(url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store
}

fn receipt(org: ObjectId, event_id: &str, audit_id: &str, status: &str, at: DateTime) -> Document {
    doc! {
        "_id": ObjectId::new(), "created_at": at, "updated_at": at, "organization_id": org, "topic": "audits",
        "event_id": event_id, "audit_id": audit_id, "payload_hash": format!("hash-{event_id}"),
        "encrypted_payload": "unused", "signature_version": "v2", "status": status,
        "processing_error": if status == "failed" { "MistReadError: Unable to read wlans from Mist" } else { "" },
    }
}

/// One object an audit changed: its logical object and the version the audit produced.
async fn changed(
    store: &Store,
    org: ObjectId,
    audit_id: &str,
    source_key: &str,
    hash: &str,
    fields: &[&str],
) {
    let logical = ObjectId::new();
    store
        .raw("logical_objects")
        .insert_one(doc! {
            "_id": logical, "organization_id": org, "scope": "org", "object_type": "wlans",
            "source_key": source_key, "current_mist_id": source_key, "name": source_key, "current_version": 2,
        })
        .await
        .unwrap();
    for (version, event, hash) in [(1, "initial", "v2:base"), (2, "updated", hash)] {
        store
            .raw("object_versions")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": org, "logical_object_id": logical,
                "incarnation_id": ObjectId::new(), "version": version, "event": event, "configuration": {},
                "configuration_hash": hash, "changed_fields": if version == 2 { fields.to_vec() } else { vec![] },
                "audit_id": if version == 2 { Some(audit_id) } else { None },
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn the_comparison_reports_what_the_two_sides_recorded_differently() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let python = store(&url, "python").await;
    let rust = store(&url, "rust").await;

    let org = ObjectId::new();
    let organization = doc! {
        "_id": org, "mist_org_id": MIST_ORG, "name": "Lab", "status": "verified",
        "encrypted_service_token": "v1:sealed", "service_token_last_four": "abcd",
        "initial_snapshot_completed_at": DateTime::now(),
    };
    python
        .raw("organizations")
        .insert_one(&organization)
        .await
        .unwrap();
    python
        .raw("organizations")
        .insert_one(doc! { "_id": ObjectId::new(), "mist_org_id": "other", "name": "Other" })
        .await
        .unwrap();

    // Seeding copies the one organization, keeps its id and credentials, and drops the first-snapshot mark.
    assert!(seed(&python, &python, MIST_ORG, None).await.is_err());
    assert_eq!(
        seed(&python, &rust, MIST_ORG, None).await.unwrap(),
        (org, true)
    );
    assert!(seed(&python, &rust, "other", None).await.is_err());
    // A second webhook with its own secret: only the shadow copy changes.
    let vault = Vault::new("shadow-test-key-not-a-secret");
    assert_eq!(
        seed(
            &python,
            &rust,
            MIST_ORG,
            Some(("second-webhook-secret", &vault))
        )
        .await
        .unwrap(),
        (org, false)
    );
    let copied = rust
        .raw("organizations")
        .find_one(doc! { "_id": org })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        copied.get_str("encrypted_service_token").unwrap(),
        "v1:sealed"
    );
    assert_eq!(copied.get_str("webhook_secret_last_four").unwrap(), "cret");
    let sealed = copied.get_str("encrypted_webhook_secret").unwrap();
    assert_eq!(
        vault
            .decrypt_for_context(sealed, &webhook_signature_context(MIST_ORG))
            .unwrap(),
        "second-webhook-secret"
    );
    let original = python
        .raw("organizations")
        .find_one(doc! { "_id": org })
        .await
        .unwrap()
        .unwrap();
    assert!(original.get("encrypted_webhook_secret").is_none());
    assert!(
        copied
            .get("initial_snapshot_completed_at")
            .unwrap()
            .as_null()
            .is_some()
    );

    let start = DateTime::from_millis(DateTime::now().timestamp_millis() - 3_600_000);
    let at = |minutes: i64| DateTime::from_millis(start.timestamp_millis() + minutes * 60_000);
    for (side, receipts) in [
        (
            &python,
            vec![
                receipt(org, "same", "aud-same", "processed", at(1)),
                receipt(org, "differs", "aud-differs", "processed", at(2)),
                receipt(org, "lost", "aud-lost", "processed", at(3)),
                receipt(org, "failed", "aud-failed", "processed", at(4)),
                // Received by Rust a moment before the window: not lost.
                receipt(org, "edge", "aud-edge", "processed", at(5)),
            ],
        ),
        (
            &rust,
            vec![
                receipt(org, "same", "aud-same", "processed", at(1)),
                receipt(org, "differs", "aud-differs", "processed", at(2)),
                receipt(org, "failed", "aud-failed", "failed", at(4)),
                receipt(org, "edge", "aud-edge", "processed", at(-5)),
                receipt(org, "extra", "aud-extra", "processed", at(6)),
            ],
        ),
    ] {
        side.raw("webhook_receipts")
            .insert_many(receipts)
            .await
            .unwrap();
    }
    for side in [&python, &rust] {
        changed(side, org, "aud-same", "wlan:corp", "v2:corp", &["vlan_id"]).await;
    }
    changed(
        &python,
        org,
        "aud-differs",
        "wlan:guest",
        "v2:one",
        &["psk"],
    )
    .await;
    changed(
        &rust,
        org,
        "aud-differs",
        "wlan:guest",
        "v2:two",
        &["psk", "vlan_id"],
    )
    .await;
    changed(&python, org, "aud-failed", "wlan:iot", "v2:iot", &["band"]).await;

    let report = compare(&python, &rust, org, start, at(30)).await.unwrap();
    assert!(!report.passed(), "{}", report.render());
    assert_eq!(report.primary_receipts, 5);
    assert_eq!(report.matched_receipts, 4);
    assert_eq!(report.lost_by_shadow.count, 1, "{}", report.render());
    assert_eq!(report.lost_by_shadow.examples[0].key, "audits lost");
    assert_eq!(report.lost_by_primary.count, 1);
    assert_eq!(report.status_differs.count, 1);
    assert_eq!(report.hash_differs.count, 1);
    assert_eq!(report.changed_fields_differ.count, 1);
    assert_eq!(report.object_missing.count, 1);
    assert_eq!(report.event_differs.count, 0);
    assert_eq!(report.objects_compared, 2);

    // With only the matching audit in the window, the comparison passes.
    let report = compare(&python, &rust, org, start, at(2)).await.unwrap();
    assert!(report.passed(), "{}", report.render());

    python.database().drop().await.unwrap();
    rust.database().drop().await.unwrap();
}
