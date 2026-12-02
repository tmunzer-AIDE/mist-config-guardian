//! The reconciliation scheduler against MongoDB: what it queues, and what it leaves for later. Needs
//! `GUARDIAN_TEST_MONGODB_URL`.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use guardian_core::canonical::HashKey;
use guardian_core::vault::Vault;
use guardian_jobs::JobQueue;
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_server::snapshots::{COLLECT_JOB, new_manifest};
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{SnapshotKind, SnapshotManifest, SnapshotStatus};
use std::time::Duration;

const KEY: &str = "reconciliation-test-key-not-a-secret";

fn organization(status: &str, initial: Option<DateTime>, cron: &str) -> Organization {
    bson::from_document(doc! {
        "_id": ObjectId::new(), "mist_org_id": ObjectId::new().to_hex(), "name": "Reconciliation", "status": status,
        "encrypted_service_token": "unused", "service_token_last_four": "abcd",
        "initial_snapshot_completed_at": initial.map_or(Bson::Null, Bson::DateTime),
        "reconciliation_cron": cron,
    })
    .unwrap()
}

#[tokio::test]
async fn each_owed_occurrence_is_queued_once() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let name = format!("guardian_reconciliation_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let queue = JobQueue::new(store.database(), "test", Duration::from_secs(60));
    queue.ensure_indexes().await.unwrap();
    let processor = Processor {
        store: store.clone(),
        vault: Vault::new(KEY),
        hash_key: HashKey::derive(KEY),
        mist: MistEndpoint::default(),
        track_deletions: false,
        extended_coverage: false,
        side_content: None,
        guardian_enabled: false,
    };

    let now = DateTime::now();
    let onboarded = Some(DateTime::from_millis(
        now.timestamp_millis() - 2 * 86_400_000,
    ));
    // Every minute, so an occurrence is always owed right after onboarding.
    let due = organization("verified", onboarded, "* * * * *");
    let busy = organization("verified", onboarded, "* * * * *");
    let not_yet_captured = organization("verified", None, "* * * * *");
    let in_error = organization("error", onboarded, "* * * * *");
    let unparsable = organization("verified", onboarded, "every night");
    for org in [&due, &busy, &not_yet_captured, &in_error, &unparsable] {
        store
            .collection::<Organization>()
            .insert_one(org)
            .await
            .unwrap();
    }
    let manifests = store.collection::<SnapshotManifest>();
    let manual = new_manifest(busy.id, SnapshotKind::Manual);
    manifests.insert_one(&manual).await.unwrap();

    let queued = processor
        .schedule_reconciliations(&queue, now)
        .await
        .unwrap();
    assert_eq!(queued, vec![due.id]);
    let manifest = manifests
        .find_one(doc! { "organization_id": due.id, "kind": "reconciliation" })
        .await
        .unwrap()
        .unwrap();
    assert!(manifest.active);
    assert_eq!(manifest.status, SnapshotStatus::Pending);
    let job = queue
        .claim(&[COLLECT_JOB.to_string()])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        job.payload,
        doc! { "organization_id": due.id, "kind": "reconciliation", "manifest_id": manifest.id }
    );

    // The same occurrence is not queued again, while the snapshot runs or once it is done.
    assert!(
        processor
            .schedule_reconciliations(&queue, now)
            .await
            .unwrap()
            .is_empty()
    );
    for organization_id in [due.id, busy.id] {
        manifests
            .update_many(
                doc! { "organization_id": organization_id },
                doc! { "$set": { "active": false, "status": "completed" } },
            )
            .await
            .unwrap();
    }
    // The organization that was busy gets its reconciliation once the other snapshot is done.
    let queued = processor
        .schedule_reconciliations(&queue, now)
        .await
        .unwrap();
    assert_eq!(queued, vec![busy.id]);
    assert_eq!(
        manifests
            .count_documents(doc! { "kind": "reconciliation" })
            .await
            .unwrap(),
        2
    );

    // The next occurrence is owed again.
    let later = DateTime::from_millis(DateTime::now().timestamp_millis() + 61_000);
    manifests
        .update_many(
            doc! {},
            doc! { "$set": { "active": false, "status": "completed" } },
        )
        .await
        .unwrap();
    let queued = processor
        .schedule_reconciliations(&queue, later)
        .await
        .unwrap();
    assert_eq!(queued.len(), 2, "{queued:?}");

    store.database().drop().await.unwrap();
}
