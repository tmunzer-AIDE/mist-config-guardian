//! Closing a silent restore worker's run: the outcome rules and the compare-and-set that spares a worker which
//! wrote progress after the janitor read its run. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable
//! MongoDB.

use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use guardian_core::vault::Vault;
use guardian_server::mist::MistEndpoint;
use guardian_server::restores::{
    interrupt, possibly_applied, terminal_failure_status, unconfirmed_write,
};
use guardian_store::Store;
use guardian_store::StoredDocument;
use guardian_store::documents::restore::{RestoreAction, RestoreOperation, RestoreStatus};
use std::time::Duration;

fn action(order: i64, status: &str, outcome_unknown: bool) -> Document {
    doc! {
        "logical_object_id": ObjectId::new(), "source_version_id": ObjectId::new(), "baseline_version_id": Bson::Null,
        "order": order, "action": "update", "scope": "org", "object_type": "wlans", "object_name": "Guest",
        "current_mist_id": "wlan-1", "site_mist_id": Bson::Null, "protected_configuration": {},
        "expected_current_hash": Bson::Null, "status": status, "resulting_mist_id": Bson::Null,
        "error": Bson::Null, "outcome_unknown": outcome_unknown,
    }
}

fn parsed(document: Document) -> RestoreAction {
    bson::from_document(document).expect("a restore action")
}

#[test]
fn only_a_failed_write_can_be_unconfirmed() {
    for status in ["pending", "executing", "completed", "failed", "skipped"] {
        for unknown in [false, true] {
            let action = parsed(action(1, status, unknown));
            assert_eq!(
                unconfirmed_write(&action),
                status == "failed" && unknown,
                "{status} {unknown}"
            );
            assert_eq!(
                possibly_applied(&action),
                status == "completed" || (status == "failed" && unknown),
                "{status} {unknown}"
            );
        }
    }
    // An unknown outcome on an action that never ran leaves nothing to compensate.
    let actions = [parsed(action(1, "pending", true))];
    assert_eq!(
        terminal_failure_status(&actions, false),
        RestoreStatus::Failed
    );
}

#[tokio::test]
async fn a_worker_that_wrote_progress_since_keeps_its_run() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let name = format!("guardian_recovery_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    let vault = Vault::new("recovery-test-key");
    let endpoint = MistEndpoint::default();
    let operations = store.raw(RestoreOperation::COLLECTION);
    let read = |id: ObjectId| {
        let operations = operations.clone();
        async move {
            operations
                .find_one(doc! { "_id": id })
                .await
                .unwrap()
                .unwrap()
        }
    };
    let insert = |status: &str| {
        let id = ObjectId::new();
        let now = bson::DateTime::now().timestamp_millis();
        let document = doc! {
            "_id": id, "organization_id": ObjectId::new(), "requested_by": ObjectId::new(),
            "mode": "non_destructive", "target_at": bson::DateTime::now(), "status": status,
            "created_at": bson::DateTime::from_millis(now - 3_600_000),
            "updated_at": bson::DateTime::from_millis(now - 3_600_000),
            "actions": [action(1, "completed", false), action(2, "executing", false)],
            "preflight_errors": [],
        };
        (id, document)
    };

    // The janitor's view of a run is an hour old; its worker has written progress since.
    let (id, document) = insert("running");
    operations.insert_one(&document).await.unwrap();
    let observed: RestoreOperation = bson::from_document(document.clone()).unwrap();
    operations
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "updated_at": bson::DateTime::now() } },
        )
        .await
        .unwrap();
    let before = read(id).await;
    let now = bson::DateTime::now();
    assert!(
        !interrupt(&store, &vault, &endpoint, observed.clone(), now)
            .await
            .unwrap()
    );
    assert_eq!(read(id).await, before);

    // A run that finished on its own since is not closed again either.
    operations
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "status": "completed", "updated_at": observed.updated_at } },
        )
        .await
        .unwrap();
    let before = read(id).await;
    assert!(
        !interrupt(&store, &vault, &endpoint, observed, now)
            .await
            .unwrap()
    );
    assert_eq!(read(id).await, before);

    // A run still as it was read is closed, its first unconfirmed order stored as PyMongo stores a small int.
    let (id, document) = insert("running");
    operations.insert_one(&document).await.unwrap();
    let observed: RestoreOperation = bson::from_document(document).unwrap();
    assert!(
        interrupt(&store, &vault, &endpoint, observed, now)
            .await
            .unwrap()
    );
    let closed = read(id).await;
    assert_eq!(
        closed.get_str("status").unwrap(),
        RestoreStatus::CompensationAvailable.as_str()
    );
    assert_eq!(closed.get("failure_action_order"), Some(&Bson::Int32(2)));
    store.database().drop().await.unwrap();
}
