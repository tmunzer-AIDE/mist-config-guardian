//! Post-restore verification against an in-memory Mist and a real MongoDB (`test_restore_verification.py`, its
//! verification section, and `test_restore_post_snapshot_mongo.py`, ported). Skipped unless
//! `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt as _;
use guardian_core::registry::ObjectDefinition;
use guardian_jobs::JobQueue;
use guardian_server::mist_write::{MistObjects, MistWriteError, WriteErrorKind};
use guardian_server::restore_executor::{Applied, VerificationResult, Verify};
use guardian_server::restore_verification::{
    SNAPSHOT_IN_PROGRESS, Verifier, find_stale_references, is_restore_reference,
    queue_post_restore_snapshot,
};
use guardian_server::snapshots::{new_manifest, open_manifest};
use guardian_store::Store;
use guardian_store::documents::monitoring::MonitoringSession;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreAction, RestoreOperation, RestoreOperationStateRecord,
};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectVersion, SnapshotKind, SnapshotManifest, SnapshotStatus,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Duration;

fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let name = format!("guardian_verification_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

/// A Mist that answers reads from a fixed set of objects and records where it was asked.
#[derive(Default)]
struct Mist {
    objects: HashMap<String, Map<String, Value>>,
    failing: bool,
    reads: Mutex<Vec<(String, Option<String>)>>,
}

impl Mist {
    fn with(objects: &[(&str, Value)]) -> Self {
        Self {
            objects: objects
                .iter()
                .map(|(id, value)| (id.to_string(), map(value.clone())))
                .collect(),
            ..Self::default()
        }
    }
}

impl MistObjects for Mist {
    async fn create(
        &self,
        _: &ObjectDefinition,
        _: &Map<String, Value>,
        _: &str,
        _: Option<&str>,
    ) -> Result<Map<String, Value>, MistWriteError> {
        unreachable!("verification never writes")
    }

    async fn get_current(
        &self,
        _: &ObjectDefinition,
        object_id: &str,
        _: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        self.reads
            .lock()
            .unwrap()
            .push((object_id.into(), site_id.map(str::to_string)));
        if self.failing {
            return Err(MistWriteError {
                kind: WriteErrorKind::Status,
                message: "Mist failed to read wlans (503)".into(),
                outcome_unknown: false,
                status_code: Some(503),
            });
        }
        Ok(self.objects.get(object_id).cloned())
    }

    async fn list_objects(
        &self,
        _: &ObjectDefinition,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, MistWriteError> {
        unreachable!("verification never lists")
    }

    async fn update(
        &self,
        _: &ObjectDefinition,
        _: &str,
        _: &Map<String, Value>,
        _: &str,
        _: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        unreachable!("verification never writes")
    }

    async fn delete(
        &self,
        _: &ObjectDefinition,
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> Result<(), MistWriteError> {
        unreachable!("verification never writes")
    }
}

struct World {
    store: Store,
    queue: JobQueue,
    organization: Organization,
}

async fn world() -> Option<World> {
    let store = store().await?;
    let queue = JobQueue::new(
        store.database(),
        "verification-test",
        Duration::from_secs(30),
    );
    queue.ensure_indexes().await.unwrap();
    let id = ObjectId::new();
    let organization: Organization = bson::from_document(doc! {
        "_id": id, "mist_org_id": format!("org-{id}"), "name": "Lab", "status": "verified",
        "encrypted_service_token": "v1:encrypted-value", "service_token_last_four": "alue",
    })
    .unwrap();
    Some(World {
        store,
        queue,
        organization,
    })
}

fn action(order: i64, kind: &str, status: &str) -> RestoreAction {
    let mut action: RestoreAction = bson::from_document(doc! {
        "logical_object_id": ObjectId::new(), "source_version_id": ObjectId::new(), "baseline_version_id": Bson::Null,
        "order": order, "action": kind, "scope": "site", "object_type": "wlans",
        "object_name": format!("wlan-{order}"), "current_mist_id": format!("mist-{order}"), "site_mist_id": "site-a",
        "protected_configuration": { "name": format!("wlan-{order}") }, "expected_current_hash": Bson::Null,
        "resulting_mist_id": Bson::Null, "error": Bson::Null, "applied_hash": Bson::Null,
        "written_configuration": Bson::Null, "resulting_site_mist_id": Bson::Null,
    })
    .unwrap();
    action.status = bson::from_bson(Bson::String(status.into())).unwrap();
    action
}

fn written(order: i64, kind: &str) -> RestoreAction {
    action(order, kind, "completed")
}

impl World {
    fn operation(&self, actions: Vec<RestoreAction>) -> RestoreOperation {
        let mut operation: RestoreOperation = bson::from_document(doc! {
            "_id": ObjectId::new(), "organization_id": self.organization.id, "requested_by": ObjectId::new(),
            "mode": "non_destructive", "baseline_snapshot_id": Bson::Null, "superseded_by": Bson::Null,
            "target_at": DateTime::now(), "status": "running", "credential_actor": "admin@example.com",
            "encrypted_delegated_credential": Bson::Null, "delegated_credential_expires_at": Bson::Null,
            "started_at": Bson::Null, "completed_at": Bson::Null, "task_id": Bson::Null,
        })
        .unwrap();
        operation.actions = actions;
        operation
    }

    fn verifier(&self) -> Verifier {
        Verifier {
            store: self.store.clone(),
            queue: self.queue.clone(),
        }
    }

    async fn verify(
        &self,
        mist: &Mist,
        operation: &RestoreOperation,
        applied: &[(i64, Value)],
        id_map: &[(&str, &str)],
    ) -> VerificationResult {
        let applied = Applied {
            id_map: id_map
                .iter()
                .map(|(old, new)| (old.to_string(), new.to_string()))
                .collect(),
            payloads: applied
                .iter()
                .map(|(order, payload)| (*order, map(payload.clone())))
                .collect(),
        };
        self.verifier()
            .verify(mist, &self.organization, operation, &applied)
            .await
            .unwrap()
    }

    /// The current version of an object at a site, referencing `target` from `field_path`.
    async fn referencing(&self, name: &str, target: &str, field_path: &str, deleted: bool) {
        let logical = ObjectId::new();
        self.store
            .collection::<LogicalObject>()
            .insert_one(
                bson::from_document::<LogicalObject>(doc! {
                    "_id": logical, "organization_id": self.organization.id, "scope": "site",
                    "object_type": "wlans", "source_key": format!("site-a:wlans:{logical}"),
                    "current_mist_id": logical.to_hex(), "site_mist_id": "site-a", "name": name,
                    "current_version": 1,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        self.store
            .collection::<ObjectVersion>()
            .insert_one(
                bson::from_document::<ObjectVersion>(doc! {
                    "_id": ObjectId::new(), "organization_id": self.organization.id, "logical_object_id": logical,
                    "incarnation_id": ObjectId::new(), "snapshot_id": Bson::Null, "version": 1,
                    "event": if deleted { "deleted" } else { "updated" }, "configuration": {},
                    "configuration_hash": "hash", "is_deleted": deleted, "actor": Bson::Null, "audit_id": Bson::Null,
                    "references": [{ "target_mist_id": target, "target_type": Bson::Null,
                        "target_logical_object_id": Bson::Null, "field_path": field_path }],
                })
                .unwrap(),
            )
            .await
            .unwrap();
    }

    async fn closed_session(&self, site: &str) -> ObjectId {
        let id = ObjectId::new();
        let session: MonitoringSession = bson::from_document(doc! {
            "_id": id, "organization_id": self.organization.id, "site_id": site,
            "device_mac": format!("{:012x}", rand_mac()), "device_type": "ap", "status": "completed", "active": false,
            "baseline": Bson::Null, "change_triggered_at": Bson::Null, "config_applied_at": Bson::Null,
            "monitoring_started_at": Bson::Null, "monitoring_ends_at": Bson::Null, "next_poll_at": Bson::Null,
            "completed_at": DateTime::now(),
        })
        .unwrap();
        self.store
            .collection::<MonitoringSession>()
            .insert_one(&session)
            .await
            .unwrap();
        id
    }

    async fn jobs(&self) -> Vec<Document> {
        self.store
            .raw(guardian_jobs::queue::COLLECTION)
            .find(doc! { "payload.organization_id": self.organization.id })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    }

    async fn manifests(&self) -> Vec<SnapshotManifest> {
        self.store
            .collection::<SnapshotManifest>()
            .find(doc! { "organization_id": self.organization.id })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    }
}

fn rand_mac() -> u64 {
    u64::from_str_radix(&ObjectId::new().to_hex()[12..24], 16).unwrap()
}

fn check<'a>(
    result: &'a VerificationResult,
    label: &str,
) -> &'a guardian_server::restore_executor::VerificationCheck {
    result
        .checks
        .iter()
        .find(|check| check.label == label)
        .unwrap_or_else(|| panic!("no {label} check in {:?}", result.checks))
}

// ------------------------------------------------------------------------------------ read after write

#[tokio::test]
async fn read_after_write_compares_only_the_fields_the_restore_wrote() {
    let Some(world) = world().await else { return };
    let mut update = written(0, "update");
    update.resulting_mist_id = Some("mist-0".into());
    let mist = Mist::with(&[(
        "mist-0",
        json!({ "name": "wlan-0", "enabled": true, "modified_time": 12345, "id": "mist-0" }),
    )]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![update]),
            &[(0, json!({ "name": "wlan-0", "enabled": true }))],
            &[],
        )
        .await;
    assert!(result.verified);
    assert_eq!(result.checks[0].status, "ok");
    assert_eq!(
        result.checks[0].detail.as_deref(),
        Some("2 written fields match")
    );
}

#[tokio::test]
async fn read_after_write_fails_when_mist_stored_something_else_and_names_only_the_fields() {
    let Some(world) = world().await else { return };
    let mist = Mist::with(&[(
        "mist-0",
        json!({ "name": "wlan-0", "enabled": false, "psk": "battery-staple" }),
    )]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![written(0, "update")]),
            &[(
                0,
                json!({ "name": "wlan-0", "enabled": true, "psk": "correct-horse" }),
            )],
            &[],
        )
        .await;
    assert!(!result.verified);
    assert_eq!(result.checks[0].status, "failed");
    assert_eq!(
        result.checks[0].detail.as_deref(),
        Some("Mist stored different values for enabled, psk")
    );
    let stored = world
        .store
        .collection::<RestoreOperationStateRecord>()
        .find_one(doc! { "organization_id": world.organization.id })
        .await
        .unwrap()
        .unwrap();
    assert!(!format!("{:?}", stored.verification).contains("battery-staple"));
}

#[tokio::test]
async fn read_after_write_accepts_a_masked_secret_and_server_fields_inside_a_written_value() {
    let Some(world) = world().await else { return };
    let mist = Mist::with(&[(
        "mist-0",
        json!({ "name": "wlan-0", "psk": "********", "schedule": { "enabled": true, "modified_time": 9 } }),
    )]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![written(0, "update")]),
            &[(0, json!({ "name": "wlan-0", "psk": "correct-horse", "schedule": { "enabled": true } }))],
            &[],
        )
        .await;
    assert_eq!(result.checks[0].status, "ok", "{:?}", result.checks[0]);
}

#[tokio::test]
async fn a_long_list_of_differing_fields_is_cut_after_five() {
    let Some(world) = world().await else { return };
    let mist = Mist::with(&[(
        "mist-0",
        json!({ "a": 0, "b": 0, "c": 0, "d": 0, "e": 0, "f": 0, "g": 0 }),
    )]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![written(0, "update")]),
            &[(
                0,
                json!({ "a": 1, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1 }),
            )],
            &[],
        )
        .await;
    assert_eq!(
        result.checks[0].detail.as_deref(),
        Some("Mist stored different values for a, b, c, d, e, +2 more")
    );
}

#[tokio::test]
async fn a_delete_is_verified_by_absence() {
    let Some(world) = world().await else { return };
    let operation = world.operation(vec![written(0, "delete")]);
    let gone = world.verify(&Mist::default(), &operation, &[], &[]).await;
    assert!(gone.verified);
    assert_eq!(
        gone.checks[0].detail.as_deref(),
        Some("Deleted object is gone")
    );
    let still_there = world
        .verify(
            &Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]),
            &operation,
            &[],
            &[],
        )
        .await;
    assert!(!still_there.verified);
    assert_eq!(
        still_there.checks[0].detail.as_deref(),
        Some("The object still exists in Mist")
    );
}

#[tokio::test]
async fn a_write_that_is_missing_unreadable_or_unrecorded_is_reported() {
    let Some(world) = world().await else { return };
    let operation = world.operation(vec![written(0, "update")]);
    let missing = world
        .verify(
            &Mist::default(),
            &operation,
            &[(0, json!({ "name": "wlan-0" }))],
            &[],
        )
        .await;
    assert!(!missing.verified);
    assert_eq!(
        missing.checks[0].detail.as_deref(),
        Some("The object was not found after the write")
    );
    let failing = Mist {
        failing: true,
        ..Mist::default()
    };
    let unreadable = world
        .verify(
            &failing,
            &operation,
            &[(0, json!({ "name": "wlan-0" }))],
            &[],
        )
        .await;
    assert!(!unreadable.verified);
    assert_eq!(
        unreadable.checks[0].detail.as_deref(),
        Some("Mist failed to read wlans (503)")
    );
    // A write whose payload was not kept cannot be compared, which is not a failure.
    let unrecorded = world
        .verify(
            &Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]),
            &operation,
            &[],
            &[],
        )
        .await;
    assert!(unrecorded.verified);
    assert_eq!(unrecorded.checks[0].status, "skipped");
}

#[tokio::test]
async fn only_completed_actions_are_read_back() {
    let Some(world) = world().await else { return };
    let mist = Mist::default();
    let operation = world.operation(vec![
        action(0, "update", "pending"),
        action(1, "update", "failed"),
        action(2, "update", "skipped"),
    ]);
    let result = world.verify(&mist, &operation, &[], &[]).await;
    assert!(mist.reads.lock().unwrap().is_empty());
    assert!(
        result
            .checks
            .iter()
            .all(|check| !check.label.starts_with("Read-after-write"))
    );
    assert!(result.verified);
}

#[tokio::test]
async fn read_after_write_reads_where_the_object_now_lives() {
    let Some(world) = world().await else { return };
    let mut moved = written(0, "create");
    moved.resulting_mist_id = Some("new-uuid".into());
    moved.resulting_site_mist_id = Some("site-b".into());
    let stayed = written(1, "update");
    let mist = Mist::with(&[
        ("new-uuid", json!({ "name": "wlan-0" })),
        ("mist-1", json!({ "name": "wlan-1" })),
    ]);
    world
        .verify(&mist, &world.operation(vec![moved, stayed]), &[], &[])
        .await;
    assert_eq!(
        *mist.reads.lock().unwrap(),
        [
            ("new-uuid".to_string(), Some("site-b".to_string())),
            ("mist-1".to_string(), Some("site-a".to_string()))
        ]
    );
}

// -------------------------------------------------------------------------------------- references

#[tokio::test]
async fn the_stale_reference_check_ignores_inventory_tags_and_history_that_moved_on() {
    let Some(world) = world().await else { return };
    assert!(!is_restore_reference("tag_uuid"));
    assert!(!is_restore_reference("ports.0.tag_uuid"));
    assert!(is_restore_reference("map_id"));
    world
        .referencing("Tagged", "replaced-id", "tag_uuid", false)
        .await;
    world
        .referencing("Switch", "replaced-id", "map_id", false)
        .await;
    world
        .referencing("Gone", "replaced-id", "map_id", true)
        .await;
    world
        .referencing("Unrelated", "other-id", "map_id", false)
        .await;
    let replaced = BTreeSet::from(["replaced-id".to_string()]);
    assert_eq!(
        find_stale_references(&world.store, world.organization.id, &replaced)
            .await
            .unwrap(),
        ["Switch"]
    );
    // Another organization's history is not this one's.
    assert!(
        find_stale_references(&world.store, ObjectId::new(), &replaced)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        find_stale_references(&world.store, world.organization.id, &BTreeSet::new())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_reference_an_older_version_held_is_not_stale() {
    let Some(world) = world().await else { return };
    world
        .referencing("Corp", "replaced-id", "network_id", false)
        .await;
    let logical = world
        .store
        .collection::<LogicalObject>()
        .find_one(doc! { "organization_id": world.organization.id, "name": "Corp" })
        .await
        .unwrap()
        .unwrap();
    // A newer version no longer references the replaced id.
    world
        .store
        .collection::<ObjectVersion>()
        .insert_one(
            bson::from_document::<ObjectVersion>(doc! {
                "_id": ObjectId::new(), "organization_id": world.organization.id, "logical_object_id": logical.id,
                "incarnation_id": ObjectId::new(), "snapshot_id": Bson::Null, "version": 2, "event": "updated",
                "configuration": {}, "configuration_hash": "hash-2", "actor": Bson::Null, "audit_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let replaced = BTreeSet::from(["replaced-id".to_string()]);
    assert!(
        find_stale_references(&world.store, world.organization.id, &replaced)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_stale_replaced_uuid_reference_fails_verification() {
    let Some(world) = world().await else { return };
    world
        .referencing("Corp firewall rule", "old-uuid", "network_id", false)
        .await;
    let mist = Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![written(0, "create")]),
            &[(0, json!({ "name": "wlan-0" }))],
            &[("old-uuid", "new-uuid")],
        )
        .await;
    assert!(!result.verified);
    let references = check(&result, "Replaced UUID references");
    assert_eq!(references.status, "failed");
    assert_eq!(
        references.detail.as_deref(),
        Some("Still referencing a replaced UUID: Corp firewall rule")
    );
}

#[tokio::test]
async fn ids_the_plan_remapped_are_checked_like_the_ids_this_run_replaced() {
    let Some(world) = world().await else { return };
    world
        .referencing("Corp WLAN", "old-template", "template_id", false)
        .await;
    world
        .referencing("Other WLAN", "other-old", "template_id", false)
        .await;
    let mut update = written(0, "update");
    update
        .reference_remap
        .insert("old-template".into(), "live-template".into());
    // A remap planned for an action that never ran says nothing about what was written.
    let mut unattempted = action(1, "update", "pending");
    unattempted
        .reference_remap
        .insert("other-old".into(), "other-live".into());
    let mist = Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]);
    let result = world
        .verify(&mist, &world.operation(vec![update, unattempted]), &[], &[])
        .await;
    let references = check(&result, "Replaced UUID references");
    assert_eq!(references.status, "failed");
    assert_eq!(
        references.detail.as_deref(),
        Some("Still referencing a replaced UUID: Corp WLAN")
    );
    assert!(!result.verified);
}

#[tokio::test]
async fn a_run_that_replaced_nothing_skips_the_reference_check_and_one_with_no_stale_reference_passes_it()
 {
    let Some(world) = world().await else { return };
    let mist = Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]);
    let operation = world.operation(vec![written(0, "create")]);
    let nothing = world.verify(&mist, &operation, &[], &[]).await;
    let references = check(&nothing, "Replaced UUID references");
    assert_eq!(
        (references.status.as_str(), references.detail.as_deref()),
        ("skipped", Some("No object was recreated with a new UUID"))
    );
    let clean = world
        .verify(&mist, &operation, &[], &[("a", "b"), ("c", "d")])
        .await;
    let references = check(&clean, "Replaced UUID references");
    assert_eq!(
        (references.status.as_str(), references.detail.as_deref()),
        (
            "ok",
            Some("No current object references the 2 replaced UUIDs")
        )
    );
    assert!(clean.verified);
}

// ------------------------------------------------------------------------- snapshot and monitoring

#[tokio::test]
async fn verification_queues_a_snapshot_reopens_monitoring_and_is_stored() {
    let Some(world) = world().await else { return };
    let closed = world.closed_session("site-a").await;
    let elsewhere = world.closed_session("site-z").await;
    let mist = Mist::with(&[("mist-0", json!({ "name": "wlan-0", "enabled": true }))]);
    let operation = world.operation(vec![written(0, "update")]);
    let result = world
        .verify(
            &mist,
            &operation,
            &[(0, json!({ "name": "wlan-0", "enabled": true }))],
            &[],
        )
        .await;
    assert!(result.verified);

    let jobs = world.jobs().await;
    assert_eq!(jobs.len(), 1);
    let manifests = world.manifests().await;
    assert_eq!(manifests.len(), 1);
    assert_eq!(
        result.post_snapshot_id,
        Some(jobs[0].get_object_id("_id").unwrap().to_hex())
    );
    assert_eq!(jobs[0].get_str("kind").unwrap(), "snapshots.collect");
    assert_eq!(
        jobs[0]
            .get_document("payload")
            .unwrap()
            .get_str("kind")
            .unwrap(),
        "reconciliation"
    );
    assert_eq!(
        jobs[0]
            .get_document("payload")
            .unwrap()
            .get_object_id("manifest_id")
            .unwrap(),
        manifests[0].id
    );
    assert_eq!(manifests[0].kind, SnapshotKind::Reconciliation);
    assert!(manifests[0].active);
    assert_eq!(
        check(&result, "Post-restore snapshot").detail.as_deref(),
        Some("Queued a reconciling snapshot")
    );

    assert_eq!(result.monitoring_session_ids, [closed.to_hex()]);
    assert_eq!(
        check(&result, "Impact monitoring").detail.as_deref(),
        Some("Reopened 1 monitoring sessions")
    );
    let sessions = world.store.collection::<MonitoringSession>();
    let reopened = sessions
        .find_one(doc! { "_id": closed })
        .await
        .unwrap()
        .unwrap();
    assert!(reopened.active);
    assert_eq!(reopened.status.as_str(), "monitoring");
    let (started, ends, poll) = (
        reopened.monitoring_started_at.unwrap().timestamp_millis(),
        reopened.monitoring_ends_at.unwrap().timestamp_millis(),
        reopened.next_poll_at.unwrap().timestamp_millis(),
    );
    assert_eq!((ends - started, poll - started), (3_600_000, 300_000));
    assert!(
        !sessions
            .find_one(doc! { "_id": elsewhere })
            .await
            .unwrap()
            .unwrap()
            .active
    );

    let stored = world
        .store
        .collection::<RestoreOperationStateRecord>()
        .find_one(doc! { "operation_id": operation.id })
        .await
        .unwrap()
        .unwrap();
    let verification: VerificationResult =
        bson::from_document(stored.verification.unwrap()).unwrap();
    assert_eq!(verification, result);
}

#[tokio::test]
async fn monitoring_reopens_at_the_site_the_object_now_lives_in() {
    let Some(world) = world().await else { return };
    let old_site = world.closed_session("site-a").await;
    let new_site = world.closed_session("site-b").await;
    let mut moved = written(0, "create");
    moved.resulting_mist_id = Some("new-uuid".into());
    moved.resulting_site_mist_id = Some("site-b".into());
    let mist = Mist::with(&[("new-uuid", json!({ "name": "wlan-0" }))]);
    let result = world
        .verify(&mist, &world.operation(vec![moved]), &[], &[])
        .await;
    assert_eq!(result.monitoring_session_ids, [new_site.to_hex()]);
    let sessions = world.store.collection::<MonitoringSession>();
    assert!(
        !sessions
            .find_one(doc! { "_id": old_site })
            .await
            .unwrap()
            .unwrap()
            .active
    );
    // A site an unwritten action names is not touched.
    let skipped = action(0, "update", "pending");
    let result = world
        .verify(&mist, &world.operation(vec![skipped]), &[], &[])
        .await;
    assert!(result.monitoring_session_ids.is_empty());
    assert_eq!(
        check(&result, "Impact monitoring").detail.as_deref(),
        Some("No closed monitoring session covers the restored sites")
    );
}

#[tokio::test]
async fn a_restore_verified_while_another_snapshot_runs_is_not_failed_by_it() {
    let Some(world) = world().await else { return };
    let running = new_manifest(world.organization.id, SnapshotKind::Manual);
    assert!(open_manifest(&world.store, &running).await.unwrap());
    assert_eq!(
        queue_post_restore_snapshot(&world.store, &world.queue, world.organization.id)
            .await
            .unwrap(),
        Err(SNAPSHOT_IN_PROGRESS)
    );
    let mist = Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![written(0, "update")]),
            &[(0, json!({ "name": "wlan-0" }))],
            &[],
        )
        .await;
    assert!(result.verified);
    assert_eq!(result.post_snapshot_id, None);
    let snapshot = check(&result, "Post-restore snapshot");
    assert_eq!(
        (snapshot.status.as_str(), snapshot.detail.as_deref()),
        ("skipped", Some(SNAPSHOT_IN_PROGRESS))
    );
    assert!(world.jobs().await.is_empty());
    assert_eq!(world.manifests().await.len(), 1);
}

#[tokio::test]
async fn a_manifest_whose_job_could_not_be_queued_is_closed() {
    let Some(world) = world().await else { return };
    // A queue whose database refuses writes: an invalid collection name stands in for an outage.
    let broken = JobQueue::new(
        &world.store.database().client().database("$invalid"),
        "verification-test",
        Duration::from_secs(30),
    );
    assert_eq!(
        queue_post_restore_snapshot(&world.store, &broken, world.organization.id)
            .await
            .unwrap(),
        Ok(None)
    );
    let manifests = world.manifests().await;
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0].status, SnapshotStatus::Failed);
    assert!(!manifests[0].active);
    assert!(manifests[0].completed_at.is_some());
    assert_eq!(
        manifests[0].errors[0].message,
        "Snapshot worker queue is unavailable"
    );
    assert!(manifests[0].errors[0].retryable);
    // The organization is free for the next snapshot.
    assert!(
        open_manifest(
            &world.store,
            &new_manifest(world.organization.id, SnapshotKind::Manual)
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn only_a_replaced_id_in_a_restore_field_makes_a_reference_stale() {
    let Some(world) = world().await else { return };
    // The replaced id appears only as an inventory tag; the restore field names an id nothing replaced.
    let logical = ObjectId::new();
    world
        .store
        .collection::<LogicalObject>()
        .insert_one(
            bson::from_document::<LogicalObject>(doc! {
                "_id": logical, "organization_id": world.organization.id, "scope": "site", "object_type": "devices",
                "source_key": format!("site-a:devices:{logical}"), "current_mist_id": logical.to_hex(),
                "site_mist_id": "site-a", "name": "Switch", "current_version": 1,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    world
        .store
        .collection::<ObjectVersion>()
        .insert_one(
            bson::from_document::<ObjectVersion>(doc! {
                "_id": ObjectId::new(), "organization_id": world.organization.id, "logical_object_id": logical,
                "incarnation_id": ObjectId::new(), "snapshot_id": Bson::Null, "version": 1, "event": "updated",
                "configuration": {}, "configuration_hash": "hash", "actor": Bson::Null, "audit_id": Bson::Null,
                "references": [
                    { "target_mist_id": "replaced-id", "target_type": Bson::Null, "target_logical_object_id": Bson::Null, "field_path": "tag_uuid" },
                    { "target_mist_id": "kept-id", "target_type": Bson::Null, "target_logical_object_id": Bson::Null, "field_path": "map_id" },
                ],
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let replaced = BTreeSet::from(["replaced-id".to_string()]);
    assert!(
        find_stale_references(&world.store, world.organization.id, &replaced)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_monitoring_session_still_open_is_left_alone() {
    let Some(world) = world().await else { return };
    let open = world.closed_session("site-a").await;
    let sessions = world.store.collection::<MonitoringSession>();
    let started = DateTime::from_millis(1_000_000);
    sessions
        .update_one(
            doc! { "_id": open },
            doc! { "$set": { "active": true, "status": "monitoring", "monitoring_started_at": started } },
        )
        .await
        .unwrap();
    let mist = Mist::with(&[("mist-0", json!({ "name": "wlan-0" }))]);
    let result = world
        .verify(
            &mist,
            &world.operation(vec![written(0, "update")]),
            &[],
            &[],
        )
        .await;
    assert!(result.monitoring_session_ids.is_empty());
    let session = sessions
        .find_one(doc! { "_id": open })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.monitoring_started_at, Some(started));
}

#[test]
fn a_field_written_as_null_must_come_back_absent() {
    use guardian_core::registry::get_definition;
    use guardian_server::restore_verification::compare;
    use guardian_store::documents::restore::RestoreActionType;
    let wlans = get_definition("site", "wlans").unwrap();
    let written = map(json!({ "name": "corp", "hide_ssid": null, "vlan_id": null }));
    let check = |current: Value| {
        compare(
            wlans,
            "corp",
            RestoreActionType::Update,
            Some(&map(current)),
            Some(&written),
        )
    };
    let cleared = check(json!({ "id": "w", "name": "corp", "vlan_id": null }));
    assert_eq!(
        (
            cleared.status.as_str(),
            cleared.detail.as_deref().unwrap_or_default()
        ),
        ("ok", "3 written fields match")
    );
    let kept = check(json!({ "id": "w", "name": "guest", "hide_ssid": true }));
    assert_eq!(
        (
            kept.status.as_str(),
            kept.detail.as_deref().unwrap_or_default()
        ),
        ("failed", "Mist stored different values for hide_ssid, name")
    );
}

#[test]
fn a_site_group_is_verified_without_the_sites_mist_lists_in_it() {
    use guardian_core::registry::get_definition;
    use guardian_server::restore_verification::compare;
    use guardian_store::documents::restore::RestoreActionType;
    let sitegroups = get_definition("org", "sitegroups").unwrap();
    let written = map(json!({ "name": "sbx-group", "site_ids": ["site-a"] }));
    let check = |current: Value| {
        compare(
            sitegroups,
            "sbx-group",
            RestoreActionType::Update,
            Some(&map(current)),
            Some(&written),
        )
    };
    // A site assigned to the group after the restored version: Mist lists it, whatever the write sent.
    let relisted =
        check(json!({ "id": "g", "name": "sbx-group", "site_ids": ["site-a", "site-b"] }));
    assert_eq!(
        (
            relisted.status.as_str(),
            relisted.detail.as_deref().unwrap_or_default()
        ),
        ("ok", "1 written fields match")
    );
    let renamed = check(json!({ "id": "g", "name": "other", "site_ids": [] }));
    assert_eq!(
        (
            renamed.status.as_str(),
            renamed.detail.as_deref().unwrap_or_default()
        ),
        ("failed", "Mist stored different values for name")
    );
}
