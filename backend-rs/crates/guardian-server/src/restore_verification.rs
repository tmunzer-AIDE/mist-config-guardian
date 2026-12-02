//! Post-restore verification (`services/restore_verification.py`): read-after-write, replaced references, a
//! reconciling snapshot and reopened impact monitoring. The executor treats it as part of the run, so a failed check
//! leaves the operation failed rather than reporting success.

use crate::mist_write::MistObjects;
use crate::restore_executor::{
    Applied, PlanState, VerificationCheck, VerificationResult, Verify, load_or_build_state,
    save_state,
};
use crate::restore_safety::latest_version;
use crate::snapshots::{COLLECT_JOB, new_manifest, open_manifest};
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt as _;
use guardian_core::fingerprint::{computed_fields, differing_fields};
use guardian_core::registry::{ObjectDefinition, get_definition};
use guardian_jobs::{Enqueued, JobQueue, NewJob};
use guardian_store::Store;
use guardian_store::documents::monitoring::{MonitoringSession, MonitoringStatus};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreActionStatus, RestoreActionType, RestoreOperation,
};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectVersion, SnapshotError, SnapshotKind, SnapshotManifest, SnapshotStatus,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::time::Duration;

const MAX_REOPENED_SESSIONS: i64 = 50;
const MONITORING_WINDOW: Duration = Duration::from_secs(60 * 60);
const MONITORING_INTERVAL: Duration = Duration::from_secs(5 * 60);
const MAX_REPORTED_FIELDS: usize = 5;
pub const SNAPSHOT_IN_PROGRESS: &str =
    "Another snapshot of the organization is already in progress";

fn after(moment: DateTime, by: Duration) -> DateTime {
    DateTime::from_millis(moment.timestamp_millis() + by.as_millis() as i64)
}

/// A field path names an inventory tag, which takes no part in a restore (`is_restore_reference`).
pub fn is_restore_reference(field_path: &str) -> bool {
    !field_path.split('.').any(|step| step == "tag_uuid")
}

/// Every current object still referencing a replaced Mist UUID, by name (`find_stale_references`).
pub async fn find_stale_references(
    store: &Store,
    organization_id: ObjectId,
    replaced: &BTreeSet<String>,
) -> anyhow::Result<Vec<String>> {
    if replaced.is_empty() {
        return Ok(Vec::new());
    }
    let versions: Vec<ObjectVersion> = store
        .collection::<ObjectVersion>()
        .find(doc! {
            "organization_id": organization_id,
            "references.target_mist_id": { "$in": replaced.iter().collect::<Vec<_>>() },
        })
        .await?
        .try_collect()
        .await?;
    let mut stale = BTreeSet::new();
    for version in versions {
        if !version.references.iter().any(|reference| {
            replaced.contains(&reference.target_mist_id)
                && is_restore_reference(&reference.field_path)
        }) {
            continue;
        }
        let current = latest_version(store, version.logical_object_id).await?;
        if !current.is_some_and(|current| current.id == version.id && !current.is_deleted) {
            continue;
        }
        let logical = store
            .collection::<LogicalObject>()
            .find_one(doc! { "_id": version.logical_object_id })
            .await?;
        stale.insert(logical.map_or_else(|| version.logical_object_id.to_hex(), |l| l.name));
    }
    Ok(stale.into_iter().collect())
}

/// Queue a reconciling snapshot (`queue_post_restore_snapshot`). `Ok(Err(..))` means another snapshot holds the
/// organization and nothing was queued; `Ok(Ok(None))` that the queue refused the job, whose manifest is closed.
pub async fn queue_post_restore_snapshot(
    store: &Store,
    queue: &JobQueue,
    organization_id: ObjectId,
) -> anyhow::Result<Result<Option<String>, &'static str>> {
    let mut manifest = new_manifest(organization_id, SnapshotKind::Reconciliation);
    if !open_manifest(store, &manifest)
        .await
        .map_err(|error| anyhow::anyhow!("{}: {}", error.kind, error.message))?
    {
        tracing::info!(organization = %organization_id, reason = "snapshot_in_progress", "restore_post_snapshot_skipped");
        return Ok(Err(SNAPSHOT_IN_PROGRESS));
    }
    let job = NewJob::new(
        COLLECT_JOB,
        doc! { "organization_id": organization_id, "kind": "reconciliation", "manifest_id": manifest.id },
    )
    .key(format!("snapshot:{}", manifest.id))
    .max_attempts(1);
    match queue.enqueue(job).await {
        Ok(Enqueued::Created(id)) => Ok(Ok(Some(id.to_hex()))),
        Ok(Enqueued::Duplicate) => Ok(Ok(Some(manifest.id.to_hex()))),
        Err(_) => {
            let at = DateTime::now();
            manifest.status = SnapshotStatus::Failed;
            manifest.active = false;
            manifest.completed_at = Some(at);
            manifest.updated_at = at;
            manifest.errors = vec![SnapshotError {
                object_type: "task".into(),
                scope_id: None,
                message: "Snapshot worker queue is unavailable".into(),
                retryable: true,
            }];
            store
                .collection::<SnapshotManifest>()
                .replace_one(doc! { "_id": manifest.id }, &manifest)
                .await?;
            Ok(Ok(None))
        }
    }
}

/// Reopen closed monitoring windows for every site the restore touched (`reopen_monitoring_sessions`).
pub async fn reopen_monitoring_sessions(
    store: &Store,
    organization_id: ObjectId,
    site_ids: &BTreeSet<String>,
) -> anyhow::Result<Vec<String>> {
    if site_ids.is_empty() {
        return Ok(Vec::new());
    }
    let sessions = store.collection::<MonitoringSession>();
    let found: Vec<MonitoringSession> = sessions
        .find(doc! {
            "organization_id": organization_id, "active": false,
            "site_id": { "$in": site_ids.iter().collect::<Vec<_>>() },
        })
        .sort(doc! { "created_at": -1 })
        .limit(MAX_REOPENED_SESSIONS)
        .await?
        .try_collect()
        .await?;
    let now = DateTime::now();
    let mut reopened = Vec::new();
    for session in found {
        let result = sessions
            .update_one(
                doc! { "_id": session.id },
                doc! { "$set": {
                    "active": true,
                    "status": MonitoringStatus::Monitoring.as_str(),
                    "monitoring_started_at": now,
                    "monitoring_ends_at": after(now, MONITORING_WINDOW),
                    "next_poll_at": after(now, MONITORING_INTERVAL),
                    "completed_at": bson::Bson::Null,
                    "updated_at": now,
                } },
            )
            .await;
        match result {
            Ok(_) => reopened.push(session.id.to_hex()),
            Err(error) if crate::capture::is_duplicate_key(&error) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(reopened)
}

/// One written object read back and compared with what was written (`_compare`). Only field names are reported.
pub fn compare(
    definition: &ObjectDefinition,
    object_name: &str,
    action: RestoreActionType,
    current: Option<&Map<String, Value>>,
    expected: Option<&Map<String, Value>>,
) -> VerificationCheck {
    let label = format!("Read-after-write: {object_name}");
    if action == RestoreActionType::Delete {
        return match current {
            None => VerificationCheck::new(label, "ok", "Deleted object is gone"),
            Some(_) => VerificationCheck::new(label, "failed", "The object still exists in Mist"),
        };
    }
    let Some(current) = current else {
        return VerificationCheck::new(label, "failed", "The object was not found after the write");
    };
    let Some(expected) = expected else {
        return VerificationCheck::new(label, "skipped", "No submitted payload was recorded");
    };
    // Only the written fields are compared: Mist echoes server-managed fields and masks some secrets. A field written
    // as null was cleared, and Mist leaves a cleared field out of its answer, so it must be absent or null. A field
    // Mist computes from other objects (a site group's `site_ids`) follows them, not the write, so it is not compared.
    let computed = computed_fields(definition);
    let (cleared, fields): (Vec<String>, Vec<String>) = expected
        .keys()
        .filter(|key| !computed.contains(&key.as_str()))
        .cloned()
        .partition(|key| expected[key].is_null());
    let compared = cleared.len() + fields.len();
    let mut differing = differing_fields(definition, expected, current, Some(&fields));
    differing.extend(
        cleared
            .into_iter()
            .filter(|key| current.get(key).is_some_and(|value| !value.is_null())),
    );
    differing.sort();
    if differing.is_empty() {
        return VerificationCheck::new(label, "ok", format!("{compared} written fields match"));
    }
    VerificationCheck::new(
        label,
        "failed",
        format!("Mist stored different values for {}", listed(&differing)),
    )
}

fn listed(names: &[String]) -> String {
    let mut listed = names
        .iter()
        .take(MAX_REPORTED_FIELDS)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > MAX_REPORTED_FIELDS {
        listed = format!("{listed}, +{} more", names.len() - MAX_REPORTED_FIELDS);
    }
    listed
}

/// The reference check over every id the run replaced (`_reference_check`).
pub fn reference_check(replaced: usize, stale: &[String]) -> VerificationCheck {
    let label = "Replaced UUID references";
    if replaced == 0 {
        return VerificationCheck::new(label, "skipped", "No object was recreated with a new UUID");
    }
    if stale.is_empty() {
        return VerificationCheck::new(
            label,
            "ok",
            format!("No current object references the {replaced} replaced UUIDs"),
        );
    }
    VerificationCheck::new(
        label,
        "failed",
        format!("Still referencing a replaced UUID: {}", listed(stale)),
    )
}

/// The sites a restore touched, a recreated site under its new id (`_affected_sites`).
pub fn affected_sites(operation: &RestoreOperation) -> BTreeSet<String> {
    operation
        .actions
        .iter()
        .filter(|action| action.status == RestoreActionStatus::Completed)
        .filter_map(|action| {
            action
                .resulting_site_mist_id
                .clone()
                .or_else(|| action.site_mist_id.clone())
        })
        .filter(|site| !site.is_empty())
        .collect()
}

/// The verification the worker runs (`RestoreVerificationService`), against the store and the job queue.
pub struct Verifier {
    pub store: Store,
    pub queue: JobQueue,
}

impl Verifier {
    /// Store the verification result beside the plan (`persist`).
    pub async fn persist(
        &self,
        operation: &RestoreOperation,
        result: &VerificationResult,
    ) -> anyhow::Result<()> {
        let mut state: PlanState = load_or_build_state(&self.store, operation).await?;
        state.record.verification = Some(bson::to_document(result)?);
        save_state(&self.store, &mut state).await
    }
}

impl Verify for Verifier {
    async fn verify<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        operation: &RestoreOperation,
        applied: &Applied,
    ) -> anyhow::Result<VerificationResult> {
        let mut checks = Vec::new();
        for action in &operation.actions {
            if action.status != RestoreActionStatus::Completed {
                continue;
            }
            let label = format!("Read-after-write: {}", action.object_name);
            let Some(definition) = get_definition(action.scope.as_str(), &action.object_type)
            else {
                checks.push(VerificationCheck::new(
                    label,
                    "failed",
                    format!(
                        "Unsupported restore type {}:{}",
                        action.scope.as_str(),
                        action.object_type
                    ),
                ));
                continue;
            };
            // Where the write landed, which differs under a recreated site.
            let current = client
                .get_current(
                    definition,
                    action
                        .resulting_mist_id
                        .as_deref()
                        .unwrap_or(&action.current_mist_id),
                    &organization.mist_org_id,
                    action
                        .resulting_site_mist_id
                        .as_deref()
                        .or(action.site_mist_id.as_deref()),
                )
                .await;
            checks.push(match current {
                Err(error) => VerificationCheck::new(label, "failed", error.message),
                Ok(current) => compare(
                    definition,
                    &action.object_name,
                    action.action,
                    current.as_ref(),
                    applied.payloads.get(&action.order),
                ),
            });
        }
        // The ids this run recreated and those the plan remapped for the actions that wrote.
        let mut replaced: BTreeSet<String> = applied.id_map.keys().cloned().collect();
        replaced.extend(
            operation
                .actions
                .iter()
                .filter(|action| action.status == RestoreActionStatus::Completed)
                .flat_map(|action| action.reference_remap.keys().cloned()),
        );
        let stale =
            find_stale_references(&self.store, operation.organization_id, &replaced).await?;
        checks.push(reference_check(replaced.len(), &stale));
        let verified = checks.iter().all(|check| check.status != "failed");

        let (snapshot_id, detail) =
            match queue_post_restore_snapshot(&self.store, &self.queue, operation.organization_id)
                .await?
            {
                Ok(Some(id)) => (Some(id), "Queued a reconciling snapshot".to_string()),
                Ok(None) => (None, "The snapshot worker queue is unavailable".to_string()),
                // Not a failed check: the restore recorded every version it wrote.
                Err(in_progress) => (None, in_progress.to_string()),
            };
        checks.push(VerificationCheck::new(
            "Post-restore snapshot",
            if snapshot_id.is_some() {
                "ok"
            } else {
                "skipped"
            },
            detail,
        ));
        let sessions = reopen_monitoring_sessions(
            &self.store,
            operation.organization_id,
            &affected_sites(operation),
        )
        .await?;
        checks.push(VerificationCheck::new(
            "Impact monitoring",
            if sessions.is_empty() { "skipped" } else { "ok" },
            if sessions.is_empty() {
                "No closed monitoring session covers the restored sites".to_string()
            } else {
                format!("Reopened {} monitoring sessions", sessions.len())
            },
        ));
        let result = VerificationResult {
            verified,
            checks,
            post_snapshot_id: snapshot_id,
            monitoring_session_ids: sessions,
        };
        self.persist(operation, &result).await?;
        Ok(result)
    }
}
