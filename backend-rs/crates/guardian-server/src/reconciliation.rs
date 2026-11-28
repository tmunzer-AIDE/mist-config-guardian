//! Scheduled reconciliation: each organization's `reconciliation_cron`, run.
//!
//! The Python backend stores the schedule (default `0 2 * * *`) and the overview judges whether reconciliation kept
//! it, but nothing there ever queued one: reconciliation snapshots came only from restore verification. This job is
//! the Rust backend's own. Every minute it queues, for each verified organization whose first snapshot is complete,
//! one reconciliation snapshot for the newest occurrence of its schedule (in UTC, like Celery beat) that has none yet.
//!
//! An occurrence missed while the service was down still gets its snapshot when the service is back; older missed
//! occurrences do not pile up behind it. While another snapshot of the organization is in progress the occurrence
//! waits for it. A schedule that does not parse is logged and skipped.

use crate::capture::db_error;
use crate::processing::Processor;
use crate::snapshots::{COLLECT_JOB, new_manifest, open_manifest};
use bson::{Bson, DateTime, doc};
use chrono::{TimeZone, Utc};
use croner::Cron;
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::capture::PyError;
use guardian_jobs::{Enqueued, Handler, HandlerError, JobQueue, NewJob};
use guardian_store::common::now;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{
    SnapshotError, SnapshotKind, SnapshotManifest, SnapshotStatus,
};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// The job kind. Not a Celery task: the Python backend has no equivalent.
pub const SCHEDULE_JOB: &str = "snapshots.schedule_reconciliations";
/// How often the schedules are checked.
pub const SCHEDULE_EVERY: Duration = Duration::from_secs(60);

/// The occurrence of `expression` a reconciliation is owed for at `now`, if any: the newest one at or before `now`,
/// after the organization's first complete snapshot, and with no reconciliation queued since.
pub fn owed_occurrence(
    expression: &str,
    now: DateTime,
    initial_snapshot_completed_at: DateTime,
    last_reconciliation_created_at: Option<DateTime>,
) -> Result<Option<DateTime>, croner::errors::CronError> {
    let cron = Cron::from_str(expression)?;
    let Some(at) = Utc.timestamp_millis_opt(now.timestamp_millis()).single() else {
        return Ok(None);
    };
    let Ok(occurrence) = cron.find_previous_occurrence(&at, true) else {
        return Ok(None);
    };
    let occurrence = DateTime::from_millis(occurrence.timestamp_millis());
    if occurrence <= initial_snapshot_completed_at {
        return Ok(None);
    }
    if last_reconciliation_created_at.is_some_and(|created| created >= occurrence) {
        return Ok(None);
    }
    Ok(Some(occurrence))
}

impl Processor {
    /// Queue the reconciliation snapshots that are owed at `at` (the current time outside tests); the organizations
    /// queued for.
    pub async fn schedule_reconciliations(
        &self,
        queue: &JobQueue,
        at: DateTime,
    ) -> Result<Vec<bson::oid::ObjectId>, PyError> {
        let organizations: Vec<Organization> = self
            .store
            .collection::<Organization>()
            .find(doc! { "status": "verified", "initial_snapshot_completed_at": { "$ne": Bson::Null } })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let manifests = self.store.collection::<SnapshotManifest>();
        let mut queued = Vec::new();
        for organization in organizations {
            let Some(initial) = organization.initial_snapshot_completed_at else {
                continue;
            };
            let last = manifests
                .find_one(doc! { "organization_id": organization.id, "kind": "reconciliation" })
                .sort(doc! { "created_at": -1 })
                .await
                .map_err(db_error)?
                .map(|m| m.created_at);
            let occurrence =
                match owed_occurrence(&organization.reconciliation_cron, at, initial, last) {
                    Ok(Some(occurrence)) => occurrence,
                    Ok(None) => continue,
                    Err(error) => {
                        tracing::warn!(
                            organization = %organization.id,
                            schedule = organization.reconciliation_cron,
                            %error,
                            "reconciliation schedule does not parse; skipped"
                        );
                        continue;
                    }
                };
            let mut manifest = new_manifest(organization.id, SnapshotKind::Reconciliation);
            if !open_manifest(&self.store, &manifest).await? {
                // Another snapshot is in progress; this occurrence waits for it.
                continue;
            }
            let job = NewJob::new(
                COLLECT_JOB,
                doc! {
                    "organization_id": organization.id,
                    "kind": SnapshotKind::Reconciliation.as_str(),
                    "manifest_id": manifest.id,
                },
            )
            .key(format!("snapshot:{}", manifest.id))
            .max_attempts(1);
            match queue.enqueue(job).await {
                Ok(Enqueued::Created(_) | Enqueued::Duplicate) => {
                    tracing::info!(
                        organization = %organization.id,
                        occurrence = %occurrence,
                        manifest = %manifest.id,
                        "reconciliation snapshot queued"
                    );
                    queued.push(organization.id);
                }
                Err(error) => {
                    // As the snapshot route does: a manifest nobody will run must not hold the organization's slot.
                    tracing::error!(%error, organization = %organization.id, "unable to queue reconciliation");
                    manifest.status = SnapshotStatus::Failed;
                    manifest.active = false;
                    manifest.completed_at = Some(now());
                    manifest.updated_at = now();
                    manifest.errors = vec![SnapshotError {
                        object_type: "task".into(),
                        scope_id: None,
                        message: "Snapshot worker queue is unavailable".into(),
                        retryable: true,
                    }];
                    manifests
                        .replace_one(doc! { "_id": manifest.id }, &manifest)
                        .await
                        .map_err(db_error)?;
                }
            }
        }
        Ok(queued)
    }
}

/// `snapshots.schedule_reconciliations`, every minute.
pub fn schedule_handler(processor: Arc<Processor>, queue: JobQueue) -> Handler {
    Arc::new(move |_job, _cancel| {
        let (processor, queue) = (processor.clone(), queue.clone());
        async move {
            processor
                .schedule_reconciliations(&queue, now())
                .await
                .map(|_| ())
                .map_err(|e| HandlerError::new(e.to_string()))
        }
        .boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> DateTime {
        DateTime::parse_rfc3339_str(text).unwrap()
    }

    #[test]
    fn the_newest_occurrence_is_owed_once() {
        let initial = at("2026-11-20T10:00:00Z");
        let owed = |now: &str, last: Option<&str>| {
            owed_occurrence("0 2 * * *", at(now), initial, last.map(at)).unwrap()
        };
        assert_eq!(
            owed("2026-11-28T02:00:00Z", None),
            Some(at("2026-11-28T02:00:00Z"))
        );
        // Missed while down: still owed, for the newest occurrence only.
        assert_eq!(
            owed("2026-11-28T13:05:00Z", Some("2026-11-25T02:00:30Z")),
            Some(at("2026-11-28T02:00:00Z"))
        );
        // Already queued for this occurrence, whatever became of it.
        assert_eq!(
            owed("2026-11-28T13:05:00Z", Some("2026-11-28T02:00:30Z")),
            None
        );
    }

    #[test]
    fn nothing_is_owed_before_the_first_snapshot_completed() {
        let initial = at("2026-11-28T03:00:00Z");
        assert_eq!(
            owed_occurrence("0 2 * * *", at("2026-11-28T12:00:00Z"), initial, None).unwrap(),
            None
        );
        assert_eq!(
            owed_occurrence("0 */6 * * *", at("2026-11-28T12:00:00Z"), initial, None).unwrap(),
            Some(at("2026-11-28T12:00:00Z"))
        );
    }

    #[test]
    fn a_schedule_that_does_not_parse_is_an_error() {
        assert!(
            owed_occurrence(
                "every night",
                at("2026-11-28T12:00:00Z"),
                at("2026-11-01T00:00:00Z"),
                None
            )
            .is_err()
        );
    }
}
