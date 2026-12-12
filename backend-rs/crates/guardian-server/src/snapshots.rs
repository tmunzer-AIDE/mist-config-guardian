//! Snapshot collection: `SnapshotService.run`, `open_manifest` and the stale-manifest release
//! (`services/snapshots.py`), and the `snapshots.collect` job (`tasks/snapshots.py`).
//!
//! A snapshot reads every registry definition for the organization, then every site definition for each site Mist
//! listed, and captures each object through the same recorder webhooks use. A read failure of one definition is kept
//! on the manifest and the crawl goes on; anything else fails the manifest, which then gives up the organization's one
//! active slot.

use crate::capture::{CaptureContext, Recorder, db_error, is_duplicate_key, service_token};
use crate::mist::MistClient;
use crate::processing::Processor;
use crate::side_content::SideContentRecorder;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use futures_util::FutureExt;
use guardian_core::capture::PyError;
use guardian_core::registry::{ObjectDefinition, Scope, collected};
use guardian_jobs::{Handler, HandlerError};
use guardian_store::common::now;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{
    SnapshotError, SnapshotKind, SnapshotManifest, SnapshotStatus, VersionEvent,
};
use mongodb::options::ReplaceOptions;
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::Duration;

/// The Celery task name, reused as the job kind.
pub const COLLECT_JOB: &str = "snapshots.collect";
/// A snapshot still unfinished this long after it started was lost with its worker.
const STALE_MANIFEST_AFTER: Duration = Duration::from_secs(6 * 3600);

#[derive(Default)]
struct Counts {
    discovered: i64,
    created: i64,
    unchanged: i64,
    deleted: u64,
    side_content_errors: Vec<SnapshotError>,
}

/// A new pending manifest, as `SnapshotManifest(organization_id=..., kind=...)` builds it.
pub fn new_manifest(organization_id: ObjectId, kind: SnapshotKind) -> SnapshotManifest {
    SnapshotManifest {
        id: ObjectId::new(),
        created_at: now(),
        updated_at: now(),
        organization_id,
        kind,
        status: SnapshotStatus::Pending,
        active: true,
        started_at: None,
        completed_at: None,
        discovered_objects: 0,
        created_versions: 0,
        unchanged_objects: 0,
        deleted_objects: 0,
        errors: Vec::new(),
        side_content_errors: Vec::new(),
    }
}

/// Insert an active manifest, first releasing one whose snapshot was lost. `Ok(false)` while another snapshot of the
/// organization is still in progress.
pub async fn open_manifest(
    store: &guardian_store::Store,
    manifest: &SnapshotManifest,
) -> Result<bool, PyError> {
    let manifests = store.collection::<SnapshotManifest>();
    match manifests.insert_one(manifest).await {
        Ok(_) => return Ok(true),
        Err(error) if is_duplicate_key(&error) => {}
        Err(error) => return Err(db_error(error)),
    }
    if !release_stale_manifest(store, manifest.organization_id).await? {
        return Ok(false);
    }
    match manifests.insert_one(manifest).await {
        Ok(_) => Ok(true),
        Err(error) if is_duplicate_key(&error) => Ok(false),
        Err(error) => Err(db_error(error)),
    }
}

/// Fail the organization's active manifest when its snapshot started too long ago, or was queued too long ago and
/// never started.
async fn release_stale_manifest(
    store: &guardian_store::Store,
    organization_id: ObjectId,
) -> Result<bool, PyError> {
    let now = now();
    let cutoff =
        DateTime::from_millis(now.timestamp_millis() - STALE_MANIFEST_AFTER.as_millis() as i64);
    let error = doc! {
        "object_type": "task", "scope_id": Bson::Null,
        "message": "Snapshot stopped before it finished", "retryable": true,
    };
    let result = store
        .collection::<SnapshotManifest>()
        .update_one(
            doc! {
                "organization_id": organization_id,
                "active": true,
                "$or": [
                    { "started_at": { "$lt": cutoff } },
                    { "started_at": Bson::Null, "created_at": { "$lt": cutoff } },
                ],
            },
            doc! { "$set": {
                "status": "failed", "active": false, "completed_at": now, "updated_at": now, "errors": [error],
            } },
        )
        .await
        .map_err(db_error)?;
    Ok(result.modified_count == 1)
}

impl Processor {
    async fn save_manifest(&self, manifest: &SnapshotManifest) -> Result<(), PyError> {
        self.store
            .collection::<SnapshotManifest>()
            .replace_one(doc! { "_id": manifest.id }, manifest)
            .with_options(ReplaceOptions::builder().upsert(true).build())
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    /// `SnapshotService.run`: one snapshot of an organization, into `manifest_id` when that manifest exists.
    pub async fn run_snapshot(
        &self,
        organization_id: ObjectId,
        kind: SnapshotKind,
        manifest_id: Option<ObjectId>,
    ) -> Result<SnapshotManifest, PyError> {
        let Some(organization) = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": organization_id })
            .await
            .map_err(db_error)?
        else {
            return Err(PyError::new(
                "SnapshotOrganizationNotFoundError",
                "Organization not found",
            ));
        };
        let existing = match manifest_id {
            Some(id) => self
                .store
                .collection::<SnapshotManifest>()
                .find_one(doc! { "_id": id })
                .await
                .map_err(db_error)?,
            None => None,
        };
        let mut manifest = match existing {
            Some(manifest) if manifest.organization_id != organization_id => {
                return Err(PyError::new(
                    "ValueError",
                    "Snapshot manifest does not belong to the requested organization",
                ));
            }
            Some(manifest) => manifest,
            None => {
                let manifest = new_manifest(organization_id, kind);
                if !open_manifest(&self.store, &manifest).await? {
                    return Err(PyError::new(
                        "SnapshotInProgressError",
                        "A snapshot is already in progress",
                    ));
                }
                manifest
            }
        };

        let mut counts = Counts::default();
        let mut errors = Vec::new();
        // From here on a failure finishes the manifest: one left active would refuse every later snapshot.
        let crawl = self
            .crawl(&organization, &mut manifest, &mut counts, &mut errors)
            .await;
        if let Err(error) = crawl {
            self.finish_manifest(&mut manifest, counts, errors, SnapshotStatus::Failed)
                .await?;
            return Err(error);
        }
        let status = if errors.is_empty() {
            SnapshotStatus::Completed
        } else {
            SnapshotStatus::Partial
        };
        self.finish_manifest(&mut manifest, counts, errors, status)
            .await?;
        if status == SnapshotStatus::Completed
            && let Some(completed_at) = manifest.completed_at
        {
            // Only that field, and only while unset: the organization read when the crawl started is stale by now.
            self.store
                .collection::<Organization>()
                .update_one(
                    doc! { "_id": organization_id, "initial_snapshot_completed_at": Bson::Null },
                    doc! { "$set": { "initial_snapshot_completed_at": completed_at, "updated_at": now() } },
                )
                .await
                .map_err(db_error)?;
            // A rehearsal failure must never retry the completed backup.
            if crate::api::diagnostics::rehearse(
                &self.store,
                &self.vault,
                &self.hash_key,
                &manifest,
            )
            .await
            .is_err()
            {
                tracing::warn!(manifest = %manifest.id, "restore simulation unavailable");
            }
        }
        Ok(manifest)
    }

    async fn crawl(
        &self,
        organization: &Organization,
        manifest: &mut SnapshotManifest,
        counts: &mut Counts,
        errors: &mut Vec<SnapshotError>,
    ) -> Result<(), PyError> {
        manifest.status = SnapshotStatus::Running;
        manifest.started_at = Some(now());
        manifest.updated_at = now();
        self.save_manifest(manifest).await?;
        let token = service_token(&self.store, &self.vault, organization).await?;
        let client = MistClient::new(&token, organization.cloud_region, &self.mist)?
            .for_org(organization.id);
        let scope = |scope: Scope| {
            collected(self.extended_coverage)
                .filter(move |d| d.scope == scope)
                .collect::<Vec<_>>()
        };
        let sites = self
            .collect_scope(
                &client,
                organization,
                manifest.id,
                &scope(Scope::Org),
                None,
                counts,
                errors,
            )
            .await?;
        for site in sites {
            let Some(Value::String(site_id)) = site.get("id").filter(|id| match id {
                Value::String(s) => !s.is_empty(),
                _ => false,
            }) else {
                errors.push(SnapshotError {
                    object_type: "site".into(),
                    scope_id: None,
                    message: "Mist returned a site without an id".into(),
                    retryable: false,
                });
                continue;
            };
            self.collect_scope(
                &client,
                organization,
                manifest.id,
                &scope(Scope::Site),
                Some(site_id),
                counts,
                errors,
            )
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_scope(
        &self,
        client: &MistClient,
        organization: &Organization,
        snapshot_id: ObjectId,
        definitions: &[&ObjectDefinition],
        site_id: Option<&str>,
        counts: &mut Counts,
        errors: &mut Vec<SnapshotError>,
    ) -> Result<Vec<Map<String, Value>>, PyError> {
        let recorder = Recorder {
            store: &self.store,
            vault: &self.vault,
            hash_key: &self.hash_key,
            track_deletions: self.track_deletions,
        };
        let context = CaptureContext {
            snapshot_id: Some(snapshot_id),
            site_id,
            new_event: VersionEvent::Initial,
            actor: None,
            audit_id: None,
        };
        let side_content = self
            .side_content
            .as_ref()
            .map(|settings| SideContentRecorder {
                store: &self.store,
                settings,
                organization_id: organization.id,
                snapshot_id: Some(snapshot_id),
            });
        let mut sites = Vec::new();
        for definition in definitions {
            let objects = match client
                .fetch(definition, &organization.mist_org_id, site_id)
                .await
            {
                Ok(objects) => objects,
                Err(error) if error.kind == "MistReadError" => {
                    errors.push(SnapshotError {
                        object_type: definition.key.clone(),
                        scope_id: site_id.map(str::to_string),
                        message: error.message,
                        retryable: true,
                    });
                    continue;
                }
                Err(error) => return Err(error),
            };
            for configuration in &objects {
                counts.discovered += 1;
                if recorder
                    .capture_configuration(organization.id, definition, configuration, &context)
                    .await?
                {
                    counts.created += 1;
                } else {
                    counts.unchanged += 1;
                }
                if let Some(side_content) = &side_content {
                    side_content
                        .capture_object(
                            definition,
                            configuration,
                            site_id,
                            &mut counts.side_content_errors,
                        )
                        .await?;
                }
            }
            // Only a complete read says what is gone: a failed one was skipped above. Python never tombstones in a
            // snapshot, so its count stays 0; this one counts what it marked deleted, cascades included.
            counts.deleted += recorder
                .tombstone_missing(organization.id, definition, site_id, &objects, None, None)
                .await?;
            if definition.scope == Scope::Org && definition.key == "sites" {
                sites = objects;
            }
        }
        Ok(sites)
    }

    async fn finish_manifest(
        &self,
        manifest: &mut SnapshotManifest,
        counts: Counts,
        errors: Vec<SnapshotError>,
        status: SnapshotStatus,
    ) -> Result<(), PyError> {
        manifest.status = status;
        manifest.active = false;
        manifest.completed_at = Some(now());
        manifest.discovered_objects = counts.discovered;
        manifest.created_versions = counts.created;
        manifest.unchanged_objects = counts.unchanged;
        manifest.deleted_objects = i64::try_from(counts.deleted).unwrap_or(i64::MAX);
        manifest.errors = errors;
        manifest.side_content_errors = counts.side_content_errors;
        manifest.updated_at = now();
        self.save_manifest(manifest).await
    }
}

fn object_id(payload: &bson::Document, key: &str) -> Option<ObjectId> {
    match payload.get(key)? {
        Bson::ObjectId(id) => Some(*id),
        Bson::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// `snapshots.collect`: payload `{organization_id, kind, manifest_id?}`, as the Celery task's arguments.
pub fn collect_handler(processor: Arc<Processor>) -> Handler {
    Arc::new(move |job, _cancel| {
        let processor = processor.clone();
        async move {
            let organization_id = object_id(&job.payload, "organization_id")
                .ok_or_else(|| HandlerError::new("job payload has no organization_id"))?;
            let kind = match job.payload.get_str("kind").unwrap_or("manual") {
                "initial" => SnapshotKind::Initial,
                "reconciliation" => SnapshotKind::Reconciliation,
                "manual" => SnapshotKind::Manual,
                other => {
                    return Err(HandlerError::new(format!(
                        "ValueError: '{other}' is not a valid SnapshotKind"
                    )));
                }
            };
            let manifest_id = object_id(&job.payload, "manifest_id");
            let manifest = processor.run_snapshot(organization_id, kind, manifest_id).await
                .map_err(|e| HandlerError::new(e.to_string()))?;
            tracing::info!(manifest = %manifest.id, status = manifest.status.as_str(), "snapshot finished");
            Ok(())
        }
        .boxed()
    })
}
