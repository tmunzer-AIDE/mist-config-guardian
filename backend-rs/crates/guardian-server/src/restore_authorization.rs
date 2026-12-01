//! Fresh Mist administrator authorization for restore execution (`services/restore_authorization.py`), and the fresh
//! pre-restore backup a plan is prepared with (`services/restore_baseline.py`).
//!
//! A restore writes only with the session the administrator's fresh backup retained: preparing a plan reads the live
//! state with that identity, plans again against it, and keeps the credential on the new plan for a short time. The
//! plan that is executed is the one reviewed against that backup. Execution reserves the plan in one conditional
//! update and hands it to the worker; a reservation the queue did not take is released.
//!
//! Python prepares a plan with its own planner. This backend's plans come from a restore bundle (`src/bundle.rs`),
//! so preparing one rebuilds its bundle from the stored request and selection, captures the live state of every
//! object the selection keeps by `_capture`'s rules, then builds and plans the bundle again over the versions just captured.

use crate::api::mist_identity::{Access, MistError, verify_write_token};
use crate::bundle::{
    BundleError, BundleRequest, Selection, TypedSecret, build, reviewed_plan, store_plan,
    typed_secret_context,
};
use crate::capture::is_duplicate_key;
use crate::mist::MistEndpoint;
use crate::mist_write::{MistWriteError, MistWriter};
use crate::restore_executor::references;
use crate::restore_safety::latest_version;
use crate::restores::logout_unused_credential;
use crate::restores::{
    ANOTHER_RESTORE_RUNNING, SESSION_PREFIX, has_active_restore, logout_session,
};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::canonical::HashKey;
use guardian_core::capture::{bson_to_json, changed_top_level_fields, json_to_bson};
use guardian_core::fingerprint::{find_unavailable_secrets, fingerprint, format_secret_path};
use guardian_core::registry::get_definition;
use guardian_core::secrets::{protect_configuration, reveal_configuration};
use guardian_core::vault::{Vault, restore_context};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionType, RestoreOperation, RestoreOperationStateRecord, RestoreStatus,
};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectVersion, SnapshotKind, SnapshotManifest, SnapshotStatus, VersionEvent,
};
use guardian_store::{Store, StoredDocument};
use mongodb::options::ReturnDocument;
use serde_json::Value;
use std::collections::HashSet;

pub const NOT_AWAITING_EXECUTION: &str = "Restore operation is not awaiting execution";
pub const UNRESOLVED_PREFLIGHT: &str = "Restore plan has unresolved preflight errors";
pub const PREPARED_SESSION_EXPIRED: &str =
    "The prepared session expired; capture a fresh backup and review a new plan";
pub const AUTHORIZED_ELSEWHERE: &str = "Restore operation was authorized by another request";
pub const FRESH_BACKUP_WARNING: &str =
    "A fresh pre-restore backup was captured. Review this new plan before executing it.";
pub const HISTORY_CHANGED: &str = "Another backup changed history; please prepare the plan again";
pub const TYPED_SECRETS_UNREADABLE: &str = "The secrets typed for this plan cannot be decrypted with the current key; plan the restore again";
pub const NOT_A_BUNDLE_PLAN: &str =
    "This plan was not built from a restore bundle; plan the restore again to prepare it here";

/// Why a restore cannot be authorized or prepared.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// `RestoreAuthorizationError` and `RestorePlanningError`: answered 422.
    #[error("{0}")]
    Refused(String),
    /// `RestoreConcurrencyError` and a history race: answered 409; the same request can succeed later.
    #[error("{0}")]
    Conflict(String),
    /// The administrator credential was refused, or a second factor is owed.
    #[error("{}", .0.message())]
    Mist(MistError),
    /// A live read failed (`MistMutationError`): answered 422 with its message.
    #[error("{0}")]
    Read(MistWriteError),
    #[error(transparent)]
    Store(#[from] anyhow::Error),
}

impl From<mongodb::error::Error> for AuthError {
    fn from(error: mongodb::error::Error) -> Self {
        if is_duplicate_key(&error) {
            Self::Conflict(HISTORY_CHANGED.into())
        } else {
            Self::Store(error.into())
        }
    }
}

impl From<bson::ser::Error> for AuthError {
    fn from(error: bson::ser::Error) -> Self {
        Self::Store(error.into())
    }
}

fn refused(message: impl Into<String>) -> AuthError {
    AuthError::Refused(message.into())
}

fn minutes_from_now(minutes: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() + minutes.saturating_mul(60_000))
}

/// `unavailable_secret_errors`: one error per action carrying a secret Mist never returned, which replaying would
/// write as its mask. A delete sends no configuration, so it carries none.
pub fn unavailable_secret_errors(actions: &[RestoreAction], vault: &Vault) -> Vec<String> {
    let mut errors = Vec::new();
    for action in actions {
        if action.action == RestoreActionType::Delete {
            continue;
        }
        let Some(definition) = get_definition(action.scope.as_str(), &action.object_type) else {
            errors.push(format!(
                "Unsupported restore type: {}:{}",
                action.scope.as_str(),
                action.object_type
            ));
            continue;
        };
        let Ok(configuration) = reveal_configuration(&action.protected_configuration, vault) else {
            errors.push(format!(
                "{} has secrets that cannot be decrypted with the current key",
                action.object_name
            ));
            continue;
        };
        let missing = find_unavailable_secrets(
            &Value::Object(bson_to_json(&configuration)),
            &definition.sensitive_fields,
        );
        if !missing.is_empty() {
            let mut fields: Vec<String> = missing
                .iter()
                .map(|path| format_secret_path(path))
                .collect();
            fields.sort();
            errors.push(format!(
                "{} requires unavailable secret values: {}",
                action.object_name,
                fields.join(", ")
            ));
        }
    }
    errors
}

/// `assert_plan_current`: refuse a plan that no longer hashes as it was reviewed, or that has no reviewed record.
pub async fn assert_plan_current(
    store: &Store,
    operation: &RestoreOperation,
) -> Result<String, AuthError> {
    let current = crate::approvals::plan_hash(&operation.actions)?;
    let state = store
        .collection::<RestoreOperationStateRecord>()
        .find_one(
            doc! { "organization_id": operation.organization_id, "operation_id": operation.id },
        )
        .await?;
    match state {
        None => Err(refused(
            "This restore plan has no reviewed plan record; create a new plan",
        )),
        Some(state) if state.plan_hash != current => Err(refused(
            "This restore plan changed after it was reviewed; create a new plan",
        )),
        Some(_) => Ok(current),
    }
}

/// `RestoreAuthorizationService`: verify and briefly hold a delegated Mist credential.
pub struct Authorization<'a> {
    pub store: &'a Store,
    pub vault: &'a Vault,
    pub hash: &'a HashKey,
    pub mist: &'a MistEndpoint,
    pub ttl_minutes: i64,
}

/// What preparing reads from the draft before any Mist sign-in.
pub struct Preparable {
    pub request: BundleRequest,
    pub selection: Selection,
}

impl Authorization<'_> {
    /// `_refuse_concurrent`: refused before any Mist sign-in, so a request that cannot run never opens a session.
    async fn refuse_concurrent(&self, operation: &RestoreOperation) -> Result<(), AuthError> {
        if has_active_restore(self.store, operation.organization_id, operation.id).await? {
            return Err(AuthError::Conflict(ANOTHER_RESTORE_RUNNING.into()));
        }
        Ok(())
    }

    /// `authorize`'s checks before the credential: the plan awaits execution, has no preflight error, no other
    /// restore of the organization is queued or running, and no action carries a secret Mist never returned.
    pub async fn check_authorizable(&self, operation: &RestoreOperation) -> Result<(), AuthError> {
        if operation.status != RestoreStatus::Planned {
            return Err(refused(NOT_AWAITING_EXECUTION));
        }
        if !operation.preflight_errors.is_empty() {
            return Err(refused(UNRESOLVED_PREFLIGHT));
        }
        self.refuse_concurrent(operation).await?;
        if let Some(error) = unavailable_secret_errors(&operation.actions, self.vault)
            .into_iter()
            .next()
        {
            return Err(AuthError::Refused(error));
        }
        Ok(())
    }

    /// `_execution_credential` for a restore: the session its fresh backup retained, while it is still valid.
    pub fn prepared_credential(&self, operation: &RestoreOperation) -> Result<String, AuthError> {
        let (Some(_), Some(encrypted), Some(expires_at)) = (
            operation.baseline_snapshot_id,
            operation.encrypted_delegated_credential.as_deref(),
            operation.delegated_credential_expires_at,
        ) else {
            return Err(refused(PREPARED_SESSION_EXPIRED));
        };
        if expires_at <= DateTime::now() {
            return Err(refused(PREPARED_SESSION_EXPIRED));
        }
        self.vault
            .decrypt_for_context(encrypted, &restore_context(&operation.id.to_hex()))
            .map_err(|_| refused(PREPARED_SESSION_EXPIRED))
    }

    /// `authorize` once its checks passed: verify the identity, then reserve the plan in one conditional update.
    /// With the prepared session the plan keeps its expiry and must still be unexpired; a compensation's fresh
    /// credential gets a new one, and is signed out here when the reservation fails.
    pub async fn reserve(
        &self,
        organization: &Organization,
        operation: &RestoreOperation,
        credential: &str,
        task_id: &str,
        prepared: bool,
    ) -> Result<RestoreOperation, AuthError> {
        let reserved = self
            .try_reserve(organization, operation, credential, task_id, prepared)
            .await;
        if reserved.is_err() && !prepared && credential.starts_with(SESSION_PREFIX) {
            logout_session(credential, organization.cloud_region, self.mist).await;
        }
        reserved
    }

    async fn try_reserve(
        &self,
        organization: &Organization,
        operation: &RestoreOperation,
        credential: &str,
        task_id: &str,
        prepared: bool,
    ) -> Result<RestoreOperation, AuthError> {
        let access = verify_write_token(
            credential,
            &organization.mist_org_id,
            organization.cloud_region,
            self.mist,
        )
        .await
        .map_err(AuthError::Mist)?;
        let expires_at = if prepared {
            operation.delegated_credential_expires_at
        } else {
            Some(minutes_from_now(self.ttl_minutes))
        };
        let encrypted = self
            .vault
            .encrypt_for_context(credential, &restore_context(&operation.id.to_hex()))
            .map_err(|error| AuthError::Store(anyhow::anyhow!("{error}")))?;
        let mut filter = doc! { "_id": operation.id, "status": RestoreStatus::Planned.as_str() };
        if prepared {
            filter.insert(
                "delegated_credential_expires_at",
                doc! { "$gt": DateTime::now() },
            );
        }
        let updated = self
            .store
            .raw(RestoreOperation::COLLECTION)
            .update_one(
                filter,
                doc! { "$set": {
                    "status": RestoreStatus::Queued.as_str(),
                    "credential_actor": access.actor.as_deref().map_or(Bson::Null, |a| Bson::String(a.into())),
                    "encrypted_delegated_credential": encrypted,
                    "delegated_credential_expires_at": expires_at.map_or(Bson::Null, Bson::DateTime),
                    "task_id": task_id,
                    "updated_at": DateTime::now(),
                } },
            )
            .await?;
        if updated.modified_count != 1 {
            return Err(refused(AUTHORIZED_ELSEWHERE));
        }
        self.store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": operation.id })
            .await?
            .ok_or_else(|| refused("Authorized restore operation could not be reloaded"))
    }

    /// `release`: put only this queued task back to planned, taking its credential in the same update, then sign
    /// the unused session out.
    pub async fn release(&self, operation_id: ObjectId, task_id: &str) -> anyhow::Result<()> {
        let before = self
            .store
            .raw(RestoreOperation::COLLECTION)
            .find_one_and_update(
                doc! { "_id": operation_id, "status": RestoreStatus::Queued.as_str(), "task_id": task_id },
                doc! { "$set": {
                    "status": RestoreStatus::Planned.as_str(),
                    "encrypted_delegated_credential": Bson::Null,
                    "delegated_credential_expires_at": Bson::Null,
                    "task_id": Bson::Null,
                    "updated_at": DateTime::now(),
                } },
            )
            .return_document(ReturnDocument::Before)
            .projection(doc! { "encrypted_delegated_credential": 1, "organization_id": 1 })
            .await?;
        if let Some(before) = before {
            self.sign_out_taken(operation_id, &before).await?;
        }
        Ok(())
    }

    /// `supersede`: retire a never-executed plan once the prepared plan built from it exists, clearing any session
    /// it held in the same update. `false` when it was queued or started meanwhile.
    pub async fn supersede(
        &self,
        operation_id: ObjectId,
        replacement_id: ObjectId,
    ) -> anyhow::Result<bool> {
        let before = self
            .store
            .raw(RestoreOperation::COLLECTION)
            .find_one_and_update(
                doc! {
                    "_id": operation_id,
                    "status": { "$in": [RestoreStatus::Planned.as_str(), RestoreStatus::Failed.as_str()] },
                    "started_at": Bson::Null,
                },
                doc! { "$set": {
                    "status": RestoreStatus::Superseded.as_str(),
                    "superseded_by": replacement_id,
                    "encrypted_delegated_credential": Bson::Null,
                    "delegated_credential_expires_at": Bson::Null,
                    "updated_at": DateTime::now(),
                } },
            )
            .return_document(ReturnDocument::Before)
            .projection(doc! { "encrypted_delegated_credential": 1, "organization_id": 1 })
            .await?;
        let Some(before) = before else {
            return Ok(false);
        };
        self.sign_out_taken(operation_id, &before).await?;
        Ok(true)
    }

    async fn sign_out_taken(
        &self,
        operation_id: ObjectId,
        before: &Document,
    ) -> anyhow::Result<()> {
        logout_unused_credential(
            self.store,
            self.vault,
            self.mist,
            operation_id,
            before.get("organization_id"),
            before.get_str("encrypted_delegated_credential").ok(),
        )
        .await
    }

    /// `prepare`'s checks before any Mist sign-in: the draft can still be prepared, no other restore of the
    /// organization runs (a baseline read meanwhile would pin a half-restored state), and it is a bundle plan.
    pub async fn check_preparable(
        &self,
        draft: &RestoreOperation,
    ) -> Result<Preparable, AuthError> {
        if draft.status == RestoreStatus::Superseded {
            return Err(refused(
                "This plan was replaced by a newer prepared plan; open that plan instead",
            ));
        }
        if !matches!(draft.status, RestoreStatus::Planned | RestoreStatus::Failed) {
            return Err(refused(
                "This restore cannot be prepared while it is running or already applied",
            ));
        }
        self.refuse_concurrent(draft).await?;
        let bundle = self
            .store
            .collection::<RestoreOperationStateRecord>()
            .find_one(doc! { "organization_id": draft.organization_id, "operation_id": draft.id })
            .await?
            .and_then(|state| state.bundle)
            .ok_or_else(|| refused(NOT_A_BUNDLE_PLAN))?;
        Ok(Preparable {
            request: BundleRequest {
                logical_object_id: bundle.logical_object_id,
                at: bundle.at,
            },
            selection: Selection {
                include: bundle.include.into_iter().collect(),
                exclude: bundle.exclude.into_iter().collect(),
                secrets: bundle
                    .secrets
                    .into_iter()
                    .map(|typed| {
                        let context = typed_secret_context(typed.logical_object_id, &typed.path);
                        let value = self
                            .vault
                            .decrypt_for_context(&typed.encrypted, &context)
                            .map_err(|_| refused(TYPED_SECRETS_UNREADABLE))?;
                        Ok(((typed.logical_object_id, typed.path), TypedSecret(value)))
                    })
                    .collect::<Result<_, AuthError>>()?,
                exclude_side_content: bundle
                    .exclude_side_content
                    .into_iter()
                    .map(|key| (key.logical_object_id, key.slot))
                    .collect(),
            },
        })
    }

    /// `prepare` once its checks passed and the administrator signed in: back up live state with this identity,
    /// store the new plan, retire the draft, and keep the credential on the plan when it can run. A session that is
    /// not kept is signed out.
    pub async fn prepare(
        &self,
        organization: &Organization,
        draft: &RestoreOperation,
        preparable: &Preparable,
        requested_by: ObjectId,
        credential: &str,
    ) -> Result<RestoreOperation, AuthError> {
        let mut retained = false;
        let prepared = self
            .try_prepare(
                organization,
                draft,
                preparable,
                requested_by,
                credential,
                &mut retained,
            )
            .await;
        if !retained && credential.starts_with(SESSION_PREFIX) {
            logout_session(credential, organization.cloud_region, self.mist).await;
        }
        prepared
    }

    async fn try_prepare(
        &self,
        organization: &Organization,
        draft: &RestoreOperation,
        preparable: &Preparable,
        requested_by: ObjectId,
        credential: &str,
        retained: &mut bool,
    ) -> Result<RestoreOperation, AuthError> {
        let access = verify_write_token(
            credential,
            &organization.mist_org_id,
            organization.cloud_region,
            self.mist,
        )
        .await
        .map_err(AuthError::Mist)?;
        let mut plan = self
            .baseline(organization, preparable, requested_by, credential, &access)
            .await?;
        if !self.supersede(draft.id, plan.id).await? {
            // Another preparation or a start reached the draft first. The new plan still stands on its own.
            tracing::warn!(operation = %draft.id, "restore_draft_not_superseded");
        }
        if plan.preflight_errors.is_empty() && !plan.actions.is_empty() {
            let encrypted = self
                .vault
                .encrypt_for_context(credential, &restore_context(&plan.id.to_hex()))
                .map_err(|error| AuthError::Store(anyhow::anyhow!("{error}")))?;
            let expires_at = minutes_from_now(self.ttl_minutes);
            self.store
                .collection::<RestoreOperation>()
                .update_one(
                    doc! { "_id": plan.id },
                    doc! { "$set": {
                        "credential_actor": access.actor.as_deref().map_or(Bson::Null, |a| Bson::String(a.into())),
                        "encrypted_delegated_credential": &encrypted,
                        "delegated_credential_expires_at": expires_at,
                        "updated_at": DateTime::now(),
                    } },
                )
                .await?;
            plan.credential_actor = access.actor.clone();
            plan.encrypted_delegated_credential = Some(encrypted);
            plan.delegated_credential_expires_at = Some(expires_at);
            *retained = true;
        }
        Ok(plan)
    }

    /// `RestoreBaselineService.prepare`: a manual backup of every object the selection keeps, then the plan built over
    /// it. The backup's manifest is closed, completed or failed, whatever happens.
    async fn baseline(
        &self,
        organization: &Organization,
        preparable: &Preparable,
        requested_by: ObjectId,
        credential: &str,
        access: &Access,
    ) -> Result<RestoreOperation, AuthError> {
        let now = DateTime::now();
        let mut manifest = SnapshotManifest {
            status: SnapshotStatus::Running,
            started_at: Some(now),
            ..crate::snapshots::new_manifest(organization.id, SnapshotKind::Manual)
        };
        self.store
            .collection::<SnapshotManifest>()
            .insert_one(&manifest)
            .await?;
        let outcome = self
            .backed_up_plan(
                organization,
                preparable,
                requested_by,
                credential,
                access,
                &mut manifest,
            )
            .await;
        manifest.status = if outcome.is_ok() {
            SnapshotStatus::Completed
        } else {
            SnapshotStatus::Failed
        };
        manifest.active = false;
        manifest.completed_at = Some(DateTime::now());
        manifest.updated_at = DateTime::now();
        let closed = self
            .store
            .collection::<SnapshotManifest>()
            .replace_one(doc! { "_id": manifest.id }, &manifest)
            .await;
        let plan = outcome?;
        closed?;
        Ok(plan)
    }

    async fn backed_up_plan(
        &self,
        organization: &Organization,
        preparable: &Preparable,
        requested_by: ObjectId,
        credential: &str,
        access: &Access,
        manifest: &mut SnapshotManifest,
    ) -> Result<RestoreOperation, AuthError> {
        let bundle = build(self.store, organization.id, &preparable.request)
            .await
            .map_err(planning)?;
        // The caller owns the delegated session: this client is never closed, which would sign it out.
        let client = MistWriter::new(credential, organization.cloud_region, self.mist)
            .map_err(AuthError::Read)?;
        // Only what the review kept is written, so only that needs a baseline: an object left out must not
        // refuse the backup.
        let objects: Vec<LogicalObject> = bundle
            .items
            .iter()
            .filter(|item| item.ticked(&preparable.selection))
            .map(|item| item.logical.clone())
            .collect();
        self.capture(&client, organization, &objects, manifest, access)
            .await?;
        let bundle = build(self.store, organization.id, &preparable.request)
            .await
            .map_err(planning)?;
        let mut plan = reviewed_plan(organization, &bundle, &preparable.selection, self.vault)
            .map_err(planning)?;
        plan.warnings.push(FRESH_BACKUP_WARNING.into());
        Ok(store_plan(
            self.store,
            organization,
            requested_by,
            &bundle,
            plan,
            &preparable.request,
            &preparable.selection,
            Some(manifest.id),
            self.vault,
        )
        .await?)
    }

    /// `_capture`: each object's live state as this administrator sees it, recorded as a new version only when it
    /// differs from the newest one. An object created or deleted since the last backup, or a response with a masked
    /// secret, refuses the whole backup.
    async fn capture(
        &self,
        client: &MistWriter,
        organization: &Organization,
        objects: &[LogicalObject],
        manifest: &mut SnapshotManifest,
        access: &Access,
    ) -> Result<(), AuthError> {
        let deleted_sites: HashSet<&str> = objects
            .iter()
            .filter(|logical| logical.object_type == "sites" && logical.is_deleted)
            .map(|logical| logical.current_mist_id.as_str())
            .collect();
        for logical in objects {
            let definition = get_definition(logical.scope.as_str(), &logical.object_type);
            let previous = latest_version(self.store, logical.id).await?;
            let (Some(definition), Some(previous)) = (definition, previous) else {
                return Err(refused("A restore target has no supported baseline"));
            };
            if logical
                .site_mist_id
                .as_deref()
                .is_some_and(|site| deleted_sites.contains(site))
            {
                // Nothing under a deleted site can be read back; its recorded history is the only baseline.
                manifest.unchanged_objects += 1;
                continue;
            }
            let current = client
                .get_current(
                    definition,
                    &logical.current_mist_id,
                    &organization.mist_org_id,
                    logical.site_mist_id.as_deref(),
                )
                .await
                .map_err(AuthError::Read)?;
            if current.is_none() != logical.is_deleted {
                return Err(refused(
                    "An object was created or deleted since backup; refresh organization history and rebuild the plan",
                ));
            }
            let Some(current) = current else {
                manifest.unchanged_objects += 1;
                continue;
            };
            if !find_unavailable_secrets(
                &Value::Object(current.clone()),
                &definition.sensitive_fields,
            )
            .is_empty()
            {
                return Err(refused(
                    "The administrator response contains unavailable secrets; a recoverable backup cannot be made",
                ));
            }
            let current_hash = fingerprint(definition, self.hash, &current);
            if !previous.is_deleted && previous.configuration_hash == current_hash {
                // Mist holds exactly what history records, secrets included: that version is the backup. A copy
                // would move every id the plan takes from it, and the approval bound to those ids.
                manifest.unchanged_objects += 1;
                continue;
            }
            let stored = json_to_bson(&current)
                .map_err(|_| refused("Mist returned an integer MongoDB cannot store"))?;
            let before = reveal_configuration(&previous.configuration, self.vault)
                .map_err(|error| AuthError::Store(error.into()))?;
            let version = ObjectVersion {
                id: ObjectId::new(),
                organization_id: logical.organization_id,
                logical_object_id: logical.id,
                incarnation_id: previous.incarnation_id,
                snapshot_id: Some(manifest.id),
                version: previous.version + 1,
                event: VersionEvent::Updated,
                configuration: protect_configuration(
                    &stored,
                    self.vault,
                    &definition.sensitive_fields,
                ),
                configuration_hash: current_hash,
                changed_fields: changed_top_level_fields(
                    &bson_to_json(&before),
                    &current,
                    &definition.ignored_fields,
                ),
                references: references(&current),
                is_deleted: false,
                observed_at: DateTime::now(),
                actor: access.actor.clone(),
                audit_id: None,
            };
            self.store
                .collection::<ObjectVersion>()
                .insert_one(&version)
                .await?;
            self.store
                .collection::<LogicalObject>()
                .update_one(
                    doc! { "_id": logical.id },
                    doc! {
                        "$max": { "current_version": version.version },
                        "$set": { "updated_at": DateTime::now() },
                    },
                )
                .await?;
            manifest.created_versions += 1;
        }
        manifest.discovered_objects = i64::try_from(objects.len()).unwrap_or(i64::MAX);
        Ok(())
    }
}

/// A bundle that no longer builds or plans is a planning error, as Python's planner raises one.
fn planning(error: BundleError) -> AuthError {
    match error {
        BundleError::NotFound => refused(crate::api::bundles::TARGET_NOT_FOUND),
        BundleError::Invalid(detail) => AuthError::Refused(detail),
        BundleError::Store(error) => {
            AuthError::Store(anyhow::anyhow!("{}: {}", error.kind, error.message))
        }
    }
}
