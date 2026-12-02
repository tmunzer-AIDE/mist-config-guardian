//! Fail-closed execution of a reviewed restore plan (`services/restore_executor.py`, `services/restore_identity.py`).
//!
//! Every exit leaves a terminal status, a failure notification when the run did not complete, no delegated
//! credential and no organization lease. The one exception is a delivery that finds the operation claimed by another
//! delivery: that one owns the run, its lease and its credential, so this one leaves them alone. A run that finds its
//! operation closed by another writer (normally the janitor after this worker went silent) or its lease gone stops
//! where it is, without another write.
//!
//! Each write is checked against live state first (`restore_safety`), marked in flight, written, recorded as applied,
//! read back, and recorded as a restored version under the identity the next capture will look for.

use crate::approvals::plan_hash;
use crate::capture::is_duplicate_key;
use crate::mist_write::{Assignment, MistObjects, MistWriteError};
use crate::restore_safety::{
    Keys, RefusedAction, WriteTarget, capture_safety_snapshot, check_before_write, definition_of,
    latest_version, payload_id_map, recreated_site_ids, refused,
};
use crate::restores::{
    ANOTHER_RESTORE_RUNNING, acquire_lease, mark_unconfirmed, notify_restore_failed, release_lease,
    renew_lease, terminal_failure_status,
};
use anyhow::Context as _;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use guardian_core::canonical::HashKey;
use guardian_core::capture::{json_to_bson, object_id, source_key, uuid_references};
use guardian_core::fingerprint::{fingerprint, restore_fingerprint, restored_configuration};
use guardian_core::registry::ObjectDefinition;
use guardian_core::secrets::{protect_configuration, reveal_configuration};
use guardian_core::vault::{Vault, restore_context};
use guardian_store::Store;
use guardian_store::documents::organization::{MistCloudRegion, Organization};
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionStatus, RestoreActionType, RestoreOperation,
    RestoreOperationStateRecord, RestoreStatus, SafetySnapshotEntry,
};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectIncarnation, ObjectReference, ObjectScope, ObjectVersion, VersionEvent,
};
use mongodb::options::FindOneOptions;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const MAX_REPORTED_CHECKS: usize = 3;
const RECORD_ATTEMPTS: u32 = 3;
const REKEY_ATTEMPTS: u32 = 2;
/// Far inside the janitor's timeout and the lease, so a healthy run never looks silent.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const OWNERSHIP_LOST: &str = "Restore operation was closed by another writer";
const LEASE_LOST: &str =
    "The organization restore lease was lost; no further writes were attempted";

/// A plan that cannot safely begin (`RestoreExecutionError`); the message is fixed text, stored as the reason.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct ExecutionError(pub String);

/// The stored operation is no longer in the state this worker last wrote (`RestoreOwnershipLostError`).
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("{OWNERSHIP_LOST}")]
pub struct OwnershipLost;

/// The organization's restore lease is no longer this operation's (`RestoreLeaseLostError`).
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("{LEASE_LOST}")]
pub struct LeaseLost;

/// The Python exception name a recorded reason gives for an error nothing more specific handled. Only the type is
/// recorded: a message could carry request or configuration content.
fn error_type(error: &anyhow::Error) -> &'static str {
    if error.downcast_ref::<mongodb::error::Error>().is_some() {
        "PyMongoError"
    } else if error
        .downcast_ref::<guardian_core::secrets::RevealError>()
        .is_some()
        || error
            .downcast_ref::<guardian_core::vault::DecryptError>()
            .is_some()
    {
        "CredentialDecryptionError"
    } else {
        "RuntimeError"
    }
}

fn mist_error(error: &anyhow::Error) -> Option<&MistWriteError> {
    error.downcast_ref::<MistWriteError>()
}

// ------------------------------------------------------------------------------------------ collaborators

/// Opens the short-lived Mist client a restore writes with, and closes it, signing a session out.
pub trait MistOpener: Sync {
    type Client: MistObjects + Send;

    fn open(
        &self,
        credential: &str,
        region: MistCloudRegion,
    ) -> Result<Self::Client, MistWriteError>;

    fn close(&self, client: Self::Client) -> impl Future<Output = ()> + Send;
}

/// The real Mist, at the configured endpoint.
pub struct MistEndpointOpener(pub crate::mist::MistEndpoint);

impl MistOpener for MistEndpointOpener {
    type Client = crate::mist_write::MistWriter;

    fn open(
        &self,
        credential: &str,
        region: MistCloudRegion,
    ) -> Result<Self::Client, MistWriteError> {
        crate::mist_write::MistWriter::new(credential, region, &self.0)
    }

    async fn close(&self, client: Self::Client) {
        client.close().await;
    }
}

/// The two announcements a run makes (`NotificationService.notify_restore_failed` and `notify_restore_completed`).
pub trait RestoreNotices: Sync {
    fn failed(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
        reason: &str,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    fn completed(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
        applied: usize,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// Notifications in the store, as Python emits them.
pub struct StoredNotices(pub Store);

impl RestoreNotices for StoredNotices {
    async fn failed(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
        reason: &str,
    ) -> anyhow::Result<()> {
        notify_restore_failed(&self.0, organization_id, operation_id, reason).await
    }

    async fn completed(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
        applied: usize,
    ) -> anyhow::Result<()> {
        use guardian_store::documents::notification::{
            NotificationKind, NotificationSeverity, NotificationTarget,
        };
        let restore_id = operation_id.to_hex();
        crate::notifications::emit(
            &self.0,
            crate::notifications::Emit {
                organization_id,
                user_id: None,
                kind: NotificationKind::Restore,
                severity: NotificationSeverity::Ok,
                title: "Restore completed".into(),
                body: format!("Applied {applied} configuration objects."),
                target: NotificationTarget::Restore,
                target_params: vec![("operation", restore_id.clone())],
                dedupe_key: Some(format!("restore-completed:{restore_id}")),
            },
        )
        .await?;
        Ok(())
    }
}

/// One named post-restore check (`VerificationCheck`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub label: String,
    /// `ok`, `failed` or `skipped`.
    pub status: String,
    #[serde(default)]
    pub detail: Option<String>,
}

impl VerificationCheck {
    pub fn new(label: impl Into<String>, status: &str, detail: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            status: status.into(),
            detail: Some(detail.into()),
        }
    }
}

/// Everything the post-restore verification established (`RestoreVerificationResult`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VerificationResult {
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub checks: Vec<VerificationCheck>,
    #[serde(default)]
    pub post_snapshot_id: Option<String>,
    #[serde(default)]
    pub monitoring_session_ids: Vec<String>,
}

/// What a pass over the actions wrote, for verification: the ids it replaced and each payload it sent, by order.
#[derive(Debug, Default)]
pub struct Applied {
    pub id_map: HashMap<String, String>,
    pub payloads: HashMap<i64, Map<String, Value>>,
}

/// The post-restore verification the executor waits for before it reports success.
pub trait Verify: Sync {
    fn verify<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        operation: &RestoreOperation,
        applied: &Applied,
    ) -> impl Future<Output = anyhow::Result<VerificationResult>> + Send;
}

// -------------------------------------------------------------------------------------------- plan state

/// The plan state kept beside the operation (`RestoreOperationState`), as the executor reads and extends it.
pub struct PlanState {
    pub record: RestoreOperationStateRecord,
    pub safety_snapshot: Vec<SafetySnapshotEntry>,
    /// The record exists in the store; a fresh one is inserted on its first save.
    pub stored: bool,
}

impl PlanState {
    pub fn compensates_operation_id(&self) -> Option<ObjectId> {
        self.record.compensates_operation_id
    }
}

/// `load_or_build_state`: the stored state, or a fresh one hashed over the plan as it stands.
pub async fn load_or_build_state(
    store: &Store,
    operation: &RestoreOperation,
) -> anyhow::Result<PlanState> {
    let found = store
        .collection::<RestoreOperationStateRecord>()
        .find_one(
            doc! { "organization_id": operation.organization_id, "operation_id": operation.id },
        )
        .await?;
    if let Some(record) = found {
        let safety_snapshot = record
            .safety_snapshot
            .iter()
            .map(|entry| bson::from_document(entry.clone()))
            .collect::<Result<_, _>>()
            .context("a stored safety snapshot entry does not read back")?;
        return Ok(PlanState {
            record,
            safety_snapshot,
            stored: true,
        });
    }
    let now = DateTime::now();
    Ok(PlanState {
        record: RestoreOperationStateRecord {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            organization_id: operation.organization_id,
            operation_id: operation.id,
            plan_hash: plan_hash(&operation.actions)?,
            triggered_rules: Vec::new(),
            safety_snapshot: Vec::new(),
            verification: None,
            compensates_operation_id: None,
            compensation_operation_id: None,
            bundle: None,
        },
        safety_snapshot: Vec::new(),
        stored: false,
    })
}

/// `RestoreStateStore.save`: insert the state, or set its fields. Python replaces the whole record; setting the
/// fields it holds leaves what only this backend stores beside them (the bundle) in place.
pub async fn save_state(store: &Store, state: &mut PlanState) -> anyhow::Result<()> {
    state.record.safety_snapshot = state
        .safety_snapshot
        .iter()
        .map(bson::to_document)
        .collect::<Result<_, _>>()?;
    let records = store.collection::<RestoreOperationStateRecord>();
    if !state.stored {
        records.insert_one(&state.record).await?;
        state.stored = true;
        return Ok(());
    }
    state.record.updated_at = DateTime::now();
    let record = &state.record;
    records
        .update_one(
            doc! { "_id": record.id },
            doc! { "$set": {
                "updated_at": record.updated_at,
                "plan_hash": &record.plan_hash,
                "triggered_rules": record.triggered_rules.clone(),
                "safety_snapshot": record.safety_snapshot.clone(),
                "verification": record.verification.clone(),
                "compensates_operation_id": record.compensates_operation_id,
                "compensation_operation_id": record.compensation_operation_id,
            } },
        )
        .await?;
    Ok(())
}

// --------------------------------------------------------------------------------------------- ownership

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lost {
    Operation,
    Lease,
}

/// The status this worker last wrote, which every later write must still find (`_Ownership`). Only the delivery
/// whose first guarded write matched (`claimed`) may clear the credential or release the lease. The lock keeps the
/// background heartbeat and the run's own writes from interleaving.
#[derive(Debug)]
struct Ownership {
    status: RestoreStatus,
    claimed: bool,
    leasing: bool,
    lost: Option<Lost>,
}

type Owned = Arc<Mutex<Ownership>>;

fn stop_if_lost(ownership: &Ownership) -> anyhow::Result<()> {
    match ownership.lost {
        Some(Lost::Lease) => Err(LeaseLost.into()),
        Some(Lost::Operation) => Err(OwnershipLost.into()),
        None => Ok(()),
    }
}

/// Write the worker's copy, but only over the state this worker last wrote (`_persist`): a whole-document save
/// would undo the janitor closing the run.
async fn persist(store: &Store, owned: &Owned, operation: &RestoreOperation) -> anyhow::Result<()> {
    let mut ownership = owned.lock().await;
    stop_if_lost(&ownership)?;
    let mut fields = bson::to_document(operation)?;
    fields.remove("_id");
    let result = store
        .collection::<RestoreOperation>()
        .update_one(
            doc! { "_id": operation.id, "status": ownership.status.as_str() },
            doc! { "$set": fields },
        )
        .await?;
    if result.matched_count == 0 {
        ownership.lost = Some(Lost::Operation);
        return Err(OwnershipLost.into());
    }
    ownership.status = operation.status;
    ownership.claimed = true;
    Ok(())
}

/// Renew the lease, then record that this worker is alive, only while the stored run is still running
/// (`_heartbeat`). A worker that lost the lease must not refresh the timestamp the janitor judges it by.
async fn heartbeat(
    store: &Store,
    owned: &Owned,
    organization_id: ObjectId,
    operation_id: ObjectId,
    ttl: Duration,
) -> anyhow::Result<()> {
    let mut ownership = owned.lock().await;
    stop_if_lost(&ownership)?;
    if ownership.status != RestoreStatus::Running {
        return Ok(());
    }
    if !renew_lease(store, organization_id, operation_id, ttl).await? {
        ownership.lost = Some(Lost::Lease);
        return Err(LeaseLost.into());
    }
    let result = store
        .collection::<RestoreOperation>()
        .update_one(
            doc! { "_id": operation_id, "status": RestoreStatus::Running.as_str() },
            doc! { "$set": { "updated_at": DateTime::now() } },
        )
        .await?;
    if result.matched_count == 0 {
        ownership.lost = Some(Lost::Operation);
        return Err(OwnershipLost.into());
    }
    Ok(())
}

// ----------------------------------------------------------------------------------------------- executor

/// Execute one plan in its persisted order (`RestoreExecutor`).
pub struct Executor<O, V, N> {
    pub store: Store,
    pub vault: Vault,
    pub hash: HashKey,
    pub mist: O,
    pub verifier: V,
    pub notices: N,
    pub heartbeat_interval: Duration,
    /// Matches the janitor's timeout, so neither a live worker nor the janitor sees the other's state as free.
    pub lease_ttl: Duration,
}

/// Plan state one pass over the actions reads and extends (`_RunContext`).
struct RunContext {
    state: PlanState,
    snapshot: HashMap<i64, SafetySnapshotEntry>,
    recreated_sites: std::collections::HashSet<String>,
    compensating: bool,
}

impl<O: MistOpener, V: Verify, N: RestoreNotices> Executor<O, V, N> {
    fn keys(&self) -> Keys<'_> {
        Keys {
            vault: &self.vault,
            hash: &self.hash,
        }
    }

    /// Execute the pending actions once with the delegated Mist identity (`execute`). An [`ExecutionError`] means
    /// the restore never started: one raised before the claim leaves the operation untouched, one after it is
    /// closed like any failure first.
    pub async fn execute(&self, operation_id: ObjectId) -> anyhow::Result<RestoreOperation> {
        let mut operation = self.load_queued(operation_id).await?;
        let owned: Owned = Arc::new(Mutex::new(Ownership {
            status: operation.status,
            claimed: false,
            leasing: false,
            lost: None,
        }));
        let mut compensating = false;
        let outcome = self
            .prepare_and_run(&mut operation, &owned, &mut compensating)
            .await;
        let result = match outcome {
            Ok(()) => Ok(()),
            Err(error) if error.downcast_ref::<LeaseLost>().is_some() => {
                tracing::warn!(operation = %operation.id, error_type = "RestoreLeaseLostError", "restore_lease_lost");
                Ok(())
            }
            Err(error) if error.downcast_ref::<OwnershipLost>().is_some() => {
                tracing::warn!(operation = %operation.id, error_type = "RestoreOwnershipLostError", "restore_ownership_lost");
                Ok(())
            }
            Err(error) if error.downcast_ref::<ExecutionError>().is_some() => {
                self.close_failed(&mut operation, &owned, &error.to_string(), compensating)
                    .await;
                Err(error)
            }
            Err(error) => {
                self.fail_unexpectedly(&mut operation, &owned, &error, compensating)
                    .await;
                Ok(())
            }
        };
        let (claimed, leasing) = {
            let ownership = owned.lock().await;
            (ownership.claimed, ownership.leasing)
        };
        if claimed {
            self.clear_delegated_credential(&mut operation).await;
        }
        if leasing {
            self.release(&operation).await;
        }
        result.map(|()| operation)
    }

    async fn prepare_and_run(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        compensating: &mut bool,
    ) -> anyhow::Result<()> {
        let (organization, credential) = self.prepare(operation).await?;
        let state = load_or_build_state(&self.store, operation).await?;
        // Known before anything can fail after a write: a compensation that stops ends failed.
        *compensating = state.compensates_operation_id().is_some();
        self.run(operation, owned, &organization, &credential, state)
            .await
    }

    /// Load the operation, refusing one another delivery already claimed (`_load_queued`). Nothing here changes it.
    async fn load_queued(&self, operation_id: ObjectId) -> anyhow::Result<RestoreOperation> {
        let operation = self
            .store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": operation_id })
            .await?
            .ok_or_else(|| ExecutionError("Restore operation not found".into()))?;
        // The queued status is the idempotency guard against a redelivered task.
        if operation.status != RestoreStatus::Queued {
            return Err(ExecutionError("Restore operation is not ready to execute".into()).into());
        }
        Ok(operation)
    }

    /// Resolve what the run needs (`_prepare`); each refusal is fixed text, stored as the reason.
    async fn prepare(
        &self,
        operation: &RestoreOperation,
    ) -> anyhow::Result<(Organization, String)> {
        let (Some(encrypted), Some(expires_at)) = (
            &operation.encrypted_delegated_credential,
            operation.delegated_credential_expires_at,
        ) else {
            return Err(expired());
        };
        if expires_at <= DateTime::now() {
            return Err(expired());
        }
        let organization = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": operation.organization_id })
            .await?
            .ok_or_else(|| ExecutionError("Restore organization not found".into()))?;
        let credential = self
            .vault
            .decrypt_for_context(encrypted, &restore_context(&operation.id.to_hex()))
            .map_err(|_| {
                ExecutionError(
                    "Delegated Mist administrator credential could not be decrypted".into(),
                )
            })?;
        Ok((organization, credential))
    }

    /// Claim the operation, take its organization, and keep both alive while the run lasts (`_run`). Nothing reads
    /// or writes Mist until the lease is held.
    async fn run(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        organization: &Organization,
        credential: &str,
        state: PlanState,
    ) -> anyhow::Result<()> {
        operation.status = RestoreStatus::Running;
        operation.started_at = Some(DateTime::now());
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await?;
        // Recorded before the call, so a lease granted just before an error is still released.
        owned.lock().await.leasing = true;
        if !acquire_lease(
            &self.store,
            operation.organization_id,
            operation.id,
            self.lease_ttl,
        )
        .await?
        {
            self.refuse_busy_organization(operation, owned, organization, credential)
                .await;
            return Ok(());
        }
        let beat = {
            let (store, owned) = (self.store.clone(), owned.clone());
            let (organization_id, operation_id) = (operation.organization_id, operation.id);
            let (interval, ttl) = (self.heartbeat_interval, self.lease_ttl);
            tokio::spawn(async move {
                beat_until_stopped(store, owned, organization_id, operation_id, interval, ttl)
                    .await;
            })
        };
        let result = self
            .run_owned(operation, owned, organization, credential, state)
            .await;
        beat.abort();
        let _ = beat.await;
        result
    }

    async fn beat(&self, owned: &Owned, operation: &RestoreOperation) -> anyhow::Result<()> {
        heartbeat(
            &self.store,
            owned,
            operation.organization_id,
            operation.id,
            self.lease_ttl,
        )
        .await
    }

    /// The execution itself (`_run_owned`).
    async fn run_owned(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        organization: &Organization,
        credential: &str,
        mut state: PlanState,
    ) -> anyhow::Result<()> {
        let compensating = state.compensates_operation_id().is_some();
        let client = self.mist.open(credential, organization.cloud_region)?;
        let verified = async {
            match capture_safety_snapshot(
                &client,
                &self.store,
                self.keys(),
                organization,
                operation,
            )
            .await
            {
                Ok(entries) => state.safety_snapshot = entries,
                Err(error) => {
                    let Some(refused) = error.downcast_ref::<RefusedAction>() else {
                        return Err(error);
                    };
                    let reason = refused.error.message.clone();
                    self.fail_preflight(operation, owned, &reason, refused.order)
                        .await?;
                    self.notify_failure(operation, &reason).await;
                    return Ok(None);
                }
            }
            save_state(&self.store, &mut state).await?;
            self.beat(owned, operation).await?;
            let mut context = RunContext {
                snapshot: state
                    .safety_snapshot
                    .iter()
                    .map(|entry| (entry.order, entry.clone()))
                    .collect(),
                recreated_sites: recreated_site_ids(&operation.actions),
                state,
                compensating,
            };
            let Some(applied) = self
                .run_actions(&client, organization, operation, owned, &mut context)
                .await?
            else {
                let reason = failure_reason(operation);
                self.notify_failure(operation, &reason).await;
                return Ok(None);
            };
            self.beat(owned, operation).await?;
            let verification = self
                .verifier
                .verify(&client, organization, operation, &applied)
                .await?;
            // Side content waits for a restore that holds: on a failed verification, its object is suspect.
            if verification.verified {
                self.write_side_content(
                    &client,
                    organization,
                    operation,
                    owned,
                    &mut context.state,
                )
                .await?;
            }
            Ok(Some((
                verification,
                context.state.compensates_operation_id(),
            )))
        }
        .await;
        self.mist.close(client).await;
        let Some((verification, compensates)) = verified? else {
            return Ok(());
        };
        operation.encrypted_delegated_credential = None;
        operation.delegated_credential_expires_at = None;
        operation.completed_at = Some(DateTime::now());
        if !verification.verified {
            return self
                .fail_verification(operation, owned, &verification, compensating)
                .await;
        }
        operation.status = if compensating {
            RestoreStatus::Compensated
        } else {
            RestoreStatus::Completed
        };
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await?;
        self.announce_success(operation, compensates).await;
        Ok(())
    }

    /// Write back the side content the plan holds (`bundle.side_content`), once every action is applied. A piece
    /// that cannot be written is recorded failed with a warning, and the restore goes on: its object is restored.
    async fn write_side_content<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        operation: &mut RestoreOperation,
        owned: &Owned,
        state: &mut PlanState,
    ) -> anyhow::Result<()> {
        let Some(bundle) = state.record.bundle.as_mut() else {
            return Ok(());
        };
        if bundle.side_content.is_empty() {
            return Ok(());
        }
        for index in 0..bundle.side_content.len() {
            if bundle.side_content[index].status != RestoreActionStatus::Pending {
                continue;
            }
            self.beat(owned, operation).await?;
            let step = bundle.side_content[index].clone();
            let (name, outcome) = self
                .write_step(client, organization, operation, &step)
                .await?;
            let step = &mut bundle.side_content[index];
            match outcome {
                Ok(()) => step.status = RestoreActionStatus::Completed,
                Err(reason) => {
                    step.status = RestoreActionStatus::Failed;
                    operation.warnings.push(format!(
                        "The {} of {name} was not written back: {reason}",
                        step.slot.replace('_', " ")
                    ));
                    step.error = Some(reason);
                }
            }
        }
        self.store
            .collection::<RestoreOperationStateRecord>()
            .update_one(
                doc! { "_id": state.record.id },
                doc! { "$set": {
                    "bundle.side_content": bson::to_bson(&bundle.side_content)?,
                    "updated_at": DateTime::now(),
                } },
            )
            .await?;
        Ok(())
    }

    /// One piece: the object's name, and whether it was written or why not.
    async fn write_step<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        operation: &RestoreOperation,
        step: &guardian_store::documents::restore::SideContentStepRecord,
    ) -> anyhow::Result<(String, Result<(), String>)> {
        let logical = self
            .store
            .collection::<LogicalObject>()
            .find_one(doc! { "_id": step.logical_object_id, "organization_id": organization.id })
            .await?;
        let Some(logical) = logical else {
            return Ok((
                "an object not recorded here".into(),
                Err("it is not in this organization's history".into()),
            ));
        };
        let name = logical.name.clone();
        let refuse = |reason: &str| Ok((name.clone(), Err(reason.to_string())));
        let Some(slot) = crate::side_content::SLOTS.iter().find(|slot| {
            slot.scope.as_str() == logical.scope.as_str()
                && slot.object_type == logical.object_type
                && slot.name == step.slot
        }) else {
            return refuse("this kind of content cannot be written back");
        };
        // Where the object is now: as its action left it, or as history knows it when it was not written.
        let (object_id, site_id) = match step.after_order {
            Some(order) => {
                let Some(action) = operation.actions.iter().find(|a| a.order == order) else {
                    return refuse("its object's action is not in this plan");
                };
                if action.status != RestoreActionStatus::Completed {
                    return refuse("its object was not written");
                }
                (
                    action
                        .resulting_mist_id
                        .clone()
                        .unwrap_or_else(|| action.current_mist_id.clone()),
                    action
                        .resulting_site_mist_id
                        .clone()
                        .or_else(|| action.site_mist_id.clone()),
                )
            }
            None if logical.is_deleted => return refuse("its object is deleted"),
            None => (
                logical.current_mist_id.clone(),
                logical.site_mist_id.clone(),
            ),
        };
        let blob = self
            .store
            .collection::<guardian_store::documents::side_content::SideContentBlob>()
            .find_one(doc! { "_id": &step.sha256 })
            .await?;
        let Some(blob) = blob else {
            return refuse("its content is no longer stored");
        };
        let written = client
            .write_side_content(
                slot,
                &object_id,
                &organization.mist_org_id,
                site_id.as_deref(),
                &step.content_type,
                &blob.data.bytes,
            )
            .await;
        Ok((name, written.map_err(|error| error.message)))
    }

    /// One pass over the actions (`_run_actions`); `None` when a Mist error stopped it, already recorded.
    async fn run_actions<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        operation: &mut RestoreOperation,
        owned: &Owned,
        context: &mut RunContext,
    ) -> anyhow::Result<Option<Applied>> {
        let mut applied = Applied::default();
        for index in 0..operation.actions.len() {
            let result = async {
                self.beat(owned, operation).await?;
                self.execute_action(
                    client,
                    organization,
                    operation,
                    owned,
                    index,
                    &mut applied.id_map,
                    context,
                )
                .await
            }
            .await;
            match result {
                Ok(Some(payload)) => {
                    applied
                        .payloads
                        .insert(operation.actions[index].order, payload);
                }
                Ok(None) => {}
                Err(error) => {
                    if let Some(refusal) = mist_error(&error) {
                        let current = &operation.actions[index];
                        // A write Mist may have applied without saying so is unconfirmed either way.
                        let unconfirmed = refusal.outcome_unknown
                            && matches!(
                                current.status,
                                RestoreActionStatus::Executing | RestoreActionStatus::Completed
                            );
                        let action_failed =
                            current.status != RestoreActionStatus::Completed || unconfirmed;
                        let message = refusal.message.clone();
                        self.fail_operation(
                            operation,
                            owned,
                            index,
                            &message,
                            action_failed,
                            unconfirmed,
                            context.compensating,
                        )
                        .await?;
                        return Ok(None);
                    }
                    if error.downcast_ref::<LeaseLost>().is_none()
                        && error.downcast_ref::<OwnershipLost>().is_none()
                        && operation.failure_action_order.is_none()
                    {
                        // Named before the last-resort close, so the run points at where it stopped.
                        operation.failure_action_order = Some(operation.actions[index].order);
                    }
                    return Err(error);
                }
            }
        }
        Ok(Some(applied))
    }

    /// Check, write, record and read back one action (`_execute_action`); the payload it wrote, if any.
    #[allow(clippy::too_many_arguments)]
    async fn execute_action<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        operation: &mut RestoreOperation,
        owned: &Owned,
        index: usize,
        id_map: &mut HashMap<String, String>,
        context: &mut RunContext,
    ) -> anyhow::Result<Option<Map<String, Value>>> {
        let definition = definition_of(&operation.actions[index])?;
        {
            let action = &operation.actions[index];
            let supported = match action.action {
                RestoreActionType::Create => definition.create_supported,
                RestoreActionType::Update => definition.update_supported,
                RestoreActionType::Delete => definition.delete_supported,
            };
            if !supported {
                return Err(refused(format!(
                    "Unsupported {} for {}:{}",
                    action.action.as_str(),
                    action.scope.as_str(),
                    action.object_type
                ))
                .into());
            }
        }
        // Remapped first, so an object under a site recreated earlier in this pass is read, written and read back
        // where it now lives.
        let (site_id, object_id) = remap_target(&mut operation.actions[index], id_map);
        let action = operation.actions[index].clone();
        let deferred = action
            .site_mist_id
            .as_ref()
            .is_some_and(|site| context.recreated_sites.contains(site));
        if deferred && is_device(&action) {
            // A device left its deleted site for the inventory: it is assigned to the recreated site first, so
            // there is a device to check and write. One an administrator moved elsewhere since is left there.
            if let Some(reason) = self
                .assign_device(client, organization, &action, site_id.as_deref())
                .await?
            {
                let note = format!(
                    "{} was not assigned to the recreated site and was left alone: {reason}",
                    action.object_name
                );
                operation.actions[index].status = RestoreActionStatus::Skipped;
                operation.actions[index].error = Some(note.clone());
                operation.warnings.push(note);
                operation.updated_at = DateTime::now();
                persist(&self.store, owned, operation).await?;
                return Ok(None);
            }
        }
        let check = check_before_write(
            client,
            &self.store,
            self.keys(),
            organization,
            &action,
            definition,
            WriteTarget {
                object_id: &object_id,
                site_id: site_id.as_deref(),
                entry: context.snapshot.get(&action.order),
                deferred,
                compensating: context.compensating,
            },
        )
        .await?;
        if check.recorded {
            // Stored before the write, so compensation can undo it even if the worker stops right after.
            context.snapshot.insert(action.order, check.entry.clone());
            context.state.safety_snapshot.push(check.entry.clone());
            save_state(&self.store, &mut context.state).await?;
        }
        if check.skip {
            // A reversal with nothing left to write; skipped, so it never counts as applied.
            operation.actions[index].status = RestoreActionStatus::Skipped;
            operation.updated_at = DateTime::now();
            persist(&self.store, owned, operation).await?;
            return Ok(None);
        }

        // Decrypted before the action is marked in flight: a payload that cannot be read never reached Mist.
        let configuration = reveal_configuration(&action.protected_configuration, &self.vault)?;
        let mut payload = prepare_restore_payload(
            &guardian_core::capture::bson_to_json(&configuration),
            &definition.restore_excluded_fields,
            &payload_id_map(&action, id_map),
        );
        if action.action == RestoreActionType::Update {
            clear_added_fields(&mut payload, check.entry.configuration.keys(), definition);
        }
        // Mist gives every new site a default WxLAN rule. The backed-up default is written over that one instead of
        // being created beside it, which would leave the recreated site with two. A backup holding more than one
        // default writes the first over Mist's and creates the others.
        let adopted = if deferred && action.action == RestoreActionType::Create {
            let claimed: HashSet<&str> = operation
                .actions
                .iter()
                .filter(|other| other.order != action.order)
                .filter_map(|other| other.resulting_mist_id.as_deref())
                .collect();
            mist_default_rule(
                client,
                organization,
                &action,
                definition,
                site_id.as_deref(),
                &claimed,
            )
            .await?
        } else {
            None
        };
        if let Some(rule) = &adopted {
            clear_added_fields(&mut payload, rule.keys(), definition);
        }

        operation.actions[index].status = RestoreActionStatus::Executing;
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await?;

        let org_id = &organization.mist_org_id;
        match action.action {
            RestoreActionType::Create => {
                let created = match &adopted {
                    Some(rule) => {
                        let id = rule
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        client
                            .update(definition, &id, &payload, org_id, site_id.as_deref())
                            .await?;
                        operation.warnings.push(format!(
                            "{} was written over the default WxLAN rule Mist created with the site",
                            action.object_name
                        ));
                        Map::from_iter([("id".to_string(), Value::String(id))])
                    }
                    None => {
                        client
                            .create(definition, &payload, org_id, site_id.as_deref())
                            .await?
                    }
                };
                let Some(resulting) = created
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    // Mist accepted the create, so the object may exist without an id to target.
                    return Err(MistWriteError {
                        outcome_unknown: true,
                        ..refused(format!(
                            "Mist did not return an id for created {}",
                            action.object_type
                        ))
                    }
                    .into());
                };
                operation.actions[index].resulting_mist_id = Some(resulting.to_string());
                id_map.insert(action.current_mist_id.clone(), resulting.to_string());
            }
            RestoreActionType::Update => {
                client
                    .update(definition, &object_id, &payload, org_id, site_id.as_deref())
                    .await?;
                operation.actions[index].resulting_mist_id = Some(object_id.clone());
            }
            RestoreActionType::Delete => {
                client
                    .delete(definition, &object_id, org_id, site_id.as_deref())
                    .await?;
            }
        }

        // The write happened: persisted before any bookkeeping can fail, so compensation knows it was applied.
        operation.actions[index].status = RestoreActionStatus::Completed;
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await?;

        let readback = read_back(
            client,
            organization,
            &operation.actions[index],
            definition,
            &object_id,
            site_id.as_deref(),
        )
        .await?;
        // The collector's digest of this same response, so the reversal's expectation and the version agree,
        // leaving out the fields Mist computes, which a later write of this restore may change.
        operation.actions[index].applied_hash = readback
            .as_ref()
            .map(|readback| restore_fingerprint(definition, &self.hash, readback));
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await?;

        // The payload, not Mist's answer: it holds the real value of any secret the read-back masks.
        let action = operation.actions[index].clone();
        self.record_result(
            operation,
            &action,
            definition,
            &payload,
            readback.as_ref(),
            site_id.as_deref(),
        )
        .await?;
        Ok(Some(payload))
    }

    /// Assign a device to the site this run recreated, by the MAC its configuration recorded. `Some` is why Mist
    /// kept it where it is. The assignment is never marked in flight: a failure, even one Mist may have applied,
    /// leaves the action unapplied, and deleting the recreated site, which its compensation does, releases the
    /// device again.
    async fn assign_device<M: MistObjects>(
        &self,
        client: &M,
        organization: &Organization,
        action: &RestoreAction,
        site_id: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        let name = &action.object_name;
        let Some(site_id) = site_id else {
            return Err(refused(format!("{name} has no site to be assigned to")).into());
        };
        let configuration = reveal_configuration(&action.protected_configuration, &self.vault)?;
        let Some(mac) = configuration
            .get_str("mac")
            .ok()
            .filter(|mac| !mac.is_empty())
        else {
            return Err(refused(format!(
                "{name} has no MAC address recorded, so the inventory cannot assign it"
            ))
            .into());
        };
        match client
            .assign_to_site(&organization.mist_org_id, site_id, mac)
            .await
        {
            Ok(Assignment::Assigned) => Ok(None),
            Ok(Assignment::Refused(reason)) => Ok(Some(reason)),
            Err(error) => Err(MistWriteError {
                outcome_unknown: false,
                message: format!(
                    "Mist could not assign {name} to the recreated site: {}; deleting that site releases it if it was assigned",
                    error.message
                ),
                ..error
            }
            .into()),
        }
    }

    /// Append the restored version under the identity the next capture will look for (`_record_result`). The
    /// identity moves first: a capture that raced the restore is folded in beneath the restored version, and a key
    /// another identity owns stops the run before anything is recorded.
    async fn record_result(
        &self,
        operation: &RestoreOperation,
        action: &RestoreAction,
        definition: &ObjectDefinition,
        written: &Map<String, Value>,
        readback: Option<&Map<String, Value>>,
        site_id: Option<&str>,
    ) -> anyhow::Result<()> {
        let logicals = self.store.collection::<LogicalObject>();
        let mut logical = logicals
            .find_one(doc! { "_id": action.logical_object_id })
            .await?
            .ok_or_else(|| refused("Restore target logical object no longer exists"))?;
        let deleted = action.action == RestoreActionType::Delete;
        if !deleted && readback.is_none() {
            return Err(
                refused(format!("{} has no read-back to record", action.object_name)).into(),
            );
        }
        let object_id = match readback {
            Some(readback) => object_id(readback, definition, site_id),
            None => action
                .resulting_mist_id
                .clone()
                .unwrap_or_else(|| action.current_mist_id.clone()),
        };
        let mut opened: Option<ObjectId> = None;
        if !deleted {
            let key = source_key(definition, site_id, &object_id);
            if key != logical.source_key {
                self.rekey(
                    &mut logical,
                    &key,
                    operation,
                    action,
                    &object_id,
                    site_id,
                    &mut opened,
                )
                .await?;
            }
        }
        let incarnation_id = match opened {
            Some(id) => id,
            None => {
                self.incarnation_for(operation, logical.id, action, &object_id, site_id)
                    .await?
            }
        };
        let protected = match readback {
            None => None,
            Some(readback) => Some(protect_configuration(
                &json_to_bson(&restored_configuration(definition, readback, written))
                    .context("Mist returned an integer MongoDB cannot store")?,
                &self.vault,
                &definition.sensitive_fields,
            )),
        };
        let version = self
            .insert_next_version(logical.id, |latest| ObjectVersion {
                id: ObjectId::new(),
                organization_id: operation.organization_id,
                logical_object_id: logical.id,
                incarnation_id,
                snapshot_id: None,
                version: latest.version + 1,
                event: VersionEvent::Restored,
                configuration: protected
                    .clone()
                    .unwrap_or_else(|| latest.configuration.clone()),
                configuration_hash: readback.map_or_else(
                    || latest.configuration_hash.clone(),
                    |readback| fingerprint(definition, &self.hash, readback),
                ),
                changed_fields: Vec::new(),
                references: readback.map_or_else(|| latest.references.clone(), references),
                is_deleted: deleted,
                observed_at: DateTime::now(),
                actor: operation.credential_actor.clone(),
                audit_id: None,
            })
            .await?;
        logical.current_mist_id = object_id;
        logical.site_mist_id = site_id.map(str::to_string);
        logical.current_version = logical.current_version.max(version.version);
        logical.is_deleted = deleted;
        logical.updated_at = DateTime::now();
        logicals
            .replace_one(doc! { "_id": logical.id }, &logical)
            .await?;
        Ok(())
    }

    /// Move `logical` to `key`, adopting a capture of the same object that raced the restore
    /// (`rekey_logical_object`). A holder created before the restore started is a separate identity nothing here can
    /// safely merge, so the run stops for a person to look; the unique source index is the final arbiter.
    #[allow(clippy::too_many_arguments)]
    async fn rekey(
        &self,
        logical: &mut LogicalObject,
        key: &str,
        operation: &RestoreOperation,
        action: &RestoreAction,
        object_id: &str,
        site_id: Option<&str>,
        opened: &mut Option<ObjectId>,
    ) -> anyhow::Result<()> {
        let logicals = self.store.collection::<LogicalObject>();
        for attempt in 1..=REKEY_ATTEMPTS {
            let holder = logicals
                .find_one(doc! {
                    "organization_id": logical.organization_id,
                    "scope": logical.scope.as_str(),
                    "object_type": &logical.object_type,
                    "source_key": key,
                })
                .await?;
            if let Some(holder) = holder.filter(|holder| holder.id != logical.id) {
                if operation
                    .started_at
                    .is_none_or(|started| holder.created_at < started)
                {
                    return Err(refused(format!(
                        "{}: another recorded identity already owns this object; history needs manual review",
                        logical.name
                    ))
                    .into());
                }
                let incarnation = match *opened {
                    Some(id) => id,
                    None => {
                        let id = self
                            .incarnation_for(operation, logical.id, action, object_id, site_id)
                            .await?;
                        *opened = Some(id);
                        id
                    }
                };
                self.adopt(logical, &holder, incarnation).await?;
            }
            match logicals
                .update_one(
                    doc! { "_id": logical.id },
                    doc! { "$set": { "source_key": key } },
                )
                .await
            {
                Ok(_) => {
                    logical.source_key = key.to_string();
                    return Ok(());
                }
                Err(error) if is_duplicate_key(&error) => {
                    if attempt == REKEY_ATTEMPTS {
                        return Err(refused(format!(
                            "{}: another capture keeps claiming this object; history needs manual review",
                            logical.name
                        ))
                        .into());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        unreachable!("the last attempt returns")
    }

    /// Fold a same-object capture into the restored identity, its versions renumbered beneath the version the
    /// restore records next (`_adopt`).
    async fn adopt(
        &self,
        restored: &mut LogicalObject,
        duplicate: &LogicalObject,
        incarnation_id: ObjectId,
    ) -> anyhow::Result<()> {
        use futures_util::TryStreamExt as _;
        let versions = self.store.collection::<ObjectVersion>();
        let mut number = latest_version(&self.store, restored.id)
            .await?
            .map_or(0, |latest| latest.version);
        let moved: Vec<ObjectVersion> = versions
            .find(doc! { "logical_object_id": duplicate.id })
            .sort(doc! { "version": 1 })
            .await?
            .try_collect()
            .await?;
        for version in moved {
            number += 1;
            versions
                .update_one(
                    doc! { "_id": version.id },
                    doc! { "$set": {
                        "logical_object_id": restored.id, "version": py_int(number), "incarnation_id": incarnation_id,
                    } },
                )
                .await?;
        }
        self.store
            .collection::<ObjectIncarnation>()
            .delete_many(doc! { "logical_object_id": duplicate.id })
            .await?;
        self.store
            .collection::<LogicalObject>()
            .delete_one(doc! { "_id": duplicate.id })
            .await?;
        restored.current_version = restored.current_version.max(number);
        Ok(())
    }

    /// Reuse the incarnation the collector would match, opening one only for an object back under a new id
    /// (`_incarnation_for`). An update matches by logical object and Mist id, never by site; a delete ends the
    /// current incarnation.
    async fn incarnation_for(
        &self,
        operation: &RestoreOperation,
        logical_id: ObjectId,
        action: &RestoreAction,
        object_id: &str,
        site_id: Option<&str>,
    ) -> anyhow::Result<ObjectId> {
        let incarnations = self.store.collection::<ObjectIncarnation>();
        let newest = FindOneOptions::builder()
            .sort(doc! { "ordinal": -1 })
            .build();
        let current = incarnations
            .find_one(doc! { "logical_object_id": logical_id })
            .with_options(newest.clone())
            .await?;
        if action.action == RestoreActionType::Delete
            && let Some(current) = &current
        {
            return Ok(current.id);
        }
        if action.action == RestoreActionType::Update
            && let Some(matching) = incarnations
                .find_one(doc! { "logical_object_id": logical_id, "mist_object_id": object_id })
                .with_options(newest)
                .await?
        {
            return Ok(matching.id);
        }
        let incarnation = ObjectIncarnation {
            id: ObjectId::new(),
            organization_id: operation.organization_id,
            logical_object_id: logical_id,
            mist_object_id: object_id.to_string(),
            site_mist_id: site_id.map(str::to_string),
            ordinal: current.map_or(1, |current| current.ordinal + 1),
            started_at: DateTime::now(),
            ended_at: None,
        };
        incarnations.insert_one(&incarnation).await?;
        Ok(incarnation.id)
    }

    /// Append a version after the newest one, re-reading if another writer took the number (`_insert_next_version`).
    async fn insert_next_version(
        &self,
        logical_id: ObjectId,
        build: impl Fn(&ObjectVersion) -> ObjectVersion,
    ) -> anyhow::Result<ObjectVersion> {
        insert_next_version(&self.store, logical_id, build).await
    }

    // ------------------------------------------------------------------------------------------- closing

    /// Announce a failure every caller already saved, whatever the notification service does (`_notify_failure`).
    async fn notify_failure(&self, operation: &RestoreOperation, reason: &str) {
        if let Err(error) = self
            .notices
            .failed(operation.organization_id, operation.id, reason)
            .await
        {
            tracing::error!(operation = %operation.id, error_type = error_type(&error), "restore_failure_notification_lost");
        }
    }

    /// Run the follow-ups of a persisted success without ever undoing it (`_announce_success`).
    async fn announce_success(&self, operation: &RestoreOperation, compensates: Option<ObjectId>) {
        if let Some(compensated) = compensates {
            let marked = self
                .store
                .collection::<RestoreOperation>()
                .update_one(
                    doc! { "_id": compensated, "organization_id": operation.organization_id },
                    doc! { "$set": {
                        "status": RestoreStatus::Compensated.as_str(), "updated_at": DateTime::now(),
                    } },
                )
                .await;
            if let Err(error) = marked {
                tracing::error!(operation = %operation.id, error_type = error_type(&error.into()), "restore_compensated_mark_failed");
            }
        }
        let applied = operation
            .actions
            .iter()
            .filter(|action| action.status == RestoreActionStatus::Completed)
            .count();
        if let Err(error) = self
            .notices
            .completed(operation.organization_id, operation.id, applied)
            .await
        {
            tracing::error!(operation = %operation.id, error_type = error_type(&error), "restore_completed_notification_lost");
        }
    }

    /// Refuse to report success while a post-restore check is failing (`_fail_verification`).
    async fn fail_verification(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        verification: &VerificationResult,
        compensating: bool,
    ) -> anyhow::Result<()> {
        let failed: Vec<&VerificationCheck> = verification
            .checks
            .iter()
            .filter(|check| check.status == "failed")
            .collect();
        let mut listed = failed
            .iter()
            .take(MAX_REPORTED_CHECKS)
            .map(|check| {
                check
                    .detail
                    .as_deref()
                    .filter(|detail| !detail.is_empty())
                    .unwrap_or(&check.label)
            })
            .collect::<Vec<_>>()
            .join("; ");
        if failed.len() > MAX_REPORTED_CHECKS {
            listed = format!("{listed}; +{} more", failed.len() - MAX_REPORTED_CHECKS);
        }
        let reason = format!("Post-restore verification failed: {listed}");
        operation.status = terminal_failure_status(&operation.actions, compensating);
        operation.preflight_errors.push(reason.clone());
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await?;
        self.notify_failure(operation, &reason).await;
        Ok(())
    }

    /// Close a run that stopped on an error nothing else handled (`_fail_unexpectedly`).
    async fn fail_unexpectedly(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        error: &anyhow::Error,
        compensating: bool,
    ) {
        let reason = match mist_error(error) {
            Some(refusal) => refusal.message.clone(),
            None => format!("Restore worker error ({})", error_type(error)),
        };
        tracing::error!(operation = %operation.id, error_type = error_type(error), "restore_execution_aborted");
        self.close_failed(operation, owned, &reason, compensating)
            .await;
    }

    /// Record a terminal failure and notify exactly once, even while storage or notifications fail (`_close_failed`).
    async fn close_failed(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        reason: &str,
        compensating: bool,
    ) {
        if let Some(first) = mark_unconfirmed(&mut operation.actions, reason) {
            operation.failure_action_order = Some(first);
        }
        operation.status = terminal_failure_status(&operation.actions, compensating);
        operation.preflight_errors.push(reason.to_string());
        operation.completed_at = Some(DateTime::now());
        operation.encrypted_delegated_credential = None;
        operation.delegated_credential_expires_at = None;
        operation.updated_at = DateTime::now();
        match persist(&self.store, owned, operation).await {
            Ok(()) => {}
            Err(error) if error.downcast_ref::<LeaseLost>().is_some() => {
                tracing::warn!(operation = %operation.id, "restore_lease_lost");
                return;
            }
            Err(error) if error.downcast_ref::<OwnershipLost>().is_some() => {
                // Another writer closed the run and notified; a second close would overwrite it.
                tracing::warn!(operation = %operation.id, "restore_ownership_lost");
                return;
            }
            Err(error) => {
                tracing::error!(operation = %operation.id, error_type = error_type(&error), "restore_terminal_state_unsaved");
            }
        }
        self.notify_failure(operation, reason).await;
    }

    /// Remove the delegated credential with a field-scoped write, whatever else failed.
    async fn clear_delegated_credential(&self, operation: &mut RestoreOperation) {
        operation.encrypted_delegated_credential = None;
        operation.delegated_credential_expires_at = None;
        let cleared = self
            .store
            .collection::<RestoreOperation>()
            .update_one(
                doc! { "_id": operation.id },
                doc! { "$set": { "encrypted_delegated_credential": Bson::Null, "delegated_credential_expires_at": Bson::Null } },
            )
            .await;
        if let Err(error) = cleared {
            tracing::error!(operation = %operation.id, error_type = error_type(&error.into()), "restore_credential_clear_failed");
        }
    }

    /// Hand the organization back; an unreleased lease lapses on its own.
    async fn release(&self, operation: &RestoreOperation) {
        if let Err(error) =
            release_lease(&self.store, operation.organization_id, operation.id).await
        {
            tracing::error!(operation = %operation.id, error_type = error_type(&error), "restore_lease_release_failed");
        }
    }

    /// Close a claimed run another restore of the organization is ahead of, before any Mist call, then sign out the
    /// session it will never use (`_refuse_busy_organization`).
    async fn refuse_busy_organization(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        organization: &Organization,
        credential: &str,
    ) {
        self.close_failed(operation, owned, ANOTHER_RESTORE_RUNNING, false)
            .await;
        if owned.lock().await.lost.is_some() {
            return;
        }
        match self.mist.open(credential, organization.cloud_region) {
            Ok(client) => self.mist.close(client).await,
            Err(_) => {
                tracing::error!(operation = %operation.id, error_type = "MistMutationError", "restore_refused_logout_failed");
            }
        }
    }

    /// A preflight check refused at one action before anything was written. The reason goes on the restore and on
    /// that action, and every action is marked skipped, since none ran. Python leaves them pending and names none.
    async fn fail_preflight(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        error: &str,
        order: i64,
    ) -> anyhow::Result<()> {
        operation.status = RestoreStatus::Failed;
        operation.preflight_errors.push(error.to_string());
        for action in &mut operation.actions {
            action.status = RestoreActionStatus::Skipped;
            if action.order == order {
                action.error = Some(error.to_string());
            }
        }
        operation.failure_action_order = Some(order);
        operation.encrypted_delegated_credential = None;
        operation.delegated_credential_expires_at = None;
        operation.completed_at = Some(DateTime::now());
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fail_operation(
        &self,
        operation: &mut RestoreOperation,
        owned: &Owned,
        index: usize,
        message: &str,
        action_failed: bool,
        outcome_unknown: bool,
        compensating: bool,
    ) -> anyhow::Result<()> {
        let action = &mut operation.actions[index];
        if action_failed {
            action.status = RestoreActionStatus::Failed;
            action.outcome_unknown = outcome_unknown;
        }
        action.error = Some(message.to_string());
        operation.failure_action_order = Some(action.order);
        operation.status = terminal_failure_status(&operation.actions, compensating);
        operation.completed_at = Some(DateTime::now());
        operation.encrypted_delegated_credential = None;
        operation.delegated_credential_expires_at = None;
        operation.updated_at = DateTime::now();
        persist(&self.store, owned, operation).await
    }
}

/// A site's device, which only the inventory moves between sites.
pub fn is_device(action: &RestoreAction) -> bool {
    action.scope == ObjectScope::Site && action.object_type == "devices"
}

fn expired() -> anyhow::Error {
    ExecutionError("Delegated Mist administrator credential expired before execution".into()).into()
}

/// Heartbeat on a fixed interval until the run ends or the operation is no longer this worker's
/// (`_beat_until_cancelled`). A failed beat is logged by type and retried on the next interval.
async fn beat_until_stopped(
    store: Store,
    owned: Owned,
    organization_id: ObjectId,
    operation_id: ObjectId,
    interval: Duration,
    ttl: Duration,
) {
    loop {
        tokio::time::sleep(interval).await;
        match heartbeat(&store, &owned, organization_id, operation_id, ttl).await {
            Ok(()) => {}
            Err(error) if error.downcast_ref::<LeaseLost>().is_some() => {
                tracing::warn!(operation = %operation_id, "restore_heartbeat_lease_lost");
                return;
            }
            Err(error) if error.downcast_ref::<OwnershipLost>().is_some() => {
                tracing::warn!(operation = %operation_id, "restore_heartbeat_ownership_lost");
                return;
            }
            Err(error) => {
                tracing::error!(operation = %operation_id, error_type = error_type(&error), "restore_heartbeat_failed");
            }
        }
    }
}

/// Read the written object back before trusting the write (`_read_back`). A write Mist does not show stops the run,
/// already recorded as applied; a delete Mist still shows is unconfirmed.
async fn read_back<M: MistObjects>(
    client: &M,
    organization: &Organization,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    object_id: &str,
    site_id: Option<&str>,
) -> anyhow::Result<Option<Map<String, Value>>> {
    let target = match (&action.action, &action.resulting_mist_id) {
        (RestoreActionType::Create, Some(created)) if !created.is_empty() => created.as_str(),
        _ => object_id,
    };
    let current = client
        .get_current(definition, target, &organization.mist_org_id, site_id)
        .await?;
    if action.action == RestoreActionType::Delete {
        if current.is_some() {
            return Err(MistWriteError {
                outcome_unknown: true,
                ..refused(format!(
                    "{} still exists in Mist after the delete",
                    action.object_name
                ))
            }
            .into());
        }
        return Ok(None);
    }
    match current {
        None => Err(refused(format!(
            "{} was not found in Mist after the write",
            action.object_name
        ))
        .into()),
        some => Ok(some),
    }
}

/// The UUID references a configuration holds, unresolved (`extract_uuid_references`).
pub fn references(configuration: &Map<String, Value>) -> Vec<ObjectReference> {
    uuid_references(configuration)
        .into_iter()
        .map(|(target_mist_id, field_path)| ObjectReference {
            target_mist_id,
            target_type: None,
            target_logical_object_id: None,
            field_path,
        })
        .collect()
}

fn py_int(value: i64) -> Bson {
    i32::try_from(value).map_or(Bson::Int64(value), Bson::Int32)
}

/// Insert the version after the newest one, built from it; a number a concurrent writer took is read again, up to
/// [`RECORD_ATTEMPTS`] times (`_insert_next_version`).
pub async fn insert_next_version(
    store: &Store,
    logical_id: ObjectId,
    build: impl Fn(&ObjectVersion) -> ObjectVersion,
) -> anyhow::Result<ObjectVersion> {
    for attempt in 1..=RECORD_ATTEMPTS {
        let latest = latest_version(store, logical_id)
            .await?
            .ok_or_else(|| refused("Restore target has no source history"))?;
        let version = build(&latest);
        match store
            .collection::<ObjectVersion>()
            .insert_one(&version)
            .await
        {
            Ok(_) => return Ok(version),
            Err(error) if is_duplicate_key(&error) && attempt < RECORD_ATTEMPTS => continue,
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("the last attempt returns")
}

/// Why a run stopped, for the mandatory failure notification (`_failure_reason`).
pub fn failure_reason(operation: &RestoreOperation) -> String {
    operation
        .actions
        .iter()
        .find_map(|action| {
            action
                .error
                .as_deref()
                .filter(|error| !error.is_empty())
                .map(|error| format!("{}: {error}", action.object_name))
        })
        .unwrap_or_else(|| "Restore execution stopped before completing every action".into())
}

/// Remove server fields and rewrite every known regenerated UUID (`prepare_restore_payload`).
pub fn prepare_restore_payload(
    configuration: &Map<String, Value>,
    excluded_fields: &[String],
    id_map: &HashMap<String, String>,
) -> Map<String, Value> {
    configuration
        .iter()
        .filter(|(key, _)| !excluded_fields.contains(key))
        .map(|(key, value)| (key.clone(), rewrite_value(value, id_map)))
        .collect()
}

/// Whether a WxLAN rule is a site's default one, which Mist creates with every new site: the rule at order -1.
pub fn is_default_wxlan_rule(configuration: &Map<String, Value>) -> bool {
    configuration.get("order").and_then(Value::as_f64) == Some(-1.0)
}

/// The default WxLAN rule Mist created on a site this restore recreated, when the action creates the backed-up one
/// and no other action of the restore has written over it yet (`claimed` holds what the others wrote).
async fn mist_default_rule<M: MistObjects>(
    client: &M,
    organization: &Organization,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    site_id: Option<&str>,
    claimed: &HashSet<&str>,
) -> anyhow::Result<Option<Map<String, Value>>> {
    if action.scope != ObjectScope::Site || action.object_type != "wxrules" {
        return Ok(None);
    }
    let backed_up = guardian_core::capture::bson_to_json(&action.protected_configuration);
    if !is_default_wxlan_rule(&backed_up) {
        return Ok(None);
    }
    let rules = client
        .list_objects(definition, &organization.mist_org_id, site_id)
        .await?;
    Ok(rules.into_iter().find(|rule| {
        is_default_wxlan_rule(rule)
            && rule
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty() && !claimed.contains(id))
    }))
}

/// Clear what the live object holds and the target does not: Mist merges a PUT into the object by top-level key, so a
/// field left out keeps its live value, and only `null` removes it. Mist's GET leaves out fields at their default, so
/// a field the target lacks is either at its default or did not exist yet; `null` restores both. Fields Mist manages,
/// and those a restore never writes, are not touched. Nested objects need nothing here: the payload carries each one
/// whole, which replaces the live one.
///
/// `live` is the object as the safety snapshot recorded it, which the check before the write has just confirmed.
pub fn clear_added_fields<'a>(
    payload: &mut Map<String, Value>,
    live: impl IntoIterator<Item = &'a String>,
    definition: &ObjectDefinition,
) {
    for key in live {
        // The registry's read-only fields are all among the excluded ones.
        let managed = definition.restore_excluded_fields.contains(key)
            || definition.ignored_fields.contains(key);
        if !managed && !payload.contains_key(key) {
            payload.insert(key.clone(), Value::Null);
        }
    }
}

/// Recursively rewrite exact identifier values (`rewrite_value`).
pub fn rewrite_value(value: &Value, id_map: &HashMap<String, String>) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, child)| (key.clone(), rewrite_value(child, id_map)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|child| rewrite_value(child, id_map))
                .collect(),
        ),
        Value::String(s) => Value::String(id_map.get(s).unwrap_or(s).clone()),
        other => other.clone(),
    }
}

/// The site and object ids an action addresses once earlier recreations are applied (`remap_target`). A changed
/// site is recorded on the action before anything is written.
pub fn remap_target(
    action: &mut RestoreAction,
    id_map: &HashMap<String, String>,
) -> (Option<String>, String) {
    let site_id = action
        .site_mist_id
        .as_ref()
        .map(|site| id_map.get(site).unwrap_or(site).clone());
    let object_id = id_map
        .get(&action.current_mist_id)
        .unwrap_or(&action.current_mist_id)
        .clone();
    if site_id != action.site_mist_id {
        action.resulting_site_mist_id = site_id.clone();
    }
    (site_id, object_id)
}

// ------------------------------------------------------------------------------------------------- the job

/// The job a reserved restore runs as. Never retried: Celery runs `restores.execute` with `acks_late=False` and no
/// retry, and the queued status is what stops a second delivery from writing again.
pub const EXECUTE_JOB: &str = "restores.execute";

/// What the `restores.execute` job needs.
#[derive(Clone)]
pub struct ExecuteJob {
    pub store: Store,
    pub vault: Vault,
    pub hash: HashKey,
    pub endpoint: crate::mist::MistEndpoint,
    pub queue: guardian_jobs::JobQueue,
    /// The janitor's heartbeat timeout, which the organization lease lasts.
    pub lease_ttl: Duration,
}

/// The `restores.execute` job: run one reserved plan (`tasks/restores.py`'s `execute_restore`).
pub fn execute_handler(context: ExecuteJob) -> guardian_jobs::Handler {
    use futures_util::FutureExt as _;
    Arc::new(move |job, _cancel| {
        let context = context.clone();
        async move {
            let operation_id = job
                .payload
                .get_str("operation_id")
                .ok()
                .and_then(|text| ObjectId::parse_str(text).ok())
                .ok_or_else(|| {
                    guardian_jobs::HandlerError::new("job payload has no operation_id")
                })?;
            let executor = Executor {
                store: context.store.clone(),
                vault: context.vault.clone(),
                hash: context.hash.clone(),
                mist: MistEndpointOpener(context.endpoint.clone()),
                verifier: crate::restore_verification::Verifier {
                    store: context.store.clone(),
                    queue: context.queue.clone(),
                },
                notices: StoredNotices(context.store.clone()),
                heartbeat_interval: HEARTBEAT_INTERVAL,
                lease_ttl: context.lease_ttl,
            };
            executor
                .execute(operation_id)
                .await
                .map(|_| ())
                .map_err(|error| guardian_jobs::HandlerError::new(error.to_string()))
        }
        .boxed()
    })
}
