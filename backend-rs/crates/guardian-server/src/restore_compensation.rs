//! The compensating plan of a partly applied restore (`RestoreCompensationService` in
//! `services/restore_compensation.py`): every write that reached Mist, or may have, inverted from the pre-restore
//! safety snapshot, newest first. The snapshot capture and the checks the executor runs before each reversal are in
//! `src/restore_safety.rs`.

use crate::approvals::{Approvals, plan_hash};
use crate::restore_authorization::unavailable_secret_errors;
use crate::restore_executor::{load_or_build_state, save_state};
use crate::restore_safety::payload_id_map;
use crate::restores::{possibly_applied, unconfirmed_write};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt as _;
use guardian_core::canonical::canonical_json;
use guardian_core::capture::bson_to_json;
use guardian_core::fingerprint::{
    at_path, find_unavailable_secrets, format_secret_path, is_mask, without_paths,
};
use guardian_core::registry::get_definition;
use guardian_core::secrets::{is_protected, reveal_configuration};
use guardian_core::vault::Vault;
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionReason, RestoreActionStatus, RestoreActionType, RestoreOperation,
    RestoreOperationStateRecord, RestoreStatus, SafetySnapshotEntry,
};
use guardian_store::documents::snapshot::ObjectVersion;
use guardian_store::{Store, StoredDocument};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

pub const NO_COMPENSATION: &str = "No compensating plan has been created for this restore";

/// `RestoreCompensationError`: a compensating plan cannot be built; answered 409.
#[derive(Debug, thiserror::Error)]
pub enum CompensationError {
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Store(#[from] anyhow::Error),
}

impl From<mongodb::error::Error> for CompensationError {
    fn from(error: mongodb::error::Error) -> Self {
        Self::Store(error.into())
    }
}

fn refused(message: impl Into<String>) -> CompensationError {
    CompensationError::Refused(message.into())
}

/// `validate_action_capabilities`: one preflight error per action the registry cannot perform.
pub fn validate_action_capabilities(actions: &[RestoreAction]) -> Vec<String> {
    actions
        .iter()
        .filter(|action| {
            get_definition(action.scope.as_str(), &action.object_type).is_none_or(|definition| {
                !match action.action {
                    RestoreActionType::Create => definition.create_supported,
                    RestoreActionType::Update => definition.update_supported,
                    RestoreActionType::Delete => definition.delete_supported,
                }
            })
        })
        .map(|action| {
            format!(
                "{}: {} is not supported for {}:{}",
                action.object_name,
                action.action.as_str(),
                action.scope.as_str(),
                action.object_type
            )
        })
        .collect()
}

/// `_usable_secret`: a concrete, non-empty value that is not itself a mask.
fn usable_secret(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.is_empty() && !is_mask(text),
        Some(_) => true,
    }
}

/// `_remapped`: rewrite replaced ids as the executor's payload does, leaving each protected secret as stored.
fn remapped(value: &Bson, id_map: &HashMap<String, String>) -> Bson {
    if is_protected(value) {
        return value.clone();
    }
    match value {
        Bson::Document(document) => Bson::Document(
            document
                .iter()
                .map(|(key, child)| (key.clone(), remapped(child, id_map)))
                .collect(),
        ),
        Bson::Array(items) => {
            Bson::Array(items.iter().map(|child| remapped(child, id_map)).collect())
        }
        Bson::String(text) => Bson::String(id_map.get(text).unwrap_or(text).clone()),
        other => other.clone(),
    }
}

/// `_sent_payload`: the payload the executor sent for one applied action, still protected. `None` for a type the
/// registry no longer supports, which leaves the reversal nothing to compare.
pub fn sent_payload(operation: &RestoreOperation, action: &RestoreAction) -> Option<Document> {
    let definition = get_definition(action.scope.as_str(), &action.object_type)?;
    let created: HashMap<String, String> = operation
        .actions
        .iter()
        .filter(|earlier| {
            earlier.order < action.order && earlier.action == RestoreActionType::Create
        })
        .filter_map(|earlier| {
            earlier
                .resulting_mist_id
                .clone()
                .map(|resulting| (earlier.current_mist_id.clone(), resulting))
        })
        .collect();
    let rewrites = payload_id_map(action, &created);
    Some(
        action
            .protected_configuration
            .iter()
            .filter(|(key, _)| !definition.restore_excluded_fields.contains(key))
            .map(|(key, value)| (key.clone(), remapped(value, &rewrites)))
            .collect(),
    )
}

/// `_plan_header`: what a compensation reverses, counting only the writes that may never have reached Mist.
pub fn plan_header(operation_id: ObjectId, actions: &[RestoreAction]) -> String {
    let unconfirmed = actions
        .iter()
        .filter(|action| action.outcome_unknown)
        .count();
    let lead = format!(
        "Compensating plan for restore {}: reverses {}",
        operation_id.to_hex(),
        actions.len()
    );
    if unconfirmed == 0 {
        format!("{lead} applied actions in reverse dependency order")
    } else {
        format!(
            "{lead} actions in reverse dependency order; {unconfirmed} of them may never have been applied"
        )
    }
}

fn non_empty(value: Option<&String>) -> Option<&String> {
    value.filter(|text| !text.is_empty())
}

/// What the compensations already planned for a restore leave for the next planning (`_Earlier`).
#[derive(Default)]
struct Earlier {
    reusable: Option<RestoreOperation>,
    stale: Vec<ObjectId>,
    already_reversed: HashSet<i64>,
}

/// The inverse actions of one restore, and what must be said about them before they run (`_Reversal`).
#[derive(Default)]
struct Reversal {
    actions: Vec<RestoreAction>,
    follow_ups: Vec<String>,
}

/// `RestoreCompensationService`.
pub struct Compensation<'a> {
    pub store: &'a Store,
    pub vault: &'a Vault,
}

impl Compensation<'_> {
    async fn load(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> anyhow::Result<Option<RestoreOperation>> {
        Ok(self
            .store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": operation_id, "organization_id": organization_id })
            .await?)
    }

    /// `create_compensation_plan`: plan the reversal of every write a failed restore applied that no earlier
    /// compensation undid. A compensation still awaiting review is returned rather than planned twice, and none is
    /// planned while one is queued or running.
    pub async fn create_plan(
        &self,
        operation: &RestoreOperation,
        requested_by: ObjectId,
    ) -> Result<RestoreOperation, CompensationError> {
        if operation.status != RestoreStatus::CompensationAvailable {
            return Err(refused("This restore has nothing to compensate"));
        }
        let mut state = load_or_build_state(self.store, operation).await?;
        if !state.stored || state.safety_snapshot.is_empty() {
            return Err(refused(
                "No safety snapshot was captured for this restore, so it cannot be reversed automatically",
            ));
        }
        let earlier = self
            .earlier_compensations(operation.organization_id, operation.id)
            .await?;
        if let Some(reusable) = earlier.reusable {
            self.retire_stale(operation.organization_id, &earlier.stale, reusable.id)
                .await?;
            return Ok(reusable);
        }
        let reversal = self
            .reverse(operation, &state.safety_snapshot, &earlier.already_reversed)
            .await?;
        let actions = reversal.actions;
        let mut warnings = vec![plan_header(operation.id, &actions)];
        warnings.extend(reversal.follow_ups);
        // A compensation keeps a masked secret on purpose when no stored version can supply one, so it is exactly
        // the plan most likely to carry one into authorization.
        let mut preflight_errors = validate_action_capabilities(&actions);
        preflight_errors.extend(unavailable_secret_errors(&actions, self.vault));
        let now = DateTime::now();
        let compensation = RestoreOperation {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            organization_id: operation.organization_id,
            requested_by,
            mode: operation.mode,
            include_dependencies: false,
            requested_version_ids: Vec::new(),
            baseline_snapshot_id: None,
            superseded_by: None,
            target_at: operation.target_at,
            status: RestoreStatus::Planned,
            actions,
            warnings,
            preflight_errors,
            credential_actor: None,
            encrypted_delegated_credential: None,
            delegated_credential_expires_at: None,
            started_at: None,
            completed_at: None,
            failure_action_order: None,
            task_id: None,
            dismissed_at: None,
            dismissed_by: None,
        };
        self.store
            .collection::<RestoreOperation>()
            .insert_one(&compensation)
            .await?;
        let mut record = load_or_build_state(self.store, &compensation).await?;
        record.record.compensates_operation_id = Some(operation.id);
        save_state(self.store, &mut record).await?;
        state.record.compensation_operation_id = Some(compensation.id);
        save_state(self.store, &mut state).await?;
        self.retire_stale(operation.organization_id, &earlier.stale, compensation.id)
            .await?;
        Ok(compensation)
    }

    /// `compensations_of`: every compensation planned for this operation, oldest first.
    async fn compensations_of(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> anyhow::Result<Vec<RestoreOperationStateRecord>> {
        Ok(self
            .store
            .collection::<RestoreOperationStateRecord>()
            .find(doc! { "organization_id": organization_id, "compensates_operation_id": operation_id })
            .sort(doc! { "created_at": 1 })
            .await?
            .try_collect()
            .await?)
    }

    /// `_earlier_compensations`, newest first: a planned one still hashing as reviewed is reused, every other
    /// planned one is stale, one queued or running refuses, and the reversals finished ones completed are left out.
    async fn earlier_compensations(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> Result<Earlier, CompensationError> {
        let mut earlier = Earlier::default();
        for state in self
            .compensations_of(organization_id, operation_id)
            .await?
            .into_iter()
            .rev()
        {
            let Some(plan) = self.load(organization_id, state.operation_id).await? else {
                continue;
            };
            if plan.status == RestoreStatus::Planned {
                if earlier.reusable.is_none() && state.plan_hash == plan_hash(&plan.actions)? {
                    earlier.reusable = Some(plan);
                } else {
                    earlier.stale.push(state.operation_id);
                }
                continue;
            }
            if earlier.reusable.is_some() {
                continue;
            }
            if matches!(plan.status, RestoreStatus::Queued | RestoreStatus::Running) {
                return Err(refused(
                    "A compensation of this restore is already queued or running",
                ));
            }
            earlier.already_reversed.extend(
                plan.actions
                    .iter()
                    .filter(|action| action.status == RestoreActionStatus::Completed)
                    .filter_map(|action| action.compensates_action_order),
            );
        }
        Ok(earlier)
    }

    /// `_retire_stale`: supersede compensations that can no longer run once their replacement is linked, and
    /// invalidate the approval each held. A failed invalidation never hides the replacement.
    async fn retire_stale(
        &self,
        organization_id: ObjectId,
        stale: &[ObjectId],
        replacement_id: ObjectId,
    ) -> anyhow::Result<()> {
        for &stale_id in stale {
            let retired = self
                .store
                .raw(RestoreOperation::COLLECTION)
                .update_one(
                    doc! {
                        "_id": stale_id,
                        "organization_id": organization_id,
                        "status": RestoreStatus::Planned.as_str(),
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
                .await?;
            if retired.modified_count != 1 {
                tracing::warn!(operation = %stale_id, "restore_compensation_not_superseded");
                continue;
            }
            if let Err(error) = Approvals::new(self.store)
                .invalidate_superseded(organization_id, stale_id)
                .await
            {
                tracing::warn!(operation = %stale_id, error = %error, "restore_compensation_approval_not_invalidated");
            }
        }
        Ok(())
    }

    /// `_reverse`: invert every write that reached Mist, or may have, newest first. A write that cannot be targeted
    /// safely becomes a manual follow-up; an applied write never read back is held to the payload it sent.
    async fn reverse(
        &self,
        operation: &RestoreOperation,
        safety_snapshot: &[SafetySnapshotEntry],
        already_reversed: &HashSet<i64>,
    ) -> Result<Reversal, CompensationError> {
        let snapshot: HashMap<i64, &SafetySnapshotEntry> = safety_snapshot
            .iter()
            .map(|entry| (entry.order, entry))
            .collect();
        let mut reversible: Vec<&RestoreAction> = operation
            .actions
            .iter()
            .filter(|action| possibly_applied(action) && !already_reversed.contains(&action.order))
            .collect();
        reversible.sort_by_key(|action| std::cmp::Reverse(action.order));
        if reversible.is_empty() {
            return Err(refused(if already_reversed.is_empty() {
                "This restore applied no changes, so there is nothing to reverse"
            } else {
                "Every change this restore applied has already been reversed"
            }));
        }
        let mut reversal = Reversal::default();
        for action in reversible {
            let unconfirmed = unconfirmed_write(action);
            if unconfirmed && action.action == RestoreActionType::Create {
                // Mist never returned an id, so there is nothing to target without guessing.
                reversal.follow_ups.push(format!(
                    "{} may have been created in Mist before the worker lost contact; check for it and delete it manually if it exists",
                    action.object_name
                ));
                continue;
            }
            let Some(entry) = snapshot.get(&action.order) else {
                return Err(refused(format!(
                    "{} has no safety snapshot entry, so it cannot be reversed",
                    action.object_name
                )));
            };
            let mut written = None;
            if unconfirmed && action.action == RestoreActionType::Update {
                reversal.follow_ups.push(format!(
                    "{} was not confirmed, so its reversal cannot check for changes made since",
                    action.object_name
                ));
            } else if action.status == RestoreActionStatus::Completed
                && action.action != RestoreActionType::Delete
                && action.applied_hash.is_none()
            {
                // Mist accepted the write but it was never read back: its reversal is held to what it sent.
                written = sent_payload(operation, action);
            }
            let order = i64::try_from(reversal.actions.len()).unwrap_or(i64::MAX);
            reversal
                .actions
                .push(self.invert(action, entry, order, written).await?);
        }
        if reversal.actions.is_empty() {
            return Err(refused(reversal.follow_ups.join("; ")));
        }
        Ok(reversal)
    }

    /// `_describes`: whether the stored version is the object the snapshot recorded, field by field, leaving out
    /// only the exact locations Mist masked and only where the stored version holds a usable secret there.
    fn describes(
        &self,
        entry: &SafetySnapshotEntry,
        action: &RestoreAction,
        stored: &ObjectVersion,
    ) -> bool {
        let Some(definition) = get_definition(action.scope.as_str(), &action.object_type) else {
            return false;
        };
        let (Ok(live), Ok(plaintext)) = (
            reveal_configuration(&entry.configuration, self.vault),
            reveal_configuration(&stored.configuration, self.vault),
        ) else {
            tracing::warn!(version = %stored.id, "cannot confirm a stored version against its safety snapshot: its secrets do not decrypt");
            return false;
        };
        let (live, plaintext) = (
            Value::Object(bson_to_json(&live)),
            Value::Object(bson_to_json(&plaintext)),
        );
        let masked = find_unavailable_secrets(&live, &definition.sensitive_fields);
        let mut unsourced: Vec<String> = masked
            .iter()
            .filter(|path| !usable_secret(at_path(&plaintext, path)))
            .map(|path| format_secret_path(path))
            .collect();
        if !unsourced.is_empty() {
            unsourced.sort();
            tracing::warn!(version = %stored.id, masked = %unsourced.join(", "), "stored version cannot supply the masked secrets, so the live snapshot is kept");
            return false;
        }
        let normalized = |value: &Value| match without_paths(value, &masked) {
            Value::Object(map) => canonical_json(&map, &definition.ignored_fields),
            _ => canonical_json(&Map::new(), &definition.ignored_fields),
        };
        normalized(&live) == normalized(&plaintext)
    }

    /// `_invert`: the single action that undoes one applied action.
    async fn invert(
        &self,
        action: &RestoreAction,
        entry: &SafetySnapshotEntry,
        order: i64,
        written: Option<Document>,
    ) -> anyhow::Result<RestoreAction> {
        let unconfirmed = unconfirmed_write(action);
        let mut configuration = entry.configuration.clone();
        let source_version_id = entry.pre_version_id.unwrap_or(action.source_version_id);
        if let Some(pre_version_id) = entry.pre_version_id {
            let stored = self
                .store
                .collection::<ObjectVersion>()
                .find_one(doc! { "_id": pre_version_id })
                .await?;
            // The stored version is where a secret Mist masked on read still exists.
            if let Some(stored) = stored.filter(|stored| self.describes(entry, action, stored)) {
                configuration = stored.configuration;
            }
        }
        let current = || {
            non_empty(action.resulting_mist_id.as_ref())
                .unwrap_or(&action.current_mist_id)
                .clone()
        };
        let (inverse, target) = match action.action {
            RestoreActionType::Create => {
                configuration = Document::new();
                (RestoreActionType::Delete, current())
            }
            RestoreActionType::Update => (RestoreActionType::Update, current()),
            RestoreActionType::Delete => {
                (RestoreActionType::Create, action.current_mist_id.clone())
            }
        };
        Ok(RestoreAction {
            logical_object_id: action.logical_object_id,
            source_version_id,
            baseline_version_id: None,
            order,
            action: inverse,
            scope: action.scope,
            object_type: action.object_type.clone(),
            object_name: action.object_name.clone(),
            current_mist_id: target,
            // Under a site this restore recreated, the object lives at the new site.
            site_mist_id: non_empty(action.resulting_site_mist_id.as_ref())
                .or(action.site_mist_id.as_ref())
                .cloned(),
            protected_configuration: configuration,
            // What the restore wrote is all its reversal may replace.
            expected_current_hash: if inverse == RestoreActionType::Create || unconfirmed {
                None
            } else {
                action.applied_hash.clone()
            },
            depends_on: Vec::new(),
            reference_remap: Default::default(),
            reason: RestoreActionReason::Restore,
            status: RestoreActionStatus::Pending,
            resulting_mist_id: None,
            error: None,
            // Only a write that may never have happened leaves its reversal's target uncertain.
            outcome_unknown: unconfirmed,
            compensates_action_order: Some(action.order),
            applied_hash: None,
            written_configuration: written,
            resulting_site_mist_id: None,
        })
    }

    /// `compensation_for`: the compensating plan linked to this restore, else the newest one planned for it.
    pub async fn compensation_for(
        &self,
        operation: &RestoreOperation,
    ) -> anyhow::Result<Option<RestoreOperation>> {
        let records = self.store.collection::<RestoreOperationStateRecord>();
        let mut found = None;
        if let Some(linked) = records
            .find_one(
                doc! { "organization_id": operation.organization_id, "operation_id": operation.id },
            )
            .await?
            .and_then(|source| source.compensation_operation_id)
        {
            found = records
                .find_one(
                    doc! { "organization_id": operation.organization_id, "operation_id": linked },
                )
                .await?;
        }
        if found.is_none() {
            found = records
                .find_one(doc! {
                    "organization_id": operation.organization_id,
                    "compensates_operation_id": operation.id,
                })
                .sort(doc! { "created_at": -1 })
                .await?;
        }
        match found {
            Some(state) => {
                self.load(operation.organization_id, state.operation_id)
                    .await
            }
            None => Ok(None),
        }
    }
}
