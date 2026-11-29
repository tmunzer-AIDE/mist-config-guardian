//! Two-person restore approvals (`services/approvals.py`): the digests that bind an approval to the plan an
//! administrator reviewed, the organization policy that decides when one is needed, and the stored request's
//! lifecycle (open, reopen, decide, refresh, expire).

use crate::notifications::{self, Emit};
use anyhow::Context as _;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::pyjson::{KeyOrder, write_bson};
use guardian_core::secrets::{is_protected, protected_fingerprint};
use guardian_store::documents::approval::{
    ApprovalPolicy, ApprovalRule, ApprovalStatus, RestoreApproval, TriggeredRule,
};
use guardian_store::documents::notification::{
    NotificationKind, NotificationSeverity, NotificationTarget,
};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionReason, RestoreActionType, RestoreMode, RestoreOperation,
    RestoreStatus,
};
use guardian_store::documents::snapshot::ObjectScope;
use guardian_store::{Store, StoredDocument};
use sha2::{Digest, Sha256};

/// How many object types a plan summary names before it counts the rest.
const MAX_SUMMARY_TYPES: usize = 4;

pub const APPROVAL_NOT_FOUND: &str = "Approval request not found";
/// The warning a prepared plan carries when its draft's approval did not follow it.
pub const APPROVAL_NOT_CARRIED: &str = "The fresh backup changed what this restore would do, so the approval of the earlier plan does not apply; request approval for this plan";
pub const SELF_APPROVAL: &str = "The requester cannot approve or reject their own restore request";
pub const NOT_AWAITING: &str = "This restore plan is no longer awaiting approval";
pub const REJECTED_PLAN: &str =
    "This restore plan was rejected; create a new plan to request approval again";
pub const CHANGED_WHILE_DECIDING: &str =
    "This approval request changed while it was being decided; review it again";

/// Why an approval cannot be created or decided (`ApprovalError`). Self-approval is its own kind.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("{0}")]
    Refused(String),
    #[error("{SELF_APPROVAL}")]
    SelfApproval,
    #[error(transparent)]
    Store(#[from] anyhow::Error),
}

impl From<mongodb::error::Error> for ApprovalError {
    fn from(error: mongodb::error::Error) -> Self {
        Self::Store(error.into())
    }
}

type Result<T, E = ApprovalError> = std::result::Result<T, E>;

/// `CarryOutcome`: what became of a draft's approval when its plan was prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carry {
    Carried,
    NotCarried,
    NoApproval,
}

/// `_digest`: SHA-256 over `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
/// default=str)`.
fn digest(value: &Bson) -> anyhow::Result<String> {
    let mut text = String::new();
    write_bson(&python_str(value), KeyOrder::Sorted, &|_| false, &mut text)
        .context("a restore payload holds a value JSON cannot carry")?;
    Ok(hex::encode(Sha256::digest(text.as_bytes())))
}

/// `default=str`: what `json.dumps` writes for the BSON values PyMongo decodes to types JSON has no form for, as
/// the text `str()` gives them.
fn python_str(value: &Bson) -> Bson {
    match value {
        Bson::Document(map) => Bson::Document(
            map.iter()
                .map(|(key, child)| (key.clone(), python_str(child)))
                .collect(),
        ),
        Bson::Array(items) => Bson::Array(items.iter().map(python_str).collect()),
        Bson::ObjectId(id) => Bson::String(id.to_hex()),
        Bson::DateTime(moment) => Bson::String(python_datetime_str(*moment)),
        other => other.clone(),
    }
}

/// `str()` of the timezone-aware UTC `datetime` PyMongo decodes a BSON date to: microseconds only when nonzero.
fn python_datetime_str(moment: bson::DateTime) -> String {
    let Some(at) = chrono::DateTime::from_timestamp_millis(moment.timestamp_millis()) else {
        return moment.to_string();
    };
    let micros = at.timestamp_subsec_micros();
    let fraction = if micros == 0 {
        String::new()
    } else {
        format!(".{micros:06}")
    };
    format!("{}{fraction}+00:00", at.format("%Y-%m-%d %H:%M:%S"))
}

/// `payload_digest`'s `stable`: a protected secret stands for its fingerprint, or its ciphertext when it has none.
fn stable(value: &Bson) -> Bson {
    match value {
        Bson::Document(map) if is_protected(value) => match protected_fingerprint(value) {
            Some(fingerprint) => Bson::Document(doc! { "$fingerprint": fingerprint }),
            None => Bson::Document(
                doc! { "$encrypted": map.get("$encrypted").cloned().unwrap_or(Bson::Null) },
            ),
        },
        Bson::Document(map) => Bson::Document(
            map.iter()
                .map(|(key, child)| (key.clone(), stable(child)))
                .collect(),
        ),
        Bson::Array(items) => Bson::Array(items.iter().map(stable).collect()),
        other => other.clone(),
    }
}

/// `payload_digest`: a protected configuration digested without its ciphertext, which changes on every planning.
pub fn payload_digest(configuration: &Document) -> anyhow::Result<String> {
    digest(&stable(&Bson::Document(configuration.clone())))
}

fn text(value: &str) -> Bson {
    Bson::String(value.to_string())
}

fn optional(value: Option<&str>) -> Bson {
    value.map_or(Bson::Null, text)
}

/// `compute_plan_hash`: what was reviewed, action by action in plan order, without execution progress.
pub fn plan_hash(actions: &[RestoreAction]) -> anyhow::Result<String> {
    let mut ordered: Vec<&RestoreAction> = actions.iter().collect();
    ordered.sort_by_key(|action| action.order);
    let mut rows = Vec::with_capacity(ordered.len());
    for action in ordered {
        let mut row = vec![
            Bson::Int64(action.order),
            text(&action.logical_object_id.to_hex()),
            text(action.action.as_str()),
            text(&action.source_version_id.to_hex()),
            optional(action.expected_current_hash.as_deref()),
            text(&action.current_mist_id),
            optional(action.site_mist_id.as_deref()),
            text(action.reason.as_str()),
            text(&payload_digest(&action.protected_configuration)?),
        ];
        if let Some(written) = &action.written_configuration {
            row.push(text(&payload_digest(written)?));
        }
        if !action.reference_remap.is_empty() {
            let mut pairs: Vec<(&String, &String)> = action.reference_remap.iter().collect();
            pairs.sort();
            row.push(Bson::Array(
                pairs
                    .into_iter()
                    .map(|(from, to)| Bson::Array(vec![text(from), text(to)]))
                    .collect(),
            ));
        }
        rows.push(Bson::Array(row));
    }
    digest(&Bson::Array(rows))
}

/// `datetime.isoformat()` of an aware UTC instant: microseconds only when there are any, then `+00:00`.
fn python_isoformat(moment: DateTime) -> String {
    let at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(moment.timestamp_millis())
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MIN_UTC);
    if at.timestamp_subsec_micros() == 0 {
        at.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        at.format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
    }
}

/// `compute_intent_hash`: what was asked for, which a fresh backup does not change. The requester is left out.
pub fn intent_hash(operation: &RestoreOperation) -> anyhow::Result<String> {
    let mut versions: Vec<String> = operation
        .requested_version_ids
        .iter()
        .map(|id| id.to_hex())
        .collect();
    versions.sort();
    digest(&Bson::Document(doc! {
        "organization_id": operation.organization_id.to_hex(),
        "requested_version_ids": versions,
        "mode": operation.mode.as_str(),
        "target_at": python_isoformat(operation.target_at),
    }))
}

/// `compute_action_signature`: which objects the plan changes and how, without the backup-specific details.
pub fn action_signature(actions: &[RestoreAction]) -> anyhow::Result<String> {
    let mut rows: Vec<[String; 4]> = actions
        .iter()
        .map(|action| {
            let source = if action.reason == RestoreActionReason::ReferenceRewrite
                || action.action == RestoreActionType::Delete
            {
                String::new()
            } else {
                action.source_version_id.to_hex()
            };
            [
                action.logical_object_id.to_hex(),
                action.action.as_str().to_string(),
                source,
                action.reason.as_str().to_string(),
            ]
        })
        .collect();
    rows.sort();
    digest(&Bson::Array(
        rows.into_iter()
            .map(|row| Bson::Array(row.into_iter().map(Bson::String).collect()))
            .collect(),
    ))
}

/// `evaluate_approval_policy`: every rule the plan triggers, in declaration order.
pub fn evaluate_policy(
    policy: &ApprovalPolicy,
    actions: &[RestoreAction],
    mode: RestoreMode,
) -> Vec<TriggeredRule> {
    if !policy.enabled || actions.is_empty() {
        return Vec::new();
    }
    let mut triggered = Vec::new();
    let organization_scoped = actions
        .iter()
        .filter(|action| action.scope == ObjectScope::Org)
        .count();
    if policy.require_for_organization_scope && organization_scoped > 0 {
        triggered.push(TriggeredRule {
            rule: ApprovalRule::OrganizationScope,
            detail: format!("{organization_scoped} organization-scope objects are affected"),
        });
    }
    let deletes = actions
        .iter()
        .filter(|action| action.action == RestoreActionType::Delete)
        .count();
    if policy.require_for_exact_deletes && mode == RestoreMode::Exact && deletes > 0 {
        triggered.push(TriggeredRule {
            rule: ApprovalRule::ExactModeDeletes,
            detail: format!("Exact mode deletes {deletes} objects"),
        });
    }
    if let Some(threshold) = policy.object_count_threshold
        && i64::try_from(actions.len()).unwrap_or(i64::MAX) > threshold
    {
        triggered.push(TriggeredRule {
            rule: ApprovalRule::ObjectCountThreshold,
            detail: format!(
                "{} objects exceed the threshold of {threshold}",
                actions.len()
            ),
        });
    }
    let sensitive_types: Vec<String> = policy
        .sensitive_object_types
        .iter()
        .map(|item| item.to_lowercase())
        .collect();
    let mut sensitive: Vec<&str> = actions
        .iter()
        .map(|action| action.object_type.as_str())
        .filter(|object_type| sensitive_types.contains(&object_type.to_lowercase()))
        .collect();
    sensitive.sort_unstable();
    sensitive.dedup();
    if !sensitive.is_empty() {
        triggered.push(TriggeredRule {
            rule: ApprovalRule::SensitiveObjectType,
            detail: format!("Sensitive object types: {}", sensitive.join(", ")),
        });
    }
    triggered
}

/// `plan_summary`: the plan in one line for approval queues and notifications.
pub fn plan_summary(operation: &RestoreOperation) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for action in &operation.actions {
        match counts
            .iter_mut()
            .find(|(object_type, _)| *object_type == action.object_type)
        {
            Some((_, count)) => *count += 1,
            None => counts.push((&action.object_type, 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let mut listed = counts
        .iter()
        .take(MAX_SUMMARY_TYPES)
        .map(|(object_type, count)| format!("{count} {object_type}"))
        .collect::<Vec<_>>()
        .join(", ");
    if counts.len() > MAX_SUMMARY_TYPES {
        listed = format!("{listed}, +{} more", counts.len() - MAX_SUMMARY_TYPES);
    }
    let mode = if operation.mode == RestoreMode::Exact {
        "exact"
    } else {
        "non-destructive"
    };
    if listed.is_empty() {
        format!("{mode} restore with no actions")
    } else {
        format!("{} actions ({mode}): {listed}", operation.actions.len())
    }
}

/// `delete_count`: the deletes a plan performs.
pub fn delete_count(operation: &RestoreOperation) -> i64 {
    let deletes = operation
        .actions
        .iter()
        .filter(|action| action.action == RestoreActionType::Delete)
        .count();
    i64::try_from(deletes).unwrap_or(i64::MAX)
}

fn count(operation: &RestoreOperation) -> i64 {
    i64::try_from(operation.actions.len()).unwrap_or(i64::MAX)
}

fn hours_from_now(hours: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() + hours * 3_600_000)
}

/// Who asks for or decides an approval.
pub struct Member<'a> {
    pub id: ObjectId,
    pub email: &'a str,
}

/// The organization-scoped approval store and the lifecycle around it (`ApprovalService`).
pub struct Approvals<'a> {
    store: &'a Store,
}

impl<'a> Approvals<'a> {
    pub fn new(store: &'a Store) -> Self {
        Self { store }
    }

    async fn find(
        &self,
        organization_id: ObjectId,
        approval_id: ObjectId,
    ) -> Result<Option<RestoreApproval>> {
        Ok(self
            .store
            .collection::<RestoreApproval>()
            .find_one(doc! { "_id": approval_id, "organization_id": organization_id })
            .await?)
    }

    async fn find_for(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> Result<Option<RestoreApproval>> {
        Ok(self
            .store
            .collection::<RestoreApproval>()
            .find_one(
                doc! { "restore_operation_id": operation_id, "organization_id": organization_id },
            )
            .await?)
    }

    /// `load_plan`: one organization-scoped restore plan.
    pub async fn load_plan(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> Result<Option<RestoreOperation>> {
        Ok(self
            .store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": operation_id, "organization_id": organization_id })
            .await?)
    }

    /// Beanie's `save` after `touch()`: the whole document replaced, with a fresh `updated_at`.
    async fn save(&self, approval: &mut RestoreApproval) -> Result<()> {
        approval.updated_at = DateTime::now();
        self.store
            .collection::<RestoreApproval>()
            .replace_one(doc! { "_id": approval.id }, &*approval)
            .await?;
        Ok(())
    }

    /// `request`: open, or return, the approval bound to this plan.
    pub async fn request(
        &self,
        organization: &Organization,
        operation: &RestoreOperation,
        requester: &Member<'_>,
    ) -> Result<RestoreApproval> {
        if operation.status != RestoreStatus::Planned {
            return Err(ApprovalError::Refused(NOT_AWAITING.into()));
        }
        let policy = &organization.approval_policy;
        let triggered = evaluate_policy(policy, &operation.actions, operation.mode);
        let plan = plan_hash(&operation.actions)?;
        if let Some(existing) = self.for_operation(operation).await? {
            return self
                .reopen(existing, policy, triggered, plan, operation, requester)
                .await;
        }
        let now = DateTime::now();
        let approval = RestoreApproval {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            organization_id: organization.id,
            restore_operation_id: operation.id,
            requested_by: requester.id,
            requested_by_email: requester.email.to_string(),
            plan_hash: plan,
            intent_hash: Some(intent_hash(operation)?),
            action_signature: Some(action_signature(&operation.actions)?),
            triggered_rules: triggered,
            status: ApprovalStatus::Pending,
            decided_by: None,
            decided_by_email: None,
            decided_at: None,
            decision_reason: None,
            expires_at: hours_from_now(policy.expiry_hours),
            summary: plan_summary(operation),
            object_count: count(operation),
            delete_count: delete_count(operation),
        };
        self.store
            .collection::<RestoreApproval>()
            .insert_one(&approval)
            .await?;
        self.announce(&approval).await?;
        Ok(approval)
    }

    /// `_reopen`: an expired or invalidated request opened again, as a new request by whoever asked.
    async fn reopen(
        &self,
        mut approval: RestoreApproval,
        policy: &ApprovalPolicy,
        triggered: Vec<TriggeredRule>,
        plan: String,
        operation: &RestoreOperation,
        requester: &Member<'_>,
    ) -> Result<RestoreApproval> {
        match approval.status {
            ApprovalStatus::Pending | ApprovalStatus::Approved => return Ok(approval),
            ApprovalStatus::Rejected => return Err(ApprovalError::Refused(REJECTED_PLAN.into())),
            ApprovalStatus::Expired | ApprovalStatus::Invalidated => {}
        }
        approval.status = ApprovalStatus::Pending;
        approval.requested_by = requester.id;
        approval.requested_by_email = requester.email.to_string();
        approval.plan_hash = plan;
        approval.intent_hash = Some(intent_hash(operation)?);
        approval.action_signature = Some(action_signature(&operation.actions)?);
        approval.triggered_rules = triggered;
        approval.decided_by = None;
        approval.decided_by_email = None;
        approval.decided_at = None;
        approval.decision_reason = None;
        approval.expires_at = hours_from_now(policy.expiry_hours);
        approval.summary = plan_summary(operation);
        approval.object_count = count(operation);
        approval.delete_count = delete_count(operation);
        self.save(&mut approval).await?;
        self.announce(&approval).await?;
        Ok(approval)
    }

    /// `decide`: a second administrator's decision, refused to the requester and on a request no longer pending.
    pub async fn decide(
        &self,
        organization_id: ObjectId,
        approval_id: ObjectId,
        decider: &Member<'_>,
        approved: bool,
        reason: Option<String>,
    ) -> Result<RestoreApproval> {
        let Some(mut approval) = self.get(organization_id, approval_id).await? else {
            return Err(ApprovalError::Refused(APPROVAL_NOT_FOUND.into()));
        };
        refuse_undecidable(&approval, decider)?;
        let status = if approved {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Rejected
        };
        let decided_at = DateTime::now();
        // One conditional write: of two administrators deciding at once, the first decision stands. The requester
        // is checked again in it, because a request reopened by the decider since the read is no longer theirs.
        let result = self
            .store
            .collection::<RestoreApproval>()
            .update_one(
                doc! {
                    "_id": approval.id,
                    "organization_id": approval.organization_id,
                    "status": ApprovalStatus::Pending.as_str(),
                    "requested_by": { "$ne": decider.id },
                },
                doc! { "$set": {
                    "status": status.as_str(),
                    "decided_by": decider.id,
                    "decided_by_email": decider.email,
                    "decided_at": decided_at,
                    "decision_reason": reason.clone(),
                    "updated_at": DateTime::now(),
                } },
            )
            .await?;
        if result.matched_count != 1 {
            if let Some(stored) = self.find(organization_id, approval_id).await? {
                refuse_undecidable(&stored, decider)?;
            }
            return Err(ApprovalError::Refused(CHANGED_WHILE_DECIDING.into()));
        }
        approval.status = status;
        approval.decided_by = Some(decider.id);
        approval.decided_by_email = Some(decider.email.to_string());
        approval.decided_at = Some(decided_at);
        approval.decision_reason = reason;
        Ok(approval)
    }

    /// `get`: one organization-scoped approval with a refreshed status.
    pub async fn get(
        &self,
        organization_id: ObjectId,
        approval_id: ObjectId,
    ) -> Result<Option<RestoreApproval>> {
        match self.find(organization_id, approval_id).await? {
            Some(approval) => Ok(Some(self.refresh(approval, None).await?)),
            None => Ok(None),
        }
    }

    /// `for_operation`: the approval bound to one restore plan, status refreshed.
    pub async fn for_operation(
        &self,
        operation: &RestoreOperation,
    ) -> Result<Option<RestoreApproval>> {
        match self
            .find_for(operation.organization_id, operation.id)
            .await?
        {
            Some(approval) => Ok(Some(self.refresh(approval, Some(operation)).await?)),
            None => Ok(None),
        }
    }

    /// `list`: one newest-first page and the matching total, each status refreshed.
    pub async fn list(
        &self,
        organization_id: ObjectId,
        status: Option<ApprovalStatus>,
        skip: u64,
        limit: i64,
    ) -> Result<(Vec<RestoreApproval>, u64)> {
        use futures_util::TryStreamExt as _;
        let mut criteria = doc! { "organization_id": organization_id };
        if let Some(status) = status {
            criteria.insert("status", status.as_str());
        }
        let approvals = self.store.collection::<RestoreApproval>();
        let total = approvals.count_documents(criteria.clone()).await?;
        let page: Vec<RestoreApproval> = approvals
            .find(criteria)
            .sort(doc! { "created_at": -1 })
            .skip(skip)
            .limit(limit)
            .await?
            .try_collect()
            .await?;
        let mut items = Vec::with_capacity(page.len());
        for approval in page {
            items.push(self.refresh(approval, None).await?);
        }
        Ok((items, total))
    }

    /// `_refresh`: plan staleness and expiry folded into the stored status.
    async fn refresh(
        &self,
        mut approval: RestoreApproval,
        operation: Option<&RestoreOperation>,
    ) -> Result<RestoreApproval> {
        if !matches!(
            approval.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved
        ) {
            return Ok(approval);
        }
        let loaded;
        let plan = match operation {
            Some(operation) => Some(operation),
            None => {
                loaded = self
                    .load_plan(approval.organization_id, approval.restore_operation_id)
                    .await?;
                loaded.as_ref()
            }
        };
        let current = match plan {
            Some(plan) => Some(plan_hash(&plan.actions)?),
            None => None,
        };
        let resolved = if current.as_deref() != Some(approval.plan_hash.as_str()) {
            ApprovalStatus::Invalidated
        } else if approval.expires_at <= DateTime::now() {
            ApprovalStatus::Expired
        } else {
            approval.status
        };
        if resolved == approval.status {
            return Ok(approval);
        }
        approval.status = resolved;
        self.save(&mut approval).await?;
        Ok(approval)
    }

    /// `carry_to_prepared`: move a draft's approval onto the plan its fresh backup produced, when what was asked
    /// for and the set of changes are the same. The plan hash is rebound, since baseline hashes necessarily differ;
    /// the requester, decision and expiry travel unchanged.
    pub async fn carry_to_prepared(
        &self,
        source: &RestoreOperation,
        prepared: &RestoreOperation,
    ) -> Result<Carry> {
        let Some(mut approval) = self.for_operation(source).await? else {
            return Ok(Carry::NoApproval);
        };
        if !matches!(
            approval.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved
        ) {
            return Ok(Carry::NoApproval);
        }
        if approval.intent_hash.as_deref() != Some(intent_hash(prepared)?.as_str())
            || approval.action_signature.as_deref()
                != Some(action_signature(&prepared.actions)?.as_str())
        {
            self.invalidate_if_superseded(&mut approval, source.organization_id, source.id)
                .await?;
            return Ok(Carry::NotCarried);
        }
        approval.restore_operation_id = prepared.id;
        approval.plan_hash = plan_hash(&prepared.actions)?;
        approval.summary = plan_summary(prepared);
        approval.object_count = prepared.actions.len() as i64;
        approval.delete_count = delete_count(prepared);
        self.save(&mut approval).await?;
        Ok(Carry::Carried)
    }

    /// `invalidate_superseded`: retire the pending or granted approval left on a plan another plan superseded.
    pub async fn invalidate_superseded(
        &self,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> Result<()> {
        let Some(mut approval) = self.find_for(organization_id, operation_id).await? else {
            return Ok(());
        };
        if !matches!(
            approval.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved
        ) {
            return Ok(());
        }
        self.invalidate_if_superseded(&mut approval, organization_id, operation_id)
            .await
    }

    /// `_invalidate_if_superseded`: the stored plan is read again, so a plan another writer kept keeps its approval.
    async fn invalidate_if_superseded(
        &self,
        approval: &mut RestoreApproval,
        organization_id: ObjectId,
        operation_id: ObjectId,
    ) -> Result<()> {
        let stored = self.load_plan(organization_id, operation_id).await?;
        if stored.is_none_or(|stored| stored.status != RestoreStatus::Superseded) {
            return Ok(());
        }
        approval.status = ApprovalStatus::Invalidated;
        self.save(approval).await
    }

    /// `assert_execution_allowed`: execution is refused, with Python's text, unless a required approval is in force.
    pub async fn assert_execution_allowed(
        &self,
        organization: &Organization,
        operation: &RestoreOperation,
    ) -> Result<Option<RestoreApproval>> {
        let approval = self.for_operation(operation).await?;
        let required = !evaluate_policy(
            &organization.approval_policy,
            &operation.actions,
            operation.mode,
        )
        .is_empty();
        let Some(approval) = approval else {
            if required {
                return Err(ApprovalError::Refused(
                    "This restore requires approval by a second administrator before execution"
                        .into(),
                ));
            }
            return Ok(None);
        };
        let blocked = match approval.status {
            ApprovalStatus::Approved => return Ok(Some(approval)),
            ApprovalStatus::Pending => {
                "This restore is waiting for approval by a second administrator"
            }
            ApprovalStatus::Rejected => "This restore was rejected by an administrator",
            ApprovalStatus::Expired => "This restore approval expired; request approval again",
            ApprovalStatus::Invalidated => {
                "The plan changed after it was approved; request approval again"
            }
        };
        Err(ApprovalError::Refused(blocked.into()))
    }

    /// `_announce`: ask an approver to review the pending restore.
    async fn announce(&self, approval: &RestoreApproval) -> Result<()> {
        let restore_id = approval.restore_operation_id.to_hex();
        notifications::emit(
            self.store,
            Emit {
                organization_id: approval.organization_id,
                user_id: None,
                kind: NotificationKind::Approval,
                severity: NotificationSeverity::Warning,
                title: "Restore approval requested".into(),
                body: format!(
                    "{} requested approval for a restore.",
                    approval.requested_by_email
                ),
                target: NotificationTarget::Restore,
                target_params: vec![("operation", restore_id), ("step", "authorize".into())],
                dedupe_key: Some(format!("approval-requested:{}", approval.id.to_hex())),
            },
        )
        .await?;
        Ok(())
    }
}

/// `_refuse_undecidable`: the requester never decides their own request, and only a pending one is decided.
fn refuse_undecidable(approval: &RestoreApproval, decider: &Member<'_>) -> Result<()> {
    if approval.requested_by == decider.id {
        return Err(ApprovalError::SelfApproval);
    }
    if approval.status != ApprovalStatus::Pending {
        return Err(ApprovalError::Refused(format!(
            "This approval request is already {}",
            approval.status.as_str()
        )));
    }
    Ok(())
}

/// The job that marks pending approvals past their window expired (`restores.expire_approvals`).
pub const EXPIRE_JOB: &str = "restores.expire_approvals";

/// `expire_pending_approvals`: every pending approval past its expiry marked expired; how many were.
pub async fn expire_pending(store: &Store) -> anyhow::Result<u64> {
    let now = DateTime::now();
    let result = store
        .raw(RestoreApproval::COLLECTION)
        .update_many(
            doc! { "status": ApprovalStatus::Pending.as_str(), "expires_at": { "$lte": now } },
            doc! { "$set": { "status": ApprovalStatus::Expired.as_str(), "updated_at": now } },
        )
        .await?;
    Ok(result.modified_count)
}

/// The `restores.expire_approvals` job.
pub fn expire_handler(store: Store) -> guardian_jobs::Handler {
    use futures_util::FutureExt as _;
    std::sync::Arc::new(move |_job, _cancel| {
        let store = store.clone();
        async move {
            let expired = expire_pending(&store)
                .await
                .map_err(|e| guardian_jobs::HandlerError::new(e.to_string()))?;
            if expired > 0 {
                tracing::info!(expired, "pending restore approvals expired");
            }
            Ok(())
        }
        .boxed()
    })
}
