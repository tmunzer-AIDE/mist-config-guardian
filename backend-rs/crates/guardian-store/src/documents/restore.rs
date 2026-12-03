//! `models/restore.py`.

use crate::common::{StoredDocument, index, now, py_int, py_int_opt};
use crate::documents::snapshot::ObjectScope;
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{DateTime, Document};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Point-in-time treatment for objects created after the target.
    RestoreMode { Exact = "exact", NonDestructive = "non_destructive" }
);
str_enum!(
    /// Restore operation lifecycle.
    RestoreStatus {
        Planned = "planned", Queued = "queued", Running = "running", Completed = "completed", Failed = "failed",
        CompensationAvailable = "compensation_available", Compensated = "compensated", Superseded = "superseded",
    }
);
str_enum!(
    /// Mist mutation required for one object.
    RestoreActionType { Create = "create", Update = "update", Delete = "delete" }
);
str_enum!(
    /// Execution state for one planned action.
    RestoreActionStatus { Pending = "pending", Executing = "executing", Completed = "completed", Failed = "failed", Skipped = "skipped" }
);
str_enum!(
    /// Why a plan contains an action.
    RestoreActionReason { Restore = "restore", ReferenceRewrite = "reference_rewrite" }
);

fn planned() -> RestoreStatus {
    RestoreStatus::Planned
}
fn pending() -> RestoreActionStatus {
    RestoreActionStatus::Pending
}
fn restore_reason() -> RestoreActionReason {
    RestoreActionReason::Restore
}

/// One deterministic action in a restore plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreAction {
    pub logical_object_id: ObjectId,
    pub source_version_id: ObjectId,
    pub baseline_version_id: Option<ObjectId>,
    #[serde(serialize_with = "py_int")]
    pub order: i64,
    pub action: RestoreActionType,
    pub scope: ObjectScope,
    pub object_type: String,
    pub object_name: String,
    pub current_mist_id: String,
    pub site_mist_id: Option<String>,
    pub protected_configuration: Document,
    pub expected_current_hash: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<ObjectId>,
    #[serde(default)]
    pub reference_remap: IndexMap<String, String>,
    #[serde(default = "restore_reason")]
    pub reason: RestoreActionReason,
    #[serde(default = "pending")]
    pub status: RestoreActionStatus,
    pub resulting_mist_id: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub outcome_unknown: bool,
    #[serde(default, serialize_with = "py_int_opt")]
    pub compensates_action_order: Option<i64>,
    pub applied_hash: Option<String>,
    pub written_configuration: Option<Document>,
    pub resulting_site_mist_id: Option<String>,
}

/// The pre-restore state of one object a plan may modify (`SafetySnapshotEntry`), one element of
/// [`RestoreOperationStateRecord::safety_snapshot`]. Python stores the state in JSON mode, so ids are hex strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetySnapshotEntry {
    #[serde(with = "crate::common::hex_id")]
    pub logical_object_id: ObjectId,
    #[serde(serialize_with = "py_int")]
    pub order: i64,
    pub action: RestoreActionType,
    pub scope: ObjectScope,
    pub object_type: String,
    pub object_name: String,
    pub mist_object_id: String,
    #[serde(default)]
    pub site_mist_id: Option<String>,
    #[serde(default)]
    pub existed: bool,
    #[serde(default)]
    pub configuration: Document,
    #[serde(default)]
    pub configuration_hash: Option<String>,
    #[serde(default, with = "crate::common::hex_id::option")]
    pub pre_version_id: Option<ObjectId>,
}

/// Plan-lifecycle state kept beside a restore operation, so progress writes never erase it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreOperationStateRecord {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub operation_id: ObjectId,
    pub plan_hash: String,
    #[serde(default)]
    pub triggered_rules: Vec<Document>,
    #[serde(default)]
    pub safety_snapshot: Vec<Document>,
    pub verification: Option<Document>,
    pub compensates_operation_id: Option<ObjectId>,
    pub compensation_operation_id: Option<ObjectId>,
    /// This backend's own: the dependency-aware restore a plan was built from. Absent from every plan Python wrote,
    /// and then not written back either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<RestoreBundleRecord>,
}

/// What a dependency-aware restore was asked for, and the bundle it was planned from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestoreBundleRecord {
    pub logical_object_id: ObjectId,
    /// The instant asked for; `None` for "just before its deletion".
    pub at: Option<DateTime>,
    /// The instant every object was judged at.
    pub instant: DateTime,
    #[serde(default)]
    pub include: Vec<ObjectId>,
    #[serde(default)]
    pub exclude: Vec<ObjectId>,
    /// Each object of the bundle as it was shown for review.
    #[serde(default)]
    pub items: Vec<Document>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Secrets the administrator typed at review for values Mist masked, each encrypted for its object and path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<TypedSecretRecord>,
    /// Side content the administrator left out at review.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_side_content: Vec<SideContentKey>,
    /// Side content the plan writes back after its object, in order. Kept here rather than as actions, which Python
    /// reads and has no kind for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub side_content: Vec<SideContentStepRecord>,
}

/// One slot of one object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SideContentKey {
    pub logical_object_id: ObjectId,
    pub slot: String,
}

/// One piece of side content to write back, and what came of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SideContentStepRecord {
    pub logical_object_id: ObjectId,
    pub slot: String,
    /// The blob written (`side_content_blobs`).
    pub sha256: String,
    pub content_type: String,
    #[serde(serialize_with = "py_int")]
    pub size: i64,
    /// The order of the object's action, which runs first; none when the object itself is not written.
    #[serde(default, serialize_with = "py_int_opt")]
    pub after_order: Option<i64>,
    #[serde(default = "pending")]
    pub status: RestoreActionStatus,
    pub error: Option<String>,
}

/// One secret typed at review, encrypted for `restore-secret:{logical_object_id}:{path}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedSecretRecord {
    pub logical_object_id: ObjectId,
    pub path: String,
    pub encrypted: String,
}

impl StoredDocument for RestoreOperationStateRecord {
    const COLLECTION: &'static str = "restore_operation_state";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("organization_id", 1), ("operation_id", 1)],
                Some("restore_state_operation_unique"),
            )
            .unique()
            .build(),
            index(
                &[("organization_id", 1), ("compensates_operation_id", 1)],
                Some("restore_state_compensates_lookup"),
            )
            .build(),
        ]
    }
}

/// Reviewable and auditable restore operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreOperation {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub requested_by: ObjectId,
    pub mode: RestoreMode,
    #[serde(default = "crate::common::yes")]
    pub include_dependencies: bool,
    #[serde(default)]
    pub requested_version_ids: Vec<ObjectId>,
    pub baseline_snapshot_id: Option<ObjectId>,
    pub superseded_by: Option<ObjectId>,
    pub target_at: DateTime,
    #[serde(default = "planned")]
    pub status: RestoreStatus,
    #[serde(default)]
    pub actions: Vec<RestoreAction>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub preflight_errors: Vec<String>,
    pub credential_actor: Option<String>,
    /// Encrypted under the context `restore:{operation id}`.
    pub encrypted_delegated_credential: Option<String>,
    pub delegated_credential_expires_at: Option<DateTime>,
    pub started_at: Option<DateTime>,
    pub completed_at: Option<DateTime>,
    #[serde(default, serialize_with = "py_int_opt")]
    pub failure_action_order: Option<i64>,
    pub task_id: Option<String>,
    /// This backend's own: an operator took a failed restore off the Overview's attention list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_at: Option<DateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_by: Option<ObjectId>,
}

impl StoredDocument for RestoreOperation {
    const COLLECTION: &'static str = "restore_operations";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
            index(&[("organization_id", 1), ("status", 1)], None).build(),
            index(&[("requested_by", 1), ("created_at", -1)], None).build(),
        ]
    }
}

/// The one restore allowed to write to an organization at a time. MongoDB removes it when it lapses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreLease {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub holder_operation_id: ObjectId,
    pub acquired_at: DateTime,
    pub expires_at: DateTime,
}

impl StoredDocument for RestoreLease {
    const COLLECTION: &'static str = "restore_leases";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("organization_id", 1)],
                Some("restore_lease_organization_unique"),
            )
            .unique()
            .build(),
            index(&[("expires_at", 1)], Some("restore_lease_expiry"))
                .ttl(0)
                .build(),
        ]
    }
}
