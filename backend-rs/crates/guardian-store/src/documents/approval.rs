//! `models/approval.py`.

use crate::common::{StoredDocument, index, now, py_int, py_int_opt, zero};
use crate::str_enum;
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Approval request lifecycle.
    ApprovalStatus { Pending = "pending", Approved = "approved", Rejected = "rejected", Expired = "expired", Invalidated = "invalidated" }
);

impl Default for ApprovalStatus {
    fn default() -> Self {
        Self::Pending
    }
}

str_enum!(
    /// Policy rule that made a plan require approval.
    ApprovalRule {
        OrganizationScope = "organization_scope",
        ExactModeDeletes = "exact_mode_deletes",
        ObjectCountThreshold = "object_count_threshold",
        SensitiveObjectType = "sensitive_object_type",
    }
);

/// One policy rule with the evidence that triggered it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggeredRule {
    pub rule: ApprovalRule,
    pub detail: String,
}

/// Per-organization approval thresholds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "crate::common::yes")]
    pub require_for_organization_scope: bool,
    #[serde(default = "crate::common::yes")]
    pub require_for_exact_deletes: bool,
    #[serde(default = "default_threshold", serialize_with = "py_int_opt")]
    pub object_count_threshold: Option<i64>,
    #[serde(default)]
    pub sensitive_object_types: Vec<String>,
    #[serde(default = "default_expiry", serialize_with = "py_int")]
    pub expiry_hours: i64,
}

fn default_threshold() -> Option<i64> {
    Some(25)
}
fn default_expiry() -> i64 {
    24
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            require_for_organization_scope: true,
            require_for_exact_deletes: true,
            object_count_threshold: Some(25),
            sensitive_object_types: Vec::new(),
            expiry_hours: 24,
        }
    }
}

/// An approval request bound to an immutable restore plan hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreApproval {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub restore_operation_id: ObjectId,
    pub requested_by: ObjectId,
    pub requested_by_email: String,
    pub plan_hash: String,
    pub intent_hash: Option<String>,
    pub action_signature: Option<String>,
    #[serde(default)]
    pub triggered_rules: Vec<TriggeredRule>,
    #[serde(default)]
    pub status: ApprovalStatus,
    pub decided_by: Option<ObjectId>,
    pub decided_by_email: Option<String>,
    pub decided_at: Option<DateTime>,
    pub decision_reason: Option<String>,
    pub expires_at: DateTime,
    #[serde(default)]
    pub summary: String,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub object_count: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub delete_count: i64,
}

impl StoredDocument for RestoreApproval {
    const COLLECTION: &'static str = "restore_approvals";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("restore_operation_id", 1)],
                Some("restore_approval_operation_unique"),
            )
            .unique()
            .build(),
            index(
                &[("organization_id", 1), ("status", 1), ("created_at", -1)],
                None,
            )
            .build(),
        ]
    }
}
