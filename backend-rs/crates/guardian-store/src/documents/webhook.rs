//! `models/webhook.py` and the `DeploymentSignal` of `webhooks/deployment.py`.

use crate::common::{StoredDocument, index, now, py_int, py_int_opt, zero};
use crate::documents::monitoring::ImpactSeverity;
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{Bson, DateTime};
use serde::{Deserialize, Serialize};

str_enum!(
    /// Asynchronous webhook processing state.
    WebhookProcessingStatus { Received = "received", Queued = "queued", Processing = "processing", Processed = "processed", Failed = "failed" }
);
str_enum!(
    /// What a device event said about a configuration push.
    DeploymentOutcome { Pending = "pending", Configured = "configured", Failed = "failed", Reverted = "reverted", Unknown = "unknown" }
);
str_enum!(
    /// Device family named by a device event.
    DeploymentDeviceType { Ap = "ap", Switch = "switch", Gateway = "gateway" }
);
str_enum!(
    /// How the application learned about a change.
    ChangeSource { Webhook = "webhook", Reconcile = "reconcile", Restore = "restore", Snapshot = "snapshot" }
);
str_enum!(
    /// Whether an impacting change has recovered.
    RecoveryState {
        NotApplicable = "not_applicable", Monitoring = "monitoring", Recovered = "recovered", Unrecovered = "unrecovered", Completed = "completed",
    }
);
str_enum!(
    /// Confidence in the pre-change baseline.
    BaselineConfidence { High = "high", Medium = "medium", Low = "low", None = "none" }
);

fn received() -> WebhookProcessingStatus {
    WebhookProcessingStatus::Received
}
fn webhook() -> ChangeSource {
    ChangeSource::Webhook
}
fn not_applicable() -> RecoveryState {
    RecoveryState::NotApplicable
}
fn no_confidence() -> BaselineConfidence {
    BaselineConfidence::None
}

/// What one allowlisted device event said, and which identities it did not carry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentSignal {
    pub event_type: String,
    pub outcome: DeploymentOutcome,
    pub device_type: DeploymentDeviceType,
    pub device_mac: Option<String>,
    /// A UUID. Beanie stores it as BSON binary subtype 4; kept as the stored value so it is written back unchanged.
    pub site_id: Option<Bson>,
    pub occurred_at: Option<DateTime>,
    #[serde(default)]
    pub gaps: Vec<String>,
}

/// Authenticated, immutable webhook event receipt. The event itself is stored encrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookReceipt {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub topic: String,
    pub event_id: String,
    pub audit_id: Option<String>,
    pub payload_hash: String,
    pub encrypted_payload: String,
    pub signature_version: String,
    #[serde(default = "crate::common::yes")]
    pub signature_valid: bool,
    pub source_ip: Option<String>,
    #[serde(default = "received")]
    pub status: WebhookProcessingStatus,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub processing_attempts: i64,
    pub processing_error: Option<String>,
    pub processed_at: Option<DateTime>,
    #[serde(default)]
    pub deployment_normalized: bool,
    pub deployment: Option<DeploymentSignal>,
}

impl StoredDocument for WebhookReceipt {
    const COLLECTION: &'static str = "webhook_receipts";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("topic", 1),
                    ("event_id", 1),
                    ("payload_hash", 1),
                ],
                Some("webhook_receipt_deduplication"),
            )
            .unique()
            .build(),
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
            index(&[("organization_id", 1), ("status", 1)], None).build(),
            index(&[("organization_id", 1), ("audit_id", 1)], None).build(),
            index(
                &[("organization_id", 1), ("audit_id", 1), ("created_at", 1)],
                None,
            )
            .build(),
            index(&[("status", 1), ("updated_at", 1)], None).build(),
        ]
    }
}

/// One configuration object touched by an administrator action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangedObjectRef {
    pub logical_object_id: ObjectId,
    pub object_type: String,
    pub object_name: String,
    pub scope: String,
    pub site_mist_id: Option<String>,
    pub event: String,
    pub before_version_id: Option<ObjectId>,
    pub after_version_id: Option<ObjectId>,
    #[serde(default, serialize_with = "py_int_opt")]
    pub before_version: Option<i64>,
    #[serde(default, serialize_with = "py_int_opt")]
    pub after_version: Option<i64>,
    #[serde(default)]
    pub changed_fields: Vec<String>,
}

/// One device that received configuration from a change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AffectedDevice {
    pub device_mac: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub device_type: String,
    #[serde(default)]
    pub site_mist_id: String,
}

/// One deterministic statement supporting a group's assessment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeEvidence {
    pub label: String,
    #[serde(default)]
    pub severity: ImpactSeverity,
}

/// The events belonging to one Mist administrator action, and the projection the change list reads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChangeGroup {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub audit_id: String,
    pub actor: Option<String>,
    pub method: Option<String>,
    pub message: Option<String>,
    #[serde(default = "webhook")]
    pub source: ChangeSource,
    pub occurred_at: Option<DateTime>,
    #[serde(default)]
    pub receipt_ids: Vec<ObjectId>,
    #[serde(default)]
    pub affected_site_ids: Vec<String>,
    #[serde(default)]
    pub affected_object_ids: Vec<String>,
    #[serde(default)]
    pub changed_objects: Vec<ChangedObjectRef>,
    #[serde(default)]
    pub affected_devices: Vec<AffectedDevice>,
    #[serde(default)]
    pub monitoring_session_ids: Vec<ObjectId>,
    #[serde(default)]
    pub impact_severity: ImpactSeverity,
    #[serde(default = "not_applicable")]
    pub recovery_state: RecoveryState,
    #[serde(default = "no_confidence")]
    pub baseline_confidence: BaselineConfidence,
    pub deterministic_assessment: Option<String>,
    #[serde(default)]
    pub evidence: Vec<ChangeEvidence>,
    #[serde(default)]
    pub degraded_metrics: Vec<String>,
    pub summary: Option<String>,
    pub projection_updated_at: Option<DateTime>,
    /// Incremented by every projection write, so a slower rebuild cannot land last.
    #[serde(default = "zero", serialize_with = "py_int")]
    pub projection_revision: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub impact_policy_version: i64,
}

impl StoredDocument for AuditChangeGroup {
    const COLLECTION: &'static str = "audit_change_groups";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("affected_site_ids", 1),
                    ("occurred_at", -1),
                ],
                None,
            )
            .build(),
            index(
                &[("organization_id", 1), ("audit_id", 1)],
                Some("organization_audit_group_unique"),
            )
            .unique()
            .build(),
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
            index(&[("organization_id", 1), ("occurred_at", -1)], None).build(),
            index(
                &[
                    ("organization_id", 1),
                    ("impact_severity", 1),
                    ("occurred_at", -1),
                ],
                None,
            )
            .build(),
            index(
                &[("organization_id", 1), ("actor", 1), ("occurred_at", -1)],
                None,
            )
            .build(),
            index(&[("organization_id", 1), ("affected_site_ids", 1)], None).build(),
        ]
    }
}
