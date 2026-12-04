//! `models/guardian.py` and the stored contract types of `guardian/contracts.py`.
//!
//! Contract types forbid unknown fields in Python (`extra="forbid"`), and do so here.

use crate::common::{StoredDocument, index, now, py_int, py_int_opt, zero};
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

str_enum!(Band { None = "none", Info = "info", Warning = "warning", Critical = "critical" });
str_enum!(Coverage { Complete = "complete", Partial = "partial", Insufficient = "insufficient", NotApplicable = "not_applicable" });
str_enum!(Recovery { None = "none", Recovered = "recovered", Unrecovered = "unrecovered" });
str_enum!(Confidence { Low = "low", Medium = "medium" });
str_enum!(RunKind { Early = "early", Final = "final" });
str_enum!(RunState { Running = "running", Succeeded = "succeeded", Failed = "failed", Abandoned = "abandoned" });
str_enum!(RootStatus { Waiting = "waiting", Done = "done" });
str_enum!(EvidenceKind { ServiceHealth = "service_health", Deployment = "deployment", Configuration = "configuration", Reference = "reference" });
str_enum!(EvidenceCollection { Complete = "complete", Partial = "partial", Error = "error" });
str_enum!(EvidenceRepresentation { Full = "full", Digest = "digest" });
str_enum!(ObligationRole { Precondition = "precondition", Observation = "observation" });
str_enum!(ObligationKind { Anchor = "anchor", Deployment = "deployment", Monitoring = "monitoring", Rule = "rule", Input = "input" });
str_enum!(EmptyPolicy { NotExercised = "not_exercised", Incomplete = "incomplete" });
str_enum!(StatusValue { Satisfied = "satisfied", NotExercised = "not_exercised", Unsatisfied = "unsatisfied" });
str_enum!(LedgerResolution { Claimed = "claimed", Excluded = "excluded", Uncovered = "uncovered" });
str_enum!(AnchorSource { Audit = "audit", DeviceTrigger = "device_trigger", Receipt = "receipt" });
str_enum!(GuardianDeviceType { Ap = "ap", Switch = "switch", Gateway = "gateway" });

fn band_none() -> Band {
    Band::None
}
fn waiting() -> RootStatus {
    RootStatus::Waiting
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub device_mac: Option<String>,
    pub site_id: Option<String>,
    pub port_id: Option<String>,
    pub wlan_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub id: String,
    pub owner: String,
    pub change_ref: Option<String>,
    #[serde(default)]
    pub paths: Vec<Vec<String>>,
    pub role: ObligationRole,
    pub kind: ObligationKind,
    pub target: Target,
    pub metric: Option<String>,
    pub empty_policy: Option<EmptyPolicy>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationStatus {
    pub status: StatusValue,
    pub reason: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceWindow {
    pub start: DateTime,
    pub end: DateTime,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceScope {
    #[serde(default)]
    pub site_ids: Vec<String>,
    #[serde(default)]
    pub device_macs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub id: String,
    pub source: String,
    pub kind: EvidenceKind,
    pub title: String,
    pub captured_at: DateTime,
    pub window: Option<EvidenceWindow>,
    #[serde(default)]
    pub scope: EvidenceScope,
    pub collection: EvidenceCollection,
    pub representation: EvidenceRepresentation,
    #[serde(default)]
    pub payload: Document,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub text: String,
    pub severity: Band,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceImpact {
    pub mac: String,
    pub severity: Band,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conclusion {
    #[serde(default)]
    pub statuses: IndexMap<String, ObligationStatus>,
    #[serde(default = "band_none")]
    pub peak: Band,
    #[serde(default = "band_none")]
    pub current: Band,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub impacted_devices: Vec<DeviceImpact>,
    #[serde(default)]
    pub gaps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConclusion {
    pub concluded: bool,
    pub reason: Option<String>,
    pub peak: Option<Band>,
    pub current: Option<Band>,
    pub confidence: Option<Confidence>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub impacted_devices: Vec<DeviceImpact>,
    #[serde(default)]
    pub gaps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerRow {
    pub atom_id: String,
    pub target: Target,
    pub resolution: LedgerResolution,
    #[serde(default)]
    pub obligation_ids: Vec<String>,
    #[serde(default)]
    pub uncovered_paths: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationOutcome {
    pub obligation: Obligation,
    pub status: ObligationStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeAtom {
    pub id: String,
    pub logical_object_id: String,
    #[serde(serialize_with = "py_int")]
    pub version: i64,
    pub attribute: String,
    pub paths: Vec<Vec<String>>,
    pub paths_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAnchor {
    pub changed_at: DateTime,
    pub source: AnchorSource,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunBudget {
    #[serde(default = "zero", serialize_with = "py_int")]
    pub model_turns: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub mcp_calls: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub rule_reads: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactImpactedDevice {
    pub mac: String,
    pub site_id: String,
    #[serde(default)]
    pub name: String,
    pub peak: Band,
    pub current: Band,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub source: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub peak: Band,
    pub current: Band,
    pub recovery: Recovery,
    pub confidence: Confidence,
    pub coverage: Coverage,
    #[serde(default)]
    pub sources: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub gaps: Vec<Gap>,
    #[serde(default)]
    pub impacted_devices: Vec<CompactImpactedDevice>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub impacted_devices_omitted: i64,
}

/// A lease on an investigation root.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianClaim {
    pub token: ObjectId,
    pub kind: RunKind,
    pub lease_until: DateTime,
    #[serde(default, serialize_with = "py_int_opt")]
    pub attempt: Option<i64>,
    pub started_at: Option<DateTime>,
    #[serde(default)]
    pub final_forced: bool,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptCounts {
    #[serde(default = "zero", serialize_with = "py_int")]
    pub early: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub r#final: i64,
}

/// The root's published summary of one succeeded run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianResult {
    pub run_id: ObjectId,
    pub run_kind: RunKind,
    pub evaluated_at: DateTime,
    pub peak: Band,
    pub current: Band,
    pub recovery: Recovery,
    pub confidence: Confidence,
    pub coverage: Coverage,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub impacted_devices: Vec<CompactImpactedDevice>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub impacted_device_count: i64,
    pub summary: String,
}

/// The small investigation root: identity, timing, claim, attempt counters and published pointers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianInvestigation {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub audit_id: String,
    pub changed_at: DateTime,
    pub anchor_known: bool,
    #[serde(default = "waiting")]
    pub status: RootStatus,
    pub status_reason: Option<String>,
    pub next_check_at: Option<DateTime>,
    pub claim: Option<GuardianClaim>,
    #[serde(default)]
    pub attempts: AttemptCounts,
    pub early_run_id: Option<ObjectId>,
    pub final_run_id: Option<ObjectId>,
    pub result: Option<GuardianResult>,
    pub retained_until: Option<DateTime>,
}

fn retained() -> Document {
    doc! { "retained_until": { "$exists": true } }
}

impl StoredDocument for GuardianInvestigation {
    const COLLECTION: &'static str = "guardian_investigations";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("organization_id", 1), ("audit_id", 1)],
                Some("guardian_investigation_identity"),
            )
            .unique()
            .build(),
            index(
                &[("status", 1), ("next_check_at", 1)],
                Some("guardian_investigation_due"),
            )
            .build(),
            index(
                &[("retained_until", 1)],
                Some("guardian_investigation_retention"),
            )
            .ttl(0)
            .partial(retained())
            .build(),
        ]
    }
}

/// One investigation attempt. Its `_id` is the claim token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianRun {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub investigation_id: ObjectId,
    pub audit_id: String,
    pub kind: RunKind,
    #[serde(serialize_with = "py_int")]
    pub attempt: i64,
    pub state: RunState,
    pub started_at: DateTime,
    pub finished_at: Option<DateTime>,
    pub deadline_at: Option<DateTime>,
    pub failure_reason: Option<String>,
    pub anchor: Option<RunAnchor>,
    pub as_of: Option<DateTime>,
    #[serde(default)]
    pub change: Vec<ChangeAtom>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub change_omitted: i64,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub ledger: Vec<LedgerRow>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub ledger_omitted: i64,
    #[serde(default)]
    pub obligations: Vec<ObligationOutcome>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub obligations_omitted: i64,
    pub monitoring: Option<Conclusion>,
    pub deployment: Option<Conclusion>,
    #[serde(default)]
    pub rules: IndexMap<String, Conclusion>,
    pub agent: Option<AgentConclusion>,
    pub verdict: Option<Verdict>,
    #[serde(default)]
    pub steps: Vec<Document>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub steps_omitted: i64,
    #[serde(default)]
    pub budget: RunBudget,
    /// The decision model's second opinion (`guardian_core::guardian::second_opinion::SecondOpinion`), validated by
    /// the tick before it is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_opinion: Option<Document>,
    pub retained_until: Option<DateTime>,
}

impl StoredDocument for GuardianRun {
    const COLLECTION: &'static str = "guardian_runs";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("investigation_id", 1),
                    ("kind", 1),
                    ("attempt", 1),
                ],
                Some("guardian_run_lookup"),
            )
            .build(),
            index(&[("retained_until", 1)], Some("guardian_run_retention"))
                .ttl(0)
                .partial(retained())
                .build(),
        ]
    }
}
