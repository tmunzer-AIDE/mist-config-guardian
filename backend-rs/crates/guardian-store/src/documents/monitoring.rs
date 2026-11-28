//! `models/monitoring.py` and `models/telemetry.py`.

use crate::common::{StoredDocument, index, now, py_int, zero};
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Mist infrastructure device type.
    DeviceType { Ap = "ap", Switch = "switch", Gateway = "gateway" }
);
str_enum!(
    /// Monitoring lifecycle.
    MonitoringStatus { AwaitingConfig = "awaiting_config", Monitoring = "monitoring", Completed = "completed", Failed = "failed" }
);
str_enum!(
    /// Deterministic or AI-assisted impact rating.
    ImpactSeverity { None = "none", Info = "info", Warning = "warning", Critical = "critical" }
);
str_enum!(
    /// Whether a relevance plan selects evidence or keeps everything.
    RelevanceMode { Selected = "selected", LegacyAll = "legacy_all" }
);
str_enum!(
    /// State of one side of a metric comparison.
    EvidenceState {
        Measured = "measured", NoData = "no_data", Pending = "pending", Missing = "missing", Error = "error",
        Unsupported = "unsupported", Disabled = "disabled",
    }
);
str_enum!(
    /// How much of the selected evidence was collected.
    EvidenceCoverage { Complete = "complete", Partial = "partial", Insufficient = "insufficient", NotApplicable = "not_applicable" }
);
str_enum!(
    /// Scope of an SLE observation.
    SleScope { Site = "site", Device = "device" }
);
str_enum!(
    /// Which part of the window an SLE value averages.
    BaselineWindow { LastHour = "last-hour", FullWindow = "full-window" }
);

impl Default for ImpactSeverity {
    fn default() -> Self {
        Self::None
    }
}

fn warning() -> ImpactSeverity {
    ImpactSeverity::Warning
}
fn missing() -> EvidenceState {
    EvidenceState::Missing
}
fn insufficient() -> EvidenceCoverage {
    EvidenceCoverage::Insufficient
}
fn site() -> SleScope {
    SleScope::Site
}
fn full_window() -> BaselineWindow {
    BaselineWindow::FullWindow
}
fn awaiting() -> MonitoringStatus {
    MonitoringStatus::AwaitingConfig
}
fn one() -> i64 {
    1
}
fn finding_severity() -> String {
    "warning".into()
}

/// Explicit evidence selection. An empty selected plan selects nothing. The default is the legacy keep-all plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelevancePlan {
    #[serde(default = "selected")]
    pub mode: RelevanceMode,
    #[serde(default)]
    pub metrics: Vec<String>,
    #[serde(default)]
    pub incident_types: Vec<String>,
    #[serde(default)]
    pub finding_kinds: Vec<String>,
}

fn selected() -> RelevanceMode {
    RelevanceMode::Selected
}

impl RelevancePlan {
    /// `RelevancePlan.legacy_all()`, the default for sessions and assessments.
    pub fn legacy_all() -> Self {
        Self {
            mode: RelevanceMode::LegacyAll,
            metrics: vec![],
            incident_types: vec![],
            finding_kinds: vec![],
        }
    }
}

/// A metric stays visible even when one or both values are unavailable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricEvidence {
    pub name: String,
    pub baseline: Option<f64>,
    pub latest: Option<f64>,
    pub delta: Option<f64>,
    #[serde(default = "missing")]
    pub baseline_state: EvidenceState,
    #[serde(default = "missing")]
    pub latest_state: EvidenceState,
    pub baseline_error: Option<String>,
    pub latest_error: Option<String>,
    #[serde(default)]
    pub comparable: bool,
    #[serde(default = "crate::common::yes")]
    pub selected: bool,
}

/// Authoritative evaluated result; the scalar fields on the session are projections of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactAssessment {
    #[serde(default = "one", serialize_with = "py_int")]
    pub version: i64,
    #[serde(default = "now")]
    pub evaluated_at: DateTime,
    #[serde(default = "RelevancePlan::legacy_all")]
    pub plan: RelevancePlan,
    pub severity: ImpactSeverity,
    pub summary: String,
    #[serde(default = "insufficient")]
    pub coverage: EvidenceCoverage,
    #[serde(default)]
    pub metrics: Vec<MetricEvidence>,
    #[serde(default)]
    pub collection_errors: Vec<String>,
    pub degraded_metrics: Vec<String>,
    pub metric_deltas: IndexMap<String, f64>,
    pub incident_types: Vec<String>,
    #[serde(default)]
    pub device_findings: Vec<String>,
}

/// Numeric SLE values captured over a bounded window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SleObservation {
    #[serde(default = "now")]
    pub captured_at: DateTime,
    #[serde(default = "site")]
    pub scope: SleScope,
    pub scope_id: Option<String>,
    pub window_start: Option<DateTime>,
    pub window_end: Option<DateTime>,
    #[serde(default)]
    pub values: IndexMap<String, f64>,
    #[serde(default)]
    pub sample_counts: IndexMap<String, f64>,
    #[serde(default)]
    pub no_data: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub requested_metrics: Vec<String>,
    #[serde(default)]
    pub metric_errors: IndexMap<String, String>,
    #[serde(default)]
    pub metric_states: IndexMap<String, EvidenceState>,
    #[serde(default)]
    pub trend: IndexMap<String, Vec<Option<f64>>>,
    #[serde(default = "full_window")]
    pub baseline_window: BaselineWindow,
}

/// Relevant device event observed after configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitoringIncident {
    pub event_type: String,
    #[serde(default = "now")]
    pub occurred_at: DateTime,
    #[serde(default = "warning")]
    pub severity: ImpactSeverity,
    #[serde(default)]
    pub resolved: bool,
    pub resolved_at: Option<DateTime>,
}

/// Observed lifecycle evidence, never an inferred deployment milestone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitoringTimelineEvent {
    pub key: String,
    pub event_type: String,
    pub occurred_at: DateTime,
    pub received_at: DateTime,
    pub audit_id: Option<String>,
}

/// A bounded device snapshot with explicit collection coverage (`models/telemetry.py`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceStateObservation {
    #[serde(default = "now")]
    pub captured_at: DateTime,
    #[serde(default)]
    pub device: Document,
    #[serde(default)]
    pub radios: Vec<Document>,
    #[serde(default)]
    pub wlans: Vec<Document>,
    #[serde(default)]
    pub clients: Vec<Document>,
    #[serde(default)]
    pub ports: Vec<Document>,
    #[serde(default)]
    pub bgp: Vec<Document>,
    #[serde(default)]
    pub ospf: Vec<Document>,
    #[serde(default)]
    pub tunnels: Vec<Document>,
    #[serde(default)]
    pub vpn_peers: Vec<Document>,
    #[serde(default)]
    pub available: Vec<String>,
    #[serde(default)]
    pub errors: IndexMap<String, String>,
}

/// Explainable before/after evidence, independent of AI assistance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceStateFinding {
    pub kind: String,
    pub subject: String,
    #[serde(default = "finding_severity")]
    pub severity: String,
    pub before: String,
    pub after: String,
    pub detail: String,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub affected_clients: i64,
}

/// One trigger's initial state and independently scheduled follow-up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceStateComparison {
    pub triggered_at: DateTime,
    pub baseline: DeviceStateObservation,
    pub due_at: DateTime,
    pub followup: Option<DeviceStateObservation>,
    #[serde(default)]
    pub findings: Vec<DeviceStateFinding>,
    pub latest: Option<DeviceStateObservation>,
    pub current_findings: Option<Vec<DeviceStateFinding>>,
    pub recovered_at: Option<DateTime>,
}

/// One monitoring window for a changed device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoringSession {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    #[serde(default)]
    pub audit_ids: Vec<String>,
    #[serde(default)]
    pub receipt_ids: Vec<ObjectId>,
    #[serde(default)]
    pub timeline: Vec<MonitoringTimelineEvent>,
    pub site_id: String,
    pub device_mac: String,
    #[serde(default)]
    pub device_name: String,
    pub device_type: DeviceType,
    #[serde(default = "awaiting")]
    pub status: MonitoringStatus,
    #[serde(default = "crate::common::yes")]
    pub active: bool,
    pub baseline: Option<SleObservation>,
    pub change_triggered_at: Option<DateTime>,
    #[serde(default)]
    pub device_comparisons: Vec<DeviceStateComparison>,
    #[serde(default)]
    pub device_findings: Vec<DeviceStateFinding>,
    #[serde(default)]
    pub observations: Vec<SleObservation>,
    #[serde(default)]
    pub incidents: Vec<MonitoringIncident>,
    pub config_applied_at: Option<DateTime>,
    pub monitoring_started_at: Option<DateTime>,
    pub monitoring_ends_at: Option<DateTime>,
    pub next_poll_at: Option<DateTime>,
    #[serde(default)]
    pub impact_severity: ImpactSeverity,
    #[serde(default = "RelevancePlan::legacy_all")]
    pub relevance_plan: RelevancePlan,
    pub assessment: Option<ImpactAssessment>,
    #[serde(default)]
    pub peak_impact_severity: ImpactSeverity,
    pub deterministic_summary: Option<String>,
    #[serde(default)]
    pub degraded_metrics: Vec<String>,
    pub ai_assessment: Option<Document>,
    pub ai_assessment_error: Option<String>,
    pub completed_at: Option<DateTime>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Replaced by every write; a poll writes back only while it still holds the token it read.
    pub change_token: Option<String>,
}

impl StoredDocument for MonitoringSession {
    const COLLECTION: &'static str = "monitoring_sessions";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
            index(&[("organization_id", 1), ("status", 1)], None).build(),
            index(
                &[("organization_id", 1), ("site_id", 1), ("created_at", -1)],
                None,
            )
            .build(),
            index(&[("organization_id", 1), ("audit_ids", 1)], None).build(),
            index(&[("organization_id", 1), ("receipt_ids", 1)], None).build(),
            index(
                &[("organization_id", 1), ("device_mac", 1), ("active", 1)],
                Some("one_active_monitor_per_device"),
            )
            .unique()
            .partial(doc! { "active": true })
            .build(),
        ]
    }
}
