//! `schemas/guardian.py` and the read side of `models/guardian.py`: a stored root or run read the way Python's models
//! read it, and the projections the API serves from them.
//!
//! A document this build cannot read never half-renders. [`StoredRoot::read`] and [`StoredRun::read`] apply every
//! constraint and cross-field rule Python's models apply on load, and answer `None` where Python's validation raises,
//! so the caller can count or hide the document as Python does. Nothing here re-derives a verdict: the report is
//! rendered from the stored run on read, and whether a run is published is derived from the root's pointers.
//!
//! The report differs from Python's in one section by design (see [`super::report`]): `sites` in place of Python's
//! per-device monitoring rows, `devices`.

use super::contracts::{
    AgentConclusion, Band, ChangeAtom, Checked, CompactImpactedDevice, Conclusion, Confidence,
    ContractError, Coverage, Evidence, LedgerRow, MAX_REASON_CHARS, MAX_ROOT_IMPACTED_DEVICES,
    MAX_STATUS_REASON_CHARS, MAX_SUMMARY_CHARS, ObligationOutcome, Recovery, RunAnchor, RunBudget,
    RunKind, RunState, Validate, Verdict, check_length, check_pattern, check_reason,
    validate_published_verdict,
};
use super::moment::Moment;
use super::report::{Report, ReportedRun, render_report};
use super::repository::MAX_ATTEMPTS_PER_KIND;
use super::second_opinion::SecondOpinion;
use bson::oid::ObjectId;
use bson::{Bson, Document};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};

/// One page of change groups, matching the largest page the change-group and site pages ask for.
pub const MAX_PROJECTED_AUDITS: usize = 500;
/// Two kinds, each capped at its attempts, so one root can never hold more runs than this.
pub const MAX_RUNS: i64 = 2 * MAX_ATTEMPTS_PER_KIND;

fn fail<T>(message: impl Into<String>) -> Result<T, ContractError> {
    Err(ContractError(message.into()))
}

// Stored BSON as the models read it ------------------------------------------------------------------------------------

/// A stored value as JSON: a date in Pydantic's form and an object id as its hex text, which the models' datetime and
/// id fields read. A BSON type no model field reads becomes an object no typed field accepts.
fn json_of(value: &Bson) -> Value {
    match value {
        Bson::Null => Value::Null,
        Bson::Boolean(b) => Value::Bool(*b),
        Bson::Int32(i) => Value::from(*i),
        Bson::Int64(i) => Value::from(*i),
        // Pydantic accepts a non-finite float and writes it as null.
        Bson::Double(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        Bson::String(s) => Value::String(s.clone()),
        Bson::Array(items) => Value::Array(items.iter().map(json_of).collect()),
        Bson::Document(d) => Value::Object(object_of(d)),
        Bson::DateTime(at) => Value::String(Moment::from_millis(at.timestamp_millis()).iso()),
        Bson::ObjectId(id) => Value::String(id.to_hex()),
        other => {
            let mut unreadable = Map::new();
            unreadable.insert(
                "\u{0}bson".into(),
                Value::String(format!("{:?}", other.element_type())),
            );
            Value::Object(unreadable)
        }
    }
}

fn object_of(document: &Document) -> Map<String, Value> {
    document
        .iter()
        .map(|(k, v)| (k.clone(), json_of(v)))
        .collect()
}

/// Whether a stored value is a `JsonValue`: Python reads a date or an id there as a validation error.
fn json_shaped(value: &Bson) -> bool {
    match value {
        Bson::Null
        | Bson::Boolean(_)
        | Bson::Int32(_)
        | Bson::Int64(_)
        | Bson::Double(_)
        | Bson::String(_) => true,
        Bson::Array(items) => items.iter().all(json_shaped),
        Bson::Document(d) => d.values().all(json_shaped),
        _ => false,
    }
}

/// `PydanticObjectId`: an id, or its 24 hex digits, written back as lower-case hex.
fn object_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let text = String::deserialize(deserializer)?;
    ObjectId::parse_str(&text)
        .map(|id| id.to_hex())
        .map_err(|_| serde::de::Error::custom(format!("{text:?} is not an object id")))
}

fn object_id_opt<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    match Option::<String>::deserialize(deserializer)? {
        None => Ok(None),
        Some(text) => ObjectId::parse_str(&text)
            .map(|id| Some(id.to_hex()))
            .map_err(|_| serde::de::Error::custom(format!("{text:?} is not an object id"))),
    }
}

fn from_json<T: DeserializeOwned>(value: Value) -> Option<T> {
    serde_json::from_value(value).ok()
}

fn check_attempt_number(attempt: i64) -> Checked {
    if (1..=MAX_ATTEMPTS_PER_KIND).contains(&attempt) {
        Ok(())
    } else {
        fail(format!(
            "An attempt is numbered 1 to {MAX_ATTEMPTS_PER_KIND}"
        ))
    }
}

fn check_count(name: &str, count: i64) -> Checked {
    if count < 0 {
        return fail(format!("{name} cannot be negative"));
    }
    Ok(())
}

// The root ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootStatus {
    Waiting,
    Done,
}

fn waiting() -> RootStatus {
    RootStatus::Waiting
}

/// `GuardianClaim`: a lease on the root; `attempt` and `started_at` are recorded together at commit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    #[serde(deserialize_with = "object_id")]
    pub token: String,
    pub kind: RunKind,
    pub lease_until: Moment,
    #[serde(default)]
    pub attempt: Option<i64>,
    #[serde(default)]
    pub started_at: Option<Moment>,
    #[serde(default)]
    pub final_forced: bool,
}

impl Validate for Claim {
    fn validate(&self) -> Checked {
        if let Some(attempt) = self.attempt {
            check_attempt_number(attempt)?;
        }
        if self.attempt.is_none() != self.started_at.is_none() {
            return fail("A claim's attempt and started_at are recorded together at commit");
        }
        if self.kind == RunKind::Early && self.final_forced {
            return fail("Only a final claim can be forced");
        }
        Ok(())
    }
}

/// `AttemptCounts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptCounts {
    #[serde(default)]
    pub early: i64,
    #[serde(default)]
    pub r#final: i64,
}

impl AttemptCounts {
    pub fn of(&self, kind: RunKind) -> i64 {
        match kind {
            RunKind::Early => self.early,
            RunKind::Final => self.r#final,
        }
    }
}

impl Validate for AttemptCounts {
    fn validate(&self) -> Checked {
        for count in [self.early, self.r#final] {
            if !(0..=MAX_ATTEMPTS_PER_KIND).contains(&count) {
                return fail(format!(
                    "An attempt count is between 0 and {MAX_ATTEMPTS_PER_KIND}"
                ));
            }
        }
        Ok(())
    }
}

/// `GuardianResult`: the root's published summary of one succeeded run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianResult {
    #[serde(deserialize_with = "object_id")]
    pub run_id: String,
    pub run_kind: RunKind,
    pub evaluated_at: Moment,
    pub peak: Band,
    pub current: Band,
    pub recovery: Recovery,
    pub confidence: Confidence,
    pub coverage: Coverage,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub impacted_devices: Vec<CompactImpactedDevice>,
    #[serde(default)]
    pub impacted_device_count: i64,
    pub summary: String,
}

impl Validate for GuardianResult {
    fn validate(&self) -> Checked {
        for source in &self.sources {
            check_pattern("verdict source", source)?;
        }
        if self.impacted_devices.len() > MAX_ROOT_IMPACTED_DEVICES {
            return fail(format!(
                "A result lists at most {MAX_ROOT_IMPACTED_DEVICES} devices"
            ));
        }
        for device in &self.impacted_devices {
            device.validate()?;
        }
        check_count("impacted_device_count", self.impacted_device_count)?;
        check_length("summary", &self.summary, 0, MAX_SUMMARY_CHARS)?;
        validate_published_verdict(self.peak, self.current, self.recovery, self.coverage)?;
        if self.impacted_device_count < self.impacted_devices.len() as i64 {
            return fail("impacted_device_count counts at least the listed devices");
        }
        Ok(())
    }
}

impl GuardianResult {
    /// `_result`: a stored result, or `None` when this build cannot read it.
    fn read(value: &Bson) -> Result<Option<Self>, ContractError> {
        if matches!(value, Bson::Null) {
            return Ok(None);
        }
        let Some(result) = from_json::<Self>(json_of(value)) else {
            return fail("unreadable result");
        };
        result.validate()?;
        Ok(Some(result))
    }
}

/// `GuardianInvestigation`, as Beanie loads it: unknown top-level fields ignored, contracts strict.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StoredRoot {
    #[serde(rename = "_id", deserialize_with = "object_id")]
    pub id: String,
    #[serde(default)]
    pub created_at: Option<Moment>,
    #[serde(default)]
    pub updated_at: Option<Moment>,
    #[serde(deserialize_with = "object_id")]
    pub organization_id: String,
    pub audit_id: String,
    pub changed_at: Moment,
    pub anchor_known: bool,
    #[serde(default = "waiting")]
    pub status: RootStatus,
    #[serde(default)]
    pub status_reason: Option<String>,
    #[serde(default)]
    pub next_check_at: Option<Moment>,
    #[serde(default)]
    pub claim: Option<Claim>,
    #[serde(default)]
    pub attempts: AttemptCounts,
    #[serde(default, deserialize_with = "object_id_opt")]
    pub early_run_id: Option<String>,
    #[serde(default, deserialize_with = "object_id_opt")]
    pub final_run_id: Option<String>,
    #[serde(default)]
    pub result: Option<GuardianResult>,
    #[serde(default)]
    pub retained_until: Option<Moment>,
}

impl Validate for StoredRoot {
    /// The field constraints and `consistent_lifecycle`.
    fn validate(&self) -> Checked {
        if let Some(reason) = &self.status_reason {
            check_reason("status_reason", reason, MAX_STATUS_REASON_CHARS)?;
        }
        if let Some(claim) = &self.claim {
            claim.validate()?;
        }
        self.attempts.validate()?;
        if let Some(result) = &self.result {
            result.validate()?;
        }
        match self.status {
            RootStatus::Done => {
                if self.status_reason.is_none() {
                    return fail("A done investigation always has a status reason");
                }
                if self.next_check_at.is_some() {
                    return fail("A done investigation has no next check");
                }
                if self.claim.is_some() {
                    return fail("A done investigation holds no claim");
                }
            }
            RootStatus::Waiting => {
                if self.next_check_at.is_none() {
                    return fail("A waiting investigation has a next check time");
                }
            }
        }
        if let Some(claim) = &self.claim
            && claim
                .attempt
                .is_some_and(|a| a != self.attempts.of(claim.kind))
        {
            return fail(
                "A committed claim's attempt is the count of attempts its kind has consumed",
            );
        }
        if self.final_run_id.is_some() && self.status != RootStatus::Done {
            return fail("A published final run leaves the investigation done");
        }
        let expected = match (&self.final_run_id, &self.early_run_id) {
            (Some(id), _) => Some((id, RunKind::Final)),
            (None, Some(id)) => Some((id, RunKind::Early)),
            (None, None) => None,
        };
        let published = self.result.as_ref().map(|r| (&r.run_id, r.run_kind));
        if published != expected {
            return fail(
                "The published result describes the latest run the root points at, and exists only with one",
            );
        }
        Ok(())
    }
}

impl StoredRoot {
    /// A stored root, or `None` where Python's model would not load it.
    pub fn read(document: &Document) -> Option<Self> {
        let root: Self = from_json(Value::Object(object_of(document)))?;
        root.validate().ok()?;
        Some(root)
    }

    pub fn published_run_id(&self, kind: RunKind) -> Option<&str> {
        match kind {
            RunKind::Early => self.early_run_id.as_deref(),
            RunKind::Final => self.final_run_id.as_deref(),
        }
    }

    /// `publishes`: a run is published if and only if this root points at it.
    pub fn publishes(&self, run: &StoredRun) -> bool {
        run.organization_id == self.organization_id
            && run.investigation_id == self.id
            && self.published_run_id(run.kind) == Some(run.id.as_str())
    }
}

// The run ----------------------------------------------------------------------------------------------------------

/// `GuardianRun`, as Beanie loads it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StoredRun {
    #[serde(rename = "_id", deserialize_with = "object_id")]
    pub id: String,
    #[serde(default)]
    pub created_at: Option<Moment>,
    #[serde(default)]
    pub updated_at: Option<Moment>,
    #[serde(deserialize_with = "object_id")]
    pub organization_id: String,
    #[serde(deserialize_with = "object_id")]
    pub investigation_id: String,
    pub audit_id: String,
    pub kind: RunKind,
    pub attempt: i64,
    pub state: RunState,
    pub started_at: Moment,
    #[serde(default)]
    pub finished_at: Option<Moment>,
    #[serde(default)]
    pub deadline_at: Option<Moment>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub anchor: Option<RunAnchor>,
    #[serde(default)]
    pub as_of: Option<Moment>,
    #[serde(default)]
    pub change: Vec<ChangeAtom>,
    #[serde(default)]
    pub change_omitted: i64,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub ledger: Vec<LedgerRow>,
    #[serde(default)]
    pub ledger_omitted: i64,
    #[serde(default)]
    pub obligations: Vec<ObligationOutcome>,
    #[serde(default)]
    pub obligations_omitted: i64,
    #[serde(default)]
    pub monitoring: Option<Conclusion>,
    #[serde(default)]
    pub deployment: Option<Conclusion>,
    #[serde(default)]
    pub rules: IndexMap<String, Conclusion>,
    #[serde(default)]
    pub agent: Option<AgentConclusion>,
    #[serde(default)]
    pub verdict: Option<Verdict>,
    #[serde(default)]
    pub steps: Vec<Map<String, Value>>,
    #[serde(default)]
    pub steps_omitted: i64,
    #[serde(default)]
    pub budget: RunBudget,
    #[serde(default)]
    pub second_opinion: Option<SecondOpinion>,
    #[serde(default)]
    pub retained_until: Option<Moment>,
}

impl Validate for StoredRun {
    /// The field constraints and `consistent_state`.
    fn validate(&self) -> Checked {
        check_attempt_number(self.attempt)?;
        if let Some(reason) = &self.failure_reason {
            check_reason("failure_reason", reason, MAX_REASON_CHARS)?;
        }
        if let Some(anchor) = &self.anchor {
            anchor.validate()?;
        }
        self.change.iter().try_for_each(Validate::validate)?;
        self.evidence.iter().try_for_each(Validate::validate)?;
        self.ledger.iter().try_for_each(Validate::validate)?;
        self.obligations.iter().try_for_each(Validate::validate)?;
        for (name, count) in [
            ("change_omitted", self.change_omitted),
            ("ledger_omitted", self.ledger_omitted),
            ("obligations_omitted", self.obligations_omitted),
            ("steps_omitted", self.steps_omitted),
        ] {
            check_count(name, count)?;
        }
        for conclusion in [&self.monitoring, &self.deployment].into_iter().flatten() {
            conclusion.validate()?;
        }
        for (plugin, conclusion) in &self.rules {
            check_pattern("plugin id", plugin)?;
            conclusion.validate()?;
        }
        if let Some(agent) = &self.agent {
            agent.validate()?;
        }
        if let Some(verdict) = &self.verdict {
            verdict.validate()?;
        }
        self.budget.validate()?;
        if let Some(opinion) = &self.second_opinion {
            opinion.validate()?;
        }
        let terminal = self.state != RunState::Running;
        if terminal != self.finished_at.is_some() {
            return fail("A terminal run has finished_at, and a running run does not");
        }
        let failed = matches!(self.state, RunState::Failed | RunState::Abandoned);
        if failed != self.failure_reason.is_some() {
            return fail("A failed or abandoned run has a failure reason, and no other run does");
        }
        if self.state == RunState::Succeeded && self.verdict.is_none() {
            return fail("A succeeded run has a verdict");
        }
        // Evidence ids match `E[1-9][0-9]{0,5}`, so each number parses.
        let numbers: Vec<u32> = self
            .evidence
            .iter()
            .filter_map(|item| item.id[1..].parse().ok())
            .collect();
        if numbers.windows(2).any(|pair| pair[0] >= pair[1]) {
            return fail("Run evidence is stored in E-id order without duplicates");
        }
        Ok(())
    }
}

impl StoredRun {
    /// `_run`: a stored run, or `None` where Python's model would not load it. An unreadable run is never
    /// half-rendered.
    pub fn read(document: &Document) -> Option<Self> {
        let payloads = match document.get("evidence") {
            Some(Bson::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_document()?.get("payload"))
                .all(json_shaped),
            _ => true,
        };
        let steps = match document.get("steps") {
            Some(Bson::Array(items)) => items.iter().all(json_shaped),
            _ => true,
        };
        if !payloads || !steps {
            return None;
        }
        let run: Self = from_json(Value::Object(object_of(document)))?;
        run.validate().ok()?;
        Some(run)
    }

    /// What the report reads of this run.
    pub fn reported(&self) -> ReportedRun {
        ReportedRun {
            audit_id: self.audit_id.clone(),
            kind: self.kind,
            attempt: self.attempt,
            state: self.state,
            started_at: self.started_at,
            finished_at: self.finished_at,
            failure_reason: self.failure_reason.clone(),
            anchor: self.anchor.clone(),
            as_of: self.as_of,
            change: self.change.clone(),
            change_omitted: self.change_omitted,
            evidence: self.evidence.clone(),
            ledger: self.ledger.clone(),
            ledger_omitted: self.ledger_omitted,
            obligations: self.obligations.clone(),
            obligations_omitted: self.obligations_omitted,
            monitoring: self.monitoring.clone(),
            deployment: self.deployment.clone(),
            rules: self.rules.clone(),
            agent: self.agent.clone(),
            verdict: self.verdict.clone(),
            budget: self.budget.clone(),
        }
    }
}

// Projections ------------------------------------------------------------------------------------------------------

/// `GuardianImpactedDevices`: a published run's compact rows, and how many the run itself could not keep.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImpactedDevices {
    pub devices: Vec<CompactImpactedDevice>,
    pub omitted: i64,
}

impl ImpactedDevices {
    /// `_impacted`: the rows of a run's projected verdict (`{}` when it has none), or `None` when this build cannot
    /// read them.
    pub fn read(verdict: &Document) -> Option<Self> {
        let devices: Vec<CompactImpactedDevice> = match verdict.get("impacted_devices") {
            None => Vec::new(),
            Some(value) => from_json(json_of(value))?,
        };
        devices.iter().try_for_each(Validate::validate).ok()?;
        let omitted: i64 = match verdict.get("impacted_devices_omitted") {
            None => 0,
            Some(value) => from_json(json_of(value))?,
        };
        (omitted >= 0).then_some(Self { devices, omitted })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Projected,
    Unavailable,
}

/// `GuardianSummary`: an audit's Guardian status as the change list, the overview and site impact show it. An
/// unavailable one carries nothing else, so a failed read can never be mistaken for a clean one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Summary {
    pub availability: Availability,
    pub status: Option<RootStatus>,
    pub status_reason: Option<String>,
    pub result: Option<GuardianResult>,
    pub impacted: Option<ImpactedDevices>,
}

impl Summary {
    pub fn unavailable() -> Self {
        Self {
            availability: Availability::Unavailable,
            status: None,
            status_reason: None,
            result: None,
            impacted: None,
        }
    }

    /// `_summary`: one projected root, or `None` when this build cannot read what is stored.
    pub fn read(root: &Document) -> Option<Self> {
        let status: RootStatus = from_json(json_of(root.get("status")?))?;
        let status_reason: Option<String> = match root.get("status_reason") {
            None => None,
            Some(value) => from_json(json_of(value))?,
        };
        let result = match root.get("result") {
            None => None,
            Some(value) => GuardianResult::read(value).ok()?,
        };
        Some(Self {
            availability: Availability::Projected,
            status: Some(status),
            status_reason,
            result,
            impacted: None,
        })
    }
}

/// `_published_pointer`: the run a projected root currently publishes, the final one once it exists.
pub fn published_pointer(root: &Document) -> Option<ObjectId> {
    let pointer = |name: &str| root.get_object_id(name).ok();
    pointer("final_run_id").or_else(|| pointer("early_run_id"))
}

/// `GuardianAttemptSummary`: one attempt, collapsed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AttemptSummary {
    pub id: String,
    pub kind: RunKind,
    pub attempt: i64,
    pub state: RunState,
    pub failure_reason: Option<String>,
    pub budget: RunBudget,
    pub published: bool,
}

impl AttemptSummary {
    pub fn of(run: &StoredRun, published: bool) -> Self {
        Self {
            id: run.id.clone(),
            kind: run.kind,
            attempt: run.attempt,
            state: run.state,
            failure_reason: run.failure_reason.clone(),
            budget: run.budget.clone(),
            published,
        }
    }
}

/// `GuardianRunReport`: one run as a panel tab renders it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunReport {
    pub id: String,
    pub kind: RunKind,
    pub attempt: i64,
    pub state: RunState,
    pub published: bool,
    pub report: Report,
    /// The decision model's second opinion on the agent's report, when one was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_opinion: Option<SecondOpinion>,
}

impl RunReport {
    pub fn of(run: &StoredRun, published: bool) -> Self {
        Self {
            id: run.id.clone(),
            kind: run.kind,
            attempt: run.attempt,
            state: run.state,
            published,
            report: render_report(&run.reported()),
            second_opinion: run.second_opinion.clone(),
        }
    }
}

/// `GuardianRunResponse`: one full run with its rendered report. Everything below the identity is what the run
/// recorded (`CARRIED_RUN_FIELDS`); tenancy and retention stay out.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunResponse {
    pub id: String,
    pub kind: RunKind,
    pub attempt: i64,
    pub state: RunState,
    pub published: bool,
    pub report: Report,
    pub investigation_id: String,
    pub audit_id: String,
    pub started_at: Moment,
    pub finished_at: Option<Moment>,
    pub deadline_at: Option<Moment>,
    pub failure_reason: Option<String>,
    pub anchor: Option<RunAnchor>,
    pub as_of: Option<Moment>,
    pub change: Vec<ChangeAtom>,
    pub change_omitted: i64,
    pub evidence: Vec<Evidence>,
    pub ledger: Vec<LedgerRow>,
    pub ledger_omitted: i64,
    pub obligations: Vec<ObligationOutcome>,
    pub obligations_omitted: i64,
    pub monitoring: Option<Conclusion>,
    pub deployment: Option<Conclusion>,
    pub rules: IndexMap<String, Conclusion>,
    pub agent: Option<AgentConclusion>,
    pub verdict: Option<Verdict>,
    pub steps: Vec<Map<String, Value>>,
    pub steps_omitted: i64,
    pub budget: RunBudget,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_opinion: Option<SecondOpinion>,
}

impl RunResponse {
    pub fn of(run: StoredRun, published: bool) -> Self {
        let report = render_report(&run.reported());
        Self {
            id: run.id,
            kind: run.kind,
            attempt: run.attempt,
            state: run.state,
            published,
            report,
            investigation_id: run.investigation_id,
            audit_id: run.audit_id,
            started_at: run.started_at,
            finished_at: run.finished_at,
            deadline_at: run.deadline_at,
            failure_reason: run.failure_reason,
            anchor: run.anchor,
            as_of: run.as_of,
            change: run.change,
            change_omitted: run.change_omitted,
            evidence: run.evidence,
            ledger: run.ledger,
            ledger_omitted: run.ledger_omitted,
            obligations: run.obligations,
            obligations_omitted: run.obligations_omitted,
            monitoring: run.monitoring,
            deployment: run.deployment,
            rules: run.rules,
            agent: run.agent,
            verdict: run.verdict,
            steps: run.steps,
            steps_omitted: run.steps_omitted,
            budget: run.budget,
            second_opinion: run.second_opinion,
        }
    }
}

/// `GuardianRootResponse`: identity, trigger timing, attempt counters, run pointers and the published result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RootResponse {
    pub id: String,
    pub audit_id: String,
    pub changed_at: Moment,
    pub anchor_known: bool,
    pub status: RootStatus,
    pub status_reason: Option<String>,
    pub next_check_at: Option<Moment>,
    pub attempts: AttemptCounts,
    pub early_run_id: Option<String>,
    pub final_run_id: Option<String>,
    pub result: Option<GuardianResult>,
}

impl RootResponse {
    pub fn of(root: &StoredRoot) -> Self {
        Self {
            id: root.id.clone(),
            audit_id: root.audit_id.clone(),
            changed_at: root.changed_at,
            anchor_known: root.anchor_known,
            status: root.status,
            status_reason: root.status_reason.clone(),
            next_check_at: root.next_check_at,
            attempts: root.attempts.clone(),
            early_run_id: root.early_run_id.clone(),
            final_run_id: root.final_run_id.clone(),
            result: root.result.clone(),
        }
    }
}

/// `GuardianInvestigationResponse`: the root, the runs it published, and every attempt it consumed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InvestigationResponse {
    pub root: RootResponse,
    pub runs: Vec<RunReport>,
    pub attempts: Vec<AttemptSummary>,
    /// Attempts whose stored run this build could not read, absent from both lists above.
    pub unreadable_attempts: usize,
}

impl InvestigationResponse {
    /// `guardian_investigation`'s assembly from the root and the run documents its read returned, in order.
    pub fn of(root: &StoredRoot, documents: &[Document]) -> Self {
        let runs: Vec<StoredRun> = documents.iter().filter_map(StoredRun::read).collect();
        Self {
            root: RootResponse::of(root),
            runs: runs
                .iter()
                .filter(|run| root.publishes(run))
                .map(|run| RunReport::of(run, true))
                .collect(),
            attempts: runs
                .iter()
                .map(|run| AttemptSummary::of(run, root.publishes(run)))
                .collect(),
            unreadable_attempts: documents.len() - runs.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::{DateTime, doc};

    /// A named way to break a stored document.
    type Mutation = (&'static str, Box<dyn Fn(&mut Document)>);

    fn at(minutes: i64) -> DateTime {
        DateTime::from_millis(1_780_000_000_000 + minutes * 60_000)
    }

    fn verdict() -> Document {
        doc! {
            "peak": "warning", "current": "none", "recovery": "recovered", "confidence": "low",
            "coverage": "complete", "sources": ["monitoring"], "summary": "Peak warning", "gaps": [],
            "impacted_devices": [{ "mac": "aabbccddee01", "site_id": "site-1", "name": "ap", "peak": "warning",
                                   "current": "none" }],
            "impacted_devices_omitted": 2,
        }
    }

    fn result(run: ObjectId, kind: &str) -> Document {
        doc! {
            "run_id": run, "run_kind": kind, "evaluated_at": at(5), "peak": "warning", "current": "none",
            "recovery": "recovered", "confidence": "low", "coverage": "complete", "sources": ["monitoring"],
            "impacted_devices": [], "impacted_device_count": 3, "summary": "Peak warning",
        }
    }

    struct Ids {
        organization: ObjectId,
        root: ObjectId,
        early: ObjectId,
        failed: ObjectId,
    }

    fn ids() -> Ids {
        Ids {
            organization: ObjectId::new(),
            root: ObjectId::new(),
            early: ObjectId::new(),
            failed: ObjectId::new(),
        }
    }

    fn root(ids: &Ids) -> Document {
        doc! {
            "_id": ids.root, "created_at": at(0), "updated_at": at(5), "organization_id": ids.organization,
            "audit_id": "audit-1", "changed_at": at(0), "anchor_known": true, "status": "waiting",
            "status_reason": null, "next_check_at": at(60), "claim": null, "attempts": { "early": 1, "final": 1 },
            "early_run_id": ids.early, "final_run_id": null, "result": result(ids.early, "early"),
            "retained_until": null,
        }
    }

    fn run(ids: &Ids, id: ObjectId, kind: &str, attempt: i32, state: &str) -> Document {
        let mut run = doc! {
            "_id": id, "organization_id": ids.organization, "investigation_id": ids.root, "audit_id": "audit-1",
            "kind": kind, "attempt": attempt, "state": state, "started_at": at(2), "finished_at": at(4),
            "deadline_at": at(6), "failure_reason": null,
            "evidence": [
                { "id": "E1", "source": "deployment", "kind": "deployment", "title": "Pushes",
                  "captured_at": at(3), "collection": "complete", "representation": "full",
                  "payload": { "devices": 2, "ratio": 0.5 } },
                { "id": "E2", "source": "rule:wlan", "kind": "configuration", "title": "WLAN",
                  "captured_at": at(3), "collection": "error", "representation": "full", "detail": "timed out" },
            ],
            "steps": [{ "turn": 1, "tool": "search" }],
            "budget": { "model_turns": 1, "mcp_calls": 1, "rule_reads": 2 },
        };
        match state {
            "succeeded" => {
                run.insert("verdict", verdict());
            }
            "failed" | "abandoned" => {
                run.insert("failure_reason", "The model did not answer");
            }
            _ => {
                run.insert("finished_at", Bson::Null);
            }
        }
        run
    }

    #[test]
    fn a_stored_root_and_run_read_as_python_reads_them() {
        let ids = ids();
        let root = StoredRoot::read(&root(&ids)).expect("a valid root");
        let early = StoredRun::read(&run(&ids, ids.early, "early", 1, "succeeded")).expect("a run");
        assert!(root.publishes(&early));
        let failed = StoredRun::read(&run(&ids, ids.failed, "final", 1, "failed")).unwrap();
        assert!(!root.publishes(&failed));
        // The pointer alone is not enough: the run must be this root's, in this root's organization.
        let mut elsewhere = run(&ids, ids.early, "early", 1, "succeeded");
        elsewhere.insert("investigation_id", ObjectId::new());
        assert!(!root.publishes(&StoredRun::read(&elsewhere).unwrap()));
        let mut foreign = run(&ids, ids.early, "early", 1, "succeeded");
        foreign.insert("organization_id", ObjectId::new());
        assert!(!root.publishes(&StoredRun::read(&foreign).unwrap()));
        let response = serde_json::to_value(RunResponse::of(early, true)).unwrap();
        let keys: Vec<&str> = response
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "id",
                "kind",
                "attempt",
                "state",
                "published",
                "report",
                "investigation_id",
                "audit_id",
                "started_at",
                "finished_at",
                "deadline_at",
                "failure_reason",
                "anchor",
                "as_of",
                "change",
                "change_omitted",
                "evidence",
                "ledger",
                "ledger_omitted",
                "obligations",
                "obligations_omitted",
                "monitoring",
                "deployment",
                "rules",
                "agent",
                "verdict",
                "steps",
                "steps_omitted",
                "budget"
            ]
        );
        assert_eq!(response["id"], ids.early.to_hex());
        assert_eq!(response["investigation_id"], ids.root.to_hex());
        assert_eq!(response["started_at"], "2026-05-28T20:28:40Z");
        assert_eq!(response["evidence"][0]["payload"]["ratio"], 0.5);
        assert_eq!(response["evidence"][1]["payload"], serde_json::json!({}));
        assert_eq!(response["verdict"]["impacted_devices_omitted"], 2);
        assert_eq!(response["report"]["impacted"]["omitted"], 2);
    }

    #[test]
    fn a_second_opinion_reads_back_and_is_shown_only_when_asked() {
        let ids = ids();
        let root = StoredRoot::read(&root(&ids)).unwrap();
        let mut asked = run(&ids, ids.early, "early", 1, "succeeded");
        asked.insert(
            "second_opinion",
            doc! {
                "state": "disagreed", "model": "gemma", "reason": null,
                "fields": [{"field": "peak_impact", "mac": null, "agent": "info", "decision": "warning", "score": 0.97}],
            },
        );
        let response = InvestigationResponse::of(&root, &[asked.clone()]);
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value["runs"][0]["second_opinion"]["state"], "disagreed");
        assert_eq!(
            value["runs"][0]["second_opinion"]["fields"][0]["decision"],
            "warning"
        );
        let detail =
            serde_json::to_value(RunResponse::of(StoredRun::read(&asked).unwrap(), true)).unwrap();
        assert_eq!(detail["second_opinion"]["model"], "gemma");

        let plain =
            InvestigationResponse::of(&root, &[run(&ids, ids.early, "early", 1, "succeeded")]);
        let value = serde_json::to_value(&plain).unwrap();
        assert!(value["runs"][0].get("second_opinion").is_none());

        // A stored opinion that breaks its contract makes the run unreadable, like any other field.
        let mut broken = asked;
        broken
            .get_document_mut("second_opinion")
            .unwrap()
            .insert("state", "agreed");
        assert_eq!(
            InvestigationResponse::of(&root, &[broken]).unreadable_attempts,
            1
        );
    }

    #[test]
    fn the_investigation_counts_what_it_cannot_read() {
        let ids = ids();
        let root = StoredRoot::read(&root(&ids)).unwrap();
        let mut broken = run(&ids, ObjectId::new(), "final", 2, "succeeded");
        broken.remove("verdict");
        let foreign = {
            let mut other = run(&ids, ObjectId::new(), "final", 2, "failed");
            other.insert("investigation_id", ObjectId::new());
            other
        };
        let documents = [
            run(&ids, ids.early, "early", 1, "succeeded"),
            run(&ids, ids.failed, "final", 1, "failed"),
            broken,
            foreign,
        ];
        let response = InvestigationResponse::of(&root, &documents);
        assert_eq!(response.unreadable_attempts, 1);
        assert_eq!(response.runs.len(), 1);
        assert_eq!(response.runs[0].id, ids.early.to_hex());
        let published: Vec<bool> = response.attempts.iter().map(|a| a.published).collect();
        assert_eq!(published, [true, false, false]);
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(
            value["root"]["attempts"],
            serde_json::json!({ "early": 1, "final": 1 })
        );
        assert_eq!(value["root"]["early_run_id"], ids.early.to_hex());
        assert_eq!(value["root"]["result"]["run_id"], ids.early.to_hex());
        assert_eq!(
            value["root"]["result"]["evaluated_at"],
            "2026-05-28T20:31:40Z"
        );
    }

    #[test]
    fn a_run_python_would_not_load_is_unreadable() {
        let ids = ids();
        let valid = run(&ids, ids.early, "early", 1, "succeeded");
        assert!(StoredRun::read(&valid).is_some());
        let broken: Vec<Mutation> = vec![
            (
                "attempt 3",
                Box::new(|d| {
                    d.insert("attempt", 3);
                }),
            ),
            (
                "attempt 0",
                Box::new(|d| {
                    d.insert("attempt", 0);
                }),
            ),
            (
                "unknown state",
                Box::new(|d| {
                    d.insert("state", "lost");
                }),
            ),
            (
                "no started_at",
                Box::new(|d| {
                    d.remove("started_at");
                }),
            ),
            (
                "naive started_at text",
                Box::new(|d| {
                    d.insert("started_at", "2026-01-01T00:00:00");
                }),
            ),
            (
                "terminal without finished_at",
                Box::new(|d| {
                    d.insert("finished_at", Bson::Null);
                }),
            ),
            (
                "succeeded with a reason",
                Box::new(|d| {
                    d.insert("failure_reason", "x");
                }),
            ),
            (
                "succeeded without verdict",
                Box::new(|d| {
                    d.insert("verdict", Bson::Null);
                }),
            ),
            (
                "evidence out of order",
                Box::new(|d| {
                    let evidence = d.get_array_mut("evidence").unwrap();
                    evidence.swap(0, 1);
                }),
            ),
            (
                "a duplicate evidence id",
                Box::new(|d| {
                    let evidence = d.get_array_mut("evidence").unwrap();
                    let copy = evidence[1].clone();
                    evidence[0] = copy;
                }),
            ),
            (
                "a date in a payload",
                Box::new(|d| {
                    let evidence = d.get_array_mut("evidence").unwrap();
                    evidence[0]
                        .as_document_mut()
                        .unwrap()
                        .insert("payload", doc! { "at": at(1) });
                }),
            ),
            (
                "a date in a step",
                Box::new(|d| {
                    d.insert("steps", vec![Bson::from(doc! { "at": at(1) })]);
                }),
            ),
            (
                "an unknown evidence field",
                Box::new(|d| {
                    let evidence = d.get_array_mut("evidence").unwrap();
                    evidence[0].as_document_mut().unwrap().insert("extra", 1);
                }),
            ),
            (
                "a bad plugin id",
                Box::new(|d| {
                    d.insert("rules", doc! { "Bad": {} });
                }),
            ),
            (
                "a negative omitted count",
                Box::new(|d| {
                    d.insert("ledger_omitted", -1);
                }),
            ),
            (
                "a budget over its cap",
                Box::new(|d| {
                    d.insert("budget", doc! { "mcp_calls": 8 });
                }),
            ),
            (
                "a reason with a newline",
                Box::new(|d| {
                    d.insert("state", "failed");
                    d.insert("verdict", Bson::Null);
                    d.insert("failure_reason", "two\nlines");
                }),
            ),
            (
                "a bad organization id",
                Box::new(|d| {
                    d.insert("organization_id", "nope");
                }),
            ),
            (
                "a binary field",
                Box::new(|d| {
                    d.insert(
                        "as_of",
                        bson::Binary {
                            subtype: bson::spec::BinarySubtype::Generic,
                            bytes: vec![1],
                        },
                    );
                }),
            ),
        ];
        for (name, mutate) in broken {
            let mut document = valid.clone();
            mutate(&mut document);
            assert!(StoredRun::read(&document).is_none(), "{name}");
        }
        // Unknown top-level fields are ignored, as Beanie ignores them, and an id may be stored as its text.
        let mut tolerated = valid.clone();
        tolerated.insert("legacy", "kept out");
        tolerated.insert("investigation_id", ids.root.to_hex().to_uppercase());
        let read = StoredRun::read(&tolerated).unwrap();
        assert_eq!(read.investigation_id, ids.root.to_hex());
    }

    #[test]
    fn a_root_python_would_not_load_is_unreadable() {
        let ids = ids();
        let valid = root(&ids);
        assert!(StoredRoot::read(&valid).is_some());
        let broken: Vec<Mutation> = vec![
            (
                "waiting without next check",
                Box::new(|d| {
                    d.insert("next_check_at", Bson::Null);
                }),
            ),
            (
                "done without reason",
                Box::new(|d| {
                    d.insert("status", "done");
                    d.insert("next_check_at", Bson::Null);
                }),
            ),
            (
                "done with a next check",
                Box::new(|d| {
                    d.insert("status", "done");
                    d.insert("status_reason", "Done");
                }),
            ),
            (
                "a final pointer while waiting",
                Box::new(|d| {
                    let id = ObjectId::new();
                    d.insert("final_run_id", id);
                    d.insert("result", result(id, "final"));
                }),
            ),
            (
                "a result for another run",
                Box::new(|d| {
                    d.insert("result", result(ObjectId::new(), "early"));
                }),
            ),
            (
                "a pointer without result",
                Box::new(|d| {
                    d.insert("result", Bson::Null);
                }),
            ),
            (
                "a result that overcounts",
                Box::new(|d| {
                    let mut stored = result(ObjectId::new(), "early");
                    stored.insert("impacted_device_count", -1);
                    d.insert("result", stored);
                }),
            ),
            (
                "a result that counts fewer devices than it lists",
                Box::new(|d| {
                    let early = d.get_object_id("early_run_id").unwrap();
                    let mut stored = result(early, "early");
                    stored.insert(
                        "impacted_devices",
                        vec![Bson::from(doc! { "mac": "aabbccddee01",
                        "site_id": "site-1", "name": "", "peak": "warning", "current": "none" })],
                    );
                    stored.insert("impacted_device_count", 0);
                    d.insert("result", stored);
                }),
            ),
            (
                "an inconsistent result",
                Box::new(|d| {
                    let early = d.get_object_id("early_run_id").unwrap();
                    let mut stored = result(early, "early");
                    stored.insert("recovery", "none");
                    d.insert("result", stored);
                }),
            ),
            (
                "too many attempts",
                Box::new(|d| {
                    d.insert("attempts", doc! { "early": 3 });
                }),
            ),
            (
                "a claim half committed",
                Box::new(|d| {
                    d.insert(
                        "claim",
                        doc! { "token": ObjectId::new(), "kind": "final", "lease_until": at(9),
                        "attempt": 1, "started_at": null },
                    );
                }),
            ),
            (
                "a forced early claim",
                Box::new(|d| {
                    d.insert(
                        "claim",
                        doc! { "token": ObjectId::new(), "kind": "early", "lease_until": at(9),
                        "final_forced": true },
                    );
                }),
            ),
            (
                "a claim off the counter",
                Box::new(|d| {
                    d.insert(
                        "claim",
                        doc! { "token": ObjectId::new(), "kind": "final", "lease_until": at(9),
                        "attempt": 2, "started_at": at(8) },
                    );
                }),
            ),
            (
                "an unknown status",
                Box::new(|d| {
                    d.insert("status", "lost");
                }),
            ),
            (
                "a long status reason",
                Box::new(|d| {
                    d.insert("status_reason", "x".repeat(401));
                }),
            ),
        ];
        for (name, mutate) in broken {
            let mut document = valid.clone();
            mutate(&mut document);
            assert!(StoredRoot::read(&document).is_none(), "{name}");
        }
        let mut committed = valid.clone();
        committed.insert(
            "claim",
            doc! { "token": ObjectId::new(), "kind": "final", "lease_until": at(9), "attempt": 1,
            "started_at": at(8), "final_forced": true },
        );
        assert!(StoredRoot::read(&committed).is_some());
    }

    #[test]
    fn a_summary_projects_status_and_result_or_is_unavailable() {
        let ids = ids();
        let projected = Summary::read(&root(&ids)).unwrap();
        assert_eq!(projected.status, Some(RootStatus::Waiting));
        assert_eq!(
            projected.result.as_ref().unwrap().run_id,
            ids.early.to_hex()
        );
        let value = serde_json::to_value(&projected).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "availability",
                "status",
                "status_reason",
                "result",
                "impacted"
            ]
        );
        assert_eq!(value["availability"], "projected");
        // A summary reads only what the projection holds: a reason longer than a stored one may be is shown.
        assert!(
            Summary::read(&doc! { "status": "done", "status_reason": "x".repeat(500) }).is_some()
        );
        assert!(Summary::read(&doc! { "status_reason": "x" }).is_none());
        assert!(Summary::read(&doc! { "status": null }).is_none());
        assert!(Summary::read(&doc! { "status": "done", "status_reason": 3 }).is_none());
        assert!(
            Summary::read(&doc! { "status": "done", "result": { "run_id": ObjectId::new() } })
                .is_none()
        );
        let unavailable = serde_json::to_value(Summary::unavailable()).unwrap();
        assert_eq!(
            unavailable,
            serde_json::json!({ "availability": "unavailable", "status": null, "status_reason": null,
                                "result": null, "impacted": null })
        );
    }

    #[test]
    fn impacted_rows_come_from_the_projected_verdict() {
        let rows = ImpactedDevices::read(&verdict()).unwrap();
        assert_eq!((rows.devices.len(), rows.omitted), (1, 2));
        let empty = ImpactedDevices::read(&Document::new()).unwrap();
        assert_eq!((empty.devices.len(), empty.omitted), (0, 0));
        assert!(ImpactedDevices::read(&doc! { "impacted_devices": null }).is_none());
        assert!(ImpactedDevices::read(&doc! { "impacted_devices_omitted": -1 }).is_none());
        assert!(
            ImpactedDevices::read(&doc! { "impacted_devices": [{ "mac": "AA", "site_id": "s",
            "peak": "none", "current": "none" }] })
            .is_none()
        );
        let early = ObjectId::new();
        let final_ = ObjectId::new();
        assert_eq!(
            published_pointer(&doc! { "early_run_id": early, "final_run_id": final_ }),
            Some(final_)
        );
        assert_eq!(
            published_pointer(&doc! { "early_run_id": early, "final_run_id": null }),
            Some(early)
        );
        assert_eq!(published_pointer(&doc! {}), None);
    }
}
