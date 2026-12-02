//! Guardian's contracts (`guardian/contracts.py`): severity bands, evidence, obligations, conclusions and verdicts.
//!
//! The fields keep Python's names and order, so a value serializes to the JSON Python's models produce and a stored
//! run reads back the same in either backend. Python validates every contract when it is built; here
//! [`Validate::validate`] states the same invariants, and the pure functions call it where Python would have raised.

use super::moment::Moment;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const MAX_MODEL_TURNS: i64 = 10;
pub const MAX_MCP_CALLS: i64 = 7;
pub const MAX_RULE_READS: i64 = 8;
pub const MAX_ROOT_IMPACTED_DEVICES: usize = 20;
pub const MAX_REASON_CHARS: usize = 300;
pub const MAX_STATUS_REASON_CHARS: usize = 400;
pub const MAX_TEXT_CHARS: usize = 500;
pub const MAX_SUMMARY_CHARS: usize = 2_000;
pub const MAX_DETAIL_CHARS: usize = 1_000;
pub const MAX_IDENTIFIER_CHARS: usize = 128;
pub const CORE_OWNER: &str = "core";

/// A contract whose invariants did not hold: Python's `ValidationError`, reduced to its message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ContractError(pub String);

pub type Checked = Result<(), ContractError>;

fn fail(message: impl Into<String>) -> Checked {
    Err(ContractError(message.into()))
}

/// A contract's invariants: field constraints and cross-field rules.
pub trait Validate {
    fn validate(&self) -> Checked;
}

macro_rules! literal {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant),+
        }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }
    };
}

literal!(
    /// Severity, in the order `none < info < warning < critical`.
    Band { None = "none", Info = "info", Warning = "warning", Critical = "critical" }
);
literal!(Coverage { Complete = "complete", Partial = "partial", Insufficient = "insufficient", NotApplicable = "not_applicable" });
literal!(Recovery { None = "none", Recovered = "recovered", Unrecovered = "unrecovered" });
literal!(Confidence { Low = "low", Medium = "medium" });
literal!(EvidenceKind { ServiceHealth = "service_health", Deployment = "deployment", Configuration = "configuration", Reference = "reference" });
literal!(EvidenceCollection { Complete = "complete", Partial = "partial", Error = "error" });
literal!(EvidenceRepresentation { Full = "full", Digest = "digest" });
literal!(ObligationRole { Precondition = "precondition", Observation = "observation" });
literal!(ObligationKind { Anchor = "anchor", Deployment = "deployment", Monitoring = "monitoring", Rule = "rule", Input = "input" });
literal!(EmptyPolicy { NotExercised = "not_exercised", Incomplete = "incomplete" });
literal!(StatusValue { Satisfied = "satisfied", NotExercised = "not_exercised", Unsatisfied = "unsatisfied" });
literal!(LedgerResolution { Claimed = "claimed", Excluded = "excluded", Uncovered = "uncovered" });
literal!(AnchorSource { Audit = "audit", DeviceTrigger = "device_trigger", Receipt = "receipt" });
literal!(DeviceType { Ap = "ap", Switch = "switch", Gateway = "gateway" });
literal!(RunKind { Early = "early", Final = "final" });
literal!(RunState { Running = "running", Succeeded = "succeeded", Failed = "failed", Abandoned = "abandoned" });

impl Band {
    /// `band_rank`.
    pub fn rank(self) -> usize {
        self as usize
    }
}

impl ObligationKind {
    /// `CORE_OBLIGATION_KINDS`: core-owned preconditions.
    pub fn core_precondition(self) -> bool {
        matches!(self, Self::Anchor | Self::Deployment)
    }

    /// `CORE_ONLY_KINDS`: kinds no plug-in may plan.
    pub fn core_only(self) -> bool {
        matches!(self, Self::Anchor | Self::Deployment | Self::Input)
    }
}

/// `recovery_for`: recovery follows from the published peak and current alone.
pub fn recovery_for(peak: Band, current: Band) -> Recovery {
    if current >= Band::Warning {
        Recovery::Unrecovered
    } else if peak >= Band::Warning {
        Recovery::Recovered
    } else {
        Recovery::None
    }
}

/// `bound_reason`: control characters and whitespace collapsed, and truncated, so any failure text fits a reason.
pub fn bound_reason(text: &str) -> String {
    let mut collapsed = String::new();
    let mut gap = false;
    for c in text.chars() {
        if c.is_whitespace() || is_control(c) || ('\u{1c}'..='\u{1f}').contains(&c) {
            gap = true;
        } else {
            if gap && !collapsed.is_empty() {
                collapsed.push(' ');
            }
            gap = false;
            collapsed.push(c);
        }
    }
    if collapsed.chars().count() > MAX_REASON_CHARS {
        let kept: String = collapsed.chars().take(MAX_REASON_CHARS - 1).collect();
        collapsed = format!("{}…", kept.trim_end_matches(py_space));
    }
    if collapsed.is_empty() {
        "Unspecified failure".into()
    } else {
        collapsed
    }
}

fn is_control(c: char) -> bool {
    ('\u{0}'..='\u{1f}').contains(&c) || c == '\u{7f}'
}

/// Python's `str.isspace`, as `strip` and `\s` use it.
pub fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn require_ordered(peak: Band, current: Band) -> Checked {
    if current > peak {
        return fail(format!(
            "current ({}) cannot exceed peak ({})",
            current.as_str(),
            peak.as_str()
        ));
    }
    Ok(())
}

/// `validate_published_verdict`: invariants shared by a run's verdict and the root's published result.
pub fn validate_published_verdict(
    peak: Band,
    current: Band,
    recovery: Recovery,
    coverage: Coverage,
) -> Checked {
    require_ordered(peak, current)?;
    let expected = recovery_for(peak, current);
    if recovery != expected {
        return fail(format!(
            "Recovery must be {} for peak {} and current {}",
            expected.as_str(),
            peak.as_str(),
            current.as_str()
        ));
    }
    if current == Band::None && coverage != Coverage::Complete {
        return fail("Only complete deterministic coverage can publish none");
    }
    Ok(())
}

fn patterns() -> &'static [(&'static str, regex::Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, regex::Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let plugin = "[a-z][a-z0-9-]{0,39}";
        [
            ("evidence id", r"^E[1-9][0-9]{0,5}$".to_string()),
            ("obligation id", r"^O[1-9][0-9]{0,5}$".to_string()),
            ("atom id", r"^A[1-9][0-9]{0,5}$".to_string()),
            ("plugin id", format!("^{plugin}$")),
            (
                "evidence source",
                format!("^(monitoring|deployment|rule:{plugin}|mcp:[a-z][a-z0-9_]{{0,63}})$"),
            ),
            (
                "verdict source",
                format!("^(monitoring|deployment|agent|rule:{plugin})$"),
            ),
            (
                "gap source",
                format!("^(core|monitoring|deployment|agent|rule:{plugin})$"),
            ),
            ("device mac", r"^[0-9a-f]{12}$".to_string()),
        ]
        .into_iter()
        .map(|(name, pattern)| (name, regex::Regex::new(&pattern).expect("a valid pattern")))
        .collect()
    })
}

/// Pydantic checks patterns with its Rust regex engine, where `$` is the end of the text.
fn matches(kind: &str, text: &str) -> bool {
    let (_, pattern) = patterns()
        .iter()
        .find(|(name, _)| *name == kind)
        .expect("a known pattern");
    pattern.is_match(text)
}

pub fn check_pattern(kind: &str, text: &str) -> Checked {
    if matches(kind, text) {
        Ok(())
    } else {
        fail(format!("{text:?} is not a valid {kind}"))
    }
}

/// A string of `min..=max` characters.
pub fn check_length(name: &str, text: &str, min: usize, max: usize) -> Checked {
    let length = text.chars().count();
    if (min..=max).contains(&length) {
        Ok(())
    } else {
        fail(format!("{name} must have {min} to {max} characters"))
    }
}

/// `SafeReason` and `StatusReason`: one bounded line without control characters.
pub fn check_reason(name: &str, text: &str, max: usize) -> Checked {
    check_length(name, text, 1, max)?;
    if text.chars().any(is_control) {
        return fail(format!("{name} must not contain control characters"));
    }
    Ok(())
}

pub fn check_identifier(name: &str, text: &str) -> Checked {
    check_length(name, text, 1, MAX_IDENTIFIER_CHARS)
}

pub fn check_text(name: &str, text: &str) -> Checked {
    check_length(name, text, 1, MAX_TEXT_CHARS)
}

fn check_all<T>(items: &[T], check: impl Fn(&T) -> Checked) -> Checked {
    items.iter().try_for_each(check)
}

/// `ConfigPath`: at least one segment, each an identifier.
pub fn check_path(path: &[String]) -> Checked {
    if path.is_empty() {
        return fail("A configuration path has at least one segment");
    }
    check_all(path, |segment| check_identifier("path segment", segment))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[serde(default)]
    pub device_mac: Option<String>,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub port_id: Option<String>,
    #[serde(default)]
    pub wlan_id: Option<String>,
}

impl Validate for Target {
    fn validate(&self) -> Checked {
        if let Some(mac) = &self.device_mac {
            check_pattern("device mac", mac)?;
        }
        for value in [&self.site_id, &self.port_id, &self.wlan_id]
            .into_iter()
            .flatten()
        {
            check_identifier("target identifier", value)?;
        }
        Ok(())
    }
}

/// `ExpectedDevice`: a device with an audit-linked deployment trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedDevice {
    pub mac: String,
    pub site_id: String,
    #[serde(default)]
    pub device_type: Option<DeviceType>,
}

impl Validate for ExpectedDevice {
    fn validate(&self) -> Checked {
        check_pattern("device mac", &self.mac)?;
        check_identifier("site id", &self.site_id)
    }
}

/// `Obligation`: something coverage needs resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub id: String,
    pub owner: String,
    #[serde(default)]
    pub change_ref: Option<String>,
    #[serde(default)]
    pub paths: Vec<Vec<String>>,
    pub role: ObligationRole,
    pub kind: ObligationKind,
    pub target: Target,
    #[serde(default)]
    pub metric: Option<String>,
    #[serde(default)]
    pub empty_policy: Option<EmptyPolicy>,
}

impl Validate for Obligation {
    fn validate(&self) -> Checked {
        check_pattern("obligation id", &self.id)?;
        check_pattern("plugin id", &self.owner)?;
        if let Some(atom) = &self.change_ref {
            check_pattern("atom id", atom)?;
        }
        check_all(&self.paths, |p| check_path(p))?;
        self.target.validate()?;
        if let Some(metric) = &self.metric {
            check_identifier("metric", metric)?;
        }
        if self.kind.core_precondition() {
            if self.owner != CORE_OWNER || self.role != ObligationRole::Precondition {
                return fail(format!(
                    "{} obligations are core-owned preconditions",
                    self.kind.as_str()
                ));
            }
        } else if self.kind == ObligationKind::Input {
            if self.owner != CORE_OWNER || self.role != ObligationRole::Observation {
                return fail("input obligations are core-owned observations");
            }
            if self.change_ref.is_some() || !self.paths.is_empty() {
                return fail("An input obligation names no change atom and no paths");
            }
        } else {
            if self.role != ObligationRole::Observation {
                return fail(format!(
                    "{} obligations are observations",
                    self.kind.as_str()
                ));
            }
            if self.change_ref.is_none() || self.paths.is_empty() {
                return fail(format!(
                    "{} obligations name the change atom and paths they claim",
                    self.kind.as_str()
                ));
            }
        }
        if self.kind == ObligationKind::Monitoring
            && (self.metric.is_none() || self.empty_policy.is_none())
        {
            return fail("Monitoring obligations name a metric and an empty policy");
        }
        if self.kind != ObligationKind::Monitoring && self.empty_policy.is_some() {
            return fail("Only monitoring observations carry an empty policy");
        }
        Ok(())
    }
}

/// `Exclusion`: applies only to its atom, paths and target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    pub owner: String,
    pub change_ref: String,
    pub paths: Vec<Vec<String>>,
    pub target: Target,
    pub reason: String,
}

impl Validate for Exclusion {
    fn validate(&self) -> Checked {
        check_pattern("plugin id", &self.owner)?;
        check_pattern("atom id", &self.change_ref)?;
        if self.paths.is_empty() {
            return fail("An exclusion names at least one path");
        }
        check_all(&self.paths, |p| check_path(p))?;
        self.target.validate()?;
        check_text("reason", &self.reason)
    }
}

/// `ObligationStatus`: an unsatisfied status, and only that one, carries a reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationStatus {
    pub status: StatusValue,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

impl ObligationStatus {
    pub fn satisfied(evidence_ids: Vec<String>) -> Self {
        Self {
            status: StatusValue::Satisfied,
            reason: None,
            evidence_ids,
        }
    }

    pub fn unsatisfied(reason: impl Into<String>) -> Self {
        Self {
            status: StatusValue::Unsatisfied,
            reason: Some(reason.into()),
            evidence_ids: Vec::new(),
        }
    }
}

impl Validate for ObligationStatus {
    fn validate(&self) -> Checked {
        if let Some(reason) = &self.reason {
            check_text("reason", reason)?;
        }
        check_all(&self.evidence_ids, |id| check_pattern("evidence id", id))?;
        if (self.status == StatusValue::Unsatisfied) != self.reason.is_some() {
            return fail(
                "An unsatisfied status needs a reason, and only an unsatisfied status carries one",
            );
        }
        Ok(())
    }
}

/// `RulePlan`: a plug-in's observations and exclusions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePlan {
    #[serde(default)]
    pub obligations: Vec<Obligation>,
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
    #[serde(default)]
    pub incident_types: Vec<String>,
    #[serde(default)]
    pub finding_kinds: Vec<String>,
}

impl Validate for RulePlan {
    fn validate(&self) -> Checked {
        check_all(&self.obligations, Validate::validate)?;
        check_all(&self.exclusions, Validate::validate)?;
        check_all(&self.incident_types, |t| {
            check_identifier("incident type", t)
        })?;
        check_all(&self.finding_kinds, |k| check_identifier("finding kind", k))?;
        if self.obligations.iter().any(|o| o.kind.core_only()) {
            return fail("A rule plan holds rule and monitoring observations only");
        }
        let mut ids: Vec<&String> = self.obligations.iter().map(|o| &o.id).collect();
        ids.sort();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return fail("Obligation ids must be unique within a plan");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceWindow {
    pub start: Moment,
    pub end: Moment,
}

impl Validate for EvidenceWindow {
    fn validate(&self) -> Checked {
        if self.end < self.start {
            return fail("An evidence window cannot end before it starts");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceScope {
    #[serde(default)]
    pub site_ids: Vec<String>,
    #[serde(default)]
    pub device_macs: Vec<String>,
}

impl Validate for EvidenceScope {
    fn validate(&self) -> Checked {
        check_all(&self.site_ids, |s| check_identifier("site id", s))?;
        check_all(&self.device_macs, |m| check_pattern("device mac", m))
    }
}

/// `Evidence`: one E-id envelope. The server owns `kind`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub id: String,
    pub source: String,
    pub kind: EvidenceKind,
    pub title: String,
    pub captured_at: Moment,
    #[serde(default)]
    pub window: Option<EvidenceWindow>,
    #[serde(default)]
    pub scope: EvidenceScope,
    pub collection: EvidenceCollection,
    pub representation: EvidenceRepresentation,
    #[serde(default)]
    pub payload: Map<String, Value>,
    #[serde(default)]
    pub detail: String,
}

impl Evidence {
    /// `citable`: anything but an error can be cited.
    pub fn citable(&self) -> bool {
        self.collection != EvidenceCollection::Error
    }
}

impl Validate for Evidence {
    fn validate(&self) -> Checked {
        check_pattern("evidence id", &self.id)?;
        check_pattern("evidence source", &self.source)?;
        check_text("title", &self.title)?;
        if let Some(window) = &self.window {
            window.validate()?;
        }
        self.scope.validate()?;
        check_length("detail", &self.detail, 0, MAX_DETAIL_CHARS)?;
        if self.source == "monitoring" && self.kind != EvidenceKind::ServiceHealth {
            return fail("Monitoring evidence is service_health");
        }
        if (self.source == "deployment") != (self.kind == EvidenceKind::Deployment) {
            return fail("Deployment evidence, and only deployment evidence, is kind deployment");
        }
        if self.collection == EvidenceCollection::Error && self.detail.is_empty() {
            return fail("Error evidence carries its error text");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub text: String,
    pub severity: Band,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

impl Validate for Finding {
    fn validate(&self) -> Checked {
        check_text("finding", &self.text)?;
        check_all(&self.evidence_ids, |id| check_pattern("evidence id", id))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceImpact {
    pub mac: String,
    pub severity: Band,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

impl Validate for DeviceImpact {
    fn validate(&self) -> Checked {
        check_pattern("device mac", &self.mac)?;
        check_all(&self.evidence_ids, |id| check_pattern("evidence id", id))
    }
}

fn band_none() -> Band {
    Band::None
}

/// `Conclusion`: a deterministic source's conclusion (the outage results, deployment pairing or one rule plug-in).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl Default for Conclusion {
    fn default() -> Self {
        Self {
            statuses: IndexMap::new(),
            peak: Band::None,
            current: Band::None,
            findings: Vec::new(),
            impacted_devices: Vec::new(),
            gaps: Vec::new(),
        }
    }
}

impl Validate for Conclusion {
    fn validate(&self) -> Checked {
        for (id, status) in &self.statuses {
            check_pattern("obligation id", id)?;
            status.validate()?;
        }
        check_all(&self.findings, Validate::validate)?;
        check_all(&self.impacted_devices, Validate::validate)?;
        check_all(&self.gaps, |g| check_text("gap", g))?;
        require_ordered(self.peak, self.current)?;
        if self.impacted_devices.iter().any(|d| d.severity > self.peak) {
            return fail("No impacted device can exceed the conclusion's peak");
        }
        Ok(())
    }
}

/// `AgentConclusion`: an accepted agent report, or why the agent did not conclude.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConclusion {
    pub concluded: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub peak: Option<Band>,
    #[serde(default)]
    pub current: Option<Band>,
    #[serde(default)]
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

impl Validate for AgentConclusion {
    fn validate(&self) -> Checked {
        if let Some(reason) = &self.reason {
            check_reason("reason", reason, MAX_REASON_CHARS)?;
        }
        check_length("summary", &self.summary, 0, MAX_SUMMARY_CHARS)?;
        check_all(&self.evidence_ids, |id| check_pattern("evidence id", id))?;
        check_all(&self.findings, Validate::validate)?;
        check_all(&self.impacted_devices, Validate::validate)?;
        check_all(&self.gaps, |g| check_text("gap", g))?;
        if !self.concluded {
            if self.reason.is_none()
                || self.peak.is_some()
                || self.current.is_some()
                || self.confidence.is_some()
            {
                return fail("An agent that did not conclude has a reason and no assessment");
            }
            if !self.findings.is_empty() || !self.impacted_devices.is_empty() {
                return fail(
                    "An agent that did not conclude reports no findings and no impacted devices",
                );
            }
            return Ok(());
        }
        let (Some(peak), Some(current), Some(_), None) =
            (self.peak, self.current, self.confidence, &self.reason)
        else {
            return fail(
                "An accepted agent report has peak, current and confidence and no failure reason",
            );
        };
        require_ordered(peak, current)?;
        if self.impacted_devices.iter().any(|d| d.severity > peak) {
            return fail("No impacted device can exceed the report's peak");
        }
        Ok(())
    }
}

/// `LedgerRow`: one change atom on one applicable target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl Validate for LedgerRow {
    fn validate(&self) -> Checked {
        check_pattern("atom id", &self.atom_id)?;
        self.target.validate()?;
        check_all(&self.obligation_ids, |id| {
            check_pattern("obligation id", id)
        })?;
        check_all(&self.uncovered_paths, |p| check_path(p))?;
        if self.resolution != LedgerResolution::Uncovered && !self.uncovered_paths.is_empty() {
            return fail("Only an uncovered row lists uncovered paths");
        }
        if self.resolution == LedgerResolution::Claimed && self.obligation_ids.is_empty() {
            return fail("A claimed row names the obligations that claim it");
        }
        if self.resolution == LedgerResolution::Excluded && !self.obligation_ids.is_empty() {
            return fail("An excluded row is covered by exclusions alone");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationOutcome {
    pub obligation: Obligation,
    pub status: ObligationStatus,
}

/// `ChangeAtom`: one logical object version's top-level functional attribute, as changed paths only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeAtom {
    pub id: String,
    pub logical_object_id: String,
    pub version: i64,
    pub attribute: String,
    pub paths: Vec<Vec<String>>,
    pub paths_complete: bool,
}

impl Validate for ChangeAtom {
    fn validate(&self) -> Checked {
        check_pattern("atom id", &self.id)?;
        check_identifier("logical object id", &self.logical_object_id)?;
        if self.version < 1 {
            return fail("A version is at least 1");
        }
        check_identifier("attribute", &self.attribute)?;
        check_all(&self.paths, |p| check_path(p))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAnchor {
    pub changed_at: Moment,
    pub source: AnchorSource,
}

impl Validate for RunAnchor {
    fn validate(&self) -> Checked {
        Ok(())
    }
}

impl Validate for ObligationOutcome {
    fn validate(&self) -> Checked {
        self.obligation.validate()?;
        self.status.validate()
    }
}

/// `RunBudget`: external calls an attempt used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunBudget {
    #[serde(default)]
    pub model_turns: i64,
    #[serde(default)]
    pub mcp_calls: i64,
    #[serde(default)]
    pub rule_reads: i64,
}

impl Validate for RunBudget {
    fn validate(&self) -> Checked {
        for (value, max) in [
            (self.model_turns, MAX_MODEL_TURNS),
            (self.mcp_calls, MAX_MCP_CALLS),
            (self.rule_reads, MAX_RULE_READS),
        ] {
            if !(0..=max).contains(&value) {
                return fail(format!("A run budget count is between 0 and {max}"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactImpactedDevice {
    pub mac: String,
    pub site_id: String,
    #[serde(default)]
    pub name: String,
    pub peak: Band,
    pub current: Band,
}

impl Validate for CompactImpactedDevice {
    fn validate(&self) -> Checked {
        check_pattern("device mac", &self.mac)?;
        check_identifier("site id", &self.site_id)?;
        check_length("name", &self.name, 0, 128)?;
        require_ordered(self.peak, self.current)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub source: String,
    pub text: String,
}

impl Validate for Gap {
    fn validate(&self) -> Checked {
        check_pattern("gap source", &self.source)?;
        check_text("gap", &self.text)
    }
}

/// `Verdict`: the composed result of one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub impacted_devices_omitted: i64,
}

impl Validate for Verdict {
    fn validate(&self) -> Checked {
        check_all(&self.sources, |s| check_pattern("verdict source", s))?;
        check_length("summary", &self.summary, 0, MAX_SUMMARY_CHARS)?;
        check_all(&self.gaps, Validate::validate)?;
        check_all(&self.impacted_devices, Validate::validate)?;
        if self.impacted_devices_omitted < 0 {
            return fail("Omitted devices cannot be negative");
        }
        validate_published_verdict(self.peak, self.current, self.recovery, self.coverage)?;
        if self.impacted_devices.iter().any(|d| d.peak > self.peak) {
            return fail("No impacted device can exceed the verdict's peak");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_follows_the_bands() {
        assert_eq!(
            recovery_for(Band::Critical, Band::Warning),
            Recovery::Unrecovered
        );
        assert_eq!(recovery_for(Band::Warning, Band::Info), Recovery::Recovered);
        assert_eq!(recovery_for(Band::Info, Band::None), Recovery::None);
    }

    #[test]
    fn reasons_are_one_bounded_line() {
        assert_eq!(bound_reason("  a\n\tb \u{1}c  "), "a b c");
        assert_eq!(bound_reason("\n"), "Unspecified failure");
        let long = bound_reason(&format!("{} tail", "x".repeat(400)));
        assert_eq!(long.chars().count(), MAX_REASON_CHARS);
        assert!(long.ends_with('…'));
    }
}
