//! `guardian/agent.py`: one bounded conversation that may read through the Reader and must conclude in ten turns.
//!
//! The loop owns the protocol in [`crate::agent_schema`]: one JSON object per turn, either one allowlisted tool call
//! or one report. Everything a turn needs is rebuilt from the attempt's own state, so a turn carries no history
//! beyond the feedback line the previous one earned.
//!
//! What this module guarantees:
//!
//! - **Turns.** At most ten model turns and seven MCP calls. A report is accepted on any turn, and while three or
//!   fewer turns remain a call is rejected as `report_required`, which leaves room for one disallowed action plus a
//!   report and its repair.
//! - **Prompt.** One 96 KB cap. The fixed part (system prompt, tool catalogue, change view, deterministic
//!   conclusion, monitoring and deployment evidence, plug-in hints and feedback) is bounded by construction at
//!   48 KB and is never withheld; rule and MCP payloads fill the rest and are withheld oldest-MCP-first, then
//!   oldest-rule.
//! - **Validation.** A report is accepted only when every citation exists, is citable and was visible in that turn,
//!   the severities are ordered, `none` rests on complete deterministic coverage, the severity claims rest on cited
//!   service-health evidence, and every impacted device is named by the evidence it cites.
//! - **Untrusted output.** Model output, arguments and rejection details are redacted and bounded before they are
//!   stored or shown. Prompts themselves are never stored: a step keeps their version, hash and size.
//!
//! The provider is an injected trait, so this module knows no client, no settings and no database.

use std::collections::BTreeSet;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::change::AtomView;
use super::contracts::{
    AgentConclusion, Band, Confidence, Coverage, DeviceImpact, Evidence, EvidenceCollection,
    EvidenceKind, Finding, MAX_DETAIL_CHARS, MAX_IDENTIFIER_CHARS, MAX_MCP_CALLS, MAX_MODEL_TURNS,
    MAX_SUMMARY_CHARS, MAX_TEXT_CHARS, Validate, bound_reason,
};
use super::evidence::{
    Bounded, CONCLUSIONS_BUDGET, Counts, EvidenceRegistry, FEEDBACK_BUDGET, MODEL_OUTPUT_BUDGET,
    PROMPT_CAP, bounded, json_size, mentions_device, normalized_mac,
};
use super::ledger::DeterministicView;
use super::payloads;
use super::reader::{
    BoxFuture, ReadError, ReadWindows, Reader, RejectionCategory, ToolCatalogue, WINDOW_NAMES,
};
use crate::agent_schema::action_error;
use crate::pyjson::pydantic_json;

pub use super::evidence::TOOL_CATALOGUE_BUDGET;

/// `PROMPT_VERSION`: the action schema version, then this prompt's own revision.
pub const PROMPT_VERSION: &str = "2.2";
pub const REPORT_ONLY_TURNS: i64 = 3;
/// The plug-in hints, which share the fixed part's slack with the frame the sections are rendered in.
pub const HINTS_BUDGET: i64 = 1_500;
/// A stored call keeps its arguments; anything larger is a measurement of what the model asked for, not the ask.
pub const MAX_ARGUMENT_BYTES: i64 = 1_000;

pub const NO_RUNTIME: &str = "No AI runtime is configured";
pub const NO_MCP_ENDPOINT: &str = "No MCP endpoint is configured";
pub const NO_CAPABILITY: &str =
    "No structured-output capability record matches this provider, model and action schema";
pub const DROPPED_TOOL: &str = "The tool catalogue did not fit the prompt budget";

/// `SYSTEM_PROMPT`, byte for byte.
pub const SYSTEM_PROMPT: &str = include_str!("agent_prompt.txt");

fn turns_spent(turns: i64) -> String {
    format!("The agent did not report within its {turns} model turns")
}

fn deadline_passed(turns: i64) -> String {
    format!("The agent phase deadline passed after {turns} model turn(s)")
}

fn provider_failed(detail: &str) -> String {
    format!("The provider failed: {detail}")
}

fn turn_failed(detail: &str) -> String {
    format!("The agent turn failed: {detail}")
}

fn dropped_gap(names: &[String]) -> String {
    format!(
        "MCP tools were not offered to the agent because the catalogue did not fit: {}",
        names.join(", ")
    )
}

fn withheld_line(identity: &str) -> String {
    format!("{identity}: withheld (not citable)")
}

fn trimmed_gap(findings: i64, gaps: i64) -> String {
    format!(
        "{findings} finding(s) and {gaps} gap(s) were not stored: the report exceeded its own byte budget"
    )
}

/// `ActionKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Call,
    Report,
    Invalid,
}

/// `AgentRejection`: why a turn's action was refused, as the next turn is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRejection {
    JsonInvalid,
    SchemaMismatch,
    ToolNotAllowed,
    ArgumentInvalid,
    OutOfScope,
    CallBudget,
    ReportRequired,
    CitationInvalid,
    CitationRequired,
    CoverageRequired,
    DeviceNotInEvidence,
    SeverityOrder,
}

impl AgentRejection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::JsonInvalid => "json_invalid",
            Self::SchemaMismatch => "schema_mismatch",
            Self::ToolNotAllowed => "tool_not_allowed",
            Self::ArgumentInvalid => "argument_invalid",
            Self::OutOfScope => "out_of_scope",
            Self::CallBudget => "call_budget",
            Self::ReportRequired => "report_required",
            Self::CitationInvalid => "citation_invalid",
            Self::CitationRequired => "citation_required",
            Self::CoverageRequired => "coverage_required",
            Self::DeviceNotInEvidence => "device_not_in_evidence",
            Self::SeverityOrder => "severity_order",
        }
    }
}

impl From<RejectionCategory> for AgentRejection {
    fn from(category: RejectionCategory) -> Self {
        match category {
            RejectionCategory::ToolNotAllowed => Self::ToolNotAllowed,
            RejectionCategory::ArgumentInvalid => Self::ArgumentInvalid,
            RejectionCategory::OutOfScope => Self::OutOfScope,
            RejectionCategory::CallBudget => Self::CallBudget,
        }
    }
}

/// `ModelError`: the injected model could not answer. Its text is redacted and bounded before it is stored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ModelError(pub String);

/// `ModelClient`: one turn of the conversation. The caller binds the provider, the token bound and the response
/// format.
pub trait ModelClient: Send + Sync {
    /// The model's raw answer.
    fn complete<'a>(
        &'a self,
        system: &'a str,
        user: &'a str,
    ) -> BoxFuture<'a, Result<String, ModelError>>;
}

/// `AgentInputs`: what the prompt shows besides evidence: the change, the deterministic conclusion and plug-in
/// hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInputs {
    pub change: Bounded<AtomView>,
    pub deterministic: DeterministicView,
    pub hints: IndexMap<String, String>,
}

/// `ToolsView`: the tool catalogue as the prompt shows it, and what did not fit or was never allowlisted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ToolsView {
    pub shown: Vec<Value>,
    pub dropped: Vec<String>,
    pub unavailable: IndexMap<String, String>,
}

impl ToolsView {
    pub fn text(&self) -> String {
        pydantic_json(&Value::Array(self.shown.clone()))
    }
}

/// `Prompt`: one turn's prompt and the evidence manifest that turn was judged against. Prompts are never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub system: String,
    pub user: String,
    pub fixed_size: i64,
    pub visible: Vec<String>,
    pub withheld: Vec<String>,
}

impl Prompt {
    pub fn size(&self) -> i64 {
        (self.system.len() + self.user.len()) as i64
    }

    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(format!("{}\n{}", self.system, self.user)))
    }
}

/// `AgentStep`: one stored model turn: what was asked, what came back redacted, and why it was refused.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStep {
    pub turn: i64,
    pub action: ActionKind,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub arguments: Map<String, Value>,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub collection: Option<EvidenceCollection>,
    #[serde(default)]
    pub duration_ms: i64,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub rejection: Option<AgentRejection>,
    #[serde(default)]
    pub detail: String,
    #[serde(default = "prompt_version")]
    pub prompt_version: String,
    pub prompt_hash: String,
    pub prompt_size: i64,
    #[serde(default)]
    pub visible_evidence_ids: Vec<String>,
    #[serde(default)]
    pub withheld_evidence_ids: Vec<String>,
}

fn prompt_version() -> String {
    PROMPT_VERSION.to_string()
}

/// `AgentRun`: what one attempt's agent produced: its conclusion, its stored steps and the model turns it spent.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentRun {
    pub conclusion: AgentConclusion,
    pub steps: Vec<AgentStep>,
    pub turns: i64,
}

/// The attempt's bounds on the agent: its phase deadline and the clock it is read on, the secrets nothing stored
/// may carry, and the tool catalogue's byte budget.
pub struct AgentBounds<'a> {
    pub deadline: f64,
    pub clock: &'a (dyn Fn() -> f64 + Send + Sync),
    pub secrets: &'a [String],
    pub catalogue_budget: i64,
}

/// `availability`: the reason the agent is skipped, or `None` when it may run.
pub fn availability(runtime: bool, mcp_endpoint: bool, capability: bool) -> Option<&'static str> {
    if !runtime {
        Some(NO_RUNTIME)
    } else if !mcp_endpoint {
        Some(NO_MCP_ENDPOINT)
    } else if !capability {
        Some(NO_CAPABILITY)
    } else {
        None
    }
}

/// `skipped`: an agent that never ran or never concluded, with the bounded reason why.
pub fn skipped(reason: &str, gaps: &[String]) -> AgentConclusion {
    AgentConclusion {
        concluded: false,
        reason: Some(bound_reason(reason)),
        peak: None,
        current: None,
        confidence: None,
        summary: String::new(),
        evidence_ids: Vec::new(),
        findings: Vec::new(),
        impacted_devices: Vec::new(),
        gaps: gaps
            .iter()
            .filter(|gap| !gap.is_empty())
            .map(|gap| line(gap, MAX_TEXT_CHARS, &[]))
            .collect(),
    }
}

/// `tools_view`: the allowlisted tools as compact schemas within the catalogue budget, dropping what does not fit.
pub fn tools_view(catalogue: &ToolCatalogue, budget: i64) -> ToolsView {
    let mut names: Vec<&String> = catalogue.tools.keys().collect();
    names.sort();
    let mut shown: Vec<Value> = Vec::new();
    let mut dropped = Vec::new();
    for name in names {
        let entry = json!({"name": name, "arguments": catalogue.tools[name].prompt_schema});
        shown.push(entry);
        if json_size(&shown) > budget {
            shown.pop();
            dropped.push(name.clone());
        }
    }
    let mut unavailable = catalogue.rejected.clone();
    for name in &dropped {
        unavailable.insert(name.clone(), DROPPED_TOOL.to_string());
    }
    ToolsView {
        shown,
        dropped,
        unavailable,
    }
}

/// What every rendering of one turn's prompt shares.
struct Frame<'a> {
    inputs: &'a AgentInputs,
    catalogue: &'a ToolsView,
    windows: &'a ReadWindows,
    turns_left: i64,
    calls_left: i64,
    feedback: String,
}

/// `build_prompt`: one turn's prompt, withholding the oldest MCP then rule payloads until the whole thing fits the
/// cap.
///
/// The fixed part is never withheld: its budgets sum to 48 KB, half the cap, so withholding always terminates
/// before it reaches anything the agent needs to judge the change at all.
pub fn build_prompt(
    inputs: &AgentInputs,
    tools: Option<&ToolsView>,
    evidence: &[Evidence],
    windows: &ReadWindows,
    turns_left: i64,
    calls_left: i64,
    feedback: &str,
) -> Prompt {
    let empty = ToolsView::default();
    let frame = Frame {
        inputs,
        catalogue: tools.unwrap_or(&empty),
        windows,
        turns_left,
        calls_left,
        feedback: line(feedback, FEEDBACK_BUDGET as usize, &[]),
    };
    let fixed: Vec<&Evidence> = evidence
        .iter()
        .filter(|item| withheld_order(item).is_none())
        .collect();
    let mut candidates: Vec<&Evidence> = evidence
        .iter()
        .filter(|item| withheld_order(item).is_some())
        .collect();
    candidates.sort_by_key(|item| (withheld_order(item), number(&item.id)));
    let system = SYSTEM_PROMPT.to_string();
    let fixed_size = (system.len() + render(&frame, &fixed, &[]).len()) as i64;
    let mut withheld: Vec<String> = Vec::new();
    let user = loop {
        let shown: Vec<&Evidence> = evidence
            .iter()
            .filter(|item| !withheld.contains(&item.id))
            .collect();
        let user = render(&frame, &shown, &withheld);
        if (system.len() + user.len()) as i64 <= PROMPT_CAP || withheld.len() == candidates.len() {
            break user;
        }
        withheld.push(candidates[withheld.len()].id.clone());
    };
    Prompt {
        system,
        user,
        fixed_size,
        visible: evidence
            .iter()
            .filter(|item| !withheld.contains(&item.id))
            .map(|item| item.id.clone())
            .collect(),
        withheld,
    }
}

/// `run_agent`: run the agent until it reports, runs out of turns, or the attempt's agent phase ends.
///
/// Nothing here fails an attempt: a provider failure, an expired deadline or ten turns without a report all end as
/// an [`AgentConclusion`] that did not conclude, and composition publishes the deterministic verdict.
pub async fn run_agent(
    client: Option<&dyn ModelClient>,
    reader: &mut Reader<'_>,
    inputs: &AgentInputs,
    bounds: &AgentBounds<'_>,
) -> AgentRun {
    let Some(client) = client else {
        return AgentRun {
            conclusion: skipped(NO_RUNTIME, &[]),
            steps: Vec::new(),
            turns: 0,
        };
    };
    let secrets = bounds.secrets;
    let mut gaps = Vec::new();
    let tools = tools_view(&reader.tools().await, bounds.catalogue_budget);
    if !tools.dropped.is_empty() {
        reader.drop_tools(&tools.dropped, DROPPED_TOOL);
        gaps.push(dropped_gap(&tools.dropped));
    }
    let mut steps: Vec<AgentStep> = Vec::new();
    let mut feedback = String::new();
    let mut reason = turns_spent(MAX_MODEL_TURNS);
    for turn in 1..=MAX_MODEL_TURNS {
        if (bounds.clock)() >= bounds.deadline {
            reason = deadline_passed(turn - 1);
            break;
        }
        let turns_left = MAX_MODEL_TURNS - turn + 1;
        let prompt = build_prompt(
            inputs,
            Some(&tools),
            &reader.registry().evidence(),
            reader.windows(),
            turns_left,
            MAX_MCP_CALLS - reader.budget().mcp_calls,
            &feedback,
        );
        let output = match client.complete(&prompt.system, &prompt.user).await {
            Ok(output) => output,
            Err(error) => {
                reason = provider_failed(&line(&error.0, MAX_DETAIL_CHARS, secrets));
                let outcome = Outcome::new(ActionKind::Invalid, &reason);
                steps.push(step(turn, &prompt, &outcome, "", secrets));
                break;
            }
        };
        let coverage = inputs.deterministic.coverage;
        match act(&output, reader, &prompt, coverage, turns_left, bounds).await {
            Err(TurnError::Deadline(text)) => {
                // The turn was spent even though its call never started, so it is recorded before the loop ends.
                reason = line(&text, MAX_DETAIL_CHARS, secrets);
                let outcome = Outcome::new(ActionKind::Call, &reason);
                steps.push(step(turn, &prompt, &outcome, &output, secrets));
                break;
            }
            Err(TurnError::Failed(text)) => {
                // Defence in depth: nothing is known to fail here, and if anything ever does, this turn ends the
                // agent with its reason rather than the attempt. The steps already taken are kept.
                reason = turn_failed(&line(&text, MAX_DETAIL_CHARS, secrets));
                let outcome = Outcome::new(ActionKind::Invalid, &reason);
                steps.push(step(turn, &prompt, &outcome, &output, secrets));
                break;
            }
            Ok(outcome) => {
                steps.push(step(turn, &prompt, &outcome, &output, secrets));
                if let Some(mut conclusion) = outcome.conclusion {
                    conclusion
                        .gaps
                        .extend(gaps.iter().map(|gap| line(gap, MAX_TEXT_CHARS, &[])));
                    return AgentRun {
                        conclusion,
                        turns: steps.len() as i64,
                        steps,
                    };
                }
                feedback = feedback_of(&outcome);
            }
        }
    }
    AgentRun {
        conclusion: skipped(&reason, &gaps),
        turns: steps.len() as i64,
        steps,
    }
}

/// `_Outcome`: what one turn came to: an accepted report, a rejection, or a recorded call.
#[derive(Debug, Clone)]
struct Outcome {
    kind: ActionKind,
    conclusion: Option<AgentConclusion>,
    rejection: Option<AgentRejection>,
    detail: String,
    tool: Option<String>,
    arguments: Map<String, Value>,
    evidence_id: Option<String>,
    collection: Option<EvidenceCollection>,
    duration_ms: i64,
}

impl Outcome {
    fn new(kind: ActionKind, detail: &str) -> Self {
        Self {
            kind,
            conclusion: None,
            rejection: None,
            detail: detail.to_string(),
            tool: None,
            arguments: Map::new(),
            evidence_id: None,
            collection: None,
            duration_ms: 0,
        }
    }

    fn rejected(kind: ActionKind, rejection: AgentRejection, detail: &str) -> Self {
        Self {
            rejection: Some(rejection),
            ..Self::new(kind, detail)
        }
    }
}

/// How a turn ended without an outcome: the Reader's deadline, or anything else that went wrong.
enum TurnError {
    Deadline(String),
    Failed(String),
}

/// `_act`: parse one model answer and either make its call or judge its report.
async fn act(
    output: &str,
    reader: &mut Reader<'_>,
    prompt: &Prompt,
    coverage: Coverage,
    turns_left: i64,
    bounds: &AgentBounds<'_>,
) -> Result<Outcome, TurnError> {
    let Ok(action) = serde_json::from_str::<Value>(output) else {
        return Ok(Outcome::rejected(
            ActionKind::Invalid,
            AgentRejection::JsonInvalid,
            "The answer was not one JSON object.",
        ));
    };
    if let Some(problem) = action_error(&action) {
        return Ok(Outcome::rejected(
            ActionKind::Invalid,
            AgentRejection::SchemaMismatch,
            &problem,
        ));
    }
    if action["action"] == "report" {
        return report(&action, prompt, reader.registry(), coverage, bounds.secrets);
    }
    call(&action, reader, turns_left, bounds).await
}

/// `_call`: one MCP call, or the reason the Reader or the turn budget refused it.
async fn call(
    action: &Value,
    reader: &mut Reader<'_>,
    turns_left: i64,
    bounds: &AgentBounds<'_>,
) -> Result<Outcome, TurnError> {
    let tool = action["tool"].as_str().unwrap_or_default().to_string();
    let requested = match action.get("arguments") {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };
    let arguments = stored_arguments(&requested, bounds.secrets);
    let refused = |rejection: AgentRejection, detail: &str| Outcome {
        tool: Some(tool.clone()),
        arguments: arguments.clone(),
        ..Outcome::rejected(ActionKind::Call, rejection, detail)
    };
    if turns_left <= REPORT_ONLY_TURNS {
        let detail = format!("Only {turns_left} turn(s) remain, so only a report is accepted now.");
        return Ok(refused(AgentRejection::ReportRequired, &detail));
    }
    let started = (bounds.clock)();
    let item = match reader.call(&tool, &requested).await {
        Ok(item) => item,
        Err(ReadError::Rejected { category, detail }) => {
            return Ok(refused(category.into(), &detail));
        }
        Err(ReadError::DeadlineExpired(text)) => return Err(TurnError::Deadline(text)),
        Err(ReadError::Evidence(error)) => return Err(TurnError::Failed(error.0)),
    };
    Ok(Outcome {
        tool: Some(tool.clone()),
        arguments,
        evidence_id: Some(item.id.clone()),
        collection: Some(item.collection),
        duration_ms: ((((bounds.clock)() - started) * 1_000.0) as i64).max(0),
        ..Outcome::new(ActionKind::Call, &item.detail)
    })
}

/// `_Claim`: one parsed report: its bands, its findings and devices, and every id each of them cites.
struct Claim<'a> {
    peak: Band,
    current: Band,
    confidence: Confidence,
    summary: String,
    findings: Vec<&'a Map<String, Value>>,
    devices: Vec<&'a Map<String, Value>>,
    gaps: Vec<String>,
    citations: IndexMap<String, Vec<String>>,
}

fn band(value: Option<&Value>) -> Result<Band, TurnError> {
    value
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .ok_or_else(|| TurnError::Failed("A validated report carries no band there".to_string()))
}

fn objects(value: Option<&Value>) -> Vec<&Map<String, Value>> {
    match value {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    }
}

/// `_ids`: the strings of a citation list.
fn ids(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

impl<'a> Claim<'a> {
    fn of(action: &'a Value) -> Result<Self, TurnError> {
        let findings = objects(action.get("findings"));
        let devices = objects(action.get("impacted_devices"));
        let mut citations = IndexMap::new();
        citations.insert("report".to_string(), ids(action.get("evidence")));
        for (index, item) in findings.iter().enumerate() {
            citations.insert(format!("finding {}", index + 1), ids(item.get("evidence")));
        }
        for (index, item) in devices.iter().enumerate() {
            citations.insert(format!("device {}", index + 1), ids(item.get("evidence")));
        }
        let gaps = match action.get("gaps") {
            Some(Value::Array(items)) => items.iter().map(py_str).collect(),
            _ => Vec::new(),
        };
        Ok(Self {
            peak: band(action.get("peak_impact"))?,
            current: band(action.get("current_impact"))?,
            confidence: action
                .get("confidence")
                .and_then(|value| serde_json::from_value(value.clone()).ok())
                .ok_or_else(|| {
                    TurnError::Failed("A validated report carries no confidence".into())
                })?,
            summary: action.get("summary").map(py_str).unwrap_or_default(),
            findings,
            devices,
            gaps,
            citations,
        })
    }

    /// Every cited id, in E-id order.
    fn cited(&self) -> BTreeSet<(u64, &str)> {
        self.citations
            .values()
            .flatten()
            .map(|identity| (number(identity), identity.as_str()))
            .collect()
    }

    /// Whether this report's own claims rest on service-health evidence.
    fn needs_health(&self) -> bool {
        self.peak >= Band::Warning
            || self.peak == Band::None
            || self.confidence == Confidence::Medium
    }

    fn group(&self, name: &str) -> &[String] {
        self.citations
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

/// A validated report's `str(...)` of a string, which the schema guarantees.
fn py_str(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn impact(item: &Map<String, Value>) -> Result<Band, TurnError> {
    band(item.get("impact"))
}

/// `_report`: validate one report in a fixed order, and build the conclusion only when every rule holds.
fn report(
    action: &Value,
    prompt: &Prompt,
    registry: &EvidenceRegistry,
    coverage: Coverage,
    secrets: &[String],
) -> Result<Outcome, TurnError> {
    let claim = Claim::of(action)?;
    if let Some(rejection) = ordered(&claim)? {
        return Ok(rejection);
    }
    if let Some(rejection) = citable(&claim, prompt, registry) {
        return Ok(rejection);
    }
    if let Some(rejection) = covered(&claim, coverage) {
        return Ok(rejection);
    }
    if let Some(rejection) = supported(&claim, registry)? {
        return Ok(rejection);
    }
    let mut impacted = Vec::new();
    for (index, item) in claim.devices.iter().enumerate() {
        let index = index + 1;
        let group = claim.group(&format!("device {index}"));
        let mac = item.get("mac").and_then(normalized_mac);
        let named = mac.as_deref().is_some_and(|mac| {
            group.iter().any(|identity| {
                registry
                    .get(identity)
                    .is_some_and(|e| mentions_device(e, mac))
            })
        });
        let (Some(mac), true) = (mac, named) else {
            return Ok(rejected(
                AgentRejection::DeviceNotInEvidence,
                &format!("Impacted device {index} is not named by the evidence it cites."),
            ));
        };
        impacted.push(DeviceImpact {
            mac,
            severity: impact(item)?,
            evidence_ids: group.to_vec(),
        });
    }
    let conclusion = conclusion(&claim, impacted, registry, secrets)?;
    Ok(Outcome {
        conclusion: Some(conclusion),
        ..Outcome::new(ActionKind::Report, "")
    })
}

fn rejected(rejection: AgentRejection, detail: &str) -> Outcome {
    Outcome::rejected(ActionKind::Report, rejection, detail)
}

/// `_ordered`: `current <= peak`, and no device above the peak the report itself states.
fn ordered(claim: &Claim) -> Result<Option<Outcome>, TurnError> {
    if claim.current > claim.peak {
        let detail = format!(
            "current_impact {} is above peak_impact {}.",
            claim.current.as_str(),
            claim.peak.as_str()
        );
        return Ok(Some(rejected(AgentRejection::SeverityOrder, &detail)));
    }
    for (index, item) in claim.devices.iter().enumerate() {
        if impact(item)? > claim.peak {
            let detail = format!(
                "Impacted device {} is above peak_impact {}.",
                index + 1,
                claim.peak.as_str()
            );
            return Ok(Some(rejected(AgentRejection::SeverityOrder, &detail)));
        }
    }
    Ok(None)
}

/// `_citable`: every cited id exists, collected something, and was visible in this turn's evidence view.
fn citable(claim: &Claim, prompt: &Prompt, registry: &EvidenceRegistry) -> Option<Outcome> {
    claim.citations.iter().find_map(|(place, group)| {
        group.iter().find_map(|identity| {
            citation(identity, registry, prompt).map(|problem| {
                rejected(
                    AgentRejection::CitationInvalid,
                    &format!("The {place} cites {identity}: {problem}"),
                )
            })
        })
    })
}

/// `_covered`: only complete deterministic coverage opens `peak_impact` none.
fn covered(claim: &Claim, coverage: Coverage) -> Option<Outcome> {
    (claim.peak == Band::None && coverage != Coverage::Complete).then(|| {
        rejected(
            AgentRejection::CoverageRequired,
            &format!(
                "Deterministic coverage is {}, so peak_impact none is not open.",
                coverage.as_str()
            ),
        )
    })
}

fn is_health(registry: &EvidenceRegistry, identity: &str) -> bool {
    registry
        .get(identity)
        .is_some_and(|item| item.kind == EvidenceKind::ServiceHealth)
}

/// `_supported`: severity, a clean `none` and medium confidence each rest on a cited service-health item.
fn supported(claim: &Claim, registry: &EvidenceRegistry) -> Result<Option<Outcome>, TurnError> {
    let health = claim
        .cited()
        .iter()
        .any(|(_, identity)| is_health(registry, identity));
    if !health && claim.needs_health() {
        return Ok(Some(rejected(
            AgentRejection::CitationRequired,
            "That claim needs at least one cited service_health evidence item.",
        )));
    }
    for (index, item) in claim.findings.iter().enumerate() {
        let index = index + 1;
        let severity = impact(item)?;
        if severity >= Band::Warning && claim.group(&format!("finding {index}")).is_empty() {
            let detail = format!(
                "Finding {index} is {} and cites nothing.",
                severity.as_str()
            );
            return Ok(Some(rejected(AgentRejection::CitationRequired, &detail)));
        }
    }
    Ok(None)
}

/// `_Trimmable`: one finding or one gap of a report, with the order the conclusions budget drops them in.
#[derive(Debug, Clone, Serialize)]
struct Trimmable {
    rank: (i64, i64, i64),
    finding: Option<Finding>,
    gap: Option<String>,
}

/// `_conclusion`: the accepted report, redacted, bounded, and kept within the conclusions budget.
///
/// Its bands, its summary, its impacted devices and the citations they rest on are never dropped: what gives way is
/// the tail of the findings, worst severity first, and then the gaps, each counted in a gap of its own. A report the
/// schema allows is roughly three times this budget, so the trimming is the mechanism, not the serialized-size
/// assertion that backs the whole run document.
fn conclusion(
    claim: &Claim,
    impacted: Vec<DeviceImpact>,
    registry: &EvidenceRegistry,
    secrets: &[String],
) -> Result<AgentConclusion, TurnError> {
    let mut findings = Vec::new();
    for (index, item) in claim.findings.iter().enumerate() {
        let text = line(
            &item.get("text").map(py_str).unwrap_or_default(),
            MAX_TEXT_CHARS,
            secrets,
        );
        if !text.is_empty() {
            findings.push(Finding {
                text,
                severity: impact(item)?,
                evidence_ids: claim.group(&format!("finding {}", index + 1)).to_vec(),
            });
        }
    }
    let gaps: Vec<String> = claim
        .gaps
        .iter()
        .map(|gap| line(gap, MAX_TEXT_CHARS, secrets))
        .filter(|text| !text.is_empty())
        .collect();
    // What gives way, in order: the findings below warning, then the gaps, and only then the severity claims
    // themselves, worst kept longest.
    let warning = Band::Warning.rank() as i64;
    let mut trimmable: Vec<Trimmable> = findings
        .into_iter()
        .enumerate()
        .map(|(index, finding)| {
            let rank = finding.severity.rank() as i64;
            Trimmable {
                rank: (if rank >= warning { 0 } else { 2 }, -rank, index as i64),
                finding: Some(finding),
                gap: None,
            }
        })
        .collect();
    trimmable.extend(gaps.into_iter().enumerate().map(|(index, gap)| Trimmable {
        rank: (1, 0, index as i64),
        finding: None,
        gap: Some(gap),
    }));
    let support: Vec<String> = claim
        .cited()
        .into_iter()
        .filter(|(_, identity)| is_health(registry, identity))
        .map(|(_, identity)| identity.to_string())
        .collect();
    let built = bounded(
        trimmable,
        CONCLUSIONS_BUDGET,
        |item| item.rank,
        |item| {
            if item.finding.is_some() {
                "finding"
            } else {
                "gap"
            }
            .to_string()
        },
        |kept, omitted| reported(claim, &impacted, &support, kept, omitted, secrets),
    )
    .map_err(|error| TurnError::Failed(error.0))?;
    built
        .validate()
        .map_err(|error| TurnError::Failed(error.0))?;
    Ok(built)
}

/// `_reported`: one candidate conclusion: what is kept, what was counted, and the citations the bands still rest
/// on.
fn reported(
    claim: &Claim,
    impacted: &[DeviceImpact],
    support: &[String],
    kept: &[Trimmable],
    omitted: &Counts,
    secrets: &[String],
) -> AgentConclusion {
    let findings: Vec<Finding> = kept
        .iter()
        .filter_map(|item| item.finding.clone())
        .collect();
    let mut gaps: Vec<String> = kept.iter().filter_map(|item| item.gap.clone()).collect();
    let report = claim.group("report");
    let cited: BTreeSet<&String> = impacted
        .iter()
        .flat_map(|item| &item.evidence_ids)
        .chain(findings.iter().flat_map(|item| &item.evidence_ids))
        .chain(report)
        .collect();
    // A dropped finding must not take the last service-health citation with it: the bands rest on it.
    let kept_support = match support.first() {
        Some(first) if !support.iter().any(|identity| cited.contains(identity)) => {
            Some(first.clone())
        }
        _ => None,
    };
    if !omitted.is_empty() {
        let count = |name: &str| omitted.get(name).copied().unwrap_or(0);
        gaps.push(line(
            &trimmed_gap(count("finding"), count("gap")),
            MAX_TEXT_CHARS,
            &[],
        ));
    }
    AgentConclusion {
        concluded: true,
        reason: None,
        peak: Some(claim.peak),
        current: Some(claim.current),
        confidence: Some(claim.confidence),
        summary: line(&claim.summary, MAX_SUMMARY_CHARS, secrets),
        evidence_ids: report.iter().cloned().chain(kept_support).collect(),
        findings,
        impacted_devices: impacted.to_vec(),
        gaps,
    }
}

/// `_citation`: why one cited id cannot be used, or `None` when it can.
fn citation(identity: &str, registry: &EvidenceRegistry, prompt: &Prompt) -> Option<&'static str> {
    match registry.get(identity) {
        None => Some("no evidence carries that id."),
        Some(item) if !item.citable() => Some("that read failed, so it is not citable."),
        Some(_) if !prompt.visible.iter().any(|id| id == identity) => {
            Some("it was withheld from this turn, so it is not citable.")
        }
        Some(_) => None,
    }
}

/// `_step`: one stored turn. The raw answer is redacted and truncated here, before it reaches a run document.
fn step(
    turn: i64,
    prompt: &Prompt,
    outcome: &Outcome,
    output: &str,
    secrets: &[String],
) -> AgentStep {
    let budget = MODEL_OUTPUT_BUDGET as usize;
    AgentStep {
        turn,
        action: outcome.kind,
        tool: outcome
            .tool
            .as_deref()
            .filter(|tool| !tool.is_empty())
            .map(|tool| payloads::prefix(tool, MAX_IDENTIFIER_CHARS)),
        arguments: outcome.arguments.clone(),
        evidence_id: outcome.evidence_id.clone(),
        collection: outcome.collection,
        duration_ms: outcome.duration_ms,
        output: within(&payloads::redact_text(output, secrets, budget), budget),
        rejection: outcome.rejection,
        detail: line(&outcome.detail, MAX_DETAIL_CHARS, secrets),
        prompt_version: PROMPT_VERSION.to_string(),
        prompt_hash: prompt.hash(),
        prompt_size: prompt.size(),
        visible_evidence_ids: prompt.visible.clone(),
        withheld_evidence_ids: prompt.withheld.clone(),
    }
}

/// `_feedback`: the one line the next turn is told, bounded to the feedback budget when it is rendered.
fn feedback_of(outcome: &Outcome) -> String {
    if let Some(rejection) = outcome.rejection {
        return format!(
            "Action rejected ({}): {}",
            rejection.as_str(),
            outcome.detail
        );
    }
    match (&outcome.evidence_id, outcome.collection) {
        (Some(identity), Some(collection)) => format!(
            "The call was recorded as {identity} ({}). {}",
            collection.as_str(),
            outcome.detail
        ),
        _ => String::new(),
    }
}

/// `_arguments`: the arguments a step stores: redacted, and replaced by a measurement when they are too large to
/// keep.
fn stored_arguments(arguments: &Map<String, Value>, secrets: &[String]) -> Map<String, Value> {
    let kept = match payloads::redact(&Value::Object(arguments.clone()), secrets, true) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let size = json_size(&kept);
    if size <= MAX_ARGUMENT_BYTES {
        return kept;
    }
    let mut keys: Vec<&String> = kept.keys().collect();
    keys.sort();
    keys.truncate(20);
    let mut measured = Map::new();
    measured.insert("omitted".into(), json!({"bytes": size, "keys": keys}));
    measured
}

/// `_render`: the user message: the frame, the catalogue, the change, the conclusion, the evidence and the
/// feedback.
fn render(frame: &Frame, evidence: &[&Evidence], withheld: &[String]) -> String {
    let windows: Map<String, Value> = WINDOW_NAMES
        .into_iter()
        .map(|name| {
            let (start, end) = frame.windows.epochs(name);
            (name.as_str().to_string(), json!([start, end]))
        })
        .collect();
    let mut lines = vec![
        "# Guardian investigation".to_string(),
        format!("turns_left: {}", frame.turns_left),
        format!("mcp_calls_left: {}", frame.calls_left),
        format!("windows: {}", pydantic_json(&Value::Object(windows))),
        "## tools".to_string(),
        frame.catalogue.text(),
    ];
    if !frame.catalogue.unavailable.is_empty() {
        lines.push("## tools not available".to_string());
        lines.push(dumped(&frame.catalogue.unavailable));
    }
    lines.push("## change".to_string());
    lines.push(dumped(&frame.inputs.change));
    lines.push("## deterministic conclusion".to_string());
    lines.push(dumped(&frame.inputs.deterministic));
    if !frame.inputs.hints.is_empty() {
        lines.push("## plug-in hints".to_string());
        lines.push(hints(&frame.inputs.hints));
    }
    lines.push("## evidence".to_string());
    let mut identities: Vec<(u64, &str)> = evidence
        .iter()
        .map(|item| item.id.as_str())
        .chain(withheld.iter().map(String::as_str))
        .map(|identity| (number(identity), identity))
        .collect();
    identities.sort();
    identities.dedup();
    for (_, identity) in identities {
        lines.push(match evidence.iter().find(|item| item.id == identity) {
            Some(item) => dumped(item),
            None => withheld_line(identity),
        });
    }
    if !frame.feedback.is_empty() {
        lines.push("## feedback".to_string());
        lines.push(frame.feedback.clone());
    }
    lines.join("\n")
}

fn dumped<T: Serialize + ?Sized>(value: &T) -> String {
    pydantic_json(&serde_json::to_value(value).expect("a prompt section serializes to JSON"))
}

/// `_hints`: the plug-in hints within their budget, each bounded, so the section stays one valid JSON object.
///
/// A hint is plug-in text, not provider text, but it reaches the prompt, so it is bounded like anything else and a
/// hint that would take the section past its budget is left out rather than cut in half.
fn hints(hints: &IndexMap<String, String>) -> String {
    let mut ordered: Vec<&String> = hints.keys().collect();
    ordered.sort_by_key(|plugin| (!plugin.starts_with("impact-rules-"), plugin.as_str()));
    let mut kept: Map<String, Value> = Map::new();
    for plugin in ordered {
        let mut candidate = kept.clone();
        candidate.insert(
            payloads::prefix(plugin, MAX_IDENTIFIER_CHARS),
            Value::String(line(&hints[plugin], MAX_TEXT_CHARS, &[])),
        );
        if json_size(&candidate) > HINTS_BUDGET {
            break;
        }
        kept = candidate;
    }
    pydantic_json(&Value::Object(kept))
}

/// `_WITHHELD_ORDER`: MCP payloads are withheld first, then rule payloads; nothing else ever is.
fn withheld_order(item: &Evidence) -> Option<u8> {
    match item.source.split(':').next() {
        Some("mcp") => Some(0),
        Some("rule") => Some(1),
        _ => None,
    }
}

/// The number of an E-id.
fn number(identity: &str) -> u64 {
    identity
        .get(1..)
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(u64::MAX)
}

/// `_line`: one bounded, single-line, credential-free copy of untrusted text.
pub fn line(value: &str, limit: usize, secrets: &[String]) -> String {
    within(&payloads::redact_text(value, secrets, limit), limit)
}

/// `_within`: truncate to a byte budget, because every budget in the design counts serialized bytes.
pub fn within(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_string();
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prompt_version_follows_the_action_schema() {
        assert_eq!(
            PROMPT_VERSION,
            format!("{}.2", crate::agent_schema::ACTION_SCHEMA_VERSION)
        );
    }

    #[test]
    fn byte_truncation_keeps_whole_characters() {
        assert_eq!(within("aé", 2), "a");
        assert_eq!(within("aé", 3), "aé");
        assert_eq!(within("abc", 3), "abc");
    }
}
