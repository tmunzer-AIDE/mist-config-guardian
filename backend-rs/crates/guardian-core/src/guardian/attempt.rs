//! One investigation attempt (`services/guardian.py`: `execute_attempt` and its helpers), from inputs already loaded.
//!
//! Python replays the per-device monitoring sessions linked to the audit; this backend reads the audit's per-change
//! outage evaluations instead ([`super::outage`]), so the monitoring phase is [`replay_outages`] and
//! [`record_outages`], and the per-device bands come from [`device_rows`]. Everything else follows Python: the change
//! set, the anchor and expected devices, the rule plug-ins behind one Reader, the ledger, deployment pairing, the
//! agent, composition, and the stored fields fitted to their budgets.
//!
//! Only the change set, the ledger, composition and the persistence invariants fail an attempt. A phase that fails
//! otherwise becomes a core gap, so coverage can no longer reach complete.

use super::agent::{
    AgentBounds, AgentInputs, AgentRun, AgentStep, ModelClient, NO_RUNTIME, run_agent, skipped,
};
use super::change::{ChangeSet, ObjectChange, Scope, build_change_set, default_change_view};
use super::composition::{Inputs, compose, device_rows};
use super::contracts::{
    AgentConclusion, ChangeAtom, Conclusion, DeviceImpact, Evidence, ExpectedDevice, Finding,
    LedgerRow, ObligationOutcome, RunAnchor, RunBudget, Verdict, bound_reason,
};
use super::deployment::{
    DeviceEventReceipt, ReplayFrame, expected_devices, pair_deployments, record_deployment,
    resolve_anchor,
};
use super::evidence::{
    CHANGE_VIEW_BUDGET, CONCLUSIONS_BUDGET, Counts, DETERMINISTIC_VIEW_BUDGET, EvidenceRegistry,
    LEDGER_VIEW_BUDGET, STEPS_BUDGET, TOOL_CATALOGUE_BUDGET, json_size, normalized_mac_str, pack,
};
use super::impact_rules;
use super::ledger::{Statuses, build_ledger, coverage, deterministic_view, resolve_statuses};
use super::moment::Moment;
use super::outage::{OutageRecord, record_outages, replay_outages};
use super::plugins::base::{rule_allowances, run_rules};
use super::plugins::plugins;
use super::reader::{
    Deadlines, McpTransport, Reader, ReaderSetup, RuleTransport, SiteAuthority, evidence_windows,
};
use super::second_opinion::{self, DecisionClient, SecondOpinion};
use crate::diffing::{ENCRYPTED_MARKER, FINGERPRINT_MARKER, is_secret, stable_json};
use crate::registry::ObjectDefinition;
use bson::{Bson, Document};
use indexmap::IndexMap;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::sync::Arc;

/// `RULE_PHASE`, `AGENT_PHASE`: seconds from the attempt's start at which each phase's reads stop.
pub const RULE_PHASE: f64 = 90.0;
pub const AGENT_PHASE: f64 = 210.0;
/// The second opinion must be back by then, ahead of the attempt's 240-second deadline.
pub const OPINION_PHASE: f64 = 230.0;

pub const MAX_AUDIT_VERSIONS: usize = 200;
pub const MAX_DEVICE_RECEIPTS: usize = 2_000;
/// The outage evaluations one attempt reads; an audit has one per site it reached.
pub const MAX_OUTAGE_EVALUATIONS: usize = 500;
pub const LISTED_ATTRIBUTES: usize = 3;

pub const DEPLOYMENT_EVIDENCE: &str = "Deployment evidence";
pub const MONITORING_EVIDENCE: &str = "Monitoring evidence";

/// `_DEFAULT_SENSITIVE`: the sensitive names of an object type the registry does not define.
pub const DEFAULT_SENSITIVE: &[&str] = &[
    "api_secret",
    "client_secret",
    "passphrase",
    "password",
    "root_password",
    "private_key",
    "psk",
    "secret",
];

/// `ATTEMPT_FAILED`.
pub fn attempt_failed(detail: impl Display) -> String {
    bound_reason(&format!("The attempt could not be completed: {detail}"))
}

/// `PHASE_FAILED`.
pub fn phase_failed(phase: &str, detail: impl Display) -> String {
    bound_reason(&format!(
        "{phase} failed and this run has no answer from it: {detail}"
    ))
}

/// `VERSION_CAP_GAP`.
pub fn version_cap_gap(cap: usize) -> String {
    format!(
        "This audit changed more than {cap} object versions; the changed objects beyond that limit were not examined"
    )
}

/// `RECEIPT_CAP_GAP`.
pub fn receipt_cap_gap(cap: usize) -> String {
    format!(
        "More than {cap} device-event receipts match this audit; the receipts beyond that limit were not examined"
    )
}

/// The outage evaluations' own cap, in place of Python's monitoring-session cap.
pub fn outage_cap_gap(cap: usize) -> String {
    format!(
        "This audit has more than {cap} outage evaluations; the evaluations beyond that limit were not examined"
    )
}

/// `UNIDENTIFIED_GAP`.
pub fn unidentified_gap(count: usize) -> String {
    format!(
        "{count} object version(s) this audit changed have no stored identity and were not examined"
    )
}

// Loading helpers ---------------------------------------------------------------------------------------------------

/// `mask_secrets`: replace any unprotected value under a sensitive name with a fingerprint-only marker.
///
/// Stored configurations are already protected, so this only defends against one that is not. The replacement keeps
/// the diff's own secret shape, so two different secrets still compare as changed while neither is ever rendered.
/// The fingerprint is a digest of this backend's own stable encoding: it only ever compares two values masked here.
pub fn mask_secrets(value: &Bson, fields: &[&str], name: Option<&str>) -> Bson {
    if let Some(name) = name
        && fields.contains(&name.to_lowercase().as_str())
        && !is_secret(value)
    {
        let digest = hex::encode(Sha256::digest(stable_json(value).as_bytes()));
        let mut marker = Document::new();
        marker.insert(ENCRYPTED_MARKER, "");
        marker.insert(FINGERPRINT_MARKER, digest);
        return Bson::Document(marker);
    }
    match value {
        Bson::Document(document) => Bson::Document(
            document
                .iter()
                .map(|(key, child)| (key.clone(), mask_secrets(child, fields, Some(key))))
                .collect(),
        ),
        Bson::Array(items) => Bson::Array(
            items
                .iter()
                .map(|child| mask_secrets(child, fields, None))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `protected_configuration`: a stored configuration as a change set may see it, never revealed plaintext.
pub fn protected_configuration(
    configuration: Option<&Document>,
    definition: Option<&ObjectDefinition>,
) -> Document {
    let owned: Vec<&str>;
    let fields: &[&str] = match definition {
        Some(definition) => {
            owned = definition
                .sensitive_fields
                .iter()
                .map(String::as_str)
                .collect();
            &owned
        }
        None => DEFAULT_SENSITIVE,
    };
    match mask_secrets(
        &Bson::Document(configuration.cloned().unwrap_or_default()),
        fields,
        None,
    ) {
        Bson::Document(document) => document,
        _ => Document::new(),
    }
}

/// `device_identity`: a device object's immutable `(mac, site_id)`, read from the configuration.
pub fn device_identity(configuration: &Document) -> Option<(String, String)> {
    let mac = match configuration.get("mac") {
        Some(Bson::String(text)) => normalized_mac_str(text)?,
        _ => return None,
    };
    match configuration.get("site_id") {
        Some(Bson::String(site)) if !site.is_empty() => Some((mac, site.clone())),
        _ => None,
    }
}

// Inputs and tools --------------------------------------------------------------------------------------------------

/// `SupersededObject`: a logical object this audit changed more than once, with every attribute its versions touched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SupersededObject {
    pub logical_object_id: String,
    pub name: String,
    pub versions: usize,
    pub attributes: Vec<String>,
}

/// `AttemptInputs`: everything one attempt reads from the database, loaded once before execution begins.
///
/// `outages` are the audit's outage evaluations, in place of Python's linked monitoring sessions. `gaps` and
/// `superseded` are what loading itself could not see in full; both end as core gaps, never as silence.
#[derive(Debug, Clone, PartialEq)]
pub struct AttemptInputs {
    pub mist_org_id: String,
    pub audit_id: String,
    pub received_at: Moment,
    pub audit_time: Option<Moment>,
    pub changes: Vec<ObjectChange>,
    pub receipts: Vec<DeviceEventReceipt>,
    pub outages: Vec<OutageRecord>,
    pub gaps: Vec<String>,
    pub superseded: Vec<SupersededObject>,
}

/// `AttemptTools`: the external collaborators of one attempt, and the reason the agent is skipped without them.
#[derive(Default)]
pub struct AttemptTools<'t> {
    pub rule_transport: Option<Box<dyn RuleTransport + 't>>,
    pub mcp_transport: Option<Box<dyn McpTransport + 't>>,
    pub model_client: Option<Box<dyn ModelClient + 't>>,
    /// The decision model asked for a second opinion on the agent's report, when one is configured.
    pub decision_client: Option<Box<dyn DecisionClient + 't>>,
    pub skip_reason: Option<String>,
    pub secrets: Vec<String>,
}

impl AttemptTools<'_> {
    /// `_NoTools`: every read fails and the agent is skipped with the reason.
    pub fn none(reason: impl Into<String>) -> Self {
        Self {
            skip_reason: Some(reason.into()),
            ..Self::default()
        }
    }
}

/// The run outcome fields of a succeeded attempt, in the order they are stored.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunFields {
    pub anchor: RunAnchor,
    pub as_of: Moment,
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
    pub verdict: Verdict,
    pub steps: Vec<AgentStep>,
    pub steps_omitted: i64,
    pub budget: RunBudget,
    /// The decision model's second opinion on the agent's report. Absent when none was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_opinion: Option<SecondOpinion>,
}

/// `AttemptOutcome`: a succeeded attempt's fields, or a failed one's bounded reason.
#[derive(Debug, Clone, PartialEq)]
pub enum AttemptOutcome {
    Succeeded(Box<RunFields>),
    Failed(String),
}

/// A monotonic clock in seconds, shared by the Reader and the agent.
pub type SharedClock = Arc<dyn Fn() -> f64 + Send + Sync>;

// Helpers -----------------------------------------------------------------------------------------------------------

/// `_fit`: the rows that fit one stored budget, in priority order, and how many did not.
pub fn fit<T: Serialize, K: Ord>(
    items: Vec<T>,
    budget: i64,
    priority: impl Fn(&T) -> K,
) -> Result<(Vec<T>, i64), String> {
    // Python passes a Counter that keeps its emptied key, so an attempt with any row always reserves the digest.
    let overhead = |omitted: &Counts, kept: usize| {
        2 + kept.saturating_sub(1) as i64 + if omitted.is_empty() { 0 } else { 8 }
    };
    let packed = pack(
        items,
        budget,
        priority,
        |_| "row".to_string(),
        overhead,
        |item| json_size(item),
    )
    .map_err(|e| e.0)?;
    Ok((packed.kept, packed.omitted.values().sum()))
}

/// A conclusion that lists devices and findings, which [`fit_conclusion`] drops to fit.
pub trait Trimmable: Serialize + Clone {
    fn lists(&mut self) -> (&mut Vec<DeviceImpact>, &mut Vec<Finding>);
}

impl Trimmable for Conclusion {
    fn lists(&mut self) -> (&mut Vec<DeviceImpact>, &mut Vec<Finding>) {
        (&mut self.impacted_devices, &mut self.findings)
    }
}

impl Trimmable for AgentConclusion {
    fn lists(&mut self) -> (&mut Vec<DeviceImpact>, &mut Vec<Finding>) {
        (&mut self.impacted_devices, &mut self.findings)
    }
}

/// `_fit_conclusion`: a conclusion within its share of the conclusions budget, dropping its listed devices first,
/// then its findings.
pub fn fit_conclusion<T: Trimmable>(conclusion: Option<T>, budget: i64) -> Option<T> {
    let mut trimmed = conclusion?;
    while json_size(&trimmed) > budget {
        let (devices, findings) = trimmed.lists();
        if devices.pop().is_none() && findings.pop().is_none() {
            break;
        }
    }
    Some(trimmed)
}

/// `_named`: a few attribute names and the count of the rest.
pub fn named(attributes: &[String]) -> String {
    let listed = attributes
        .iter()
        .take(LISTED_ATTRIBUTES)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    match attributes.len().checked_sub(LISTED_ATTRIBUTES) {
        Some(more) if more > 0 => format!("{listed} and {more} more"),
        _ => listed,
    }
}

/// `_unseen_inputs`: what this attempt was asked to judge but never saw in full, as reasons.
///
/// An object the audit changed more than once compiles to its net change, so an attribute changed and put back yields
/// no atom; each such object is reported rather than read as untouched.
pub fn unseen_inputs(inputs: &AttemptInputs, change: &ChangeSet) -> Vec<String> {
    let mut net: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for atom in &change.atoms {
        net.entry(atom.logical_object_id.as_str())
            .or_default()
            .insert(atom.attribute.as_str());
    }
    let empty = BTreeSet::new();
    let mut unseen = inputs.gaps.clone();
    for item in &inputs.superseded {
        let settled = net.get(item.logical_object_id.as_str()).unwrap_or(&empty);
        let name = if item.name.is_empty() {
            &item.logical_object_id
        } else {
            &item.name
        };
        let reverted: Vec<String> = item
            .attributes
            .iter()
            .filter(|attribute| !settled.contains(attribute.as_str()))
            .cloned()
            .collect();
        if !reverted.is_empty() {
            unseen.push(format!(
                "Object {name} was changed {} times within this audit and {} ended where they started; the \
                 configurations they held in between were not examined",
                item.versions,
                named(&reverted)
            ));
        } else if settled.is_empty() {
            unseen.push(format!(
                "Object {name} was changed {} times within this audit and its net change is empty; the \
                 configurations it held in between were not examined",
                item.versions
            ));
        }
    }
    unseen
}

/// `_site_authority`: the sites this attempt may read, fixed before the first read from what the change names.
pub fn site_authority(change: &ChangeSet, devices: &[ExpectedDevice]) -> SiteAuthority {
    let mut site_ids: BTreeSet<String> = devices
        .iter()
        .map(|device| device.site_id.clone())
        .collect();
    site_ids.extend(
        change
            .objects
            .iter()
            .filter_map(|item| item.site_id.clone())
            .filter(|site| !site.is_empty()),
    );
    SiteAuthority {
        site_ids,
        org_wide: change.objects.iter().any(|item| item.scope == Scope::Org),
    }
}

/// `_row_priority`.
fn row_priority(row: &LedgerRow) -> (i64, String) {
    (
        number(&row.atom_id),
        row.target
            .device_mac
            .clone()
            .or_else(|| row.target.site_id.clone())
            .unwrap_or_default(),
    )
}

/// `int(identifier[1:])` for an `E1`/`O1`/`A1` style identifier.
fn number(identifier: &str) -> i64 {
    identifier
        .get(1..)
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(i64::MAX)
}

// Execution ---------------------------------------------------------------------------------------------------------

/// `execute_attempt`: run one attempt within its phase deadlines and return what the run should record.
///
/// `started` is the clock's instant taken just before the attempt commit was sent, so a slow commit shortens the
/// usable time rather than extending it past the lease. `as_of` is the attempt's fixed evidence instant.
pub async fn execute_attempt(
    inputs: &AttemptInputs,
    tools: AttemptTools<'_>,
    as_of: Moment,
    started: f64,
    clock: SharedClock,
) -> AttemptOutcome {
    match attempt(inputs, tools, as_of, started, clock).await {
        Ok(fields) => AttemptOutcome::Succeeded(Box::new(fields)),
        Err(reason) => AttemptOutcome::Failed(reason),
    }
}

async fn attempt(
    inputs: &AttemptInputs,
    tools: AttemptTools<'_>,
    as_of: Moment,
    started: f64,
    clock: SharedClock,
) -> Result<RunFields, String> {
    let change = build_change_set(inputs.changes.clone()).map_err(attempt_failed)?;
    let anchor = resolve_anchor(
        &inputs.receipts,
        &inputs.audit_id,
        inputs.audit_time,
        inputs.received_at,
        as_of,
    );
    let unseen = unseen_inputs(inputs, &change);
    let frame = ReplayFrame {
        audit_id: inputs.audit_id.clone(),
        anchor: anchor.clone(),
        as_of,
    };
    let expected = expected_devices(&inputs.receipts, &inputs.audit_id, as_of);
    let plugins = plugins();
    let allowances = rule_allowances(&plugins).map_err(attempt_failed)?;
    let AttemptTools {
        rule_transport,
        mcp_transport,
        model_client,
        decision_client,
        skip_reason,
        secrets,
    } = tools;
    let reader_clock = clock.clone();
    let mut registry = EvidenceRegistry::new();
    let mut reader = Reader::new(
        ReaderSetup {
            org_id: inputs.mist_org_id.clone(),
            authority: site_authority(&change, &expected),
            windows: evidence_windows(anchor.changed_at, as_of),
            deadlines: Deadlines {
                rule: started + RULE_PHASE,
                agent: started + AGENT_PHASE,
            },
            rule_allowances: allowances,
            mcp: mcp_transport,
            rules: rule_transport,
            clock: Box::new(move || reader_clock()),
            secrets: secrets.clone(),
        },
        &mut registry,
    );
    let rules = run_rules(&plugins, &change, &expected, &mut reader).await;
    let ledger = build_ledger(
        &change,
        &expected,
        &rules.rule_plans(),
        anchor.source,
        &unseen,
    )
    .map_err(|e| attempt_failed(e.0))?;

    // From here to composition every phase is isolated: one that fails leaves its own obligations unreported, so
    // they resolve as unsatisfied, and its failure becomes an unsatisfied core observation.
    let mut isolated: Vec<String> = Vec::new();
    let deployment_replay = pair_deployments(&inputs.receipts, &frame, &ledger);
    let deployment = record_deployment(&deployment_replay, &frame, reader.registry_mut())
        .unwrap_or_else(|error| {
            isolated.push(phase_failed(DEPLOYMENT_EVIDENCE, error));
            Conclusion::default()
        });
    let outage_replay = replay_outages(
        &inputs.outages,
        &frame,
        &ledger,
        &expected,
        &deployment_replay,
    );
    let monitoring =
        record_outages(&outage_replay, &frame, reader.registry_mut()).unwrap_or_else(|error| {
            isolated.push(phase_failed(MONITORING_EVIDENCE, error));
            Conclusion::default()
        });
    let ledger = ledger
        .with_gaps(&isolated)
        .map_err(|e| attempt_failed(e.0))?;
    let mut reported: Statuses = deployment.statuses.clone();
    reported.extend(monitoring.statuses.clone());
    let mut plugin_ids: Vec<&String> = rules.conclusions.keys().collect();
    plugin_ids.sort();
    for plugin_id in plugin_ids {
        let conclusion = &rules.conclusions[plugin_id];
        if ledger.plan_ids.contains_key(plugin_id) && !conclusion.statuses.is_empty() {
            reported.extend(
                ledger
                    .rule_statuses(plugin_id, &conclusion.statuses)
                    .map_err(|e| attempt_failed(e.0))?,
            );
        }
    }
    let covered = coverage(&ledger, &reported);

    let mut hints = impact_rules::agent_hints(&change);
    for plugin in &plugins {
        if rules.plans.contains_key(plugin.id()) {
            hints.insert(plugin.id().to_string(), plugin.agent_hint().to_string());
        }
    }
    // Built whether or not the agent runs, as Python does: a view that cannot be built fails the attempt.
    let agent_inputs = AgentInputs {
        change: default_change_view(&change).map_err(|e| attempt_failed(e.0))?,
        deterministic: deterministic_view(&ledger, &reported, DETERMINISTIC_VIEW_BUDGET)
            .map_err(|e| attempt_failed(e.0))?,
        hints,
    };
    let agent = match (&skip_reason, &model_client) {
        (None, Some(client)) => {
            let bounds = AgentBounds {
                deadline: started + AGENT_PHASE,
                clock: &*clock,
                secrets: &secrets,
                catalogue_budget: TOOL_CATALOGUE_BUDGET,
            };
            run_agent(Some(client.as_ref()), &mut reader, &agent_inputs, &bounds).await
        }
        _ => AgentRun {
            conclusion: skipped(skip_reason.as_deref().unwrap_or(NO_RUNTIME), &[]),
            steps: Vec::new(),
            turns: 0,
        },
    };
    let budget = RunBudget {
        model_turns: agent.turns,
        ..reader.budget()
    };
    let evidence = reader.registry().evidence();
    let opinion_context = (decision_client.is_some() && agent.conclusion.concluded)
        .then(|| second_opinion::context(&agent_inputs, &evidence, reader.windows()));
    drop(reader);
    let second_opinion = match opinion_context {
        Some(context) => {
            second_opinion::second_opinion(
                decision_client.as_deref(),
                &agent.conclusion,
                &context,
                started + OPINION_PHASE - clock(),
                &secrets,
            )
            .await
        }
        None => None,
    };

    let devices = device_rows(&expected, &outage_replay);
    let verdict = compose(
        covered,
        &Inputs {
            monitoring: Some(&monitoring),
            deployment: Some(&deployment),
            rules: Some(&rules.conclusions),
            agent: Some(&agent.conclusion),
            evidence: &evidence,
            devices: &devices,
            core_gaps: &ledger.gaps,
        },
    )
    .map_err(|e| attempt_failed(e.0))?;
    let statuses = resolve_statuses(&ledger, &reported);
    let share = CONCLUSIONS_BUDGET / (3 + rules.conclusions.len().max(1) as i64);
    let (change_atoms, change_omitted) = fit(change.atoms.clone(), CHANGE_VIEW_BUDGET, |atom| {
        number(&atom.id)
    })
    .map_err(attempt_failed)?;
    let (rows, ledger_omitted) =
        fit(ledger.rows.clone(), LEDGER_VIEW_BUDGET / 2, row_priority).map_err(attempt_failed)?;
    let outcomes = ledger
        .obligations
        .iter()
        .map(|obligation| ObligationOutcome {
            obligation: obligation.clone(),
            status: statuses.get(&obligation.id).cloned().unwrap_or_else(|| {
                super::contracts::ObligationStatus::unsatisfied(super::ledger::NO_STATUS_REASON)
            }),
        })
        .collect();
    let (obligations, obligations_omitted) = fit(
        outcomes,
        LEDGER_VIEW_BUDGET / 2,
        |outcome: &ObligationOutcome| number(&outcome.obligation.id),
    )
    .map_err(attempt_failed)?;
    let (steps, steps_omitted) =
        fit(agent.steps, STEPS_BUDGET, |step| step.turn).map_err(attempt_failed)?;
    let mut fitted_rules = IndexMap::new();
    let mut names: Vec<&String> = rules.conclusions.keys().collect();
    names.sort();
    for name in names {
        if let Some(fitted) = fit_conclusion(Some(rules.conclusions[name].clone()), share) {
            fitted_rules.insert(name.clone(), fitted);
        }
    }
    Ok(RunFields {
        anchor,
        as_of,
        change: change_atoms,
        change_omitted,
        evidence,
        ledger: rows,
        ledger_omitted,
        obligations,
        obligations_omitted,
        monitoring: fit_conclusion(Some(monitoring), share),
        deployment: fit_conclusion(Some(deployment), share),
        rules: fitted_rules,
        agent: fit_conclusion(Some(agent.conclusion), share),
        verdict,
        steps,
        steps_omitted,
        budget,
        second_opinion,
    })
}
