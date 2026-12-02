//! `guardian/report.py`: one pure builder that renders a stored run, and stores nothing of its own.
//!
//! A run document is immutable once terminal, so the report is derived on read rather than persisted. Every section
//! comes from that document alone: this module measures nothing, re-derives nothing and invents nothing. An empty
//! section carries an explanation built from the same state, so a section can never claim something the run does not
//! say.
//!
//! One section differs from Python by design. Python's `devices` lists the per-device monitoring rows its monitoring
//! replay recorded; this backend replaces that replay with the outage phase, whose evidence holds one item per site,
//! so the report lists those sites as `sites` instead.

use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::contracts::{
    AgentConclusion, Band, ChangeAtom, CompactImpactedDevice, Conclusion, Confidence, Coverage,
    Evidence, EvidenceCollection, EvidenceKind, EvidenceRepresentation, EvidenceScope,
    EvidenceWindow, Finding, Gap, LedgerRow, MAX_TEXT_CHARS, ObligationOutcome, Recovery,
    RunAnchor, RunBudget, RunKind, RunState, Verdict, py_space,
};
use super::moment::Moment;
use super::outage::SiteOutage;

/// What one section shows before it counts the rest. The run document is already bounded; this bounds the view.
pub const DISPLAY_ROWS: usize = 50;

/// What the report reads from a run document. Unknown fields are ignored, so a stored run deserializes as it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportedRun {
    pub audit_id: String,
    pub kind: RunKind,
    pub attempt: i64,
    pub state: RunState,
    pub started_at: Moment,
    #[serde(default)]
    pub finished_at: Option<Moment>,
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
    pub budget: RunBudget,
}

/// `Section`: the rows one section shows, how many it left out, and, when it shows none, why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section<T> {
    pub items: Vec<T>,
    pub omitted: i64,
    pub explanation: Option<String>,
}

/// `ReportRun`: the attempt itself, as the panel's collapsed summary shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportRun {
    pub kind: RunKind,
    pub attempt: i64,
    pub state: RunState,
    pub failure_reason: Option<String>,
    pub started_at: Moment,
    pub finished_at: Option<Moment>,
    pub anchor: Option<RunAnchor>,
    pub as_of: Option<Moment>,
    pub budget: RunBudget,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportHeader {
    pub peak: Band,
    pub current: Band,
    pub recovery: Recovery,
    pub confidence: Confidence,
    pub coverage: Coverage,
    pub sources: Vec<String>,
}

/// `ReportSummary`: the deterministic sentence, and the agent's own summary labelled as such, or why there is none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub deterministic: String,
    pub ai: Option<String>,
    pub ai_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageSection {
    pub coverage: Option<Coverage>,
    pub rows: Section<LedgerRow>,
    pub obligations: Section<ObligationOutcome>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingRow {
    pub source: String,
    pub text: String,
    pub severity: Band,
    pub evidence_ids: Vec<String>,
}

/// `EvidenceRow`: one E-id as the evidence table shows it; payloads stay in the run document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRow {
    pub id: String,
    pub source: String,
    pub kind: EvidenceKind,
    pub title: String,
    pub captured_at: Moment,
    pub window: Option<EvidenceWindow>,
    pub scope: EvidenceScope,
    pub collection: EvidenceCollection,
    pub representation: EvidenceRepresentation,
    pub citable: bool,
    pub detail: String,
}

/// `Report`: one rendered run. Nothing here is stored: it is built from the run document on every read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub run: ReportRun,
    pub header: Option<ReportHeader>,
    pub header_note: Option<String>,
    pub summary: ReportSummary,
    pub change: Section<ChangeAtom>,
    pub coverage: CoverageSection,
    /// The outage phase's sites, in place of Python's per-device monitoring rows.
    pub sites: Section<SiteOutage>,
    pub impacted: Section<CompactImpactedDevice>,
    pub findings: Section<FindingRow>,
    pub evidence: Section<EvidenceRow>,
    pub gaps: Section<Gap>,
}

/// `render_report`: render one run. A run that never composed a verdict renders every section it did reach.
pub fn render_report(run: &ReportedRun) -> Report {
    let (sites, digested) = sites(run);
    let verdict = run.verdict.as_ref();
    Report {
        run: ReportRun {
            kind: run.kind,
            attempt: run.attempt,
            state: run.state,
            failure_reason: run.failure_reason.clone(),
            started_at: run.started_at,
            finished_at: run.finished_at,
            anchor: run.anchor.clone(),
            as_of: run.as_of,
            budget: run.budget.clone(),
        },
        header: verdict.map(|verdict| ReportHeader {
            peak: verdict.peak,
            current: verdict.current,
            recovery: verdict.recovery,
            confidence: verdict.confidence,
            coverage: verdict.coverage,
            sources: verdict.sources.clone(),
        }),
        header_note: verdict.is_none().then(|| no_verdict(run)),
        summary: summary(run),
        change: section(&run.change, &no_change(run), run.change_omitted),
        coverage: CoverageSection {
            coverage: verdict.map(|verdict| verdict.coverage),
            rows: section(&run.ledger, &no_rows(run), run.ledger_omitted),
            obligations: section(
                &run.obligations,
                &no_obligations(run),
                run.obligations_omitted,
            ),
        },
        sites: section(&sites, &no_sites(run, digested), digested),
        impacted: match verdict {
            Some(verdict) => section(
                &verdict.impacted_devices,
                &no_impacted(run),
                verdict.impacted_devices_omitted,
            ),
            None => section(&[], &no_impacted(run), 0),
        },
        findings: section(&findings(run), &no_findings(run), 0),
        evidence: section(
            &run.evidence.iter().map(evidence_row).collect::<Vec<_>>(),
            &format!(
                "No read is recorded on this run, which used {} rule read(s) and {} MCP call(s).",
                run.budget.rule_reads, run.budget.mcp_calls
            ),
            0,
        ),
        gaps: section(
            &gaps(run),
            &format!(
                "No gap is recorded over {} obligation(s).",
                obligation_total(run)
            ),
            0,
        ),
    }
}

/// `_section`: the first rows within the display limit, the count of the rest, and an explanation only when empty.
///
/// `omitted` is what the run itself left out before this view saw anything. It is added to what the display limit
/// cuts, so the count is the whole of what the section does not show.
fn section<T: Clone>(items: &[T], explanation: &str, omitted: i64) -> Section<T> {
    let kept: Vec<T> = items.iter().take(DISPLAY_ROWS).cloned().collect();
    Section {
        omitted: omitted + items.len().saturating_sub(DISPLAY_ROWS) as i64,
        explanation: kept.is_empty().then(|| text(explanation)),
        items: kept,
    }
}

/// Every atom the attempt compiled, stored or not: what its ledger and its coverage were evaluated over.
fn atom_total(run: &ReportedRun) -> i64 {
    run.change.len() as i64 + run.change_omitted
}

fn row_total(run: &ReportedRun) -> i64 {
    run.ledger.len() as i64 + run.ledger_omitted
}

fn obligation_total(run: &ReportedRun) -> i64 {
    run.obligations.len() as i64 + run.obligations_omitted
}

fn no_change(run: &ReportedRun) -> String {
    if run.change_omitted != 0 {
        return format!(
            "None of the {} changed attribute(s) this run compiled fit its stored change view.",
            run.change_omitted
        );
    }
    format!(
        "No changed attribute is recorded on this run for audit {}.",
        run.audit_id
    )
}

fn no_rows(run: &ReportedRun) -> String {
    if run.ledger_omitted != 0 {
        return format!(
            "None of the {} ledger row(s) this run resolved fit its stored ledger view.",
            run.ledger_omitted
        );
    }
    format!(
        "No applicable target was found for {} change atom(s).",
        atom_total(run)
    )
}

fn no_obligations(run: &ReportedRun) -> String {
    if run.obligations_omitted != 0 {
        return format!(
            "None of the {} obligation(s) this run raised fit its stored ledger view.",
            run.obligations_omitted
        );
    }
    format!(
        "No obligation was raised over {} ledger row(s).",
        row_total(run)
    )
}

/// The outage sites the run recorded as evidence, and how many sites its digest counted.
fn sites(run: &ReportedRun) -> (Vec<SiteOutage>, i64) {
    let mut rows = Vec::new();
    let mut digested = 0;
    for item in run
        .evidence
        .iter()
        .filter(|item| item.source == "monitoring")
    {
        if item.representation == EvidenceRepresentation::Digest {
            if let Some(Value::Object(counts)) = item.payload.get("sites") {
                digested += counts.values().filter_map(Value::as_i64).sum::<i64>();
            }
            continue;
        }
        match serde_json::from_value(Value::Object(item.payload.clone())) {
            Ok(site) => rows.push(site),
            // A monitoring item is written from this type, so this is a run from another writer.
            Err(_) => digested += 1,
        }
    }
    (rows, digested)
}

fn no_sites(run: &ReportedRun, digested: i64) -> String {
    match &run.monitoring {
        None => "No outage phase is recorded on this run.".to_string(),
        Some(_) if digested != 0 => format!(
            "The outage phase counted {digested} site(s) in a digest and recorded none in full."
        ),
        Some(monitoring) => format!(
            "The outage phase recorded no site while resolving {} obligation(s).",
            monitoring.statuses.len()
        ),
    }
}

/// The conclusions in report order: deterministic sources first, plug-ins by id, then the agent.
fn conclusions(run: &ReportedRun) -> Vec<(String, Option<&Conclusion>)> {
    let mut rules: Vec<(&String, &Conclusion)> = run.rules.iter().collect();
    rules.sort_by_key(|(plugin, _)| *plugin);
    [
        ("monitoring".to_string(), run.monitoring.as_ref()),
        ("deployment".to_string(), run.deployment.as_ref()),
    ]
    .into_iter()
    .chain(
        rules
            .into_iter()
            .map(|(plugin, conclusion)| (format!("rule:{plugin}"), Some(conclusion))),
    )
    .collect()
}

fn rows_of(source: &str, findings: &[Finding]) -> Vec<FindingRow> {
    findings
        .iter()
        .map(|finding| FindingRow {
            source: source.to_string(),
            text: finding.text.clone(),
            severity: finding.severity,
            evidence_ids: finding.evidence_ids.clone(),
        })
        .collect()
}

/// `_findings`: every finding a conclusion recorded, under the source that recorded it, deterministic sources first.
fn findings(run: &ReportedRun) -> Vec<FindingRow> {
    let mut rows: Vec<FindingRow> = conclusions(run)
        .into_iter()
        .filter_map(|(name, conclusion)| conclusion.map(|c| rows_of(&name, &c.findings)))
        .flatten()
        .collect();
    if let Some(agent) = run.agent.as_ref().filter(|agent| agent.concluded) {
        rows.extend(rows_of("agent", &agent.findings));
    }
    rows
}

/// `_gaps`: the composed gaps, or, for a run that never composed a verdict, the gaps its conclusions recorded.
fn gaps(run: &ReportedRun) -> Vec<Gap> {
    if let Some(verdict) = &run.verdict {
        return verdict.gaps.clone();
    }
    let mut collected: IndexSet<(String, String)> = IndexSet::new();
    for (name, conclusion) in conclusions(run) {
        for gap in conclusion.map(|c| c.gaps.as_slice()).unwrap_or_default() {
            collected.insert((name.clone(), gap.clone()));
        }
    }
    for gap in run
        .agent
        .as_ref()
        .map(|a| a.gaps.as_slice())
        .unwrap_or_default()
    {
        collected.insert(("agent".to_string(), gap.clone()));
    }
    collected
        .into_iter()
        .map(|(source, text)| Gap { source, text })
        .collect()
}

/// `_summary`: the deterministic sentence beside the agent's own, or the reason the agent left none.
fn summary(run: &ReportedRun) -> ReportSummary {
    let deterministic = run
        .verdict
        .as_ref()
        .map(|verdict| verdict.summary.clone())
        .unwrap_or_default();
    let note = match &run.agent {
        Some(agent) if agent.concluded && !agent.summary.is_empty() => {
            return ReportSummary {
                deterministic,
                ai: Some(agent.summary.clone()),
                ai_note: None,
            };
        }
        None => "No agent conclusion is recorded on this run.".to_string(),
        Some(agent) if !agent.concluded => {
            format!(
                "The AI agent did not conclude: {}",
                py_option(agent.reason.as_deref())
            )
        }
        Some(agent) => format!(
            "The AI agent reported {} without a summary.",
            py_option(agent.peak.map(Band::as_str))
        ),
    };
    ReportSummary {
        deterministic,
        ai: None,
        ai_note: Some(text(&note)),
    }
}

/// An optional value as a Python f-string writes it.
fn py_option(value: Option<&str>) -> &str {
    value.unwrap_or("None")
}

/// `_no_verdict`.
fn no_verdict(run: &ReportedRun) -> String {
    let reason = match run.failure_reason.as_deref() {
        Some(reason) if !reason.is_empty() => reason.to_string(),
        _ => format!("it is still {}", run.state.as_str()),
    };
    text(&format!("This attempt composed no verdict: {reason}"))
}

fn no_impacted(run: &ReportedRun) -> String {
    match &run.verdict {
        None => "This attempt composed no verdict, so it named no impacted device.".to_string(),
        Some(verdict) => format!(
            "No device reached warning: the verdict is {} with {} deterministic coverage.",
            verdict.peak.as_str(),
            verdict.coverage.as_str()
        ),
    }
}

/// `_no_findings`: why nothing was found, naming each source's own state rather than one sentence for all of them.
fn no_findings(run: &ReportedRun) -> String {
    let mut parts = vec![if run.rules.is_empty() {
        "No rule plug-in applied".to_string()
    } else {
        format!("{} rule plug-in(s) reported no finding", run.rules.len())
    }];
    parts.push(match &run.agent {
        None => "no agent conclusion is recorded".to_string(),
        Some(agent) if !agent.concluded => format!(
            "the AI agent did not conclude: {}",
            py_option(agent.reason.as_deref())
        ),
        Some(agent) => format!(
            "the AI agent reported {} with no finding",
            py_option(agent.peak.map(Band::as_str))
        ),
    });
    format!("{}.", parts.join("; "))
}

fn evidence_row(item: &Evidence) -> EvidenceRow {
    EvidenceRow {
        id: item.id.clone(),
        source: item.source.clone(),
        kind: item.kind,
        title: item.title.clone(),
        captured_at: item.captured_at,
        window: item.window,
        scope: item.scope.clone(),
        collection: item.collection,
        representation: item.representation,
        citable: item.citable(),
        detail: item.detail.clone(),
    }
}

/// `_text`: one bounded, single-line explanation. Every input here is already bounded by a contract.
fn text(value: &str) -> String {
    let collapsed = value
        .split(py_space)
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.chars().count() <= MAX_TEXT_CHARS {
        collapsed
    } else {
        let mut cut: String = collapsed.chars().take(MAX_TEXT_CHARS - 1).collect();
        cut.push('…');
        cut
    }
}
