//! The outage phase: the monitoring obligations' statuses, the change's severity and the devices it impacted, read
//! from the per-change outage evaluations (`outage_evaluations`) instead of Python's per-device monitoring replay.
//!
//! Python replays each device's recorded monitoring session (`guardian/monitoring.py`); this backend does not port
//! per-device monitoring, so this phase has no Python equivalent and is this backend's own design. One evaluation
//! covers one change at one site and grades it with [`crate::outage_verdict`]: each watched SLE signal is measured
//! over equal windows around the push and passes or fails the tests that remove known false positives.
//!
//! - **Statuses.** A plug-in's monitoring obligation names a metric and an empty policy. Each device it reaches is
//!   answered by its site's evaluation: a signal of that metric that had enough traffic satisfies it whatever it
//!   showed (severity is separate), a signal with too little traffic in either window is decided by the empty policy,
//!   and a signal that could not be read, a metric the evaluation does not watch, an evaluation still active, one
//!   with no verdict, one updated after the attempt began, or no evaluation at all leave it unsatisfied with the
//!   reason. A target names one device or one site, so an obligation takes its one site's answer.
//! - **Severity.** Every evaluation of the audit counts, whether or not a plug-in reaches its site, because the
//!   evaluation is the change's own impact detector. A site's peak is the worse of its latest grade and the most
//!   alarming grade any check flagged; its current is its latest grade. `likely` is critical, `possibly` warning,
//!   `expected_effect`, `unrelated` and `not_enough_data` info, and `no_impact` and `not_monitored` none.
//! - **Impacted devices.** Only a device a verdict names, through a device event after the push on a device that
//!   received the change, is impacted; a site-level signal names no device, so it raises the site, not its devices.
//!
//! An evaluation counts once it exists at the attempt's `as_of` and was last updated by then: a final evaluation
//! never changes again, so retries of one attempt read the same inputs.

use super::contracts::{
    Band, CORE_OWNER, Conclusion, DeviceImpact, EmptyPolicy, Evidence, EvidenceCollection,
    EvidenceKind, EvidenceRepresentation, EvidenceScope, EvidenceWindow, ExpectedDevice,
    ObligationKind, ObligationStatus, StatusValue,
};
use super::deployment::{
    DeploymentReplay, DeploymentState, Precondition, RecordError, ReplayFrame,
};
use super::evidence::{
    Counts, EvidenceRegistry, MONITORING_EVIDENCE_BUDGET, WIDEST_EVIDENCE_ID, bounded,
};
use super::ledger::{Ledger, RowDevices, bounded_reason};
use super::moment::Moment;
use crate::outage_verdict::{DeviceEvidence, Grade, Outcome, SignalVerdict, Test, Verdict};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const NO_EXPECTED_DEVICES_GAP: &str = "No audit-linked device deployment events were observed.";
pub const NO_DEVICE_REASON: &str = "No monitored device matches the obligation's target";
pub const NO_SITE_REASON: &str = "The device's site is unknown";
pub const NO_EVALUATION_REASON: &str = "No outage evaluation covers the site";
pub const LATER_REASON: &str = "The outage evaluation was updated after this attempt began";
pub const ACTIVE_REASON: &str = "The outage evaluation is still active";
pub const NO_VERDICT_REASON: &str = "The outage evaluation has no verdict";
pub const NO_TRAFFIC_REASON: &str = "Too little traffic in either window";

const MISSING_GAP: &str = "No outage evaluation covers the site";
const LATER_GAP: &str = "The outage evaluation was updated after this attempt began";
const NO_VERDICT_GAP: &str = "The outage evaluation has no verdict";
const SEVERAL_GAP: &str = "Several outage evaluations cover the site; the latest was used";
const GAP_ORDER: [&str; 4] = [MISSING_GAP, LATER_GAP, NO_VERDICT_GAP, SEVERAL_GAP];
/// Sites a gap names before it counts the rest.
pub const LISTED_SITES: usize = 5;
/// Signals and impacted devices a site item lists before it counts the rest.
pub const LISTED_SIGNALS: usize = 24;
pub const LISTED_DEVICES: usize = 10;

// Inputs: an outage evaluation as stored ------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationStatus {
    Active,
    Final,
}

/// A device that received the change at the evaluated site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivingDevice {
    pub device_type: String,
    pub device_mac: String,
}

/// One stored outage evaluation, as this phase reads it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutageRecord {
    pub evaluation_id: String,
    pub audit_id: String,
    pub site_id: String,
    pub status: EvaluationStatus,
    pub created_at: Moment,
    pub updated_at: Moment,
    #[serde(default)]
    pub checks: i64,
    #[serde(default)]
    pub pushed_at: Option<Moment>,
    #[serde(default)]
    pub devices: Vec<ReceivingDevice>,
    #[serde(default)]
    pub verdict: Option<Verdict>,
    #[serde(default)]
    pub flagged: Option<Grade>,
    #[serde(default)]
    pub flagged_at: Option<Moment>,
    #[serde(default)]
    pub recovered_at: Option<Moment>,
    #[serde(default)]
    pub last_error: Option<String>,
}

// Grades and answers --------------------------------------------------------------------------------------------------

/// A grade's severity.
pub fn grade_band(grade: Grade) -> Band {
    match grade {
        Grade::Likely => Band::Critical,
        Grade::Possibly => Band::Warning,
        Grade::ExpectedEffect | Grade::Unrelated | Grade::NotEnoughData => Band::Info,
        Grade::NoImpact | Grade::NotMonitored => Band::None,
    }
}

/// The signal names an obligation's metric is answered by. Mist reports connection failures as `failed-to-connect`
/// on current sites and `successful-connect` on older ones, and wired connections as `switch-stc` or
/// `switch-stc-new`; the evaluation reads whichever the site supports.
pub fn watched_names(metric: &str) -> Vec<&str> {
    match metric {
        "failed-to-connect" | "successful-connect" => {
            vec!["failed-to-connect", "successful-connect"]
        }
        "switch-stc" | "switch-stc-new" => vec!["switch-stc", "switch-stc-new"],
        _ => vec![metric],
    }
}

/// What a verdict says of one metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A signal had enough traffic in both windows.
    Measured,
    /// Every signal had too little traffic.
    NoTraffic,
    /// No signal had enough traffic and every one could not be read.
    Unread(String),
    /// No signal of the metric was judged.
    NotWatched,
}

/// The verdict's answer for a metric, over every judged signal it is watched as.
pub fn answer(verdict: &Verdict, metric: &str) -> Answer {
    let names = watched_names(metric);
    let signals: Vec<&SignalVerdict> = verdict
        .signals
        .iter()
        .filter(|signal| names.contains(&signal.metric.as_str()))
        .collect();
    if signals.is_empty() {
        return Answer::NotWatched;
    }
    if signals
        .iter()
        .any(|signal| signal.grade != Grade::NotEnoughData)
    {
        return Answer::Measured;
    }
    if signals.iter().any(|signal| signal.error.is_none()) {
        return Answer::NoTraffic;
    }
    Answer::Unread(signals[0].error.clone().unwrap_or_default())
}

/// An answer's status under an empty policy.
pub fn answer_status(answer: &Answer, metric: &str, policy: EmptyPolicy) -> ObligationStatus {
    match answer {
        Answer::Measured => ObligationStatus::satisfied(Vec::new()),
        Answer::NoTraffic if policy == EmptyPolicy::NotExercised => not_exercised(),
        Answer::NoTraffic => unsatisfied(NO_TRAFFIC_REASON),
        Answer::Unread(error) => {
            unsatisfied(&format!("The {metric} signal could not be read: {error}"))
        }
        Answer::NotWatched => {
            unsatisfied(&format!("The outage evaluation does not watch {metric}"))
        }
    }
}

// The phase -----------------------------------------------------------------------------------------------------------

/// Where a site's evaluation stands at the attempt's `as_of`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteState {
    /// Devices whose site is unknown.
    Unknown,
    Missing,
    Later,
    Active,
    Final,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Satisfied,
    NotExercised,
    Unsatisfied,
    NoChecks,
}

impl DeviceStatus {
    fn as_str(self) -> &'static str {
        match self {
            DeviceStatus::Satisfied => "satisfied",
            DeviceStatus::NotExercised => "not_exercised",
            DeviceStatus::Unsatisfied => "unsatisfied",
            DeviceStatus::NoChecks => "no_checks",
        }
    }
}

/// A metric the site's devices are checked on, with its treatment under the strictest policy asking for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckView {
    pub metric: String,
    pub treatment: StatusValue,
    #[serde(default)]
    pub reason: Option<String>,
}

/// One judged signal, with the tests it failed or could not run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalView {
    pub item: usize,
    pub metric: String,
    pub grade: Grade,
    #[serde(default)]
    pub before: Option<f64>,
    #[serde(default)]
    pub after: Option<f64>,
    #[serde(default)]
    pub failed: Vec<Test>,
    #[serde(default)]
    pub not_measured: Vec<Test>,
    #[serde(default)]
    pub classifier: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// A device the verdict names, with the events that name it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactedDevice {
    pub mac: String,
    pub severity: Band,
    pub events: Vec<DeviceEvidence>,
    #[serde(default)]
    pub deployment: Option<DeploymentState>,
    #[serde(default)]
    pub deployment_precondition: Option<Precondition>,
}

/// One site: its evaluation as of `as_of`, the checks its devices answer, and the devices its verdict names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SiteOutage {
    #[serde(default)]
    pub site_id: Option<String>,
    pub state: SiteState,
    #[serde(default)]
    pub evaluation_id: Option<String>,
    #[serde(default)]
    pub checks_run: i64,
    #[serde(default)]
    pub pushed_at: Option<Moment>,
    #[serde(default)]
    pub grade: Option<Grade>,
    #[serde(default)]
    pub flagged: Option<Grade>,
    #[serde(default)]
    pub flagged_at: Option<Moment>,
    #[serde(default)]
    pub recovered_at: Option<Moment>,
    #[serde(default)]
    pub overlapping: bool,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub peak: Option<Band>,
    #[serde(default)]
    pub current: Option<Band>,
    pub status: DeviceStatus,
    #[serde(default)]
    pub checks: Vec<CheckView>,
    #[serde(default)]
    pub signals: Vec<SignalView>,
    #[serde(default)]
    pub more_signals: Counts,
    /// Devices that received the change here.
    #[serde(default)]
    pub received: usize,
    /// Devices plug-in obligations reach here, by their status.
    #[serde(default)]
    pub devices: Counts,
    #[serde(default)]
    pub impacted: Vec<ImpactedDevice>,
    #[serde(default)]
    pub more_impacted: usize,
}

/// Every site, each monitoring obligation's status and the sites it reached, and the peak/current over the sites.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutageReplay {
    #[serde(default)]
    pub sites: Vec<SiteOutage>,
    #[serde(default)]
    pub statuses: IndexMap<String, ObligationStatus>,
    #[serde(default)]
    pub reach: IndexMap<String, Vec<Option<String>>>,
    /// Every device the verdicts name, with its site's peak.
    #[serde(default)]
    pub impacted: Vec<(String, Option<String>, Band)>,
    #[serde(default = "band_none")]
    pub peak: Band,
    #[serde(default = "band_none")]
    pub current: Band,
    #[serde(default)]
    pub gaps: Vec<String>,
}

impl Default for OutageReplay {
    fn default() -> Self {
        Self {
            sites: Vec::new(),
            statuses: IndexMap::new(),
            reach: IndexMap::new(),
            impacted: Vec::new(),
            peak: Band::None,
            current: Band::None,
            gaps: Vec::new(),
        }
    }
}

fn band_none() -> Band {
    Band::None
}

/// What the plug-in obligations reaching one device ask of it.
#[derive(Debug, Default)]
struct Selection {
    site_id: Option<String>,
    checks: BTreeMap<String, Vec<(String, EmptyPolicy)>>,
}

/// Answer every monitoring obligation from the audit's outage evaluations, and grade each site.
pub fn replay_outages(
    records: &[OutageRecord],
    frame: &ReplayFrame,
    ledger: &Ledger,
    expected: &[ExpectedDevice],
    deployment: &DeploymentReplay,
) -> OutageReplay {
    let (selections, reach) = selections(ledger);
    let mut gaps: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();

    // The latest evaluation per site that exists at `as_of`.
    let mut by_site: BTreeMap<&str, Vec<&OutageRecord>> = BTreeMap::new();
    for record in records {
        if record.audit_id == frame.audit_id && record.created_at <= frame.as_of {
            by_site.entry(&record.site_id).or_default().push(record);
        }
    }
    let mut latest: BTreeMap<Option<String>, &OutageRecord> = BTreeMap::new();
    for (site, mut found) in by_site {
        found.sort_by(|a, b| {
            (a.created_at, &a.evaluation_id).cmp(&(b.created_at, &b.evaluation_id))
        });
        if found.len() > 1 {
            gaps.entry(SEVERAL_GAP)
                .or_default()
                .insert(site.to_string());
        }
        latest.insert(Some(site.to_string()), found[found.len() - 1]);
    }

    // Sites: every evaluated site, and every site a reached device is at.
    let mut devices_at: BTreeMap<Option<String>, Vec<&str>> = BTreeMap::new();
    for (mac, selection) in &selections {
        devices_at
            .entry(selection.site_id.clone())
            .or_default()
            .push(mac);
    }
    let keys: BTreeSet<Option<String>> = latest
        .keys()
        .cloned()
        .chain(devices_at.keys().cloned())
        .collect();

    let mut sites = Vec::new();
    let mut per_site: BTreeMap<(Option<String>, String), ObligationStatus> = BTreeMap::new();
    let mut impacted = Vec::new();
    for key in sites_in_order(keys) {
        let record = latest.get(&key).copied();
        let state = match (&key, record) {
            (None, _) => SiteState::Unknown,
            (Some(_), None) => SiteState::Missing,
            (Some(_), Some(r)) if r.updated_at > frame.as_of => SiteState::Later,
            (Some(_), Some(r)) if r.status == EvaluationStatus::Active => SiteState::Active,
            (Some(_), Some(_)) => SiteState::Final,
        };
        let counted = record.filter(|_| matches!(state, SiteState::Active | SiteState::Final));
        let verdict = counted.and_then(|r| r.verdict.as_ref());
        if let Some(site) = &key {
            match state {
                SiteState::Missing => {
                    gaps.entry(MISSING_GAP).or_default().insert(site.clone());
                }
                SiteState::Later => {
                    gaps.entry(LATER_GAP).or_default().insert(site.clone());
                }
                _ if verdict.is_none() => {
                    gaps.entry(NO_VERDICT_GAP).or_default().insert(site.clone());
                }
                _ => {}
            }
        }

        // One status per metric and policy: every device here answers alike.
        let site_reason: Option<String> = match state {
            SiteState::Unknown => Some(NO_SITE_REASON.to_string()),
            SiteState::Missing => Some(NO_EVALUATION_REASON.to_string()),
            SiteState::Later => Some(LATER_REASON.to_string()),
            SiteState::Active => Some(ACTIVE_REASON.to_string()),
            SiteState::Final if verdict.is_none() => {
                Some(match counted.and_then(|r| r.last_error.as_deref()) {
                    Some(error) => format!("{NO_VERDICT_REASON}: {error}"),
                    None => NO_VERDICT_REASON.to_string(),
                })
            }
            SiteState::Final => None,
        };
        let status_of = |metric: &str, policy: EmptyPolicy| -> ObligationStatus {
            match (&site_reason, verdict) {
                (Some(reason), _) => unsatisfied(reason),
                (None, Some(verdict)) => answer_status(&answer(verdict, metric), metric, policy),
                (None, None) => unsatisfied(NO_VERDICT_REASON),
            }
        };

        let macs = devices_at.get(&key).cloned().unwrap_or_default();
        let mut metrics: BTreeMap<&str, Vec<EmptyPolicy>> = BTreeMap::new();
        let mut device_counts = Counts::new();
        let mut site_statuses: Vec<StatusValue> = Vec::new();
        for mac in &macs {
            let mut values = Vec::new();
            for (metric, requirements) in &selections[*mac].checks {
                for (obligation_id, policy) in requirements {
                    let status = status_of(metric, *policy);
                    values.push(status.status);
                    per_site.insert((key.clone(), obligation_id.clone()), status);
                    metrics.entry(metric).or_default().push(*policy);
                }
            }
            *device_counts
                .entry(device_status(&values).as_str().to_string())
                .or_default() += 1;
            site_statuses.extend(values);
        }
        let checks = metrics
            .into_iter()
            .map(|(metric, policies)| {
                let strictest = if policies.contains(&EmptyPolicy::Incomplete) {
                    EmptyPolicy::Incomplete
                } else {
                    EmptyPolicy::NotExercised
                };
                let treatment = status_of(metric, strictest);
                CheckView {
                    metric: metric.to_string(),
                    treatment: treatment.status,
                    reason: treatment.reason,
                }
            })
            .collect();

        let (peak, current) = match verdict {
            Some(verdict) => {
                let current = grade_band(verdict.grade);
                let flagged = counted
                    .and_then(|r| r.flagged)
                    .map(grade_band)
                    .unwrap_or(Band::None);
                (Some(current.max(flagged)), Some(current))
            }
            None => (None, None),
        };
        let (signals, more_signals) = signal_views(verdict);
        let mut named: BTreeMap<&str, Vec<DeviceEvidence>> = BTreeMap::new();
        for event in verdict
            .map(|v| v.device_evidence.as_slice())
            .unwrap_or_default()
        {
            if event.at.saturating_mul(1_000_000) <= frame.as_of.micros() {
                named
                    .entry(&event.device_mac)
                    .or_default()
                    .push(event.clone());
            }
        }
        let severity = peak.unwrap_or(Band::None);
        let all_impacted: Vec<ImpactedDevice> = named
            .into_iter()
            .map(|(mac, events)| {
                let deployed = deployment.device(mac);
                ImpactedDevice {
                    mac: mac.to_string(),
                    severity,
                    events,
                    deployment: deployed.map(|d| d.state),
                    deployment_precondition: deployed.map(|d| d.precondition),
                }
            })
            .collect();
        impacted.extend(
            all_impacted
                .iter()
                .map(|d| (d.mac.clone(), key.clone(), d.severity)),
        );
        let more_impacted = all_impacted.len().saturating_sub(LISTED_DEVICES);
        sites.push(SiteOutage {
            site_id: key.clone(),
            state,
            evaluation_id: record.map(|r| r.evaluation_id.clone()),
            checks_run: counted.map_or(0, |r| r.checks),
            pushed_at: counted.and_then(|r| r.pushed_at),
            grade: verdict.map(|v| v.grade),
            flagged: counted.and_then(|r| r.flagged),
            flagged_at: counted.and_then(|r| r.flagged_at),
            recovered_at: counted
                .and_then(|r| r.recovered_at)
                .filter(|at| *at <= frame.as_of),
            overlapping: verdict.is_some_and(|v| v.overlapping),
            last_error: counted.and_then(|r| r.last_error.clone()),
            peak,
            current,
            status: device_status(&site_statuses),
            checks,
            signals,
            more_signals,
            received: counted.map_or(0, |r| r.devices.len()),
            devices: device_counts,
            impacted: all_impacted.into_iter().take(LISTED_DEVICES).collect(),
            more_impacted,
        });
    }

    let mut statuses = IndexMap::new();
    let mut monitoring_reach = IndexMap::new();
    for obligation in ledger
        .obligations
        .iter()
        .filter(|o| o.kind == ObligationKind::Monitoring)
    {
        let units: Vec<Option<String>> = sites_in_order(
            reach
                .get(&obligation.id)
                .map(|macs| {
                    macs.iter()
                        .map(|mac| selections[mac.as_str()].site_id.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        );
        // A target names one device or one site, so the devices it reaches share one site and one answer.
        let status = units
            .first()
            .and_then(|unit| per_site.get(&(unit.clone(), obligation.id.clone())))
            .cloned()
            .unwrap_or_else(|| unsatisfied(NO_DEVICE_REASON));
        statuses.insert(obligation.id.clone(), status);
        monitoring_reach.insert(obligation.id.clone(), units);
    }

    let peak = sites
        .iter()
        .filter_map(|s| s.peak)
        .max()
        .unwrap_or(Band::None);
    let current = sites
        .iter()
        .filter_map(|s| s.current)
        .max()
        .unwrap_or(Band::None);
    let mut texts: Vec<String> = Vec::new();
    if expected.is_empty() {
        texts.push(NO_EXPECTED_DEVICES_GAP.to_string());
    }
    texts.extend(GAP_ORDER.iter().filter_map(|gap| {
        let named = gaps.get(gap).filter(|sites| !sites.is_empty())?;
        let mut listed = named
            .iter()
            .take(LISTED_SITES)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = named.len().saturating_sub(LISTED_SITES);
        if more > 0 {
            listed.push_str(&format!(" and {more} more"));
        }
        Some(format!("{gap} at {} site(s): {listed}", named.len()))
    }));
    impacted.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    OutageReplay {
        sites,
        statuses,
        reach: monitoring_reach,
        impacted,
        peak,
        current,
        gaps: texts,
    }
}

/// Known sites in order, then the unknown one.
fn sites_in_order(keys: impl IntoIterator<Item = Option<String>>) -> Vec<Option<String>> {
    let unique: BTreeSet<(bool, Option<String>)> =
        keys.into_iter().map(|key| (key.is_none(), key)).collect();
    unique.into_iter().map(|(_, key)| key).collect()
}

/// Each row device a plug-in obligation reaches with what it asks, and the row devices each obligation reaches.
fn selections(ledger: &Ledger) -> (BTreeMap<String, Selection>, IndexMap<String, Vec<String>>) {
    let devices = RowDevices::of(ledger);
    let mut selections: BTreeMap<String, Selection> = BTreeMap::new();
    let mut reach = IndexMap::new();
    for obligation in ledger.obligations.iter().filter(|o| o.owner != CORE_OWNER) {
        let reached = devices.reached_by(&obligation.target);
        for mac in &reached {
            let selection = selections.entry(mac.clone()).or_default();
            selection.site_id = devices.targets().get(mac).and_then(|t| t.site_id.clone());
            if let (ObligationKind::Monitoring, Some(metric), Some(policy)) =
                (obligation.kind, &obligation.metric, obligation.empty_policy)
            {
                selection
                    .checks
                    .entry(metric.clone())
                    .or_default()
                    .push((obligation.id.clone(), policy));
            }
        }
        reach.insert(obligation.id.clone(), reached);
    }
    (selections, reach)
}

fn signal_views(verdict: Option<&Verdict>) -> (Vec<SignalView>, Counts) {
    let mut views: Vec<SignalView> = verdict
        .map(|v| v.signals.iter().map(signal_view).collect())
        .unwrap_or_default();
    // Most alarming first; ties keep the verdict's order.
    views.sort_by_key(|view| view.grade);
    let mut more = Counts::new();
    for view in views.iter().skip(LISTED_SIGNALS) {
        *more.entry(grade_name(view.grade).to_string()).or_default() += 1;
    }
    views.truncate(LISTED_SIGNALS);
    (views, more)
}

fn signal_view(signal: &SignalVerdict) -> SignalView {
    let with = |outcome: Outcome| -> Vec<Test> {
        signal
            .tests
            .iter()
            .filter(|(_, o)| *o == outcome)
            .map(|(test, _)| *test)
            .collect()
    };
    SignalView {
        item: signal.item,
        metric: signal.metric.clone(),
        grade: signal.grade,
        before: signal.before,
        after: signal.after,
        failed: with(Outcome::Failed),
        not_measured: with(Outcome::NotMeasured),
        classifier: signal.classifier.clone(),
        error: signal.error.clone(),
    }
}

pub fn grade_name(grade: Grade) -> &'static str {
    match grade {
        Grade::Likely => "likely",
        Grade::Possibly => "possibly",
        Grade::ExpectedEffect => "expected_effect",
        Grade::Unrelated => "unrelated",
        Grade::NoImpact => "no_impact",
        Grade::NotEnoughData => "not_enough_data",
        Grade::NotMonitored => "not_monitored",
    }
}

fn unsatisfied(reason: &str) -> ObligationStatus {
    ObligationStatus::unsatisfied(bounded_reason(reason))
}

fn not_exercised() -> ObligationStatus {
    ObligationStatus {
        status: StatusValue::NotExercised,
        reason: None,
        evidence_ids: Vec::new(),
    }
}

fn device_status(values: &[StatusValue]) -> DeviceStatus {
    if values.is_empty() {
        DeviceStatus::NoChecks
    } else if values.contains(&StatusValue::Unsatisfied) {
        DeviceStatus::Unsatisfied
    } else if values.iter().all(|v| *v == StatusValue::NotExercised) {
        DeviceStatus::NotExercised
    } else {
        DeviceStatus::Satisfied
    }
}

// Evidence ------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct OutageEvidence {
    items: Vec<Evidence>,
    digest: Option<Evidence>,
}

/// Record full site items in priority order within the monitoring budget, then one digest counting the rest, and
/// conclude with every status and impacted device citing its sites' items.
///
/// Priority: a peak of warning or above (worst first), then sites with an unsatisfied check, then the rest. Statuses
/// are the replay's own: the budget decides what is shown, never coverage.
pub fn record_outages(
    replay: &OutageReplay,
    frame: &ReplayFrame,
    registry: &mut EvidenceRegistry,
) -> Result<Conclusion, RecordError> {
    let view = bounded(
        replay.sites.clone(),
        MONITORING_EVIDENCE_BUDGET,
        priority,
        category,
        |kept, omitted| OutageEvidence {
            items: kept.iter().map(|site| site_item(site, frame)).collect(),
            digest: (!omitted.is_empty()).then(|| digest(omitted, frame)),
        },
    )?;
    let mut cited: BTreeMap<Option<String>, String> = BTreeMap::new();
    for item in view.items {
        let site = item.scope.site_ids.first().cloned();
        let id = registry.reserve("monitoring")?;
        cited.insert(site, registry.record(Evidence { id, ..item })?.id);
    }
    if let Some(item) = view.digest {
        let id = registry.reserve("monitoring")?;
        let id = registry.record(Evidence { id, ..item })?.id;
        for site in &replay.sites {
            cited
                .entry(site.site_id.clone())
                .or_insert_with(|| id.clone());
        }
    }
    // A status or an impacted device has one site, so it cites one item.
    let evidence_ids = |sites: &[Option<String>]| -> Vec<String> {
        sites
            .iter()
            .filter_map(|site| cited.get(site).cloned())
            .collect()
    };
    Ok(Conclusion {
        statuses: replay
            .statuses
            .iter()
            .map(|(id, status)| {
                let mut status = status.clone();
                status.evidence_ids =
                    evidence_ids(replay.reach.get(id).map(Vec::as_slice).unwrap_or_default());
                (id.clone(), status)
            })
            .collect(),
        peak: replay.peak,
        current: replay.current,
        findings: Vec::new(),
        impacted_devices: replay
            .impacted
            .iter()
            .map(|(mac, site, severity)| DeviceImpact {
                mac: mac.clone(),
                severity: *severity,
                evidence_ids: evidence_ids(std::slice::from_ref(site)),
            })
            .collect(),
        gaps: replay.gaps.clone(),
    })
}

fn priority(site: &SiteOutage) -> (i64, bool, bool, Option<String>) {
    let rank = site.peak.unwrap_or(Band::None);
    let alarming = if rank >= Band::Warning {
        -(rank.rank() as i64)
    } else {
        0
    };
    (
        alarming,
        site.status != DeviceStatus::Unsatisfied,
        site.site_id.is_none(),
        site.site_id.clone(),
    )
}

fn category(site: &SiteOutage) -> String {
    let peak = site.peak.map_or("unassessed", Band::as_str);
    format!("{}:{peak}", site.status.as_str())
}

fn window(frame: &ReplayFrame) -> Option<EvidenceWindow> {
    let start = frame.anchor.changed_at;
    (start <= frame.as_of).then_some(EvidenceWindow {
        start,
        end: frame.as_of,
    })
}

fn site_item(site: &SiteOutage, frame: &ReplayFrame) -> Evidence {
    let payload = match serde_json::to_value(site) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    };
    Evidence {
        id: WIDEST_EVIDENCE_ID.to_string(),
        source: "monitoring".to_string(),
        kind: EvidenceKind::ServiceHealth,
        title: match &site.site_id {
            Some(id) => format!("Outage evaluation at site {id}"),
            None => "Devices with an unknown site".to_string(),
        },
        captured_at: frame.as_of,
        window: window(frame),
        scope: EvidenceScope {
            site_ids: site.site_id.iter().cloned().collect(),
            device_macs: site.impacted.iter().map(|d| d.mac.clone()).collect(),
        },
        collection: if site.state == SiteState::Final && site.grade.is_some() {
            EvidenceCollection::Complete
        } else {
            EvidenceCollection::Partial
        },
        representation: EvidenceRepresentation::Full,
        payload,
        detail: String::new(),
    }
}

fn digest(counts: &Counts, frame: &ReplayFrame) -> Evidence {
    let mut payload = Map::new();
    payload.insert(
        "sites".to_string(),
        serde_json::to_value(counts).unwrap_or_default(),
    );
    Evidence {
        id: WIDEST_EVIDENCE_ID.to_string(),
        source: "monitoring".to_string(),
        kind: EvidenceKind::ServiceHealth,
        title: "Outage evaluation digest".to_string(),
        captured_at: frame.as_of,
        window: window(frame),
        scope: EvidenceScope::default(),
        collection: EvidenceCollection::Complete,
        representation: EvidenceRepresentation::Digest,
        payload,
        detail:
            "Sites beyond the monitoring evidence budget, counted by check status and peak severity"
                .to_string(),
    }
}
