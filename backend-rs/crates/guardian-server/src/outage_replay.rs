//! Replay the redesigned outage detection over past changes, to calibrate its thresholds (`guardian outage-replay`).
//!
//! Python stores the same change groups, object versions and device events this backend does, so the replay can read
//! Python's own database. For each change and site it runs the evaluation's checks at the instants the job would
//! have, each seeing only what had been received by then, reads the SLEs Mist still keeps for those instants, and
//! grades them. It writes nothing: the service token is decrypted without re-sealing it, and Mist is only read. The
//! measurements can be kept in a local file, so other thresholds can be tried without reading Mist again.
//!
//! Each row also carries Python's verdict for the same change and site, the worst severity of its monitoring sessions
//! there, so the two can be compared.

use crate::capture::db_error;
use crate::outage_evaluation::{Evaluator, Gathered, Step};
use crate::outage_reads::SleReads;
use bson::{DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::PyError;
use guardian_core::change_scope::Effect;
use guardian_core::outage_verdict::{
    DeviceEvidence, Grade, Outcome, SignalMeasurement, Test, Thresholds, Unmonitored, Verdict,
};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::webhook::AuditChangeGroup;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Checks one evaluation may run at most, a bound on a schedule that always ends.
const MAX_CHECKS: usize = 50;

/// Which changes to replay, and with which thresholds.
#[derive(Debug, Clone)]
pub struct ReplayOptions {
    /// Changes recorded from `since` until `until`.
    pub since: DateTime,
    pub until: DateTime,
    /// One organization's Mist id; all organizations when none.
    pub organization: Option<String>,
    pub thresholds: Thresholds,
}

/// Measurements already read, by change, site and check instant.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementCache {
    pub entries: BTreeMap<String, Vec<SignalMeasurement>>,
}

impl MeasurementCache {
    fn key(audit_id: &str, site: &str, at: i64) -> String {
        format!("{audit_id}|{site}|{at}")
    }

    /// The cache kept in `path`, or an empty one when the file does not exist yet.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        std::fs::write(path, serde_json::to_vec(self)?)?;
        Ok(())
    }
}

/// One check of a replayed evaluation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReplayCheck {
    /// Seconds after the push.
    pub after_push: i64,
    pub grade: Grade,
}

/// One signal of the final verdict, with the tests that held it back.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReplaySignal {
    pub metric: String,
    pub grade: Grade,
    pub before: Option<f64>,
    pub after: Option<f64>,
    pub failed: Vec<Test>,
    pub not_measured: Vec<Test>,
    pub classifier: Option<String>,
}

/// One change at one site.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReplayRow {
    pub audit_id: String,
    pub site_id: String,
    pub occurred_at: i64,
    pub pushed_at: i64,
    pub devices: usize,
    pub effects: Vec<Effect>,
    pub checks: Vec<ReplayCheck>,
    /// The final verdict's grade; none when no check could run before the evaluation gave up.
    pub grade: Option<Grade>,
    pub signals: Vec<ReplaySignal>,
    pub evidence: Vec<DeviceEvidence>,
    pub overlapping: bool,
    /// Why the change is not monitored, when it is not.
    pub unmonitored: Option<Unmonitored>,
    /// Why measurements are missing, deduplicated.
    pub errors: Vec<String>,
    /// The worst severity of Python's monitoring sessions for the change at the site, when it monitored any.
    pub python: Option<String>,
}

/// Every replayed row, and how the grades compare with Python's verdicts.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReplayReport {
    pub rows: Vec<ReplayRow>,
    /// Rows per final grade.
    pub grades: BTreeMap<String, usize>,
    /// Rows per Python severity, then per final grade.
    pub versus_python: BTreeMap<String, BTreeMap<String, usize>>,
}

fn name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        _ => "none".to_string(),
    }
}

fn signals(verdict: &Verdict) -> Vec<ReplaySignal> {
    verdict
        .signals
        .iter()
        .map(|s| ReplaySignal {
            metric: s.metric.clone(),
            grade: s.grade,
            before: s.before,
            after: s.after,
            failed: s
                .tests
                .iter()
                .filter(|(_, o)| *o == Outcome::Failed)
                .map(|(t, _)| *t)
                .collect(),
            not_measured: s
                .tests
                .iter()
                .filter(|(_, o)| *o == Outcome::NotMeasured)
                .map(|(t, _)| *t)
                .collect(),
            classifier: s.classifier.clone(),
        })
        .collect()
}

/// A measurement for every watched signal, each failed with `error`.
fn failed(gathered: &Gathered, error: &str) -> Vec<SignalMeasurement> {
    gathered
        .scope
        .iter()
        .enumerate()
        .flat_map(|(item, scope)| {
            scope.signals.iter().map(move |s| SignalMeasurement {
                item,
                metric: s.metric.to_string(),
                error: Some(error.to_string()),
                ..SignalMeasurement::default()
            })
        })
        .collect()
}

const SEVERITIES: [&str; 4] = ["none", "info", "warning", "critical"];

/// The worst severity among Python's monitoring sessions for a change at a site.
async fn python_verdict(
    evaluator: &Evaluator,
    group: &AuditChangeGroup,
    site: &str,
) -> Result<Option<String>, PyError> {
    let sessions: Vec<Document> = evaluator
        .store
        .raw("monitoring_sessions")
        .find(doc! { "organization_id": group.organization_id, "audit_ids": &group.audit_id, "site_id": site })
        .projection(doc! { "impact_severity": 1 })
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    Ok(sessions
        .iter()
        .map(|s| s.get_str("impact_severity").unwrap_or("none"))
        .max_by_key(|severity| SEVERITIES.iter().position(|s| s == severity))
        .map(str::to_string))
}

/// Replay one change at one site.
async fn replay_site(
    evaluator: &Evaluator,
    organization: &Organization,
    reads: &Result<SleReads, String>,
    group: &AuditChangeGroup,
    site: &str,
    thresholds: Thresholds,
    cache: &mut MeasurementCache,
) -> Result<ReplayRow, PyError> {
    let schedule = evaluator.schedule;
    let changed_at = group
        .occurred_at
        .unwrap_or(group.created_at)
        .timestamp_millis()
        .div_euclid(1000);
    let give_up_at = changed_at + schedule.give_up_after;
    let mut at = changed_at + schedule.first_check;
    let mut previous: Option<Verdict> = None;
    let mut checks = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut latest: Option<Gathered> = None;
    for _ in 0..MAX_CHECKS {
        let gathered = latest.insert(evaluator.gather(organization, group, site, at).await?);
        match schedule.step(at, gathered.pushed_at, give_up_at) {
            Step::Wait { next, last } => {
                if last {
                    break;
                }
                at = next;
            }
            Step::Check { last, next } => {
                let key = MeasurementCache::key(&group.audit_id, site, at);
                let measurements = match cache.entries.get(&key) {
                    Some(cached) => cached.clone(),
                    None => {
                        let measured = match reads {
                            Ok(reads) => evaluator.measure(reads, site, gathered, at).await,
                            Err(error) => failed(gathered, error),
                        };
                        cache.entries.insert(key, measured.clone());
                        measured
                    }
                };
                for error in measurements.iter().filter_map(|m| m.error.as_ref()) {
                    if !errors.contains(error) {
                        errors.push(error.clone());
                    }
                }
                let verdict =
                    evaluator.grade(gathered, &measurements, at, previous.as_ref(), thresholds);
                checks.push(ReplayCheck {
                    after_push: at - gathered.pushed_at,
                    grade: verdict.grade,
                });
                previous = Some(verdict);
                if last {
                    break;
                }
                at = next;
            }
        }
    }
    let python = python_verdict(evaluator, group, site).await?;
    let gathered = latest.expect("the loop reads at least once");
    Ok(ReplayRow {
        audit_id: group.audit_id.clone(),
        site_id: site.to_string(),
        occurred_at: changed_at,
        pushed_at: gathered.pushed_at,
        devices: gathered.devices.len(),
        effects: gathered.scope.iter().map(|i| i.effect).collect(),
        checks,
        grade: previous.as_ref().map(|v| v.grade),
        signals: previous.as_ref().map(signals).unwrap_or_default(),
        evidence: previous
            .as_ref()
            .map(|v| v.device_evidence.clone())
            .unwrap_or_default(),
        overlapping: previous.as_ref().is_some_and(|v| v.overlapping),
        unmonitored: previous.as_ref().and_then(|v| v.unmonitored),
        errors,
        python,
    })
}

/// Replay every change in the window, oldest first.
pub async fn replay(
    evaluator: &Evaluator,
    options: &ReplayOptions,
    cache: &mut MeasurementCache,
) -> Result<ReplayReport, PyError> {
    let mut organizations = doc! {};
    if let Some(mist_id) = &options.organization {
        organizations.insert("mist_org_id", mist_id);
    }
    let organizations: Vec<Organization> = evaluator
        .store
        .collection::<Organization>()
        .find(organizations)
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    let mut rows = Vec::new();
    for organization in &organizations {
        let reads = evaluator.reads(organization);
        let groups: Vec<AuditChangeGroup> = evaluator
            .store
            .collection::<AuditChangeGroup>()
            .find(doc! {
                "organization_id": organization.id,
                "created_at": { "$gte": options.since, "$lt": options.until },
            })
            .sort(doc! { "created_at": 1 })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        for group in &groups {
            for site in evaluator.sites(group).await? {
                rows.push(
                    replay_site(
                        evaluator,
                        organization,
                        &reads,
                        group,
                        &site,
                        options.thresholds,
                        cache,
                    )
                    .await?,
                );
            }
        }
    }
    let mut grades: BTreeMap<String, usize> = BTreeMap::new();
    let mut versus_python: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for row in &rows {
        let grade = row
            .grade
            .map_or_else(|| "not_checked".to_string(), |g| name(&g));
        *grades.entry(grade.clone()).or_default() += 1;
        let python = row
            .python
            .clone()
            .unwrap_or_else(|| "not_monitored".to_string());
        *versus_python
            .entry(python)
            .or_default()
            .entry(grade)
            .or_default() += 1;
    }
    Ok(ReplayReport {
        rows,
        grades,
        versus_python,
    })
}

impl ReplayReport {
    /// The report as text: grades, the comparison with Python, then each change graded likely or possibly.
    pub fn render(&self) -> String {
        let mut out = format!(
            "{} change-site pairs replayed\n\ngrades:\n",
            self.rows.len()
        );
        for (grade, count) in &self.grades {
            out.push_str(&format!("  {grade:<16} {count}\n"));
        }
        // Not monitored covers two different things: say how many of each.
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        for reason in self.rows.iter().filter_map(|r| r.unmonitored) {
            *reasons.entry(name(&reason)).or_default() += 1;
        }
        if !reasons.is_empty() {
            let cells: Vec<String> = reasons.iter().map(|(r, n)| format!("{r} {n}")).collect();
            out.push_str(&format!("  not monitored because: {}\n", cells.join(", ")));
        }
        out.push_str("\nPython's verdict -> new grade:\n");
        for (python, grades) in &self.versus_python {
            let cells: Vec<String> = grades.iter().map(|(g, n)| format!("{g} {n}")).collect();
            out.push_str(&format!("  {python:<16} {}\n", cells.join(", ")));
        }
        let flagged: Vec<&ReplayRow> = self
            .rows
            .iter()
            .filter(|r| matches!(r.grade, Some(Grade::Likely | Grade::Possibly)))
            .collect();
        if !flagged.is_empty() {
            out.push_str("\nlikely or possibly related:\n");
        }
        for row in flagged {
            let signals: Vec<String> = row
                .signals
                .iter()
                .filter(|s| matches!(s.grade, Grade::Likely | Grade::Possibly))
                .map(|s| {
                    let failed: Vec<String> = s.failed.iter().map(name).collect();
                    format!(
                        "{} {}{}",
                        s.metric,
                        name(&s.grade),
                        if failed.is_empty() {
                            String::new()
                        } else {
                            format!(" (failed: {})", failed.join(", "))
                        }
                    )
                })
                .collect();
            let evidence: Vec<String> = row
                .evidence
                .iter()
                .map(|e| format!("{} {}", e.event_type, e.device_mac))
                .collect();
            out.push_str(&format!(
                "  {} at {}: {} (Python: {}){}{}\n",
                row.audit_id,
                row.site_id,
                row.grade.map(|g| name(&g)).unwrap_or_default(),
                row.python.as_deref().unwrap_or("not monitored"),
                if signals.is_empty() {
                    String::new()
                } else {
                    format!("; {}", signals.join("; "))
                },
                if evidence.is_empty() {
                    String::new()
                } else {
                    format!("; evidence: {}", evidence.join(", "))
                },
            ));
        }
        out
    }
}
