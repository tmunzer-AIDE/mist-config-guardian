//! Impact evidence and assessment (`services/impact_evidence.py`, `services/impact_analysis.py`) and the recovery
//! of configuration failures a later success closed (`services/monitoring_recovery.py`).
//!
//! The change list and the change detail re-read monitoring sessions through these rules, so a cached verdict built
//! on a zero percentage without sampled traffic, or on a failure that has since been followed by success, is
//! corrected on read without changing the stored session. Monitoring itself (phase 5) will write with them.

use bson::DateTime;
use guardian_store::documents::monitoring::{
    DeviceStateFinding, EvidenceCoverage, EvidenceState, ImpactAssessment, ImpactSeverity,
    MetricEvidence, MonitoringIncident, MonitoringSession, MonitoringTimelineEvent, RelevanceMode,
    RelevancePlan, SleObservation,
};
use indexmap::IndexMap;
use std::collections::BTreeSet;

pub const WARNING_THRESHOLD: f64 = 10.0;
pub const CRITICAL_THRESHOLD: f64 = 25.0;

/// Python's `round(value, digits)`: the correctly rounded decimal, ties to even, read back as a float.
pub fn py_round(value: f64, digits: usize) -> f64 {
    if !value.is_finite() {
        return value;
    }
    format!("{value:.digits$}").parse().unwrap_or(value)
}

/// `_SEVERITY_RANK`.
pub fn severity_rank(severity: ImpactSeverity) -> u8 {
    match severity {
        ImpactSeverity::None => 0,
        ImpactSeverity::Info => 1,
        ImpactSeverity::Warning => 2,
        ImpactSeverity::Critical => 3,
    }
}

/// `worst_severity`: the highest in the collection, none when it is empty.
pub fn worst_severity(values: impl IntoIterator<Item = ImpactSeverity>) -> ImpactSeverity {
    values
        .into_iter()
        .fold(None, |worst: Option<ImpactSeverity>, item| match worst {
            Some(current) if severity_rank(current) >= severity_rank(item) => Some(current),
            _ => Some(item),
        })
        .unwrap_or(ImpactSeverity::None)
}

pub fn impacting(severity: ImpactSeverity) -> bool {
    matches!(severity, ImpactSeverity::Warning | ImpactSeverity::Critical)
}

/// `metric_errors`: per-metric errors, the older `<metric>: <error>` collector form first.
pub fn metric_errors(observation: Option<&SleObservation>) -> IndexMap<String, String> {
    let Some(observation) = observation else {
        return IndexMap::new();
    };
    let mut errors = IndexMap::new();
    for error in &observation.errors {
        if let Some((name, _)) = error.split_once(": ")
            && name != "metric discovery"
            && !name.is_empty()
            && !name.chars().any(char::is_whitespace)
        {
            errors.insert(name.to_string(), error.clone());
        }
    }
    for (name, error) in &observation.metric_errors {
        errors.insert(name.clone(), error.clone());
    }
    errors
}

fn names(observation: Option<&SleObservation>) -> BTreeSet<String> {
    let Some(observation) = observation else {
        return BTreeSet::new();
    };
    let mut names: BTreeSet<String> = observation.values.keys().cloned().collect();
    names.extend(observation.no_data.iter().cloned());
    names.extend(observation.requested_metrics.iter().cloned());
    names.extend(observation.metric_states.keys().cloned());
    names.extend(metric_errors(Some(observation)).into_keys());
    names
}

fn state(observation: Option<&SleObservation>, name: &str) -> EvidenceState {
    let Some(observation) = observation else {
        return EvidenceState::Pending;
    };
    if metric_errors(Some(observation)).contains_key(name) {
        return EvidenceState::Error;
    }
    let samples = observation.sample_counts.get(name).copied();
    if observation.no_data.iter().any(|n| n == name) || samples == Some(0.0) {
        return EvidenceState::NoData;
    }
    if observation.values.get(name) == Some(&0.0) && samples.unwrap_or(0.0) <= 0.0 {
        return EvidenceState::Missing;
    }
    if let Some(state) = observation.metric_states.get(name) {
        return if *state == EvidenceState::Measured && !observation.values.contains_key(name) {
            EvidenceState::Missing
        } else {
            *state
        };
    }
    if observation.values.contains_key(name) {
        return EvidenceState::Measured;
    }
    EvidenceState::Missing
}

pub fn same_scope(baseline: Option<&SleObservation>, latest: Option<&SleObservation>) -> bool {
    match (baseline, latest) {
        (Some(b), Some(l)) => b.scope == l.scope && b.scope_id == l.scope_id,
        _ => false,
    }
}

/// `evidence_rows`: one row per metric either side names or the plan selects, sorted by name.
pub fn evidence_rows(
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
    plan: &RelevancePlan,
) -> Vec<MetricEvidence> {
    let comparable_scope = same_scope(baseline, latest);
    let mut all = names(baseline);
    all.extend(names(latest));
    all.extend(plan.metrics.iter().cloned());
    let baseline_errors = metric_errors(baseline);
    let latest_errors = metric_errors(latest);
    all.into_iter()
        .map(|name| {
            let before = state(baseline, &name);
            let after = state(latest, &name);
            let old = baseline
                .filter(|_| before == EvidenceState::Measured)
                .and_then(|b| b.values.get(&name).copied());
            let new = latest
                .filter(|_| after == EvidenceState::Measured)
                .and_then(|l| l.values.get(&name).copied());
            let comparable = comparable_scope && old.is_some() && new.is_some();
            let delta = match (comparable, old, new) {
                (true, Some(old), Some(new)) => Some(py_round(new - old, 2)),
                _ => None,
            };
            MetricEvidence {
                selected: plan.mode == RelevanceMode::LegacyAll || plan.metrics.contains(&name),
                baseline_error: baseline_errors.get(&name).cloned(),
                latest_error: latest_errors.get(&name).cloned(),
                name,
                baseline: old,
                latest: new,
                delta,
                baseline_state: before,
                latest_state: after,
                comparable,
            }
        })
        .collect()
}

/// `collection_errors`: every error each side recorded, once, labelled with its side.
pub fn collection_errors(
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (label, observation) in [("Baseline", baseline), ("Latest", latest)] {
        let Some(observation) = observation else {
            continue;
        };
        let mut seen: Vec<&String> = Vec::new();
        for error in observation
            .errors
            .iter()
            .chain(observation.metric_errors.values())
        {
            if !seen.contains(&error) {
                seen.push(error);
            }
        }
        out.extend(seen.into_iter().map(|error| format!("{label}: {error}")));
    }
    out
}

/// `evidence_coverage`.
pub fn evidence_coverage(
    rows: &[MetricEvidence],
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
    plan: &RelevancePlan,
) -> EvidenceCoverage {
    let selected: Vec<&MetricEvidence> = rows.iter().filter(|row| row.selected).collect();
    if selected.is_empty() {
        return if plan.mode == RelevanceMode::Selected && plan.metrics.is_empty() {
            EvidenceCoverage::NotApplicable
        } else {
            EvidenceCoverage::Insufficient
        };
    }
    if !same_scope(baseline, latest) {
        return EvidenceCoverage::Insufficient;
    }
    let sampled = selected.iter().any(|row| row.comparable);
    let usable =
        |state: EvidenceState| matches!(state, EvidenceState::Measured | EvidenceState::NoData);
    let mut failures = selected
        .iter()
        .any(|row| !usable(row.baseline_state) || !usable(row.latest_state));
    for observation in [baseline, latest].into_iter().flatten() {
        let known = metric_errors(Some(observation));
        let excluded: Vec<&String> = known
            .iter()
            .filter(|(name, _)| !plan.metrics.contains(name))
            .map(|(_, error)| error)
            .collect();
        failures |= observation
            .errors
            .iter()
            .any(|error| plan.mode == RelevanceMode::LegacyAll || !excluded.contains(&error));
    }
    if !sampled {
        return EvidenceCoverage::Insufficient;
    }
    if failures {
        EvidenceCoverage::Partial
    } else {
        EvidenceCoverage::Complete
    }
}

fn deltas_of(rows: &[MetricEvidence], selected_only: bool) -> IndexMap<String, f64> {
    rows.iter()
        .filter(|row| !selected_only || row.selected)
        .filter_map(|row| row.delta.map(|delta| (row.name.clone(), delta)))
        .collect()
}

/// `legacy_assessment`: the single compatibility projection for sessions stored before assessments were.
pub fn legacy_assessment(
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
    severity: ImpactSeverity,
    summary: Option<&str>,
    incident_types: Vec<String>,
    device_findings: Vec<String>,
) -> ImpactAssessment {
    let plan = RelevancePlan::legacy_all();
    let rows = evidence_rows(baseline, latest, &plan);
    let coverage = evidence_coverage(&rows, baseline, latest, &plan);
    let mut severity = severity;
    let mut summary = summary.map(str::to_string);
    let degraded = rows
        .iter()
        .any(|row| row.delta.is_some_and(|delta| delta <= -WARNING_THRESHOLD));
    if severity == ImpactSeverity::None && (coverage != EvidenceCoverage::Complete || degraded) {
        severity = ImpactSeverity::Info;
        summary = Some(
            "Legacy assessment has insufficient comparable evidence for a healthy verdict.".into(),
        );
    }
    let result = ImpactAssessment {
        version: 1,
        evaluated_at: DateTime::now(),
        plan,
        severity,
        summary: summary
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Waiting for comparable evidence".into()),
        coverage,
        metric_deltas: deltas_of(&rows, false),
        metrics: rows,
        collection_errors: collection_errors(baseline, latest),
        degraded_metrics: Vec::new(),
        incident_types,
        device_findings,
    };
    repaired_zero_evidence(&result, baseline, latest, false).unwrap_or(result)
}

/// `has_unverified_zero`: a zero percentage with no sampled traffic behind it.
pub fn has_unverified_zero(observation: Option<&SleObservation>) -> bool {
    observation.is_some_and(|observation| {
        observation.values.iter().any(|(name, value)| {
            *value == 0.0 && observation.sample_counts.get(name).copied().unwrap_or(0.0) <= 0.0
        })
    })
}

/// `validate_zero_evidence` when it changes something: `None` where Python returns the assessment it was given.
pub fn repaired_zero_evidence(
    assessment: &ImpactAssessment,
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
    cached: bool,
) -> Option<ImpactAssessment> {
    if !(has_unverified_zero(baseline) || has_unverified_zero(latest)) {
        return None;
    }
    if cached
        && !assessment
            .metrics
            .iter()
            .any(|row| row.baseline == Some(0.0) || row.latest == Some(0.0))
    {
        return None;
    }
    let rows = evidence_rows(baseline, latest, &assessment.plan);
    let deltas = deltas_of(&rows, true);
    let coverage = evidence_coverage(&rows, baseline, latest, &assessment.plan);
    let severity =
        if !assessment.incident_types.is_empty() || !assessment.device_findings.is_empty() {
            assessment.severity
        } else if deltas.values().any(|delta| *delta <= -CRITICAL_THRESHOLD) {
            ImpactSeverity::Critical
        } else if deltas.values().any(|delta| *delta <= -WARNING_THRESHOLD) {
            ImpactSeverity::Warning
        } else if coverage == EvidenceCoverage::Complete {
            ImpactSeverity::None
        } else {
            ImpactSeverity::Info
        };
    let mut degraded: Vec<String> = deltas
        .iter()
        .filter(|(_, delta)| **delta <= -WARNING_THRESHOLD)
        .map(|(name, _)| name.clone())
        .collect();
    degraded.sort();
    let tail = if impacting(severity) {
        "Other recorded evidence still shows degradation."
    } else {
        "Network degradation is not established by those values."
    };
    let mut repaired = assessment.clone();
    repaired.metrics = rows;
    repaired.metric_deltas = deltas;
    repaired.coverage = coverage;
    repaired.severity = severity;
    repaired.degraded_metrics = degraded;
    repaired.summary =
        format!("Zero SLE percentages without sampled-traffic evidence are unavailable. {tail}");
    Some(repaired)
}

/// `validate_zero_evidence`: a cached numeric verdict repaired when it rests on an unverified zero.
pub fn validate_zero_evidence(
    assessment: &ImpactAssessment,
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
) -> ImpactAssessment {
    repaired_zero_evidence(assessment, baseline, latest, true).unwrap_or_else(|| assessment.clone())
}

/// `assess_impact`: impact classified from SLE deltas, unresolved incidents and operational findings.
pub fn assess_impact(
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
    incidents: &[MonitoringIncident],
    relevance_plan: Option<&RelevancePlan>,
    device_findings: &[DeviceStateFinding],
) -> ImpactAssessment {
    let plan = relevance_plan
        .cloned()
        .unwrap_or_else(RelevancePlan::legacy_all);
    let legacy = plan.mode == RelevanceMode::LegacyAll;
    let rows = evidence_rows(baseline, latest, &plan);
    let coverage = evidence_coverage(&rows, baseline, latest, &plan);
    let deltas = deltas_of(&rows, true);
    let findings: Vec<&DeviceStateFinding> = device_findings
        .iter()
        .filter(|finding| legacy || plan.finding_kinds.contains(&finding.kind))
        .collect();
    let mut degraded: Vec<String> = deltas
        .iter()
        .filter(|(_, delta)| **delta <= -WARNING_THRESHOLD)
        .map(|(name, _)| name.clone())
        .collect();
    degraded.sort();
    let unresolved: Vec<&MonitoringIncident> = incidents
        .iter()
        .filter(|incident| {
            !incident.resolved && (legacy || plan.incident_types.contains(&incident.event_type))
        })
        .collect();
    let critical_incident = unresolved
        .iter()
        .any(|incident| incident.severity == ImpactSeverity::Critical);
    let critical_metric = deltas.values().any(|delta| *delta <= -CRITICAL_THRESHOLD);
    let severity = if critical_incident
        || critical_metric
        || findings.iter().any(|f| f.severity == "critical")
    {
        ImpactSeverity::Critical
    } else if !unresolved.is_empty() || !degraded.is_empty() || !findings.is_empty() {
        ImpactSeverity::Warning
    } else if !deltas.is_empty() && coverage == EvidenceCoverage::Complete {
        ImpactSeverity::None
    } else {
        ImpactSeverity::Info
    };
    let mut summary = match severity {
        ImpactSeverity::Critical => "Critical degradation detected after the configuration change.",
        ImpactSeverity::Warning => {
            "Potential negative impact detected after the configuration change."
        }
        ImpactSeverity::None => "No negative impact was detected during the monitoring window.",
        ImpactSeverity::Info => {
            "Insufficient SLE evidence to assess network health; this is not a healthy verdict."
        }
    }
    .to_string();
    if !findings.is_empty() {
        summary.push_str(&format!(
            " {} operational differences detected at the five-minute comparison.",
            findings.len()
        ));
    }
    if impacting(severity) && degraded.is_empty() {
        if unresolved
            .iter()
            .any(|incident| incident.event_type.ends_with("_CONFIG_FAILED"))
        {
            summary =
                "A configuration failure remains unresolved in this monitoring window.".into();
        } else if !unresolved.is_empty() {
            summary =
                "An unresolved device incident needs review in this monitoring window.".into();
        } else if !findings.is_empty() {
            summary = "Operational differences need review after the configuration change.".into();
        }
        if !findings.is_empty() && !unresolved.is_empty() {
            summary.push_str(&format!(
                " {} operational differences were also observed.",
                findings.len()
            ));
        }
    }
    let no_data = |o: Option<&SleObservation>| o.is_some_and(|o| !o.no_data.is_empty());
    if severity == ImpactSeverity::None && (no_data(baseline) || no_data(latest)) {
        summary
            .push_str(" Metrics with no sampled traffic were excluded from numeric comparisons.");
    }
    let mut incident_types: Vec<String> = unresolved.iter().map(|i| i.event_type.clone()).collect();
    incident_types.sort();
    ImpactAssessment {
        version: 1,
        evaluated_at: DateTime::now(),
        plan: plan.clone(),
        severity,
        summary,
        coverage,
        metrics: rows,
        collection_errors: collection_errors(baseline, latest),
        degraded_metrics: degraded,
        metric_deltas: deltas,
        incident_types,
        device_findings: findings.iter().map(|f| f.detail.clone()).collect(),
    }
}

/// `store_assessment`: the authoritative result and its scalar mirrors.
pub fn store_assessment(session: &mut MonitoringSession, assessment: ImpactAssessment) {
    session.impact_severity = assessment.severity;
    session.deterministic_summary = Some(assessment.summary.clone());
    session.degraded_metrics = assessment.degraded_metrics.clone();
    session.assessment = Some(assessment);
}

const SUCCESSES: &[(&str, &str)] = &[
    ("AP_CONFIG_FAILED", "AP_CONFIGURED"),
    ("SW_CONFIG_FAILED", "SW_CONFIGURED"),
    ("GW_CONFIG_FAILED", "GW_CONFIGURED"),
];

/// `recovered_incidents`: corrected copies only when a later, observed deployment succeeded.
pub fn recovered_incidents(
    incidents: &[MonitoringIncident],
    timeline: &[MonitoringTimelineEvent],
) -> Option<Vec<MonitoringIncident>> {
    let mut result = incidents.to_vec();
    let mut changed = false;
    for (failed, configured) in SUCCESSES {
        let indices: Vec<usize> = incidents
            .iter()
            .enumerate()
            .filter(|(_, incident)| incident.event_type == *failed)
            .map(|(index, _)| index)
            .collect();
        let failures: Vec<&MonitoringTimelineEvent> = timeline
            .iter()
            .filter(|e| e.event_type == *failed)
            .collect();
        let mut successes: Vec<DateTime> = timeline
            .iter()
            .filter(|e| e.event_type == *configured)
            .map(|e| e.occurred_at)
            .collect();
        successes.sort();
        for (position, &index) in indices.iter().enumerate() {
            let incident = &incidents[index];
            if incident.resolved {
                continue;
            }
            let occurred = if failures.len() == indices.len() {
                failures[position].occurred_at
            } else {
                incident.occurred_at
            };
            let Some(resolved) = successes.iter().copied().find(|at| *at > occurred) else {
                continue;
            };
            let mut fixed = incident.clone();
            fixed.occurred_at = occurred;
            fixed.resolved = true;
            fixed.resolved_at = Some(resolved);
            result[index] = fixed;
            changed = true;
        }
    }
    changed.then_some(result)
}

/// `reconciled_session` when it corrects something: the session with recovered incidents and a fresh assessment.
pub fn reconciled_session(session: &MonitoringSession) -> Option<MonitoringSession> {
    let incidents = recovered_incidents(&session.incidents, &session.timeline)?;
    let mut clean = session.clone();
    clean.incidents = incidents;
    let plan = clean
        .assessment
        .as_ref()
        .map_or_else(|| clean.relevance_plan.clone(), |a| a.plan.clone());
    let assessment = assess_impact(
        clean.baseline.as_ref(),
        clean.observations.last(),
        &clean.incidents,
        Some(&plan),
        &clean.device_findings,
    );
    store_assessment(&mut clean, assessment);
    Some(clean)
}

/// `validated_sessions`: each session as the change list reads it, and whether that differs from the stored one.
pub fn validated_sessions(sessions: &[MonitoringSession]) -> Vec<(MonitoringSession, bool)> {
    sessions
        .iter()
        .map(|original| {
            let (session, reconciled) = match reconciled_session(original) {
                Some(clean) => (clean, true),
                None => (original.clone(), false),
            };
            let latest = session.observations.last();
            let valid_cache = session.assessment.as_ref().is_some_and(|assessment| {
                repaired_zero_evidence(assessment, session.baseline.as_ref(), latest, true)
                    .is_none()
            });
            let zero = std::iter::once(session.baseline.as_ref())
                .chain(session.observations.iter().map(Some))
                .any(has_unverified_zero);
            if valid_cache || !zero {
                return (session, reconciled);
            }
            let plan = session
                .assessment
                .as_ref()
                .map_or_else(|| session.relevance_plan.clone(), |a| a.plan.clone());
            let samples: Vec<Option<&SleObservation>> = if session.observations.is_empty() {
                vec![None]
            } else {
                session.observations.iter().map(Some).collect()
            };
            let assessments: Vec<ImpactAssessment> = samples
                .into_iter()
                .map(|sample| {
                    assess_impact(
                        session.baseline.as_ref(),
                        sample,
                        &session.incidents,
                        Some(&plan),
                        &session.device_findings,
                    )
                })
                .collect();
            let mut clean = session.clone();
            let peak = worst_severity(
                assessments
                    .iter()
                    .map(|a| a.severity)
                    .chain(session.incidents.iter().map(|i| i.severity)),
            );
            if let Some(last) = assessments.into_iter().last() {
                store_assessment(&mut clean, last);
            }
            clean.peak_impact_severity = peak;
            (clean, true)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_matches_python() {
        assert_eq!(py_round(0.125, 2), 0.12);
        assert_eq!(py_round(2.675, 2), 2.67);
        assert_eq!(py_round(-12.345, 2), -12.35);
        assert_eq!(worst_severity([]), ImpactSeverity::None);
        assert_eq!(
            worst_severity([
                ImpactSeverity::Info,
                ImpactSeverity::Critical,
                ImpactSeverity::Warning
            ]),
            ImpactSeverity::Critical
        );
    }
}
