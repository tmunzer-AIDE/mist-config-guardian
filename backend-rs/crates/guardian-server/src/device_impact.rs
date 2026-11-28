//! `services/device_impact_projection.py`: one monitored device as the change detail and the site workspace show
//! it, read at an instant, without any outcome learned after that instant.

use crate::api::iso;
use crate::impact::{
    assess_impact, legacy_assessment, recovered_incidents, validate_zero_evidence,
};
use bson::DateTime;
use guardian_store::documents::monitoring::{
    ImpactAssessment, ImpactSeverity, MetricEvidence, MonitoringSession, MonitoringStatus,
    MonitoringTimelineEvent, SleObservation,
};
use serde::Serialize;

const HISTORICAL_HEADLINE: &str =
    "Historical lifecycle evidence; the verdict at this instant was not retained.";

/// `normalized_mac`: a MAC address without separators, in lower case.
pub fn normalized_mac(value: &str) -> String {
    value.replace([':', '-'], "").to_lowercase()
}

/// `DeviceImpact` (`schemas/impact.py`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeviceImpact {
    pub device_id: String,
    pub device_name: String,
    pub session_id: String,
    pub severity: &'static str,
    pub config_state: &'static str,
    pub detected_at: Option<String>,
    pub snapshot_at: Option<String>,
    pub configured_at: Option<String>,
    pub monitoring_started_at: Option<String>,
    pub monitoring_ends_at: Option<String>,
    pub completed_at: Option<String>,
    pub monitoring_state: &'static str,
    pub progress: i64,
    pub observation_count: usize,
    pub headline: String,
    pub metrics: Vec<MetricEvidence>,
    pub evidence_coverage: &'static str,
    pub assessment_source: &'static str,
    pub collection_errors: Vec<String>,
    pub shared_window: bool,
}

/// `impact_from_session`: the device as it stood at `end`. `snapshot_times` are the instants its device state was
/// captured; `historical` withholds the verdict, which is never retained per instant.
pub fn impact_from_session(
    session: &MonitoringSession,
    snapshot_times: &[DateTime],
    end: DateTime,
    historical: bool,
) -> DeviceImpact {
    let at = |value: Option<DateTime>| value.filter(|moment| *moment <= end);
    let observations: Vec<&SleObservation> = session
        .observations
        .iter()
        .filter(|sample| sample.captured_at <= end)
        .collect();
    let baseline = session.baseline.as_ref().filter(|b| b.captured_at <= end);
    let latest = observations.last().copied();
    let mut stored = session
        .assessment
        .clone()
        .filter(|stored| !historical && stored.evaluated_at <= end);
    let stored_assessment = stored.is_some();
    if !historical {
        stored = recovered_assessment(session, end, stored, baseline, latest);
    }
    let assessment = stored.unwrap_or_else(|| {
        legacy_assessment(
            baseline,
            latest,
            session.impact_severity,
            session.deterministic_summary.as_deref(),
            session
                .incidents
                .iter()
                .filter(|incident| !incident.resolved)
                .map(|incident| incident.event_type.clone())
                .collect(),
            session
                .device_findings
                .iter()
                .map(|finding| finding.detail.clone())
                .collect(),
        )
    });
    let assessment = validate_zero_evidence(&assessment, baseline, latest);
    let errors = assessment.collection_errors.clone();
    let measured = assessment
        .metrics
        .iter()
        .any(|metric| metric.comparable && metric.selected);
    let configured = at(session.config_applied_at);
    let started = at(session.monitoring_started_at);
    let completed = at(session.completed_at);
    let ends = session.monitoring_ends_at;
    let rolled_back = session
        .timeline
        .iter()
        .any(|event| event.event_type.ends_with("_CONFIG_REVERTED") && event.received_at <= end);
    let config_state = if rolled_back {
        "rolled_back"
    } else if configured.is_some() {
        "applied"
    } else {
        "pending"
    };
    let failed = session.status == MonitoringStatus::Failed;
    let monitoring_state = match (started, completed) {
        (Some(_), Some(_)) if measured && errors.is_empty() && !failed => "completed",
        (_, Some(_)) => "aborted",
        (Some(_), None) if !measured || !errors.is_empty() => "stalled",
        (Some(_), None) => "monitoring",
        (None, None) => "not_started",
    };
    let progress = match (started, ends) {
        (Some(started), Some(ends)) if ends > started => {
            let seconds = |from: DateTime, to: DateTime| {
                (to.timestamp_millis() - from.timestamp_millis()) as f64 / 1000.0
            };
            let share = seconds(started, completed.unwrap_or(end)) / seconds(started, ends) * 100.0;
            (share.round_ties_even() as i64).clamp(0, 100)
        }
        _ => 0,
    };
    let mut severity = match assessment.severity {
        ImpactSeverity::None => "ok",
        ImpactSeverity::Info => "unknown",
        ImpactSeverity::Warning => "warning",
        ImpactSeverity::Critical => "critical",
    };
    // Lifecycle failure stays filterable without hiding a critical impact verdict.
    if failed && severity != "critical" {
        severity = "error";
    }
    let mut headline = assessment.summary.clone();
    if historical {
        severity = "unknown";
        headline = HISTORICAL_HEADLINE.into();
    }
    let snapshot_at = snapshot_times
        .iter()
        .copied()
        .filter(|moment| *moment <= end)
        .min();
    DeviceImpact {
        device_id: normalized_mac(&session.device_mac),
        device_name: if session.device_name.is_empty() {
            session.device_mac.clone()
        } else {
            session.device_name.clone()
        },
        session_id: session.id.to_hex(),
        severity,
        config_state,
        detected_at: at(session.change_triggered_at).map(iso),
        snapshot_at: snapshot_at.map(iso),
        configured_at: configured.map(iso),
        monitoring_started_at: started.map(iso),
        monitoring_ends_at: ends.map(iso),
        completed_at: completed.map(iso),
        monitoring_state,
        progress,
        observation_count: observations.len(),
        headline,
        metrics: if historical {
            Vec::new()
        } else {
            assessment.metrics.clone()
        },
        evidence_coverage: if historical {
            "insufficient"
        } else {
            assessment.coverage.as_str()
        },
        assessment_source: if historical {
            "historical"
        } else if stored_assessment {
            "stored"
        } else {
            "legacy"
        },
        collection_errors: errors,
        shared_window: session.audit_ids.len() > 1,
    }
}

/// `_recovered_assessment`: a fresh verdict when a configuration failure was closed by a success seen by `end`.
fn recovered_assessment(
    session: &MonitoringSession,
    end: DateTime,
    stored: Option<ImpactAssessment>,
    baseline: Option<&SleObservation>,
    latest: Option<&SleObservation>,
) -> Option<ImpactAssessment> {
    let open_failure = session
        .incidents
        .iter()
        .any(|incident| incident.event_type.ends_with("_CONFIG_FAILED") && !incident.resolved);
    if !open_failure {
        return stored;
    }
    let events: Vec<MonitoringTimelineEvent> = session
        .timeline
        .iter()
        .filter(|event| {
            !event.key.is_empty() && event.occurred_at <= end && event.received_at <= end
        })
        .cloned()
        .collect();
    let Some(recovered) = recovered_incidents(&session.incidents, &events) else {
        return stored;
    };
    let plan = stored.as_ref().map_or_else(
        || session.relevance_plan.clone(),
        |stored| stored.plan.clone(),
    );
    Some(assess_impact(
        baseline,
        latest,
        &recovered,
        Some(&plan),
        &session.device_findings,
    ))
}

#[cfg(test)]
mod tests {
    use super::normalized_mac;

    #[test]
    fn macs_lose_separators_and_case() {
        assert_eq!(normalized_mac("AA:bb-CC:dd:EE:01"), "aabbccddee01");
    }
}
