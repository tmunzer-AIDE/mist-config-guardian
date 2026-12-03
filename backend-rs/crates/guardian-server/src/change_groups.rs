//! The change-group read model (`services/change_groups.py`): the movement, recovery and confidence measures, the
//! templates every label is filled from, and the correction a read applies when its monitoring sessions rest on
//! false zero alarms or on failures a later success closed.
//!
//! Every label here is a template filled from measured values. No text comes from an AI provider.

use crate::api::iso;
use crate::impact::{
    evidence_coverage, evidence_rows, has_unverified_zero, impacting, py_round,
    repaired_zero_evidence, validated_sessions, worst_severity,
};
use crate::projection::{event_verb, exclusion_reason};
use guardian_core::registry::get_definition;
use guardian_store::documents::monitoring::{
    DeviceType, EvidenceCoverage, ImpactSeverity, MonitoringSession, MonitoringStatus,
};
use guardian_store::documents::webhook::{
    AffectedDevice, AuditChangeGroup, BaselineConfidence, ChangeEvidence, ChangedObjectRef,
    RecoveryState,
};
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};

/// The typographic minus the approved badge design prints impact deltas with.
pub const MINUS_SIGN: &str = "\u{2212}";

/// Movement bands, in SLE percentage points, applied to `latest - baseline`.
pub const TILE_BAND: f64 = -5.0;
pub const WARNING_BAND: f64 = -10.0;
pub const CRITICAL_BAND: f64 = -25.0;

/// Usable comparisons required by the legacy baseline-confidence rubric.
pub const HIGH_CONFIDENCE_SAMPLES: usize = 6;

const FIELD_PHRASES: &[(&str, &str)] = &[
    ("rf_template_id", "RF template reassigned on {name} {label}"),
    ("rftemplate_id", "RF template reassigned on {name} {label}"),
    ("sitegroup_ids", "Site group reassigned · {name}"),
    ("site_ids", "Site group reassigned · {name}"),
    ("psk", "{name} PSK rotated"),
    (
        "auth_servers_timeout",
        "Authentication server timeout changed · {name}",
    ),
    ("vlan_id", "VLAN reassigned on {name}"),
    (
        "gatewaytemplate_id",
        "Gateway template reassigned on {name}",
    ),
    ("networktemplate_id", "Switch template reassigned on {name}"),
];

fn field_phrase(field: &str) -> Option<&'static str> {
    FIELD_PHRASES
        .iter()
        .find(|(key, _)| *key == field)
        .map(|(_, phrase)| *phrase)
}

/// `_DEVICE_NOUNS`.
pub fn device_nouns(device_type: DeviceType) -> (&'static str, &'static str) {
    match device_type {
        DeviceType::Ap => ("AP", "APs"),
        DeviceType::Switch => ("switch", "switches"),
        DeviceType::Gateway => ("gateway", "gateways"),
    }
}

fn device_type(text: &str) -> Option<DeviceType> {
    match text {
        "ap" => Some(DeviceType::Ap),
        "switch" => Some(DeviceType::Switch),
        "gateway" => Some(DeviceType::Gateway),
        _ => None,
    }
}

/// Python's `str.capitalize`: the first character upper-cased, the rest lowered.
pub fn py_capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    }
}

/// Python's `str.isupper`: some cased character, and none of them lower case.
fn py_isupper(text: &str) -> bool {
    text.chars().any(char::is_uppercase) && !text.chars().any(char::is_lowercase)
}

/// Python's `format(value, "g")`: six significant digits, trailing zeros dropped, exponent outside 1e-4..1e6.
pub fn py_g(value: f64) -> String {
    if value.is_nan() {
        return "nan".into();
    }
    if value.is_infinite() {
        return if value > 0.0 {
            "inf".into()
        } else {
            "-inf".into()
        };
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let scientific = format!("{value:.5e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let strip = |text: &str| -> String {
        if text.contains('.') {
            text.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            text.to_string()
        }
    };
    if (-4..6).contains(&exponent) {
        let digits = usize::try_from(5 - exponent).unwrap_or(0);
        strip(&format!("{value:.digits$}"))
    } else {
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{}e{sign}{:02}", strip(mantissa), exponent.abs())
    }
}

/// Python's `round(value)` to an integer: ties to even.
fn py_round_int(value: f64) -> i64 {
    value.round_ties_even() as i64
}

fn singular(word: &str) -> String {
    if word.chars().count() > 1 && word.ends_with('s') && !word.ends_with("ss") {
        word[..word.len() - 1].to_string()
    } else {
        word.to_string()
    }
}

/// `object_type_label`: a registry object type as the sentence-case noun a title uses.
pub fn object_type_label(object_type: &str, scope: &str) -> String {
    let (preferred, other) = if scope == "site" {
        ("site", "org")
    } else {
        ("org", "site")
    };
    let Some(definition) =
        get_definition(preferred, object_type).or_else(|| get_definition(other, object_type))
    else {
        return py_capitalize(&object_type.replace('_', " "));
    };
    definition
        .label
        .split_whitespace()
        .map(singular)
        .enumerate()
        .map(|(index, word)| {
            if index == 0 || py_isupper(&word) {
                word
            } else {
                word.to_lowercase()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn metric_label(metric: &str) -> String {
    metric_phrase(metric).to_uppercase()
}

fn metric_phrase(metric: &str) -> String {
    metric.replace(['-', '_'], " ")
}

/// `MetricMovement`: the worst actual comparison within one metric and scope family.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricMovement {
    pub metric: String,
    pub baseline: f64,
    pub latest: f64,
    pub sessions: usize,
    pub degraded_sessions: usize,
    pub scope: String,
    pub scope_id: String,
}

impl MetricMovement {
    pub fn delta(&self) -> f64 {
        py_round(self.latest - self.baseline, 2)
    }

    pub fn severity(&self) -> ImpactSeverity {
        let delta = self.delta();
        if delta <= CRITICAL_BAND {
            ImpactSeverity::Critical
        } else if delta <= TILE_BAND {
            ImpactSeverity::Warning
        } else {
            ImpactSeverity::None
        }
    }
}

/// `GroupEvidenceInput`: everything measured about one change group, before it is templated.
#[derive(Debug, Clone)]
pub struct GroupEvidence {
    pub movements: Vec<MetricMovement>,
    pub session_count: usize,
    pub device_count: usize,
    pub device_noun: String,
    pub sample_count: usize,
    pub incident_count: usize,
    pub unresolved_incidents: usize,
    pub competing_group_ids: Vec<String>,
    pub site_labels: Vec<String>,
}

impl GroupEvidence {
    /// The metric that moved down the most, when anything moved.
    pub fn worst(&self) -> Option<&MetricMovement> {
        let mut worst: Option<&MetricMovement> = None;
        for movement in &self.movements {
            if worst.is_none_or(|current| movement.delta() < current.delta()) {
                worst = Some(movement);
            }
        }
        worst.filter(|movement| movement.delta() < 0.0)
    }
}

/// `build_title`: a change group's headline from its changed objects.
pub fn build_title(objects: &[ChangedObjectRef], message: Option<&str>) -> String {
    let Some(primary) = objects.first() else {
        return message
            .filter(|m| !m.is_empty())
            .unwrap_or("Configuration change")
            .to_string();
    };
    let label = object_type_label(&primary.object_type, &primary.scope);
    if let Some(phrased) = phrase_for(primary, &label) {
        return if objects.len() == 1 {
            phrased
        } else {
            format!("{phrased} · {} objects", objects.len())
        };
    }
    let verb = event_verb(&primary.event).unwrap_or(&primary.event);
    if objects.len() == 1 {
        format!("{label} {verb} · {}", primary.object_name)
    } else {
        format!(
            "{label} {verb} on {} · {} objects",
            primary.object_name,
            objects.len()
        )
    }
}

fn phrase_for(primary: &ChangedObjectRef, label: &str) -> Option<String> {
    if primary.event != "updated" {
        return None;
    }
    for field in &primary.changed_fields {
        let leaf = field.rsplit('.').next().unwrap_or(field);
        if let Some(phrase) = field_phrase(field).or_else(|| field_phrase(leaf)) {
            let plain = label.strip_prefix("Organization ").unwrap_or(label);
            let plain = plain.strip_prefix("Site ").unwrap_or(plain);
            return Some(phrase.replace("{label}", plain).replacen(
                "{name}",
                &primary.object_name,
                1,
            ));
        }
    }
    None
}

/// `build_devices_label`: the terse device column (`6 APs · Seattle-DC`, `org-wide`).
pub fn build_devices_label(
    devices: &[AffectedDevice],
    site_names: &HashMap<String, String>,
) -> String {
    if devices.is_empty() {
        return "org-wide".into();
    }
    let types: BTreeSet<&str> = devices
        .iter()
        .map(|device| device.device_type.as_str())
        .filter(|kind| !kind.is_empty())
        .collect();
    let (mut singular, mut plural) = ("device", "devices");
    if types.len() == 1
        && let Some(kind) = types.iter().next().and_then(|kind| device_type(kind))
    {
        (singular, plural) = device_nouns(kind);
    }
    let count = devices.len();
    let noun = if count == 1 { singular } else { plural };
    let sites: BTreeSet<&str> = devices
        .iter()
        .map(|device| device.site_mist_id.as_str())
        .filter(|site| !site.is_empty())
        .collect();
    let sites: Vec<&str> = sites.into_iter().collect();
    match sites.as_slice() {
        [] => format!("{count} {noun} · org-wide"),
        [site] => format!(
            "{count} {noun} · {}",
            site_names.get(*site).map_or(*site, String::as_str)
        ),
        many => format!("{count} {noun} · {} sites", many.len()),
    }
}

/// `build_impact_label`: the badge text (`CRITICAL −29`, `RECOVERED`, `NO IMPACT`).
pub fn build_impact_label(
    severity: ImpactSeverity,
    recovery: RecoveryState,
    movements: &[MetricMovement],
) -> String {
    if recovery == RecoveryState::Recovered {
        return "RECOVERED".into();
    }
    if severity == ImpactSeverity::Info {
        return "NO DATA".into();
    }
    if !impacting(severity) {
        return "NO IMPACT".into();
    }
    let worst = movements
        .iter()
        .map(MetricMovement::delta)
        .fold(None, |worst: Option<f64>, delta| {
            Some(worst.map_or(delta, |w| if delta < w { delta } else { w }))
        })
        .unwrap_or(0.0);
    let suffix = if worst < 0.0 {
        format!(" {MINUS_SIGN}{}", py_round_int(worst).abs())
    } else {
        String::new()
    };
    format!("{}{suffix}", severity.as_str().to_uppercase())
}

/// `ChangeMetricResponse`: one metric tile on an Overview feed card.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChangeMetric {
    pub label: String,
    pub value: String,
    #[serde(rename = "from")]
    pub from: String,
    pub severity: ImpactSeverity,
}

/// `build_metrics`: the metric tiles a feed card renders.
pub fn build_metrics(
    evidence: &GroupEvidence,
    severity: ImpactSeverity,
    recovery: RecoveryState,
) -> Vec<ChangeMetric> {
    let mut banded: Vec<&MetricMovement> = evidence
        .movements
        .iter()
        .filter(|movement| movement.delta() <= TILE_BAND)
        .collect();
    banded.sort_by(|a, b| a.delta().total_cmp(&b.delta()));
    let recovered = recovery == RecoveryState::Recovered;
    if banded.is_empty() && !recovered && !impacting(severity) {
        return Vec::new();
    }
    let mut tiles: Vec<ChangeMetric> = banded
        .into_iter()
        .map(|movement| ChangeMetric {
            label: metric_label(&movement.metric),
            value: format!("{:.0}%", movement.latest),
            from: format!(
                "from {:.0}% · worst {} {}; {}/{} affected",
                movement.baseline,
                movement.scope,
                movement.scope_id,
                movement.degraded_sessions,
                movement.sessions
            ),
            severity: movement.severity(),
        })
        .collect();
    if recovered && tiles.is_empty() {
        // `sorted(..., key=baseline - latest, reverse=True)[:1]`: the largest drop, the first of equals.
        let mut best: Option<&MetricMovement> = None;
        for movement in &evidence.movements {
            if best.is_none_or(|b| movement.baseline - movement.latest > b.baseline - b.latest) {
                best = Some(movement);
            }
        }
        tiles.extend(best.map(|movement| ChangeMetric {
            label: metric_label(&movement.metric),
            value: format!("{:.0}%", movement.latest),
            from: "back to baseline".into(),
            severity: ImpactSeverity::None,
        }));
    }
    if tiles.is_empty() {
        return tiles;
    }
    tiles.push(ChangeMetric {
        label: "SAMPLES".into(),
        value: evidence.sample_count.to_string(),
        from: String::new(),
        severity: ImpactSeverity::None,
    });
    if evidence.incident_count > 0 || impacting(severity) {
        tiles.push(ChangeMetric {
            label: "INCIDENTS".into(),
            value: if evidence.incident_count > 0 {
                evidence.incident_count.to_string()
            } else {
                "None".into()
            },
            from: String::new(),
            severity: if evidence.unresolved_incidents > 0 {
                ImpactSeverity::Warning
            } else {
                ImpactSeverity::None
            },
        });
    }
    tiles
}

/// `build_summary`: the sentence under a feed card's title.
pub fn build_summary(
    group: &AuditChangeGroup,
    evidence: &GroupEvidence,
    recovery: RecoveryState,
) -> String {
    let actor = group
        .actor
        .as_deref()
        .filter(|actor| !actor.is_empty())
        .unwrap_or("An unattributed actor");
    let verb = group.changed_objects.first().map_or("changed", |object| {
        event_verb(&object.event).unwrap_or("changed")
    });
    let count = group.changed_objects.len();
    let noun = if count == 1 { "object" } else { "objects" };
    let scope = match evidence.site_labels.as_slice() {
        [] => "organization-wide".to_string(),
        [one] => format!("at {one}"),
        many => format!("across {} sites", many.len()),
    };
    let mut sentences = vec![format!("{actor} {verb} {count} {noun} {scope}.")];
    if evidence.device_count > 0 {
        sentences.push(format!(
            "{} {} entered monitoring.",
            evidence.device_count, evidence.device_noun
        ));
    }
    sentences.push(impact_sentence(evidence, recovery));
    sentences.join(" ")
}

fn impact_sentence(evidence: &GroupEvidence, recovery: RecoveryState) -> String {
    if recovery == RecoveryState::NotApplicable {
        return "No device monitoring was correlated with this change.".into();
    }
    let Some(worst) = evidence.worst() else {
        return if recovery == RecoveryState::Monitoring {
            "Monitoring is still running with no metric moving beyond noise yet.".into()
        } else {
            "Monitoring completed with no metric moving beyond noise.".into()
        };
    };
    let metric = py_capitalize(&metric_phrase(&worst.metric));
    match recovery {
        // The read model never knows how long monitoring ran, so the window is named instead.
        RecoveryState::Unrecovered => {
            format!("{metric} SLE has not recovered after the monitoring window.")
        }
        RecoveryState::Recovered => format!("{metric} SLE dipped and returned to baseline."),
        RecoveryState::Monitoring => format!(
            "{metric} SLE moved {:.0}% → {:.0}% and is still settling.",
            worst.baseline, worst.latest
        ),
        _ => "Monitoring completed with no metric moving beyond noise.".into(),
    }
}

/// `build_assessment`: the deterministic assessment paragraph.
pub fn build_assessment(evidence: &GroupEvidence, recovery: RecoveryState) -> String {
    if recovery == RecoveryState::NotApplicable {
        return "No device monitoring was correlated with this change group, so no impact could be measured."
            .into();
    }
    let Some(worst) = evidence.worst() else {
        return "No monitored metric moved beyond the noise band during the window.".into();
    };
    let metric = py_capitalize(&metric_phrase(&worst.metric));
    let points = py_round_int(worst.delta()).abs();
    let first = format!(
        "{metric} measured {}% before and {}% after (down {points} percentage points) in {} {}; \
         {} of {} measured {} scopes degraded",
        py_g(worst.baseline),
        py_g(worst.latest),
        worst.scope,
        worst.scope_id,
        worst.degraded_sessions,
        worst.sessions,
        worst.scope
    );
    // Without a monitored duration an unrecovered group reads as still being monitored, as in Python.
    let first = if recovery == RecoveryState::Recovered {
        format!("{first} and has since returned to baseline.")
    } else {
        format!("{first} and is still being monitored.")
    };
    format!(
        "{first} {} and {}.",
        incident_clause(evidence),
        competing_clause(evidence)
    )
}

fn incident_clause(evidence: &GroupEvidence) -> String {
    match evidence.incident_count {
        0 => "No infrastructure incidents overlap this window".into(),
        1 => "1 infrastructure incident overlaps this window".into(),
        count => format!("{count} infrastructure incidents overlap this window"),
    }
}

fn competing_clause(evidence: &GroupEvidence) -> String {
    let site = match evidence.site_labels.as_slice() {
        [] => "any site".to_string(),
        [one] => one.clone(),
        many => format!("these {} sites", many.len()),
    };
    match evidence.competing_group_ids.len() {
        0 => format!(
            "no competing change was recorded at {site}; timing alone does not establish causation"
        ),
        1 => format!("1 other change group touched {site}; attribution remains uncertain"),
        count => {
            format!("{count} other change groups touched {site}; attribution remains uncertain")
        }
    }
}

/// `build_evidence`: the deterministic evidence lines under an assessment.
pub fn build_evidence(
    evidence: &GroupEvidence,
    degraded_metrics: &[String],
    confidence: BaselineConfidence,
) -> Vec<ChangeEvidence> {
    let warn_if = |condition: bool| {
        if condition {
            ImpactSeverity::Warning
        } else {
            ImpactSeverity::None
        }
    };
    let or_none = |count: usize| {
        if count == 0 {
            "none".to_string()
        } else {
            count.to_string()
        }
    };
    let degraded = degraded_metrics
        .iter()
        .map(|metric| metric_phrase(metric))
        .collect::<Vec<_>>()
        .join(", ");
    let samples = if evidence.sample_count == 0 {
        "no samples".to_string()
    } else {
        format!("{} samples", evidence.sample_count)
    };
    vec![
        ChangeEvidence {
            label: format!(
                "Degraded metrics: {}",
                if degraded.is_empty() {
                    "none"
                } else {
                    &degraded
                }
            ),
            severity: warn_if(!degraded_metrics.is_empty()),
        },
        ChangeEvidence {
            label: format!(
                "Infrastructure incidents in window: {}",
                or_none(evidence.incident_count)
            ),
            severity: warn_if(evidence.unresolved_incidents > 0),
        },
        ChangeEvidence {
            label: format!(
                "Competing changes at this site: {}",
                or_none(evidence.competing_group_ids.len())
            ),
            severity: warn_if(!evidence.competing_group_ids.is_empty()),
        },
        ChangeEvidence {
            label: format!("Baseline confidence: {} · {samples}", confidence.as_str()),
            severity: warn_if(confidence != BaselineConfidence::High),
        },
    ]
}

/// `measure_movements`: the actual worst comparisons; devices are never averaged, nor scope families mixed.
pub fn measure_movements(sessions: &[MonitoringSession]) -> Vec<MetricMovement> {
    let mut scopes: IndexMap<(String, String), IndexMap<String, (f64, f64)>> = IndexMap::new();
    for session in sessions {
        let (Some(baseline), Some(latest)) =
            (session.baseline.as_ref(), session.observations.last())
        else {
            continue;
        };
        let scope = baseline.scope.as_str().to_string();
        let scope_id = baseline
            .scope_id
            .clone()
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| {
                if scope == "site" {
                    session.site_id.clone()
                } else {
                    session.device_mac.clone()
                }
            });
        let rows = match &session.assessment {
            Some(assessment) => {
                repaired_zero_evidence(assessment, Some(baseline), Some(latest), true)
                    .map_or_else(|| assessment.metrics.clone(), |repaired| repaired.metrics)
            }
            None => evidence_rows(Some(baseline), Some(latest), &session.relevance_plan),
        };
        for row in rows {
            let (true, true, Some(before), Some(after)) =
                (row.selected, row.comparable, row.baseline, row.latest)
            else {
                continue;
            };
            let entities = scopes.entry((row.name, scope.clone())).or_default();
            let previous = entities.get(&scope_id);
            // Repeated site-wide samples count once; conflicting shared windows keep the worst, never an average.
            if previous.is_none_or(|(b, l)| after - before < l - b) {
                entities.insert(scope_id.clone(), (before, after));
            }
        }
    }
    let mut movements: Vec<MetricMovement> = scopes
        .into_iter()
        .filter_map(|((metric, scope), entities)| {
            let (scope_id, (baseline, latest)) = entities
                .iter()
                .min_by(|(a_id, (ab, al)), (b_id, (bb, bl))| {
                    (al - ab).total_cmp(&(bl - bb)).then_with(|| a_id.cmp(b_id))
                })
                .map(|(id, pair)| (id.clone(), *pair))?;
            let degraded = entities
                .values()
                .filter(|(before, after)| after - before <= TILE_BAND)
                .count();
            Some(MetricMovement {
                metric,
                baseline: py_round(baseline, 2),
                latest: py_round(latest, 2),
                sessions: entities.len(),
                degraded_sessions: degraded,
                scope,
                scope_id,
            })
        })
        .collect();
    movements.sort_by(|a, b| {
        a.delta()
            .total_cmp(&b.delta())
            .then_with(|| a.metric.cmp(&b.metric))
            .then_with(|| a.scope.cmp(&b.scope))
    });
    movements
}

/// `resolve_recovery_state`.
pub fn resolve_recovery_state(
    sessions: &[MonitoringSession],
    movements: &[MetricMovement],
) -> RecoveryState {
    if sessions.is_empty() {
        return RecoveryState::NotApplicable;
    }
    if sessions.iter().any(|session| {
        matches!(
            session.status,
            MonitoringStatus::AwaitingConfig | MonitoringStatus::Monitoring
        )
    }) {
        return RecoveryState::Monitoring;
    }
    if sessions.iter().any(|session| {
        session
            .device_findings
            .iter()
            .any(|finding| matches!(finding.severity.as_str(), "warning" | "critical"))
            || session.incidents.iter().any(|incident| !incident.resolved)
    }) {
        return RecoveryState::Unrecovered;
    }
    let degraded = sessions.iter().any(|session| {
        impacting(session.peak_impact_severity)
            || !session.degraded_metrics.is_empty()
            || impacting(session.impact_severity)
    });
    if !degraded {
        return RecoveryState::Completed;
    }
    if movements
        .iter()
        .any(|movement| movement.delta() <= TILE_BAND)
    {
        RecoveryState::Unrecovered
    } else {
        RecoveryState::Recovered
    }
}

/// `resolve_baseline_confidence`: the evidence behind a group's before-and-after comparison.
pub fn resolve_baseline_confidence(sessions: &[MonitoringSession]) -> BaselineConfidence {
    if sessions.is_empty() {
        return BaselineConfidence::None;
    }
    let with_baseline = sessions.iter().filter(|s| s.baseline.is_some()).count();
    if with_baseline == 0 {
        return BaselineConfidence::None;
    }
    if with_baseline < sessions.len() {
        return BaselineConfidence::Low;
    }
    let usable: Vec<Vec<bool>> = sessions
        .iter()
        .map(|session| {
            session
                .observations
                .iter()
                .map(|observation| {
                    let baseline = session.baseline.as_ref();
                    let rows = evidence_rows(baseline, Some(observation), &session.relevance_plan);
                    evidence_coverage(&rows, baseline, Some(observation), &session.relevance_plan)
                        == EvidenceCoverage::Complete
                })
                .collect()
        })
        .collect();
    // Failed polls never earn confidence, and old successes cannot hide a comparison unavailable now.
    if !usable.iter().all(|samples| samples.last() == Some(&true)) {
        return BaselineConfidence::Low;
    }
    if usable
        .iter()
        .all(|samples| samples.iter().filter(|usable| **usable).count() >= HIGH_CONFIDENCE_SAMPLES)
    {
        BaselineConfidence::High
    } else {
        BaselineConfidence::Medium
    }
}

fn site_labels(group: &AuditChangeGroup, names: &HashMap<String, String>) -> Vec<String> {
    group
        .affected_site_ids
        .iter()
        .map(|site| names.get(site).unwrap_or(site).clone())
        .collect()
}

/// `validated_group`: false zero alarms and observed recovery corrected, without changing the stored documents.
pub fn validated_group(
    group: &AuditChangeGroup,
    sessions: &[MonitoringSession],
    names: &HashMap<String, String>,
) -> (AuditChangeGroup, Vec<MonitoringSession>) {
    let checked = validated_sessions(sessions);
    let changed = checked.iter().any(|(_, changed)| *changed);
    let clean: Vec<MonitoringSession> = checked.into_iter().map(|(session, _)| session).collect();
    let mut group = group.clone();
    if !changed {
        return (group, clean);
    }
    let movements = measure_movements(&clean);
    group.impact_severity = worst_severity(clean.iter().map(|s| s.impact_severity));
    group.recovery_state = resolve_recovery_state(&clean, &movements);
    group.baseline_confidence = resolve_baseline_confidence(&clean);
    let degraded: BTreeSet<String> = clean
        .iter()
        .flat_map(|s| s.degraded_metrics.iter().cloned())
        .collect();
    group.degraded_metrics = degraded.into_iter().collect();
    let evidence = GroupEvidence {
        movements,
        session_count: clean.len(),
        device_count: group.affected_devices.len(),
        device_noun: "devices".into(),
        sample_count: clean.iter().map(|s| s.observations.len()).sum(),
        incident_count: clean.iter().map(|s| s.incidents.len()).sum(),
        unresolved_incidents: clean
            .iter()
            .flat_map(|s| &s.incidents)
            .filter(|incident| !incident.resolved)
            .count(),
        competing_group_ids: Vec::new(),
        site_labels: site_labels(&group, names),
    };
    let zero_correction = sessions.iter().any(|session| {
        std::iter::once(session.baseline.as_ref())
            .chain(session.observations.iter().map(Some))
            .any(has_unverified_zero)
    });
    let explanation = if zero_correction {
        "Zero SLE percentages without sampled-traffic evidence are unavailable. "
    } else {
        "An earlier configuration failure was followed by successful configuration. "
    };
    let conclusion = if impacting(group.impact_severity) {
        build_assessment(&evidence, group.recovery_state)
    } else if zero_correction {
        "Those values do not establish network degradation.".into()
    } else {
        "The latest available evidence does not establish measured network degradation.".into()
    };
    group.deterministic_assessment = Some(format!("{explanation}{conclusion}"));
    group.summary = Some(build_summary(&group, &evidence, group.recovery_state));
    group.evidence = build_evidence(
        &evidence,
        &group.degraded_metrics,
        group.baseline_confidence,
    );
    (group, clean)
}

/// `actor_matches`: Mist often records the mailbox local part rather than the address, so both forms match.
pub fn actor_matches(actor: Option<&str>, email: &str) -> bool {
    let Some(actor) = actor.filter(|actor| !actor.is_empty()) else {
        return false;
    };
    let candidate = actor.trim().to_lowercase();
    let address = email.trim().to_lowercase();
    let local = address
        .split_once('@')
        .map_or(address.as_str(), |(local, _)| local);
    candidate == address || candidate == local
}

/// How many changed objects a summary names.
const SUMMARY_OBJECTS: usize = 10;

/// One changed object as a summary names it.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryObject {
    pub logical_object_id: String,
    pub object_type: String,
    pub object_name: String,
}

/// `ChangeGroupSummaryResponse`. `guardian` is always null: Guardian summaries are read only when Guardian is
/// enabled, which phase 7 ports.
#[derive(Debug, Clone, Serialize)]
pub struct ChangeGroupSummary {
    pub id: String,
    pub audit_id: String,
    pub actor: Option<String>,
    pub source: String,
    pub occurred_at: String,
    pub title: String,
    pub summary: String,
    pub object_count: usize,
    /// This backend's own: the changed objects' types, sorted and without repeats, for the Overview's timeline lanes.
    pub object_types: Vec<String>,
    /// This backend's own: the first ten changed objects, for the Overview's most changed objects.
    pub objects: Vec<SummaryObject>,
    pub device_count: usize,
    pub affected_site_ids: Vec<String>,
    pub devices_label: String,
    pub impact_severity: ImpactSeverity,
    pub recovery_state: RecoveryState,
    pub impact_label: String,
    pub degraded_metrics: Vec<String>,
    pub metrics: Vec<ChangeMetric>,
    pub monitoring_session_ids: Vec<String>,
    pub impact_known: bool,
    pub impact_source: Option<&'static str>,
    pub impact_validation: &'static str,
    pub impact_validation_reason: Option<String>,
    /// The audit's Guardian summary, read only while Guardian is on and the change needs impact validation.
    pub guardian: Option<guardian_core::guardian::reads::Summary>,
    pub is_mine: bool,
}

/// `_summarize`: one change group as the feed and the table render it. `historical` withholds every outcome,
/// since impact and recovery are single mutable projections that describe what is known now.
pub fn summarize(
    group: &AuditChangeGroup,
    sessions: &[MonitoringSession],
    site_names: &HashMap<String, String>,
    viewer_email: &str,
    historical: bool,
) -> ChangeGroupSummary {
    let (group, sessions) = if historical {
        (group.clone(), sessions.to_vec())
    } else {
        validated_group(group, sessions, site_names)
    };
    let excluded = exclusion_reason(&group.changed_objects, group.message.as_deref());
    let sessions = if excluded.is_some() {
        Vec::new()
    } else {
        sessions
    };
    let movements = measure_movements(&sessions);
    let incidents: Vec<_> = sessions.iter().flat_map(|s| &s.incidents).collect();
    let types: BTreeSet<&str> = sessions.iter().map(|s| s.device_type.as_str()).collect();
    let device_noun = match sessions.first() {
        Some(first) if types.len() == 1 => device_nouns(first.device_type).1,
        _ => "devices",
    };
    let evidence = GroupEvidence {
        movements,
        session_count: sessions.len(),
        device_count: group.affected_devices.len(),
        device_noun: device_noun.into(),
        sample_count: sessions.iter().map(|s| s.observations.len()).sum(),
        incident_count: incidents.len(),
        unresolved_incidents: incidents.iter().filter(|i| !i.resolved).count(),
        competing_group_ids: Vec::new(),
        site_labels: site_labels(&group, site_names),
    };
    let withheld = historical || excluded.is_some();
    ChangeGroupSummary {
        id: group.id.to_hex(),
        audit_id: group.audit_id.clone(),
        actor: group.actor.clone(),
        source: group.source.as_str().into(),
        occurred_at: iso(group.occurred_at.unwrap_or(group.created_at)),
        title: build_title(&group.changed_objects, group.message.as_deref()),
        summary: if historical {
            String::new()
        } else {
            excluded
                .clone()
                .unwrap_or_else(|| group.summary.clone().unwrap_or_default())
        },
        object_count: group.changed_objects.len(),
        object_types: group
            .changed_objects
            .iter()
            .map(|object| object.object_type.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        objects: group
            .changed_objects
            .iter()
            .take(SUMMARY_OBJECTS)
            .map(|object| SummaryObject {
                logical_object_id: object.logical_object_id.to_hex(),
                object_type: object.object_type.clone(),
                object_name: object.object_name.clone(),
            })
            .collect(),
        device_count: if withheld {
            0
        } else {
            group.affected_devices.len()
        },
        affected_site_ids: if historical {
            Vec::new()
        } else {
            group.affected_site_ids.clone()
        },
        devices_label: if historical {
            String::new()
        } else {
            build_devices_label(&group.affected_devices, site_names)
        },
        impact_severity: if withheld {
            ImpactSeverity::None
        } else {
            group.impact_severity
        },
        recovery_state: if withheld {
            RecoveryState::NotApplicable
        } else {
            group.recovery_state
        },
        impact_label: if historical {
            String::new()
        } else if excluded.is_some() {
            "NOT APPLICABLE".into()
        } else {
            build_impact_label(
                group.impact_severity,
                group.recovery_state,
                &evidence.movements,
            )
        },
        degraded_metrics: if withheld {
            Vec::new()
        } else {
            group.degraded_metrics.clone()
        },
        metrics: if withheld {
            Vec::new()
        } else {
            build_metrics(&evidence, group.impact_severity, group.recovery_state)
        },
        monitoring_session_ids: if withheld {
            Vec::new()
        } else {
            group
                .monitoring_session_ids
                .iter()
                .map(|id| id.to_hex())
                .collect()
        },
        impact_known: !historical,
        impact_source: (!historical).then_some("legacy"),
        impact_validation: if excluded.is_some() {
            "excluded"
        } else {
            "required"
        },
        impact_validation_reason: excluded,
        guardian: None,
        is_mine: actor_matches(group.actor.as_deref(), viewer_email),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_format_matches_python() {
        for (value, text) in [
            (100.0, "100"),
            (92.33, "92.33"),
            (0.0, "0"),
            (0.5, "0.5"),
            (1e-5, "1e-05"),
            (1234567.0, "1.23457e+06"),
            (99.999999, "100"),
            (0.0001, "0.0001"),
        ] {
            assert_eq!(py_g(value), text);
        }
        assert_eq!(py_capitalize("rOAMING time"), "Roaming time");
        assert_eq!(py_round_int(-2.5), -2);
        assert_eq!(py_round_int(-3.5), -4);
    }

    #[test]
    fn actor_matches_the_address_or_its_local_part() {
        assert!(actor_matches(Some(" Admin "), "admin@example.com"));
        assert!(actor_matches(
            Some("ADMIN@example.com"),
            "admin@example.com"
        ));
        assert!(!actor_matches(Some("admin2"), "admin@example.com"));
        assert!(!actor_matches(None, "admin@example.com"));
    }
}
