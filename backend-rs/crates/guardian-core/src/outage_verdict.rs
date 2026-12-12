//! The graded verdict of the redesigned outage detection: did this change cause a drop, and how sure are we.
//!
//! Given a change's scope ([`crate::change_scope`]) and what was measured for it, each watched signal passes or fails
//! a fixed list of tests, each of which removes one known source of false positives: too little traffic, a mean of
//! percentages, unequal windows, ordinary variation, a single bad poll, a drop that began before the push, a drop the
//! untouched peers share, a failing classifier the change cannot explain, and other changes in the same window. A drop
//! has to pass all of them to be called likely; hard evidence on a device that received the change settles it at once.
//!
//! This is a pure function of its inputs and a previous verdict (for persistence), so it can be replayed over stored
//! measurements to calibrate the [`Thresholds`]. The default thresholds are the starting values from the analysis.

use crate::change_scope::{ClientEvidence, Effect, Expected, ScopeItem};
use serde::{Deserialize, Serialize};

/// The numbers the tests compare against. Times are in seconds. Read from a file, a missing field keeps its default.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    /// Time after the push that is skipped while devices apply it.
    pub settle: i64,
    /// Fewest samples a window needs, before and after, for its rate to count, on metrics counted in client minutes.
    pub min_samples: f64,
    /// The same for the device health metrics ([`DEVICE_METRICS`]), which Mist counts per device and slice: a lone
    /// gateway or switch gives a handful an hour, so `min_samples` never trusted one.
    pub min_device_samples: f64,
    /// Smallest rise of the degraded rate (0 to 1) that counts as a drop, whatever the history.
    pub min_rise: f64,
    /// A rise must exceed this many standard deviations of the same hours on previous days.
    pub band_deviations: f64,
    /// Fewest previous days the normal band needs.
    pub min_history: usize,
    /// The drop must start this soon after the push.
    pub onset: i64,
    /// Two degraded checks at least this far apart.
    pub persistence: i64,
    /// The control group's rise must stay below this share of the affected group's.
    pub control_share: f64,
    /// Client failures after the push must reach this many times those before, and at least `min_failures`.
    pub failure_factor: f64,
    pub min_failures: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            settle: 300,
            min_samples: 30.0,
            min_device_samples: 3.0,
            min_rise: 0.05,
            band_deviations: 3.0,
            min_history: 3,
            onset: 900,
            persistence: 600,
            control_share: 0.5,
            failure_factor: 3.0,
            min_failures: 5,
        }
    }
}

/// Metrics Mist samples per device rather than per client.
pub const DEVICE_METRICS: &[&str] = &[
    "ap-availability",
    "ap-health",
    "gateway-health",
    "switch-health",
    "wan-link-health",
];

impl Thresholds {
    /// Fewest samples a window of this metric needs.
    pub fn min_samples_of(&self, metric: &str) -> f64 {
        if DEVICE_METRICS.contains(&metric) {
            self.min_device_samples
        } else {
            self.min_samples
        }
    }
}

/// One SLE bucket: how many samples it held and how many of them were degraded.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    /// Epoch seconds at the bucket's start.
    pub start: i64,
    pub total: f64,
    pub degraded: f64,
}

/// A classifier's degraded samples in the window before and the window after the push.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifierShare {
    pub name: String,
    pub before: f64,
    pub after: f64,
}

/// What was measured for one watched signal of one scope item.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SignalMeasurement {
    /// Position of the scope item.
    pub item: usize,
    pub metric: String,
    /// The changed scope's buckets, around the push.
    pub affected: Vec<Bucket>,
    /// Untouched peers' buckets over the same time, when the collection could tell them apart.
    pub control: Option<Vec<Bucket>>,
    /// Degraded rates of windows at the same hours on previous days.
    pub history: Vec<f64>,
    pub classifiers: Vec<ClassifierShare>,
    /// Why the signal could not be read, when it could not.
    pub error: Option<String>,
}

/// A device event seen after the push on a device that received the change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvidence {
    pub event_type: String,
    pub device_mac: String,
    pub at: i64,
    /// The port the event names, such as `ge-0/0/3` on a port-down event, when it names one. Evidence stored before
    /// it existed reads as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// The device's name as the event gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

/// Client failures on a changed WLAN, counted over equal windows before and after the push.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClientCounts {
    pub item: usize,
    pub kind: ClientEvidence,
    pub before: u64,
    pub after: u64,
}

/// Everything a verdict is computed from.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    pub scope: &'a [ScopeItem],
    pub measurements: &'a [SignalMeasurement],
    pub device_events: &'a [DeviceEvidence],
    pub client_counts: &'a [ClientCounts],
    /// When the devices applied the change (the configured event), epoch seconds.
    pub pushed_at: i64,
    pub now: i64,
    /// Other changes on an overlapping scope inside the window.
    pub overlapping_changes: usize,
    /// The previous verdict for this change, which carries when each signal first looked degraded.
    pub previous: Option<&'a Verdict>,
    pub thresholds: Thresholds,
}

/// How a change is graded, from most to least alarming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    /// Hard evidence, or a relevant signal that passed every test.
    Likely,
    /// A relevant signal dropped for long enough, but a test that would tie it to the change was inconclusive.
    Possibly,
    /// The intended consequence of the change, such as clients leaving a removed SSID.
    ExpectedEffect,
    /// A drop outside the change's reach: shared by the peers, already there before, or another classifier.
    Unrelated,
    /// The relevant signals were measured and none dropped.
    NoImpact,
    /// Too little traffic, or a failed collection.
    NotEnoughData,
    /// Nothing watched the change: it reaches no device, or no signal covers what it changed. The verdict says which.
    NotMonitored,
}

/// Why a change is not monitored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unmonitored {
    /// Nothing the change touched reaches a device.
    NothingReached,
    /// It reaches devices, but no service level covers what it changed, and the device or client failures it could
    /// cause, if any, did not come. Nothing was measured, so it is not graded as no impact.
    NoSignal,
}

/// The tests a signal goes through, in the order they are listed to the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Test {
    EnoughTraffic,
    Magnitude,
    NormalBand,
    Persistence,
    Onset,
    NotPreExisting,
    ControlGroup,
    ClassifierMatch,
    Exclusivity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    NotMeasured,
}

/// One signal's grade and the tests behind it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalVerdict {
    pub item: usize,
    pub metric: String,
    pub grade: Grade,
    /// Degraded rates (0 to 1) over the equal windows, when both were read.
    pub before: Option<f64>,
    pub after: Option<f64>,
    pub tests: Vec<(Test, Outcome)>,
    /// When this signal was first seen degraded, kept across evaluations for the persistence test.
    pub degraded_since: Option<i64>,
    /// The classifier whose degraded samples rose most, when classifiers were read.
    pub classifier: Option<String>,
    /// Why the signal could not be read, when it could not. Verdicts stored before it existed read as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The change's verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub grade: Grade,
    pub signals: Vec<SignalVerdict>,
    /// Device events that settled the verdict.
    pub device_evidence: Vec<DeviceEvidence>,
    /// Client failures that settled it: the item, the kind, and the counts before and after.
    pub client_evidence: Vec<(usize, ClientEvidence, u64, u64)>,
    /// Scope items whose effect is intended.
    pub expected: Vec<usize>,
    /// Lowered from likely to possibly because other changes overlap.
    pub overlapping: bool,
    /// Why the change is not monitored, when it is not. Verdicts stored before it existed read as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmonitored: Option<Unmonitored>,
}

/// Summed degraded rate of the buckets starting in `[from, to)`, and their samples.
fn window(buckets: &[Bucket], from: i64, to: i64) -> (f64, f64) {
    buckets
        .iter()
        .filter(|b| b.start >= from && b.start < to)
        .fold((0.0, 0.0), |(total, degraded), b| {
            (total + b.total, degraded + b.degraded)
        })
}

fn rate((total, degraded): (f64, f64)) -> Option<f64> {
    (total > 0.0).then(|| degraded / total)
}

fn deviation(values: &[f64]) -> f64 {
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    (values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / values.len() as f64).sqrt()
}

/// The window length both sides use: as long as the time since settling allows, and never longer than the
/// buckets before the push cover.
fn window_length(buckets: &[Bucket], pushed_at: i64, now: i64, settle: i64) -> i64 {
    let after = now - (pushed_at + settle);
    let earliest = buckets.iter().map(|b| b.start).min();
    match earliest {
        Some(start) => after.min(pushed_at - start),
        None => 0,
    }
}

fn judge_signal(inputs: &Inputs<'_>, item: &ScopeItem, m: &SignalMeasurement) -> SignalVerdict {
    let t = inputs.thresholds;
    let mut verdict = SignalVerdict {
        item: m.item,
        metric: m.metric.clone(),
        grade: Grade::NotEnoughData,
        before: None,
        after: None,
        tests: Vec::new(),
        degraded_since: None,
        classifier: None,
        error: m.error.clone(),
    };
    let length = window_length(&m.affected, inputs.pushed_at, inputs.now, t.settle);
    let start_after = inputs.pushed_at + t.settle;
    let before = window(&m.affected, inputs.pushed_at - length, inputs.pushed_at);
    let after = window(&m.affected, start_after, start_after + length);
    let min_samples = t.min_samples_of(&m.metric);
    let enough = m.error.is_none() && before.0 >= min_samples && after.0 >= min_samples;
    verdict.tests.push((Test::EnoughTraffic, pass(enough)));
    if !enough {
        return verdict;
    }
    let (before_rate, after_rate) = (rate(before).unwrap_or(0.0), rate(after).unwrap_or(0.0));
    verdict.before = Some(before_rate);
    verdict.after = Some(after_rate);
    let rise = after_rate - before_rate;
    let magnitude = rise >= t.min_rise;
    verdict.tests.push((Test::Magnitude, pass(magnitude)));
    // Same metric, site, affected cohort and time of day. A regular busy-hour
    // peak can be far above the preceding hour even with very little variance.
    let history: Vec<_> = m
        .history
        .iter()
        .copied()
        .filter(|v| (0.0..=1.0).contains(v))
        .collect();
    let band = if history.len() >= t.min_history.max(1) {
        let typical = history.iter().sum::<f64>() / history.len() as f64;
        let outside =
            after_rate > typical.max(before_rate) + t.band_deviations * deviation(&history);
        verdict.tests.push((Test::NormalBand, pass(outside)));
        outside
    } else {
        verdict.tests.push((Test::NormalBand, Outcome::NotMeasured));
        true
    };
    if !(magnitude && band) {
        verdict.grade = Grade::NoImpact;
        return verdict;
    }

    // Degraded now: the persistence clock starts at the first evaluation that saw it.
    let since = inputs
        .previous
        .and_then(|p| {
            p.signals
                .iter()
                .find(|s| s.item == m.item && s.metric == m.metric)
        })
        .and_then(|s| s.degraded_since)
        .unwrap_or(inputs.now);
    verdict.degraded_since = Some(since);
    let persistent = inputs.now - since >= t.persistence;
    verdict.tests.push((Test::Persistence, pass(persistent)));

    // Onset: the first degraded bucket after settling falls within the onset window, and the final stretch before
    // the push was not already as bad.
    let threshold = before_rate + t.min_rise;
    let first_degraded = m
        .affected
        .iter()
        .filter(|b| {
            b.start >= start_after
                && b.start < start_after + length
                && b.total > 0.0
                && b.degraded / b.total >= threshold
        })
        .map(|b| b.start)
        .min();
    let onset = first_degraded.is_some_and(|at| at <= inputs.pushed_at + t.onset);
    verdict.tests.push((Test::Onset, pass(onset)));
    let late_before = rate(window(
        &m.affected,
        inputs.pushed_at - t.onset,
        inputs.pushed_at,
    ));
    let pre_existing = late_before.is_some_and(|r| r >= after_rate - t.min_rise / 2.0);
    verdict
        .tests
        .push((Test::NotPreExisting, pass(!pre_existing)));

    // Control group: untouched peers must not share the rise.
    let control = m.control.as_ref().and_then(|control| {
        let before = window(control, inputs.pushed_at - length, inputs.pushed_at);
        let after = window(control, start_after, start_after + length);
        (before.0 >= min_samples && after.0 >= min_samples)
            .then(|| rate(after).unwrap_or(0.0) - rate(before).unwrap_or(0.0))
    });
    let control_outcome = match control {
        Some(control_rise) => pass(control_rise < t.control_share * rise),
        None => Outcome::NotMeasured,
    };
    verdict.tests.push((Test::ControlGroup, control_outcome));

    // Classifier: the one whose degraded samples rose most must be one the change can explain.
    let fragments = item
        .signals
        .iter()
        .find(|s| s.metric == m.metric)
        .map(|s| s.classifiers)
        .unwrap_or(&[]);
    let top = m
        .classifiers
        .iter()
        .filter(|c| c.after > c.before)
        .max_by(|a, b| (a.after - a.before).total_cmp(&(b.after - b.before)));
    verdict.classifier = top.map(|c| c.name.clone());
    let classifier_outcome = match top {
        _ if fragments.is_empty() => Outcome::NotMeasured,
        None => Outcome::NotMeasured,
        Some(c) => {
            let name = c.name.to_lowercase();
            pass(fragments.iter().any(|f| name.contains(f)))
        }
    };
    verdict
        .tests
        .push((Test::ClassifierMatch, classifier_outcome));
    let exclusive = inputs.overlapping_changes == 0;
    verdict.tests.push((Test::Exclusivity, pass(exclusive)));

    verdict.grade = if pre_existing
        || control_outcome == Outcome::Failed
        || classifier_outcome == Outcome::Failed
    {
        Grade::Unrelated
    } else if persistent && onset && control_outcome == Outcome::Passed && exclusive {
        Grade::Likely
    } else {
        Grade::Possibly
    };
    verdict
}

fn outcome_of(signal: &SignalVerdict, test: Test) -> Option<Outcome> {
    signal
        .tests
        .iter()
        .find(|(t, _)| *t == test)
        .map(|(_, outcome)| *outcome)
}

fn pass(passed: bool) -> Outcome {
    if passed {
        Outcome::Passed
    } else {
        Outcome::Failed
    }
}

/// Whether an item's own effect is the intended one, so its signals are not judged.
pub fn intended(item: &ScopeItem) -> bool {
    match item.expected {
        Some(Expected::ClientsLeaveSsid) => true,
        // Only when every changed port was disabled; otherwise the others are still watched.
        Some(Expected::PortsDisabled) => item.disabled_ports == item.ports,
        None => false,
    }
}

/// Device events that happen on one port, which the event names.
pub const PORT_EVENT_TYPES: &[&str] = &["SW_PORT_DOWN", "SW_POE_PORT_DISABLED"];

/// Whether an event is hard evidence against this item: the item watches its type, it happened on a device the item
/// changed, and, for a port event, on a port the item changed and did not disable.
fn covers(item: &ScopeItem, event: &DeviceEvidence) -> bool {
    if !item.device_events.contains(&event.event_type.as_str()) {
        return false;
    }
    if !item.devices.is_empty() && !item.devices.contains(&event.device_mac) {
        return false;
    }
    if !PORT_EVENT_TYPES.contains(&event.event_type.as_str()) {
        return true;
    }
    // A change that names its ports answers only for them; one that reaches every port, or names none, for all.
    let every_port = item.all_ports || item.ports.is_empty();
    let Some(port) = event.port.as_deref().filter(|p| !p.is_empty()) else {
        return every_port;
    };
    if item.disabled_ports.iter().any(|p| port_matches(p, port)) {
        // Losing what was behind a disabled port is what the administrator asked for.
        return false;
    }
    every_port || item.ports.iter().any(|p| port_matches(p, port))
}

/// Whether a port name as Mist writes it in configuration (`ge-0/0/1`, a range such as `ge-0/0/1-4`, or a list of
/// either separated by commas) includes a port an event names. A logical unit (`ge-0/0/1.0`) names its port.
pub fn port_matches(configured: &str, port: &str) -> bool {
    let port = port.trim();
    let port = port.split_once('.').map_or(port, |(name, _)| name);
    configured.split(',').map(str::trim).any(|part| {
        if part.eq_ignore_ascii_case(port) {
            return true;
        }
        // A range repeats the prefix up to the last slash and gives the first and last number after it.
        let Some((prefix, range)) = part.rsplit_once('/') else {
            return false;
        };
        let Some((first, last)) = range.split_once('-') else {
            return false;
        };
        let Some(number) = port
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('/'))
        else {
            return false;
        };
        match (
            first.parse::<u32>(),
            last.parse::<u32>(),
            number.parse::<u32>(),
        ) {
            (Ok(first), Ok(last), Ok(number)) => (first..=last).contains(&number),
            _ => false,
        }
    })
}

/// Grade a change from its scope and what was measured.
pub fn judge(inputs: &Inputs<'_>) -> Verdict {
    let t = inputs.thresholds;
    let monitored: Vec<(usize, &ScopeItem)> = inputs
        .scope
        .iter()
        .enumerate()
        .filter(|(_, i)| i.effect != Effect::NotPushed)
        .collect();
    let expected: Vec<usize> = monitored
        .iter()
        .filter(|(_, i)| intended(i))
        .map(|(at, _)| *at)
        .collect();
    let device_evidence: Vec<DeviceEvidence> = inputs
        .device_events
        .iter()
        .filter(|e| (inputs.pushed_at..=inputs.now).contains(&e.at))
        .filter(|e| monitored.iter().any(|(_, i)| covers(i, e)))
        .cloned()
        .collect();
    let client_evidence: Vec<(usize, ClientEvidence, u64, u64)> = inputs
        .client_counts
        .iter()
        .filter(|c| {
            inputs.scope.get(c.item).is_some_and(|i| {
                i.effect != Effect::NotPushed && !intended(i) && i.client_evidence.contains(&c.kind)
            })
        })
        .filter(|c| {
            c.after >= t.min_failures && c.after as f64 >= t.failure_factor * c.before as f64
        })
        .map(|c| (c.item, c.kind, c.before, c.after))
        .collect();
    let signals: Vec<SignalVerdict> = inputs
        .measurements
        .iter()
        .filter_map(|m| {
            let item = inputs.scope.get(m.item)?;
            (item.effect != Effect::NotPushed && !intended(item))
                .then(|| judge_signal(inputs, item, m))
        })
        .collect();
    let hard_evidence = !device_evidence.is_empty() || !client_evidence.is_empty();
    let exclusive = inputs.overlapping_changes == 0;
    let mut unmonitored = None;
    let grade = if monitored.is_empty() {
        unmonitored = Some(Unmonitored::NothingReached);
        Grade::NotMonitored
    } else if hard_evidence {
        // Hard evidence ties the failure to the devices, not to this change: another change there could be the cause.
        if exclusive {
            Grade::Likely
        } else {
            Grade::Possibly
        }
    } else {
        match signals.iter().map(|s| s.grade).min() {
            Some(grade @ (Grade::Likely | Grade::Possibly)) => grade,
            _ if !expected.is_empty() => Grade::ExpectedEffect,
            // Silence on an optional metric is normal, but a failed read is a coverage gap.
            Some(Grade::NoImpact) if signals.iter().any(|s| s.error.is_some()) => {
                Grade::NotEnoughData
            }
            Some(grade) => grade,
            // No signal was measured: only hard evidence was watched, and none came, or nothing was.
            None => {
                unmonitored = Some(Unmonitored::NoSignal);
                Grade::NotMonitored
            }
        }
    };
    // A possible cause that only another change in the same window keeps from being likely: hard evidence with
    // another change there, or a signal with persistence, onset and the control group passed, where exclusivity is
    // the one test left that lowers it to possibly.
    let overlapping = grade == Grade::Possibly
        && (hard_evidence
            || signals.iter().any(|s| {
                s.grade == Grade::Possibly
                    && [Test::Persistence, Test::Onset, Test::ControlGroup]
                        .iter()
                        .all(|test| outcome_of(s, *test) == Some(Outcome::Passed))
            }));
    Verdict {
        grade,
        signals,
        device_evidence,
        client_evidence,
        expected,
        overlapping,
        unmonitored,
    }
}
