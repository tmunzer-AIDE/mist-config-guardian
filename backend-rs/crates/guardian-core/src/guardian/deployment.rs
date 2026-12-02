//! Guardian deployment pairing (`guardian/deployment.py`): which devices an audit reached, when it changed, and
//! whether each device applied it.
//!
//! Provider occurrence times have whole-second precision and carry no sequence field, so every comparison truncates
//! to the second and same-second conflicts stay ambiguous. A receipt without a provider time is ordered by its
//! receipt time, which adds a gap and never confirms a deployment.
//!
//! Each outcome is assigned to at most one trigger: an outcome carrying an `audit_id` only to a trigger of that
//! audit on its device that is not after it, an outcome without one to the latest trigger at or before it within 30
//! minutes. A trigger of another change in the outcome's second, or in the latest earlier second, leaves an unlinked
//! outcome ambiguous.

use super::contracts::{
    AnchorSource, Band, Conclusion, DeviceImpact, DeviceType, Evidence, EvidenceCollection,
    EvidenceKind, EvidenceRepresentation, EvidenceScope, EvidenceWindow, ExpectedDevice,
    ObligationKind, ObligationStatus, RunAnchor, StatusValue,
};
use super::evidence::{
    BudgetError, Counts, DEPLOYMENT_EVIDENCE_BUDGET, EvidenceError, EvidenceRegistry,
    WIDEST_EVIDENCE_ID, bounded,
};
use super::ledger::{Ledger, Statuses};
use super::moment::Moment;
use chrono::TimeDelta;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const PAIRING_BOUND_MINUTES: i64 = 30;
pub const SHOWN_OUTCOMES: usize = 3;
pub const LISTED_DEVICES: usize = 3;

pub const NO_TRIGGER_REASON: &str = "No audit-linked deployment trigger was observed";
pub const NO_OUTCOME_REASON: &str = "No deployment outcome was observed";
pub const FAILED_REASON: &str = "The latest deployment outcome is failed";
pub const REVERTED_REASON: &str = "The latest deployment outcome is reverted";
pub const CONFLICT_REASON: &str =
    "Conflicting deployment outcomes were reported in the same second";
pub const AMBIGUOUS_TRIGGERS_REASON: &str =
    "The latest deployment outcome could belong to another change's trigger";
pub const RECEIPT_TIME_REASON: &str = "Deployment ordering relies on receipt time only";

const DELAY_GAP: &str = "Audit-linked deployment outcomes arrived more than 30 minutes after their trigger and were accepted";
const UNMATCHED_GAP: &str =
    "Audit-linked deployment outcomes with no matching earlier trigger were ignored";
const RECEIPT_TIME_GAP: &str =
    "Deployment ordering relies on receipt time only, which cannot confirm a deployment";
const AMBIGUOUS_GAP: &str = "Deployment outcomes could not be attributed unambiguously";
const OUT_OF_BOUND_GAP: &str = "Unlinked deployment outcomes arrived more than 30 minutes after every earlier trigger and were not paired";
const GAP_ORDER: &[&str] = &[
    RECEIPT_TIME_GAP,
    AMBIGUOUS_GAP,
    OUT_OF_BOUND_GAP,
    UNMATCHED_GAP,
    DELAY_GAP,
];

const USER_TRIGGER_EVENTS: &[&str] = &[
    "AP_CONFIG_CHANGED_BY_USER",
    "SW_CONFIG_CHANGED_BY_USER",
    "GW_CONFIG_CHANGED_BY_USER",
];
const RRM_TRIGGER: &str = "AP_CONFIG_CHANGED_BY_RRM";

fn pairing_bound() -> TimeDelta {
    TimeDelta::minutes(PAIRING_BOUND_MINUTES)
}

fn is_user_trigger(event_type: &str) -> bool {
    USER_TRIGGER_EVENTS.contains(&event_type)
}

fn is_trigger(event_type: &str) -> bool {
    is_user_trigger(event_type) || event_type == RRM_TRIGGER
}

/// `TRIGGER_DEVICE_TYPES`: the device family each user trigger names.
fn trigger_device_type(event_type: &str) -> Option<DeviceType> {
    match event_type {
        "AP_CONFIG_CHANGED_BY_USER" => Some(DeviceType::Ap),
        "SW_CONFIG_CHANGED_BY_USER" => Some(DeviceType::Switch),
        "GW_CONFIG_CHANGED_BY_USER" => Some(DeviceType::Gateway),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutcomeKind {
    Configured,
    Failed,
    Reverted,
}

impl OutcomeKind {
    fn troubled(self) -> bool {
        matches!(self, Self::Failed | Self::Reverted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentState {
    #[default]
    Unknown,
    Configured,
    Failed,
    Reverted,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Correlation {
    #[default]
    None,
    AuditId,
    Time,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    AuditId,
    Time,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Precondition {
    Satisfied,
    #[default]
    Unsatisfied,
}

/// `outcome_kind`: `*_CONFIGURED`, `*_CONFIG_FAILED` and `*_CONFIG_REVERTED` for access points, switches and
/// gateways.
pub fn outcome_kind(event_type: &str) -> Option<OutcomeKind> {
    let prefix = event_type.split('_').next().unwrap_or(event_type);
    if !["AP", "SW", "GW"].contains(&prefix) {
        return None;
    }
    match &event_type[prefix.len()..] {
        "_CONFIGURED" => Some(OutcomeKind::Configured),
        "_CONFIG_FAILED" => Some(OutcomeKind::Failed),
        "_CONFIG_REVERTED" => Some(OutcomeKind::Reverted),
        _ => None,
    }
}

/// `provider_second`: a time at the provider's precision, truncated to the whole second.
pub fn provider_second(value: Moment) -> Moment {
    Moment::from_micros(value.micros().div_euclid(1_000_000) * 1_000_000)
}

/// `DeviceGaps`: gaps that name the devices they concern, each kind reported once with a device count and a few
/// MACs.
#[derive(Debug, Default)]
struct DeviceGaps {
    devices: BTreeMap<&'static str, BTreeSet<String>>,
}

impl DeviceGaps {
    fn add(&mut self, gap: &'static str, mac: &str) {
        self.devices.entry(gap).or_default().insert(mac.to_string());
    }

    fn texts(&self) -> Vec<String> {
        GAP_ORDER
            .iter()
            .filter_map(|gap| {
                let macs = self.devices.get(gap).filter(|macs| !macs.is_empty())?;
                let mut listed = macs
                    .iter()
                    .take(LISTED_DEVICES)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = macs.len() as i64 - LISTED_DEVICES as i64;
                if more > 0 {
                    listed.push_str(&format!(" and {more} more"));
                }
                Some(format!("{gap} on {} device(s): {listed}", macs.len()))
            })
            .collect()
    }
}

/// `DeviceEventReceipt`: one device-event receipt as normalized for pairing. `occurred_at` is the provider's time,
/// when it had one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceEventReceipt {
    pub receipt_id: String,
    pub received_at: Moment,
    pub event_type: String,
    pub device_mac: String,
    pub site_id: String,
    #[serde(default)]
    pub occurred_at: Option<Moment>,
    #[serde(default)]
    pub audit_id: Option<String>,
}

/// `ReplayFrame`: the audit, its anchor and the fixed evidence instant that bound every replay of one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayFrame {
    pub audit_id: String,
    pub anchor: RunAnchor,
    pub as_of: Moment,
}

impl ReplayFrame {
    /// `changed_at - 30 min`, at the provider's precision.
    pub fn pairing_start(&self) -> Moment {
        provider_second(self.anchor.changed_at).plus(-pairing_bound())
    }
}

/// `expected_devices`: devices with a `*_CONFIG_CHANGED_BY_USER` receipt carrying this audit, by MAC, each at its
/// latest site.
pub fn expected_devices(
    receipts: &[DeviceEventReceipt],
    audit_id: &str,
    as_of: Moment,
) -> Vec<ExpectedDevice> {
    // Per device: the latest trigger's (second, receipt time, receipt id), its site and its event type.
    type Latest<'a> = ((Moment, Moment, &'a str), &'a str, &'a str);
    let mut latest: BTreeMap<&str, Latest> = BTreeMap::new();
    for item in receipts {
        if !is_user_trigger(&item.event_type)
            || item.audit_id.as_deref() != Some(audit_id)
            || item.received_at > as_of
        {
            continue;
        }
        let key = (
            Event::of(item).second,
            item.received_at,
            item.receipt_id.as_str(),
        );
        let newer = latest
            .get(item.device_mac.as_str())
            .is_none_or(|(known, _, _)| key > *known);
        if newer {
            latest.insert(&item.device_mac, (key, &item.site_id, &item.event_type));
        }
    }
    latest
        .into_iter()
        .map(|(mac, (_, site, event))| ExpectedDevice {
            mac: mac.to_string(),
            site_id: site.to_string(),
            device_type: trigger_device_type(event),
        })
        .collect()
}

/// `resolve_anchor`: the audit's event time, else the earliest provider time of an audit-linked user trigger, else
/// the audit's receipt time.
pub fn resolve_anchor(
    receipts: &[DeviceEventReceipt],
    audit_id: &str,
    audit_time: Option<Moment>,
    received_at: Moment,
    as_of: Moment,
) -> RunAnchor {
    if let Some(changed_at) = audit_time {
        return RunAnchor {
            changed_at,
            source: AnchorSource::Audit,
        };
    }
    let triggered = receipts
        .iter()
        .filter(|item| {
            is_user_trigger(&item.event_type)
                && item.audit_id.as_deref() == Some(audit_id)
                && item.received_at <= as_of
        })
        .filter_map(|item| item.occurred_at.map(provider_second))
        .min();
    match triggered {
        Some(changed_at) => RunAnchor {
            changed_at,
            source: AnchorSource::DeviceTrigger,
        },
        None => RunAnchor {
            changed_at: received_at,
            source: AnchorSource::Receipt,
        },
    }
}

/// `PairedOutcome`: outcomes of one kind in one second assigned to this audit's trigger; duplicates are idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedOutcome {
    pub kind: OutcomeKind,
    pub event_type: String,
    pub occurred_at: Moment,
    pub correlation: Link,
    #[serde(default = "one")]
    pub count: i64,
}

fn one() -> i64 {
    1
}

fn no_outcome() -> Option<String> {
    Some(NO_OUTCOME_REASON.into())
}

fn band_none() -> Band {
    Band::None
}

/// `DeviceDeployment`: this audit's trigger on one device, the outcomes paired with it, its state and both
/// projections. The defaults describe a trigger with no outcome yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDeployment {
    pub mac: String,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub triggered_at: Option<Moment>,
    #[serde(default)]
    pub outcomes: Vec<PairedOutcome>,
    #[serde(default)]
    pub correlation: Correlation,
    #[serde(default)]
    pub state: DeploymentState,
    #[serde(default)]
    pub recovered: bool,
    #[serde(default = "band_none")]
    pub peak: Band,
    #[serde(default = "band_none")]
    pub current: Band,
    #[serde(default)]
    pub precondition: Precondition,
    #[serde(default = "no_outcome")]
    pub reason: Option<String>,
}

impl DeviceDeployment {
    fn new(mac: &str, site_id: Option<String>) -> Self {
        Self {
            mac: mac.to_string(),
            site_id,
            trigger: None,
            triggered_at: None,
            outcomes: Vec::new(),
            correlation: Correlation::None,
            state: DeploymentState::Unknown,
            recovered: false,
            peak: Band::None,
            current: Band::None,
            precondition: Precondition::Unsatisfied,
            reason: no_outcome(),
        }
    }
}

/// `DeploymentReplay`: every row device's deployment, and which device each deployment precondition names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentReplay {
    #[serde(default)]
    pub devices: Vec<DeviceDeployment>,
    #[serde(default)]
    pub preconditions: IndexMap<String, String>,
    #[serde(default = "band_none")]
    pub peak: Band,
    #[serde(default = "band_none")]
    pub current: Band,
    #[serde(default)]
    pub gaps: Vec<String>,
}

impl DeploymentReplay {
    pub fn device(&self, mac: &str) -> Option<&DeviceDeployment> {
        self.devices.iter().find(|device| device.mac == mac)
    }

    /// `statuses`: a precondition is satisfied only when this audit's trigger is unambiguously configured.
    pub fn statuses(&self) -> Statuses {
        self.preconditions
            .iter()
            .filter_map(|(obligation_id, mac)| {
                let device = self.device(mac)?;
                let status = match device.precondition {
                    Precondition::Satisfied => StatusValue::Satisfied,
                    Precondition::Unsatisfied => StatusValue::Unsatisfied,
                };
                Some((
                    obligation_id.clone(),
                    ObligationStatus {
                        status,
                        reason: device.reason.clone(),
                        evidence_ids: Vec::new(),
                    },
                ))
            })
            .collect()
    }
}

/// `pair_deployments`: pair device events over `[changed_at - 30 min, as_of]` for every device a ledger row
/// targets. Statuses exist only for the ledger's deployment preconditions.
pub fn pair_deployments(
    receipts: &[DeviceEventReceipt],
    frame: &ReplayFrame,
    ledger: &Ledger,
) -> DeploymentReplay {
    let sites: BTreeMap<String, Option<String>> = super::ledger::RowDevices::of(ledger)
        .targets()
        .iter()
        .map(|(mac, target)| (mac.clone(), target.site_id.clone()))
        .collect();
    let mut events: BTreeMap<&str, Vec<Event>> = BTreeMap::new();
    let start = frame.pairing_start();
    for item in receipts {
        if !sites.contains_key(&item.device_mac) || item.received_at > frame.as_of {
            continue;
        }
        if !is_trigger(&item.event_type) && outcome_kind(&item.event_type).is_none() {
            continue;
        }
        let event = Event::of(item);
        if start <= event.second && event.second <= frame.as_of {
            events.entry(&item.device_mac).or_default().push(event);
        }
    }
    let mut gaps = DeviceGaps::default();
    let devices: Vec<DeviceDeployment> = sites
        .iter()
        .map(|(mac, site)| {
            let mut ordered = events.remove(mac.as_str()).unwrap_or_default();
            ordered.sort_by(|a, b| a.order().cmp(&b.order()));
            pair_device(mac, site.clone(), &ordered, &frame.audit_id, &mut gaps)
        })
        .collect();
    DeploymentReplay {
        preconditions: ledger
            .obligations
            .iter()
            .filter(|o| o.kind == ObligationKind::Deployment)
            .filter_map(|o| Some((o.id.clone(), o.target.device_mac.clone()?)))
            .collect(),
        peak: devices.iter().map(|d| d.peak).max().unwrap_or(Band::None),
        current: devices
            .iter()
            .map(|d| d.current)
            .max()
            .unwrap_or(Band::None),
        gaps: gaps.texts(),
        devices,
    }
}

/// `DeploymentRow`: a device's deployment for display, with its last few outcomes and their total.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentRow {
    pub mac: String,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub triggered_at: Option<Moment>,
    #[serde(default)]
    pub outcomes: Vec<PairedOutcome>,
    #[serde(default)]
    pub outcome_count: i64,
    pub correlation: Correlation,
    pub state: DeploymentState,
    pub recovered: bool,
    pub peak: Band,
    pub current: Band,
    pub precondition: Precondition,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Recording failed: the item did not fit its budgets, or its digest could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

/// `record_deployment`: record the one deployment evidence item and conclude, citing it from every status and
/// impacted device.
///
/// Devices whose precondition is unsatisfied or that carry a deployment warning get full rows, unsatisfied first,
/// while the budget allows; every other device is counted by precondition and peak in the same item.
pub fn record_deployment(
    replay: &DeploymentReplay,
    frame: &ReplayFrame,
    registry: &mut EvidenceRegistry,
) -> Result<Conclusion, RecordError> {
    let mut cited: Vec<String> = Vec::new();
    if !replay.devices.is_empty() {
        let rows: Vec<DeploymentRow> = replay.devices.iter().map(row).collect();
        let mut rest = Counts::new();
        for row in rows.iter().filter(|row| !notable(row)) {
            *rest.entry(category(row)).or_default() += 1;
        }
        let item = bounded(
            rows.iter().filter(|row| notable(row)).cloned().collect(),
            DEPLOYMENT_EVIDENCE_BUDGET,
            |row: &DeploymentRow| {
                (
                    row.precondition == Precondition::Satisfied,
                    std::cmp::Reverse(row.peak),
                    row.mac.clone(),
                )
            },
            category,
            |kept, omitted| {
                let mut counts = omitted.clone();
                for (name, count) in &rest {
                    *counts.entry(name.clone()).or_default() += count;
                }
                deployment_item(kept, &counts, frame)
            },
        )?;
        let id = registry.reserve("deployment")?;
        cited.push(registry.record(Evidence { id, ..item })?.id);
    }
    Ok(Conclusion {
        statuses: replay
            .statuses()
            .into_iter()
            .map(|(key, mut status)| {
                status.evidence_ids = cited.clone();
                (key, status)
            })
            .collect(),
        peak: replay.peak,
        current: replay.current,
        findings: Vec::new(),
        impacted_devices: replay
            .devices
            .iter()
            .filter(|device| device.peak != Band::None)
            .map(|device| DeviceImpact {
                mac: device.mac.clone(),
                severity: device.peak,
                evidence_ids: cited.clone(),
            })
            .collect(),
        gaps: replay.gaps.clone(),
    })
}

/// `_Event`: a deployment receipt placed in time. `second` is its provider second or, with receipt time only, its
/// receipt second: the latest it can have occurred. Only a provider time also bounds how early it occurred.
#[derive(Debug, Clone)]
struct Event<'a> {
    receipt: &'a DeviceEventReceipt,
    second: Moment,
    timed: bool,
    kind: Option<OutcomeKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Identity<'a> {
    Audit(&'a str),
    Rrm,
    Unlinked,
}

impl<'a> Event<'a> {
    fn of(receipt: &'a DeviceEventReceipt) -> Self {
        Self {
            receipt,
            second: provider_second(receipt.occurred_at.unwrap_or(receipt.received_at)),
            timed: receipt.occurred_at.is_some(),
            kind: outcome_kind(&receipt.event_type),
        }
    }

    fn order(&self) -> (Moment, &str) {
        (self.second, &self.receipt.receipt_id)
    }

    fn audit_id(&self) -> Option<&'a str> {
        self.receipt.audit_id.as_deref()
    }

    /// Which change a trigger belongs to: its audit, RRM, or an unlinked user change.
    fn identity(&self) -> Identity<'a> {
        match self.audit_id() {
            Some(audit) => Identity::Audit(audit),
            None if self.receipt.event_type == RRM_TRIGGER => Identity::Rrm,
            None => Identity::Unlinked,
        }
    }

    /// Whether this event can be at or before `other` at second precision.
    fn may_precede(&self, other: &Event) -> bool {
        !self.timed || self.second <= other.second
    }

    /// Whether this event is certainly after `first` and before `last`.
    fn surely_between(&self, first: &Event, last: &Event) -> bool {
        self.timed && last.timed && first.second < self.second && self.second < last.second
    }
}

struct Assigned<'a> {
    event: Event<'a>,
    kind: OutcomeKind,
    link: Link,
}

/// An outcome that may be this audit's but cannot be assigned to it, and why.
struct Uncertain<'a> {
    event: Event<'a>,
    reason: &'static str,
}

enum Pairing<'a> {
    Assigned(Assigned<'a>),
    Uncertain(Uncertain<'a>),
    Ignored,
}

/// The maximum by `order`, the first of equals, as Python's `max` keeps it.
fn latest<'e, 'a>(events: impl Iterator<Item = &'e Event<'a>>) -> Option<&'e Event<'a>>
where
    'a: 'e,
{
    let mut best: Option<&Event> = None;
    for event in events {
        if best.is_none_or(|b| event.order() > b.order()) {
            best = Some(event);
        }
    }
    best
}

fn pair_device(
    mac: &str,
    site_id: Option<String>,
    events: &[Event],
    audit_id: &str,
    gaps: &mut DeviceGaps,
) -> DeviceDeployment {
    let own: Vec<&Event> = events
        .iter()
        .filter(|e| e.kind.is_none() && e.audit_id() == Some(audit_id))
        .collect();
    let (assigned, uncertain) = assign(mac, events, audit_id, gaps);
    let shown = latest(own.iter().copied().filter(|t| t.timed)).or(own.last().copied());
    let mut base = DeviceDeployment::new(mac, site_id);
    base.trigger = shown.map(|t| t.receipt.event_type.clone());
    base.triggered_at = shown.filter(|t| t.timed).map(|t| t.second);
    base.outcomes = paired(&assigned);
    if own.is_empty() {
        base.reason = Some(NO_TRIGGER_REASON.into());
        return base;
    }
    for item in &uncertain {
        let gap = if item.reason == RECEIPT_TIME_REASON {
            RECEIPT_TIME_GAP
        } else {
            AMBIGUOUS_GAP
        };
        gaps.add(gap, mac);
    }
    let last = assigned.iter().map(|item| item.event.second).max();
    // Assigned failed or reverted outcomes warn whatever else is uncertain.
    let peak = if assigned.iter().any(|item| item.kind.troubled()) {
        Band::Warning
    } else {
        Band::None
    };
    // An uncertain outcome unsettles the state only if it may be the latest; otherwise it is only a gap.
    let unsettling: BTreeSet<&str> = uncertain
        .iter()
        .filter(|item| last.is_none_or(|last| item.event.second >= last))
        .map(|item| item.reason)
        .collect();
    if !unsettling.is_empty() {
        let reason = if unsettling.contains(RECEIPT_TIME_REASON) {
            RECEIPT_TIME_REASON
        } else {
            AMBIGUOUS_TRIGGERS_REASON
        };
        base.correlation = Correlation::Ambiguous;
        base.state = DeploymentState::Ambiguous;
        base.reason = Some(reason.into());
        base.peak = peak;
        return base;
    }
    let Some(last) = last else {
        return base;
    };
    let final_kinds: BTreeSet<OutcomeKind> = assigned
        .iter()
        .filter(|item| item.event.second == last)
        .map(|item| item.kind)
        .collect();
    if final_kinds.len() > 1 {
        // This trigger's own outcomes in an unknown order: the latest is unknown, but failed or reverted still warns,
        // and stays current when every outcome that may be the latest is failed or reverted.
        gaps.add(AMBIGUOUS_GAP, mac);
        base.correlation = correlation(&assigned);
        base.state = DeploymentState::Ambiguous;
        base.peak = peak;
        base.current = if final_kinds.iter().all(|kind| kind.troubled()) {
            Band::Warning
        } else {
            Band::None
        };
        base.reason = Some(CONFLICT_REASON.into());
        return base;
    }
    settle(base, &assigned)
}

/// `_assign`: this audit's assigned outcomes, and the outcomes that may be this audit's but cannot be assigned.
fn assign<'a>(
    mac: &str,
    events: &[Event<'a>],
    audit_id: &str,
    gaps: &mut DeviceGaps,
) -> (Vec<Assigned<'a>>, Vec<Uncertain<'a>>) {
    let triggers: Vec<&Event> = events.iter().filter(|e| e.kind.is_none()).collect();
    let mut assigned = Vec::new();
    let mut uncertain = Vec::new();
    for outcome in events {
        let Some(kind) = outcome.kind else { continue };
        let result = if outcome.audit_id().is_some() {
            exact_link(outcome, kind, &triggers, audit_id, mac, gaps)
        } else {
            time_fallback(outcome, kind, &triggers, audit_id, mac, gaps)
        };
        match result {
            Pairing::Assigned(item) => assigned.push(item),
            Pairing::Uncertain(item) => uncertain.push(item),
            Pairing::Ignored => {}
        }
    }
    (assigned, uncertain)
}

/// `_exact_link`: only a trigger of the outcome's audit on this device that is not after the outcome.
fn exact_link<'a>(
    outcome: &Event<'a>,
    kind: OutcomeKind,
    triggers: &[&Event],
    audit_id: &str,
    mac: &str,
    gaps: &mut DeviceGaps,
) -> Pairing<'a> {
    let linked: Vec<&&Event> = triggers
        .iter()
        .filter(|t| t.audit_id() == outcome.audit_id() && t.may_precede(outcome))
        .collect();
    if linked.is_empty() {
        gaps.add(UNMATCHED_GAP, mac);
        return Pairing::Ignored;
    }
    if outcome.audit_id() != Some(audit_id) {
        return Pairing::Ignored;
    }
    let confirmed = linked
        .iter()
        .filter(|t| t.timed && outcome.timed)
        .map(|t| t.second)
        .max();
    let Some(confirmed) = confirmed else {
        return Pairing::Uncertain(Uncertain {
            event: outcome.clone(),
            reason: RECEIPT_TIME_REASON,
        });
    };
    if outcome.second.micros() - confirmed.micros()
        > pairing_bound().num_microseconds().unwrap_or(0)
    {
        gaps.add(DELAY_GAP, mac);
    }
    Pairing::Assigned(Assigned {
        event: outcome.clone(),
        kind,
        link: Link::AuditId,
    })
}

/// `_time_fallback`: the latest triggers of any change at or before an unlinked outcome, within the bound.
fn time_fallback<'a>(
    outcome: &Event<'a>,
    kind: OutcomeKind,
    triggers: &[&Event],
    audit_id: &str,
    mac: &str,
    gaps: &mut DeviceGaps,
) -> Pairing<'a> {
    let found = fallback_triggers(outcome, triggers);
    if found.is_empty() {
        if triggers
            .iter()
            .any(|t| t.audit_id() == Some(audit_id) && t.may_precede(outcome))
        {
            gaps.add(OUT_OF_BOUND_GAP, mac);
        }
        return Pairing::Ignored;
    }
    let identities: BTreeSet<Identity> = found.iter().map(|t| t.identity()).collect();
    if !identities.contains(&Identity::Audit(audit_id)) {
        return Pairing::Ignored;
    }
    if !outcome.timed || !found.iter().all(|t| t.timed) {
        return Pairing::Uncertain(Uncertain {
            event: outcome.clone(),
            reason: RECEIPT_TIME_REASON,
        });
    }
    if identities.len() > 1 {
        return Pairing::Uncertain(Uncertain {
            event: outcome.clone(),
            reason: AMBIGUOUS_TRIGGERS_REASON,
        });
    }
    Pairing::Assigned(Assigned {
        event: outcome.clone(),
        kind,
        link: Link::Time,
    })
}

/// `_fallback_triggers`: every trigger that may be the latest at or before an unlinked outcome, within the bound.
fn fallback_triggers<'t, 'a>(outcome: &Event, triggers: &[&'t Event<'a>]) -> Vec<&'t Event<'a>> {
    let bound = pairing_bound().num_microseconds().unwrap_or(0);
    let possible: Vec<&Event> = triggers
        .iter()
        .copied()
        .filter(|t| {
            t.may_precede(outcome)
                && (!outcome.timed
                    || outcome.second.micros() - t.second.min(outcome.second).micros() <= bound)
        })
        .collect();
    possible
        .into_iter()
        .filter(|t| !triggers.iter().any(|u| u.surely_between(t, outcome)))
        .collect()
}

/// `_settle`: the state machine once the latest assigned outcome is known; failed or reverted anywhere warns.
fn settle(mut base: DeviceDeployment, assigned: &[Assigned]) -> DeviceDeployment {
    let mut last = &assigned[0];
    for item in assigned {
        if item.event.second > last.event.second {
            last = item;
        }
    }
    let troubled = assigned.iter().any(|item| item.kind.troubled());
    base.correlation = correlation(assigned);
    match last.kind {
        OutcomeKind::Configured => {
            base.state = DeploymentState::Configured;
            base.recovered = troubled;
            base.peak = if troubled { Band::Warning } else { Band::None };
            base.precondition = Precondition::Satisfied;
            base.reason = None;
        }
        kind => {
            base.state = if kind == OutcomeKind::Failed {
                DeploymentState::Failed
            } else {
                DeploymentState::Reverted
            };
            base.peak = Band::Warning;
            base.current = Band::Warning;
            base.reason = Some(
                if kind == OutcomeKind::Failed {
                    FAILED_REASON
                } else {
                    REVERTED_REASON
                }
                .into(),
            );
        }
    }
    base
}

fn correlation(assigned: &[Assigned]) -> Correlation {
    if assigned.iter().any(|item| item.link == Link::AuditId) {
        Correlation::AuditId
    } else {
        Correlation::Time
    }
}

fn paired(assigned: &[Assigned]) -> Vec<PairedOutcome> {
    let mut grouped: BTreeMap<(Moment, OutcomeKind), Vec<&Assigned>> = BTreeMap::new();
    for item in assigned {
        grouped
            .entry((item.event.second, item.kind))
            .or_default()
            .push(item);
    }
    grouped
        .into_iter()
        .map(|((second, kind), members)| {
            let first = latest_first(members.iter().map(|item| &item.event));
            PairedOutcome {
                kind,
                event_type: first.receipt.event_type.clone(),
                occurred_at: second,
                correlation: if members.iter().any(|item| item.link == Link::AuditId) {
                    Link::AuditId
                } else {
                    Link::Time
                },
                count: members.len() as i64,
            }
        })
        .collect()
}

/// The minimum by `order`, the first of equals, as Python's `min` keeps it.
fn latest_first<'e, 'a>(events: impl Iterator<Item = &'e Event<'a>>) -> &'e Event<'a>
where
    'a: 'e,
{
    let mut best: Option<&Event> = None;
    for event in events {
        if best.is_none_or(|b| event.order() < b.order()) {
            best = Some(event);
        }
    }
    best.expect("a group has members")
}

fn row(device: &DeviceDeployment) -> DeploymentRow {
    let skip = device.outcomes.len().saturating_sub(SHOWN_OUTCOMES);
    DeploymentRow {
        mac: device.mac.clone(),
        site_id: device.site_id.clone(),
        trigger: device.trigger.clone(),
        triggered_at: device.triggered_at,
        outcomes: device.outcomes[skip..].to_vec(),
        outcome_count: device.outcomes.len() as i64,
        correlation: device.correlation,
        state: device.state,
        recovered: device.recovered,
        peak: device.peak,
        current: device.current,
        precondition: device.precondition,
        reason: device.reason.clone(),
    }
}

fn notable(row: &DeploymentRow) -> bool {
    row.precondition == Precondition::Unsatisfied || row.peak != Band::None
}

fn category(row: &DeploymentRow) -> String {
    let precondition = match row.precondition {
        Precondition::Satisfied => "satisfied",
        Precondition::Unsatisfied => "unsatisfied",
    };
    format!("{precondition}:{}", row.peak.as_str())
}

fn deployment_item(kept: &[DeploymentRow], counts: &Counts, frame: &ReplayFrame) -> Evidence {
    let counted: Map<String, Value> = counts
        .iter()
        .filter(|(_, count)| **count != 0)
        .map(|(name, count)| (name.clone(), Value::from(*count)))
        .collect();
    let start = frame.pairing_start();
    let site_ids: BTreeSet<String> = kept.iter().filter_map(|row| row.site_id.clone()).collect();
    let mut payload = Map::new();
    payload.insert(
        "rows".into(),
        serde_json::to_value(kept).expect("rows serialize"),
    );
    payload.insert("omitted".into(), Value::Object(counted.clone()));
    Evidence {
        id: WIDEST_EVIDENCE_ID.into(),
        source: "deployment".into(),
        kind: EvidenceKind::Deployment,
        title: "Deployment pairing".into(),
        captured_at: frame.as_of,
        window: (start <= frame.as_of).then_some(EvidenceWindow {
            start,
            end: frame.as_of,
        }),
        scope: EvidenceScope {
            site_ids: site_ids.into_iter().collect(),
            device_macs: kept.iter().map(|row| row.mac.clone()).collect(),
        },
        collection: EvidenceCollection::Complete,
        representation: if counted.is_empty() {
            EvidenceRepresentation::Full
        } else {
            EvidenceRepresentation::Digest
        },
        payload,
        detail: if counted.is_empty() {
            String::new()
        } else {
            "Other devices are counted by precondition and deployment peak".into()
        },
    }
}
