//! `guardian/plugins/base.py`: the rule plug-in boundary, what a plug-in may plan, and how one failing plug-in stays
//! one gap.
//!
//! A plug-in turns a change into obligations it can answer, reads what it needs through the Reader, and reports what
//! it found. It never reaches a network itself, keeps no state between attempts and holds no configuration values.
//! Planning, collection and evaluation are each isolated: a plug-in that fails, plans something it does not own, or
//! claims a path of an atom that never changed becomes one bounded gap for that plug-in, and every other plug-in
//! still runs.

use super::super::change::{ChangeSet, ChangedObject, covers};
use super::super::contracts::{
    ChangeAtom, Conclusion, ContractError, Evidence, EvidenceCollection, EvidenceWindow,
    ExpectedDevice, MAX_IDENTIFIER_CHARS, MAX_RULE_READS, MAX_TEXT_CHARS, Obligation,
    ObligationKind, RulePlan, Validate, bound_reason,
};
use super::super::evidence::{mentions_device, normalized_mac};
use super::super::moment::Moment;
use super::super::reader::{BoxFuture, Reader, RuleRead};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub const MAX_PLUGIN_GAPS: usize = 8;
pub const PLAN_FAILED: &str = "planning failed";
pub const COLLECTION_FAILED: &str = "collection failed";
pub const EVALUATION_FAILED: &str = "evaluation failed";
pub const PAIRED_READS: usize = 2;
pub const NOT_READ_REASON: &str = "The read this observation needs was not made";
pub const PARTIAL_REASON: &str =
    "The result was incomplete, so absence of a row establishes nothing";

/// `PluginError`: a plug-in broke the plug-in contract, or a read it needed was refused. It becomes that plug-in's
/// gap, never an aborted attempt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PluginError(pub String);

impl From<ContractError> for PluginError {
    fn from(error: ContractError) -> Self {
        Self(error.0)
    }
}

/// What a plan carries beyond the rule plan itself: nothing for a plain plan, else the one target its plug-in reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanTarget {
    /// A plain `RulePlan`, with no gaps of its own.
    Rule,
    /// `WlanAuthPlan` and `WlanRemovalPlan`.
    Wlan {
        site_id: Option<String>,
        wlan_id: Option<String>,
        label: String,
    },
    /// `SwitchPortPlan`.
    Port {
        site_id: Option<String>,
        device_mac: Option<String>,
        port_id: Option<String>,
    },
}

/// `PluginPlan`: a plan, what planning could not address (reported as this plug-in's gaps), and what it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPlan {
    pub rule: RulePlan,
    pub gaps: Vec<String>,
    pub target: PlanTarget,
}

impl PluginPlan {
    /// The plan as Python's `model_dump(mode="json")` writes it.
    pub fn to_value(&self) -> Value {
        let mut value = match serde_json::to_value(&self.rule) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        };
        let optional = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
        match &self.target {
            PlanTarget::Rule => {}
            PlanTarget::Wlan {
                site_id,
                wlan_id,
                label,
            } => {
                value.insert("gaps".into(), serde_json::json!(self.gaps));
                value.insert("site_id".into(), optional(site_id));
                value.insert("wlan_id".into(), optional(wlan_id));
                value.insert("label".into(), Value::String(label.clone()));
            }
            PlanTarget::Port {
                site_id,
                device_mac,
                port_id,
            } => {
                value.insert("gaps".into(), serde_json::json!(self.gaps));
                value.insert("site_id".into(), optional(site_id));
                value.insert("device_mac".into(), optional(device_mac));
                value.insert("port_id".into(), optional(port_id));
            }
        }
        Value::Object(value)
    }
}

/// `RuleReading`: one rule read as its plug-in uses it, the citable bounded evidence and the whole result behind it.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleReading {
    pub evidence: Evidence,
    pub result: Map<String, Value>,
}

impl RuleReading {
    pub fn id(&self) -> &str {
        &self.evidence.id
    }
}

/// `RulePlugin`: one deterministic rule. `plan` returns `None` when the change is outside what it addresses.
pub trait RulePlugin: Send + Sync {
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn max_reads(&self) -> i64;
    fn agent_hint(&self) -> &'static str;

    /// The obligations and exclusions this plug-in takes on, or `None` when it does not apply.
    fn plan(
        &self,
        change: &ChangeSet,
        devices: &[ExpectedDevice],
    ) -> Result<Option<PluginPlan>, PluginError>;

    /// Everything the plan needs read, in a fixed order, through the Reader alone.
    fn collect<'a, 'r: 'a>(
        &'a self,
        plan: &'a PluginPlan,
        reader: &'a mut Reader<'r>,
    ) -> BoxFuture<'a, Result<Vec<RuleReading>, PluginError>>;

    /// A status for every rule obligation of the plan, with the severity and findings the reads show.
    fn evaluate(
        &self,
        plan: &PluginPlan,
        readings: &[RuleReading],
    ) -> Result<Conclusion, PluginError>;
}

/// `ReadResult`: the rows of one read, or the single bounded reason the read cannot be relied on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReadResult {
    pub rows: Vec<Map<String, Value>>,
    pub reason: String,
}

impl ReadResult {
    pub fn complete(&self) -> bool {
        self.reason.is_empty()
    }

    fn failed(reason: impl Into<String>) -> Self {
        Self {
            rows: Vec::new(),
            reason: reason.into(),
        }
    }
}

/// `RuleRun`: the plans the ledger numbers, the evidence recorded, and each plug-in's conclusion, by plug-in id.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleRun {
    pub plans: IndexMap<String, PluginPlan>,
    pub evidence: IndexMap<String, Vec<Evidence>>,
    pub conclusions: IndexMap<String, Conclusion>,
}

impl RuleRun {
    /// The plans as the ledger takes them.
    pub fn rule_plans(&self) -> IndexMap<String, RulePlan> {
        self.plans
            .iter()
            .map(|(id, plan)| (id.clone(), plan.rule.clone()))
            .collect()
    }
}

/// `rule_allowances`: each plug-in's declared read allowance; their sum stays within the attempt's own.
pub fn rule_allowances(plugins: &[&dyn RulePlugin]) -> Result<IndexMap<String, i64>, PluginError> {
    let allowances: IndexMap<String, i64> = plugins
        .iter()
        .map(|plugin| (plugin.id().to_string(), plugin.max_reads()))
        .collect();
    let total: i64 = allowances.values().sum();
    if total > MAX_RULE_READS {
        return Err(PluginError(format!(
            "The plug-ins declare {total} reads, above the attempt's {MAX_RULE_READS}"
        )));
    }
    Ok(allowances)
}

/// `run_rules`: plan, collect and evaluate every plug-in in id order, isolating each phase of each plug-in.
///
/// A plug-in whose planning fails contributes no plan, so it claims no ledger row. One whose collection fails is
/// still evaluated, with no readings; what it had read stays in the attempt's evidence registry, uncited.
pub async fn run_rules(
    plugins: &[&dyn RulePlugin],
    change: &ChangeSet,
    devices: &[ExpectedDevice],
    reader: &mut Reader<'_>,
) -> RuleRun {
    let mut run = RuleRun::default();
    let mut ordered = plugins.to_vec();
    ordered.sort_by_key(|plugin| plugin.id());
    for plugin in ordered {
        let mut gaps = Vec::new();
        let Some(plan) = planned(plugin, change, devices, &mut gaps) else {
            if !gaps.is_empty() {
                run.conclusions.insert(
                    plugin.id().to_string(),
                    Conclusion {
                        gaps: gaps_within(&gaps),
                        ..Conclusion::default()
                    },
                );
            }
            continue;
        };
        let readings = match plugin.collect(&plan, reader).await {
            Ok(readings) => readings,
            Err(error) => {
                gaps.push(format!(
                    "{} {COLLECTION_FAILED}: {}",
                    plugin.id(),
                    bound_reason(&error.0)
                ));
                Vec::new()
            }
        };
        run.evidence.insert(
            plugin.id().to_string(),
            readings.iter().map(|r| r.evidence.clone()).collect(),
        );
        let conclusion = evaluated(plugin, &plan, &readings, gaps);
        run.plans.insert(plugin.id().to_string(), plan);
        run.conclusions.insert(plugin.id().to_string(), conclusion);
    }
    run
}

fn planned(
    plugin: &dyn RulePlugin,
    change: &ChangeSet,
    devices: &[ExpectedDevice],
    gaps: &mut Vec<String>,
) -> Option<PluginPlan> {
    let outcome = plugin.plan(change, devices).and_then(|plan| {
        if let Some(plan) = &plan {
            plan.rule.validate()?;
            validate_plan(plugin, &plan.rule, change)?;
        }
        Ok(plan)
    });
    match outcome {
        Ok(plan) => plan,
        Err(error) => {
            gaps.push(format!(
                "{} {PLAN_FAILED}: {}",
                plugin.id(),
                bound_reason(&error.0)
            ));
            None
        }
    }
}

fn evaluated(
    plugin: &dyn RulePlugin,
    plan: &PluginPlan,
    readings: &[RuleReading],
    mut gaps: Vec<String>,
) -> Conclusion {
    let outcome = plugin.evaluate(plan, readings).and_then(|conclusion| {
        conclusion.validate()?;
        validate_conclusion(plugin, &plan.rule, &conclusion, readings)?;
        Ok(conclusion)
    });
    match outcome {
        Ok(mut conclusion) => {
            gaps.extend(conclusion.gaps.iter().cloned());
            conclusion.gaps = gaps_within(&gaps);
            conclusion
        }
        Err(error) => {
            gaps.push(format!(
                "{} {EVALUATION_FAILED}: {}",
                plugin.id(),
                bound_reason(&error.0)
            ));
            Conclusion {
                gaps: gaps_within(&gaps),
                ..Conclusion::default()
            }
        }
    }
}

/// `validate_plan`: every item is the plug-in's own, names an atom of this change, and claims paths that atom
/// really changed.
pub fn validate_plan(
    plugin: &dyn RulePlugin,
    plan: &RulePlan,
    change: &ChangeSet,
) -> Result<(), PluginError> {
    let items = plan
        .obligations
        .iter()
        .map(|o| (&o.owner, o.change_ref.as_ref(), &o.paths))
        .chain(
            plan.exclusions
                .iter()
                .map(|e| (&e.owner, Some(&e.change_ref), &e.paths)),
        );
    for (owner, change_ref, paths) in items {
        if owner != plugin.id() {
            return Err(PluginError(format!(
                "{} planned an item owned by {owner}",
                plugin.id()
            )));
        }
        let atom = change_ref.and_then(|id| change.atoms.iter().find(|atom| atom.id == *id));
        let Some(atom) = atom else {
            return Err(PluginError(format!(
                "{} refers to {}, which is not an atom of this change",
                plugin.id(),
                change_ref.map_or("None", String::as_str)
            )));
        };
        for prefix in paths {
            if !atom.paths.iter().any(|path| covers(prefix, path)) {
                return Err(PluginError(format!(
                    "{} claims {}, which {} did not change",
                    plugin.id(),
                    prefix.join("."),
                    atom.id
                )));
            }
        }
    }
    Ok(())
}

/// `validate_conclusion`: a plug-in reports on its own rule obligations and cites only citable evidence it collected,
/// and every device it reports is named by the evidence it cites.
pub fn validate_conclusion(
    plugin: &dyn RulePlugin,
    plan: &RulePlan,
    conclusion: &Conclusion,
    readings: &[RuleReading],
) -> Result<(), PluginError> {
    let own: BTreeSet<&str> = plan
        .obligations
        .iter()
        .filter(|o| o.kind == ObligationKind::Rule)
        .map(|o| o.id.as_str())
        .collect();
    if !conclusion
        .statuses
        .keys()
        .all(|id| own.contains(id.as_str()))
    {
        return Err(PluginError(format!(
            "{} reported a status for an obligation it does not own",
            plugin.id()
        )));
    }
    let citable: BTreeSet<&str> = readings
        .iter()
        .filter(|r| r.evidence.citable())
        .map(RuleReading::id)
        .collect();
    let cited = conclusion
        .statuses
        .values()
        .flat_map(|s| &s.evidence_ids)
        .chain(conclusion.findings.iter().flat_map(|f| &f.evidence_ids))
        .chain(
            conclusion
                .impacted_devices
                .iter()
                .flat_map(|d| &d.evidence_ids),
        );
    if cited.into_iter().any(|id| !citable.contains(id.as_str())) {
        return Err(PluginError(format!(
            "{} cited evidence it did not collect, or evidence that failed to collect",
            plugin.id()
        )));
    }
    for device in &conclusion.impacted_devices {
        let named = device.evidence_ids.iter().any(|id| {
            readings
                .iter()
                .rev()
                .find(|r| r.id() == id)
                .is_some_and(|r| mentions_device(&r.evidence, &device.mac))
        });
        if !named {
            return Err(PluginError(format!(
                "{} reported {}, which the evidence it cites does not name",
                plugin.id(),
                device.mac
            )));
        }
    }
    Ok(())
}

// -- shared planning vocabulary ----------------------------------------------------------------------------------

/// `objects_of`: the changed objects of one registry type, in change-set order.
pub fn objects_of<'c>(change: &'c ChangeSet, object_type: &str) -> Vec<&'c ChangedObject> {
    change
        .objects
        .iter()
        .filter(|item| item.object_type == object_type)
        .collect()
}

/// `atoms_of`: the atoms of one changed object version, in id order.
pub fn atoms_of<'c>(change: &'c ChangeSet, changed: &ChangedObject) -> Vec<&'c ChangeAtom> {
    change
        .atoms
        .iter()
        .filter(|atom| {
            atom.logical_object_id == changed.logical_object_id && atom.version == changed.version
        })
        .collect()
}

/// `cohort`: the expected devices of one family, by MAC, optionally at one site. A device whose family no trigger
/// established is in no cohort.
pub fn cohort(devices: &[ExpectedDevice], device_type: &str, site_id: Option<&str>) -> Vec<String> {
    let mut macs: Vec<String> = devices
        .iter()
        .filter(|device| {
            device.device_type.map(|t| t.as_str()) == Some(device_type)
                && site_id.is_none_or(|site| device.site_id == site)
        })
        .map(|device| device.mac.clone())
        .collect();
    macs.sort();
    macs
}

/// `read_rows`: the rows of a read that can be relied on, from its whole validated result, or why it cannot be.
pub fn read_rows(reading: Option<&RuleReading>, key: &str) -> ReadResult {
    let Some(reading) = reading else {
        return ReadResult::failed(NOT_READ_REASON);
    };
    match reading.evidence.collection {
        EvidenceCollection::Error => {
            return ReadResult::failed(bound_reason(&format!(
                "The read failed: {}",
                reading.evidence.detail
            )));
        }
        EvidenceCollection::Partial => return ReadResult::failed(PARTIAL_REASON),
        EvidenceCollection::Complete => {}
    }
    match reading.result.get(key) {
        Some(Value::Array(rows)) => ReadResult {
            rows: rows
                .iter()
                .filter_map(|row| row.as_object().cloned())
                .collect(),
            reason: String::new(),
        },
        _ => ReadResult::failed(format!("The result held no {key}")),
    }
}

/// `named_devices`: the devices the citable evidence of these readings names, in the order given.
pub fn named_devices(macs: &[String], readings: &[RuleReading]) -> Vec<String> {
    let items: Vec<&Evidence> = readings
        .iter()
        .map(|r| &r.evidence)
        .filter(|e| e.citable())
        .collect();
    macs.iter()
        .filter(|mac| items.iter().any(|item| mentions_device(item, mac)))
        .cloned()
        .collect()
}

/// `read`: one read, as a plug-in makes it.
pub async fn read(reader: &mut Reader<'_>, request: RuleRead) -> Result<RuleReading, PluginError> {
    request.validate()?;
    let evidence = reader
        .read(&request)
        .await
        .map_err(|error| PluginError(error.to_string()))?;
    let result = reader.full_result(&evidence);
    Ok(RuleReading { evidence, result })
}

/// `window_start`: when a read's window opens, for ordering a pair of reads; a read without one sorts first.
pub fn window_start(reading: &RuleReading) -> i64 {
    reading
        .evidence
        .window
        .map_or(i64::MIN, |window| window.start.micros())
}

/// `changed_at`: the middle of a window, as Python halves a `timedelta` (to the microsecond, half to even).
pub fn changed_at(window: &EvidenceWindow) -> Moment {
    let span = window.end.micros() - window.start.micros();
    let half = span.div_euclid(2);
    let half = if span.rem_euclid(2) == 1 && half % 2 != 0 {
        half + 1
    } else {
        half
    };
    Moment::from_micros(window.start.micros() + half)
}

/// `text`: one finding or gap line, within the stored bound.
pub fn text(value: &str) -> String {
    if value.chars().count() <= MAX_TEXT_CHARS {
        value.to_string()
    } else {
        let kept: String = value.chars().take(MAX_TEXT_CHARS - 1).collect();
        format!("{kept}…")
    }
}

/// `string`: a payload field that must be a non-empty string to be used at all.
pub fn string(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// `mac`: a device identity a payload names, normalized.
pub fn mac(value: Option<&Value>) -> Option<String> {
    value.and_then(normalized_mac)
}

/// `number`: a payload field that must be a real number, never a bool, to be used at all.
pub fn number(value: Option<&Value>) -> Option<f64> {
    match value? {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// `gaps_within`: the first few gaps, bounded, in the order they were found.
pub fn gaps_within(gaps: &[String]) -> Vec<String> {
    gaps.iter().take(MAX_PLUGIN_GAPS).map(|g| text(g)).collect()
}

/// `obligation_ids`: the plan's own rule obligation ids, in plan order.
pub fn obligation_ids(plan: &RulePlan) -> Vec<String> {
    plan.obligations
        .iter()
        .filter(|o| o.kind == ObligationKind::Rule)
        .map(|o| o.id.clone())
        .collect()
}

/// `numbered`: the obligations under plan-local ids `O1..On`, in the order the plug-in built them.
pub fn numbered(obligations: Vec<Obligation>) -> Vec<Obligation> {
    obligations
        .into_iter()
        .enumerate()
        .map(|(index, mut item)| {
            item.id = format!("O{}", index + 1);
            item
        })
        .collect()
}

/// `identifier`: an identifier bounded to what a contract stores.
pub fn identifier(value: &str) -> String {
    value.chars().take(MAX_IDENTIFIER_CHARS).collect()
}

/// Python's `datetime.fromtimestamp(seconds, UTC)`: rounded to the microsecond, half to even, within years 1 to 9999.
pub fn moment_from_seconds(seconds: f64) -> Option<Moment> {
    if !seconds.is_finite() {
        return None;
    }
    let whole = seconds.trunc();
    let mut micros = ((seconds - whole) * 1e6).round_ties_even();
    let mut whole = whole;
    if micros >= 1e6 {
        whole += 1.0;
        micros -= 1e6;
    } else if micros < 0.0 {
        whole -= 1.0;
        micros += 1e6;
    }
    // 0001-01-01 and 9999-12-31T23:59:59 in epoch seconds.
    if !(-62_135_596_800.0..=253_402_300_799.0).contains(&whole) {
        return None;
    }
    Some(Moment::from_micros(
        whole as i64 * 1_000_000 + micros as i64,
    ))
}

/// A moment as Python's `datetime.timestamp()` gives it.
pub fn seconds(moment: Moment) -> f64 {
    moment.micros() as f64 / 1e6
}
