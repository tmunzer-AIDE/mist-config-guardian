//! What the two WLAN rules share: choosing the one site WLAN an attempt reads, its obligations and its paired reads.

use super::base::{self, PAIRED_READS, PlanTarget, PluginError, PluginPlan, RuleReading};
use crate::guardian::change::{ChangeSet, ChangedObject, Scope};
use crate::guardian::contracts::{
    ChangeAtom, EvidenceKind, ExpectedDevice, Obligation, ObligationKind, ObligationRole, RulePlan,
    Target,
};
use crate::guardian::reader::{RuleRead, WindowName};
use indexmap::IndexMap;

pub const ORG_WLAN_GAP: &str =
    "Organization WLAN consumer resolution is not implemented; assume the change is effective.";
pub const NO_COHORT_GAP: &str = "No access point at this site had an audit-linked configuration change, so no device row is claimed.";

/// The atoms of one WLAN a rule claims, after the checks both rules make: an organization WLAN, or one without a
/// site or provider identity, is a gap instead. `what` names what could not be read.
pub fn claimable<'c>(
    changed: &ChangedObject,
    atoms: Vec<&'c ChangeAtom>,
    what: &str,
    gaps: &mut Vec<String>,
) -> Vec<&'c ChangeAtom> {
    if atoms.is_empty() {
        return atoms;
    }
    if changed.scope == Scope::Org {
        gaps.push(ORG_WLAN_GAP.to_string());
        return Vec::new();
    }
    if changed.site_id.as_deref().is_none_or(str::is_empty)
        || changed.mist_id.as_deref().is_none_or(str::is_empty)
    {
        let name = if changed.name.is_empty() {
            &changed.logical_object_id
        } else {
            &changed.name
        };
        gaps.push(format!(
            "WLAN {name}: the site or provider identity of the change is unknown, so its {what} cannot be read."
        ));
        return Vec::new();
    }
    atoms
}

/// The plan for the first candidate WLAN, by site then provider id; `further` says what the others were.
pub fn plan(
    id: &str,
    mut candidates: Vec<(&ChangedObject, Vec<&ChangeAtom>)>,
    devices: &[ExpectedDevice],
    mut gaps: Vec<String>,
    further: &str,
    finding_kinds: &[&str],
) -> Option<PluginPlan> {
    let target =
        |site_id: Option<String>, wlan_id: Option<String>, label: String| PlanTarget::Wlan {
            site_id,
            wlan_id,
            label,
        };
    if candidates.is_empty() {
        return (!gaps.is_empty()).then(|| PluginPlan {
            rule: RulePlan::default(),
            gaps: base::gaps_within(&gaps),
            target: target(None, None, String::new()),
        });
    }
    candidates.sort_by(|a, b| {
        let key = |item: &(&ChangedObject, Vec<&ChangeAtom>)| {
            (
                item.0.site_id.clone().unwrap_or_default(),
                item.0.mist_id.clone().unwrap_or_default(),
            )
        };
        key(a).cmp(&key(b))
    });
    let (changed, atoms) = &candidates[0];
    if candidates.len() > 1 {
        gaps.push(format!("{} {further}", candidates.len() - 1));
    }
    let site_id = changed.site_id.clone().unwrap_or_default();
    let wlan_id = changed.mist_id.clone().unwrap_or_default();
    let cohort = base::cohort(devices, "ap", Some(&site_id));
    if cohort.is_empty() {
        gaps.push(NO_COHORT_GAP.to_string());
    }
    let obligations = atoms
        .iter()
        .flat_map(|atom| {
            cohort.iter().map(|mac| Obligation {
                id: "O1".into(),
                owner: id.into(),
                change_ref: Some(atom.id.clone()),
                paths: atom.paths.clone(),
                role: ObligationRole::Observation,
                kind: ObligationKind::Rule,
                target: Target {
                    device_mac: Some(mac.clone()),
                    site_id: Some(site_id.clone()),
                    wlan_id: Some(wlan_id.clone()),
                    ..Target::default()
                },
                metric: None,
                empty_policy: None,
            })
        })
        .collect();
    Some(PluginPlan {
        rule: RulePlan {
            obligations: base::numbered(obligations),
            exclusions: Vec::new(),
            incident_types: Vec::new(),
            finding_kinds: finding_kinds.iter().map(|k| k.to_string()).collect(),
        },
        gaps: base::gaps_within(&gaps),
        target: target(
            Some(site_id),
            Some(wlan_id),
            base::identifier(&changed.name),
        ),
    })
}

/// The WLAN a plan reads, or the plug-in error of a plan that is not a WLAN plan.
pub struct Wlan<'p> {
    pub site_id: Option<&'p str>,
    pub wlan_id: Option<&'p str>,
    pub label: &'p str,
}

impl Wlan<'_> {
    /// The plan's label, else its provider id.
    pub fn name(&self) -> &str {
        if self.label.is_empty() {
            self.wlan_id.unwrap_or("None")
        } else {
            self.label
        }
    }
}

pub fn wlan<'p>(id: &str, plan: &'p PluginPlan) -> Result<Wlan<'p>, PluginError> {
    match &plan.target {
        PlanTarget::Wlan {
            site_id,
            wlan_id,
            label,
        } => Ok(Wlan {
            site_id: site_id.as_deref(),
            wlan_id: wlan_id.as_deref(),
            label,
        }),
        _ => Err(PluginError(format!(
            "{id} was given another plug-in's plan"
        ))),
    }
}

/// One of the two paired reads of a WLAN.
pub fn read(
    id: &str,
    wlan: &Wlan<'_>,
    what: &str,
    path: &str,
    limit: &str,
    window: WindowName,
) -> RuleRead {
    let site = wlan.site_id.unwrap_or("None");
    RuleRead {
        plugin: id.into(),
        title: base::text(&format!(
            "{what} of WLAN {} {} the change",
            wlan.name(),
            window.as_str()
        )),
        kind: EvidenceKind::ServiceHealth,
        path: format!("/api/v1/sites/{site}/{path}"),
        params: IndexMap::from([
            (
                "wlan_id".to_string(),
                wlan.wlan_id.unwrap_or("None").to_string(),
            ),
            ("limit".to_string(), limit.to_string()),
        ]),
        site_id: wlan.site_id.map(str::to_string),
        device_macs: Vec::new(),
        window: Some(window),
        omit_fields: Vec::new(),
        org_neutral: false,
    }
}

/// The readings with a window, in window order, when there are exactly the two of a pair.
pub fn paired(readings: &[RuleReading]) -> Option<Vec<&RuleReading>> {
    let mut ordered: Vec<&RuleReading> = readings
        .iter()
        .filter(|item| item.evidence.window.is_some())
        .collect();
    ordered.sort_by_key(|item| base::window_start(item));
    (ordered.len() == PAIRED_READS).then_some(ordered)
}

/// The ids of the citable readings, in reading order.
pub fn cited(readings: &[RuleReading]) -> Vec<String> {
    readings
        .iter()
        .filter(|item| item.evidence.citable())
        .map(|item| item.id().to_string())
        .collect()
}

/// Whether the change set has this WLAN's lifecycle in it at all.
pub fn wlans(change: &ChangeSet) -> Vec<&ChangedObject> {
    base::objects_of(change, "wlans")
}
