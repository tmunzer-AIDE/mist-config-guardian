//! `guardian/plugins/wlan_removal.py`: a site WLAN that was deleted or disabled, and the client sessions it served.
//!
//! A client connected before the change and disconnected after it is a possible disruption of that WLAN's service,
//! never an access-point failure, a cause, or a failed join. Missing or truncated session evidence is never zero
//! usage, and no aggregate infrastructure health can reach this rule's severity.

use super::base::{self, PluginError, PluginPlan, RulePlugin, RuleReading};
use super::wlan::{self, Wlan};
use crate::guardian::change::{ChangeSet, ChangedObject, ObjectChangeKind};
use crate::guardian::contracts::{
    Band, ChangeAtom, Conclusion, DeviceImpact, ExpectedDevice, Finding, ObligationStatus,
    StatusValue,
};
use crate::guardian::moment::Moment;
use crate::guardian::reader::{BoxFuture, Reader, WindowName};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub const ID: &str = "wlan-removal";
pub const VERSION: &str = "1";
pub const MAX_READS: i64 = 2;
const SESSION_LIMIT: &str = "1000";
const SHOWN_DEVICES: usize = 10;

pub const AGENT_HINT: &str = "Investigate removal/disable only in the resolved WLAN cohort. Compare prior usage and subsequent disconnects. Successful roaming and ordinary departures are counterevidence. Missing sessions are not zero clients. Serving APs describe client service, not AP failure. Failed new joins are a separate gap. Never use aggregate AP health for the WLAN lifecycle verdict. Cite only observed current checks; describe unresolved consumers explicitly.";

const DISRUPTION_TEXT: &str = "Ordinary disconnects or roaming remain possible; AP failure and causation are not established.";
const QUIET_TEXT: &str = "Failed joins and unrecorded sessions are not covered.";
const SCOPE_REASON: &str = "The session evidence named another WLAN";

/// `Sessions`: what the paired session reads say, or the one reason they cannot be relied on.
#[derive(Debug, Default)]
struct Sessions {
    reason: String,
    baseline: usize,
    clients: BTreeSet<String>,
    access_points: Vec<String>,
}

/// `WlanRemovalPlugin`: a site WLAN deleted or disabled; that WLAN's client sessions, before against after.
pub struct WlanRemovalPlugin;

impl RulePlugin for WlanRemovalPlugin {
    fn id(&self) -> &'static str {
        ID
    }

    fn version(&self) -> &'static str {
        VERSION
    }

    fn max_reads(&self) -> i64 {
        MAX_READS
    }

    fn agent_hint(&self) -> &'static str {
        AGENT_HINT
    }

    fn plan(
        &self,
        change: &ChangeSet,
        devices: &[ExpectedDevice],
    ) -> Result<Option<PluginPlan>, PluginError> {
        let mut gaps = Vec::new();
        let candidates = wlan::wlans(change)
            .into_iter()
            .map(|changed| (changed, lifecycle_atoms(change, changed, &mut gaps)))
            .filter(|(_, atoms)| !atoms.is_empty())
            .collect();
        Ok(wlan::plan(
            ID,
            candidates,
            devices,
            gaps,
            "further changed WLAN(s) were not checked; this attempt reads one WLAN's client sessions.",
            &["ssid_removed", "radio_wlans_reduced"],
        ))
    }

    fn collect<'a, 'r: 'a>(
        &'a self,
        plan: &'a PluginPlan,
        reader: &'a mut Reader<'r>,
    ) -> BoxFuture<'a, Result<Vec<RuleReading>, PluginError>> {
        Box::pin(async move {
            let target = wlan::wlan(ID, plan)?;
            if target.wlan_id.is_none() || plan.rule.obligations.is_empty() {
                return Ok(Vec::new());
            }
            let mut readings = Vec::new();
            for window in [WindowName::Before, WindowName::After] {
                readings.push(base::read(reader, read(&target, window)).await?);
            }
            Ok(readings)
        })
    }

    fn evaluate(
        &self,
        plan: &PluginPlan,
        readings: &[RuleReading],
    ) -> Result<Conclusion, PluginError> {
        let target = wlan::wlan(ID, plan)?;
        let ids = base::obligation_ids(&plan.rule);
        let reading = sessions(&target, readings);
        if ids.is_empty() || !reading.reason.is_empty() {
            let unsatisfied = ObligationStatus::unsatisfied(base::text(&reading.reason));
            return Ok(Conclusion {
                statuses: ids
                    .into_iter()
                    .map(|id| (id, unsatisfied.clone()))
                    .collect(),
                gaps: plan.gaps.clone(),
                ..Conclusion::default()
            });
        }
        let cited = wlan::cited(readings);
        let severity = if reading.clients.is_empty() {
            Band::None
        } else {
            Band::Warning
        };
        let satisfied = ObligationStatus {
            status: StatusValue::Satisfied,
            reason: None,
            evidence_ids: cited.clone(),
        };
        Ok(Conclusion {
            statuses: ids.into_iter().map(|id| (id, satisfied.clone())).collect(),
            peak: severity,
            current: severity,
            findings: vec![Finding {
                text: finding_text(&target, &reading),
                severity,
                evidence_ids: cited.clone(),
            }],
            impacted_devices: base::named_devices(&reading.access_points, readings)
                .into_iter()
                .take(SHOWN_DEVICES)
                .map(|mac| DeviceImpact {
                    mac,
                    severity: Band::Warning,
                    evidence_ids: cited.clone(),
                })
                .collect(),
            gaps: plan.gaps.clone(),
        })
    }
}

fn finding_text(plan: &Wlan<'_>, reading: &Sessions) -> String {
    let wlan = plan.name();
    let seen = format!(
        "The before window recorded {} connected client(s).",
        reading.baseline
    );
    if reading.clients.is_empty() {
        base::text(&format!(
            "No client of WLAN {wlan} disconnected after the change. {seen} {QUIET_TEXT}"
        ))
    } else {
        base::text(&format!(
            "{} client(s) connected to WLAN {wlan} before the change disconnected after it. {seen} {DISRUPTION_TEXT}",
            reading.clients.len()
        ))
    }
}

/// Pair the before and after reads, and count the clients that were connected and then left. A departure is a
/// session of the after window that began before the change and ended after it, whether or not the before read
/// also returned that client.
fn sessions(plan: &Wlan<'_>, readings: &[RuleReading]) -> Sessions {
    let failed = |reason: &str| Sessions {
        reason: reason.to_string(),
        ..Sessions::default()
    };
    let Some(ordered) = wlan::paired(readings) else {
        return failed(base::NOT_READ_REASON);
    };
    let before = base::read_rows(Some(ordered[0]), "results");
    let after = base::read_rows(Some(ordered[1]), "results");
    if !before.complete() || !after.complete() {
        return failed(if before.complete() {
            &after.reason
        } else {
            &before.reason
        });
    }
    if before
        .rows
        .iter()
        .chain(&after.rows)
        .any(|row| base::string(row.get("wlan_id")).is_some_and(|id| Some(id) != plan.wlan_id))
    {
        return failed(SCOPE_REASON);
    }
    let Some(window) = ordered[1].evidence.window else {
        return failed(base::NOT_READ_REASON);
    };
    let departures: Vec<&Map<String, Value>> = after
        .rows
        .iter()
        .filter(|row| departed(row, window.start, window.end))
        .collect();
    let macs = |rows: &mut dyn Iterator<Item = &Map<String, Value>>, key: &str| {
        rows.filter_map(|row| base::mac(row.get(key)))
            .collect::<BTreeSet<String>>()
    };
    Sessions {
        reason: String::new(),
        baseline: macs(&mut before.rows.iter(), "mac").len(),
        clients: macs(&mut departures.iter().copied(), "mac"),
        access_points: macs(&mut departures.iter().copied(), "ap")
            .into_iter()
            .collect(),
    }
}

/// A session that started before the change and ended between the change and the end of the after window.
fn departed(row: &Map<String, Value>, changed_at: Moment, end: Moment) -> bool {
    let (Some(connect), Some(disconnect)) = (
        base::number(row.get("connect")),
        base::number(row.get("disconnect")),
    ) else {
        return false;
    };
    let changed_at = base::seconds(changed_at);
    connect < changed_at && changed_at <= disconnect && disconnect <= base::seconds(end)
}

/// The atoms a removal or disablement of this WLAN explains: every atom of a deleted object, else `enabled` when the
/// change did not switch it on. A WLAN created by the change cannot have lost a client.
fn lifecycle_atoms<'c>(
    change: &'c ChangeSet,
    changed: &ChangedObject,
    gaps: &mut Vec<String>,
) -> Vec<&'c ChangeAtom> {
    if changed.change_kind == ObjectChangeKind::Created {
        return Vec::new();
    }
    let atoms = base::atoms_of(change, changed)
        .into_iter()
        .filter(|atom| {
            changed.change_kind == ObjectChangeKind::Deleted
                || (atom.attribute == "enabled" && !turned_on(change, atom))
        })
        .collect();
    wlan::claimable(changed, atoms, "client sessions", gaps)
}

/// Whether the change switched the WLAN on. Atoms carry paths, so the direction comes from the masked view.
fn turned_on(change: &ChangeSet, atom: &ChangeAtom) -> bool {
    change.masked.get(&atom.id).is_some_and(|changes| {
        changes
            .iter()
            .any(|item| item.after.as_deref() == Some("true"))
    })
}

fn read(plan: &Wlan<'_>, window: WindowName) -> crate::guardian::reader::RuleRead {
    wlan::read(
        ID,
        plan,
        "Client sessions",
        "clients/sessions/search",
        SESSION_LIMIT,
        window,
    )
}
