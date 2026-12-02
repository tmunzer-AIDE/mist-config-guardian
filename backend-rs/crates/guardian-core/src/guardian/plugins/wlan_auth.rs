//! `guardian/plugins/wlan_auth.py`: the same clients before and after a change to how a WLAN authenticates them.
//!
//! Only a client that authenticated successfully before the change and failed after it counts, a later success for
//! that client is recovery, and contradictory outcomes in one second stay unresolved. No attempt at all is
//! `not_exercised`: missing attempts were never successful joins. Client identities are counted, never reported.

use super::base::{self, PluginError, PluginPlan, RulePlugin, RuleReading};
use super::wlan::{self, Wlan};
use crate::guardian::change::{ChangeSet, ChangedObject, ObjectChangeKind};
use crate::guardian::contracts::{
    Band, ChangeAtom, Conclusion, DeviceImpact, ExpectedDevice, Finding, ObligationStatus,
    StatusValue,
};
use crate::guardian::reader::{BoxFuture, Reader, RuleRead, WindowName};
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub const ID: &str = "wlan-auth";
pub const VERSION: &str = "1";
pub const MAX_READS: i64 = 2;
const EVENT_LIMIT: &str = "1000";
const SHOWN_DEVICES: usize = 10;

/// The attributes that decide how a WLAN authenticates a client, as the ported rule resolved them.
pub const AUTH_ATTRIBUTES: [&str; 8] = [
    "auth",
    "auth_servers",
    "auth_server_selection",
    "auth_servers_nas_id",
    "auth_servers_nas_ip",
    "auth_servers_retries",
    "auth_servers_timeout",
    "dynamic_psk",
];
pub const SUCCESSES: [&str; 3] = [
    "CLIENT_AUTHENTICATED",
    "CLIENT_AUTH_ASSOCIATION",
    "CLIENT_AUTH_REASSOCIATION",
];
pub const FAILURES: [&str; 3] = [
    "MARVIS_EVENT_CLIENT_AUTH_FAILURE",
    "MARVIS_EVENT_CLIENT_AUTH_DENIED",
    "MARVIS_EVENT_CLIENT_MAC_AUTH_FAILURE",
];

pub const AGENT_HINT: &str = "Investigate authentication outcomes on the exact changed WLAN. Compare the same clients before and after the change, keeping successful authentication and recovery as counterevidence. Cached sessions do not test new credentials. Missing attempts are not successful joins. Failure counts are not a failure rate without attempt denominators. Unrelated RADIUS, RF or AP-health observations cannot establish attribution. Never request or repeat secret configuration values.";

const SCOPE_REASON: &str = "The authentication evidence named another WLAN";
const IDENTITY_REASON: &str =
    "An authentication event carried no usable client identity, so the clients cannot be paired";
const CONTRADICTION_REASON: &str =
    "Same-time contradictory authentication outcomes remain unresolved";
const ATTRIBUTION_TEXT: &str =
    "Causation is provisional; RADIUS, RF and client-side causes remain unresolved.";
const QUIET_TEXT: &str = "No attempt is not successful authentication.";

/// `Attempts`: what the paired event reads say, or the one reason they cannot be relied on.
#[derive(Debug, Default)]
struct Attempts {
    reason: String,
    attempted: bool,
    affected: usize,
    recovered: usize,
    access_points: Vec<String>,
}

#[derive(Debug, Clone)]
struct Attempt {
    at: f64,
    success: bool,
    access_point: Option<String>,
}

#[derive(Debug, Default)]
struct Client {
    before: Vec<Attempt>,
    after: Vec<Attempt>,
}

/// `WlanAuthPlugin`: WLAN authentication attributes; that WLAN's authentication outcomes, before against after.
pub struct WlanAuthPlugin;

impl RulePlugin for WlanAuthPlugin {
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
            .map(|changed| (changed, auth_atoms(change, changed, &mut gaps)))
            .filter(|(_, atoms)| !atoms.is_empty())
            .collect();
        Ok(wlan::plan(
            ID,
            candidates,
            devices,
            gaps,
            "further WLAN(s) with changed authentication were not checked; this attempt reads one WLAN's authentication events.",
            &[],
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
        let reading = attempts(&target, readings);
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
        let status = |status| ObligationStatus {
            status,
            reason: None,
            evidence_ids: cited.clone(),
        };
        if !reading.attempted {
            let quiet = status(StatusValue::NotExercised);
            return Ok(Conclusion {
                statuses: ids.into_iter().map(|id| (id, quiet.clone())).collect(),
                findings: vec![Finding {
                    text: base::text(&format!(
                        "No authentication attempt was observed on WLAN {} in either window. {QUIET_TEXT}",
                        target.name()
                    )),
                    severity: Band::None,
                    evidence_ids: cited.clone(),
                }],
                gaps: plan.gaps.clone(),
                ..Conclusion::default()
            });
        }
        let peak = if reading.affected > 0 {
            Band::Warning
        } else {
            Band::None
        };
        let current = if reading.recovered == reading.affected {
            Band::None
        } else {
            Band::Warning
        };
        let satisfied = status(StatusValue::Satisfied);
        Ok(Conclusion {
            statuses: ids.into_iter().map(|id| (id, satisfied.clone())).collect(),
            peak,
            current,
            findings: vec![Finding {
                text: finding_text(&target, &reading),
                severity: peak,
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

fn finding_text(plan: &Wlan<'_>, reading: &Attempts) -> String {
    let wlan = plan.name();
    if reading.affected == 0 {
        return base::text(&format!(
            "Every client that authenticated on WLAN {wlan} before the change kept authenticating after it. {QUIET_TEXT}"
        ));
    }
    let recovered = if reading.recovered > 0 {
        format!(", of which {} authenticated again", reading.recovered)
    } else {
        String::new()
    };
    base::text(&format!(
        "{} client(s) that authenticated on WLAN {wlan} before the change failed after it{recovered}. {ATTRIBUTION_TEXT}",
        reading.affected
    ))
}

/// Pair the before and after reads and compare each client with itself.
fn attempts(plan: &Wlan<'_>, readings: &[RuleReading]) -> Attempts {
    let failed = |reason: &str| Attempts {
        reason: reason.to_string(),
        ..Attempts::default()
    };
    let Some(ordered) = wlan::paired(readings) else {
        return failed(base::NOT_READ_REASON);
    };
    let results: Vec<_> = ordered
        .iter()
        .map(|item| base::read_rows(Some(item), "results"))
        .collect();
    if let Some(result) = results.iter().find(|result| !result.complete()) {
        return failed(&result.reason);
    }
    let mut clients: BTreeMap<String, Client> = BTreeMap::new();
    for (result, before) in results.iter().zip([true, false]) {
        for row in &result.rows {
            if let Err(reason) = record(plan, row, before, &mut clients) {
                return failed(reason);
            }
        }
    }
    let Some((affected, recovered, access_points)) = compare(&clients) else {
        return failed(CONTRADICTION_REASON);
    };
    Attempts {
        reason: String::new(),
        attempted: !clients.is_empty(),
        affected,
        recovered,
        access_points,
    }
}

/// Accept one authentication event, or say why the whole read cannot be used.
fn record(
    plan: &Wlan<'_>,
    row: &Map<String, Value>,
    before: bool,
    clients: &mut BTreeMap<String, Client>,
) -> Result<(), &'static str> {
    if base::string(row.get("wlan_id")).is_some_and(|id| Some(id) != plan.wlan_id) {
        return Err(SCOPE_REASON);
    }
    let Some(kind) = base::string(row.get("type")) else {
        return Ok(());
    };
    let success = SUCCESSES.contains(&kind);
    if !success && !FAILURES.contains(&kind) {
        return Ok(());
    }
    let (Some(client), Some(at)) = (
        base::mac(row.get("mac")),
        base::number(row.get("timestamp")),
    ) else {
        return Err(IDENTITY_REASON);
    };
    let attempt = Attempt {
        at,
        success,
        access_point: base::mac(row.get("ap")),
    };
    let attempts = clients.entry(client).or_default();
    if before {
        attempts.before.push(attempt);
    } else {
        attempts.after.push(attempt);
    }
    Ok(())
}

/// Clients that authenticated before and failed after, how many authenticated again, and the serving APs; `None`
/// when one client has contradictory outcomes at the same moment.
fn compare(clients: &BTreeMap<String, Client>) -> Option<(usize, usize, Vec<String>)> {
    let mut affected = 0;
    let mut recovered = 0;
    let mut access_points = BTreeSet::new();
    let by_time = |items: &[Attempt]| {
        let mut items = items.to_vec();
        items.sort_by(|a, b| a.at.partial_cmp(&b.at).unwrap_or(Ordering::Equal));
        items
    };
    for attempts in clients.values() {
        let all: Vec<&Attempt> = attempts.before.iter().chain(&attempts.after).collect();
        if all.iter().any(|other| {
            all.iter()
                .any(|item| item.at == other.at && item.success != other.success)
        }) {
            return None;
        }
        let before = by_time(&attempts.before);
        let after = by_time(&attempts.after);
        let failures: Vec<&Attempt> = after.iter().filter(|item| !item.success).collect();
        if !(before.last().is_some_and(|item| item.success) && !failures.is_empty()) {
            continue;
        }
        affected += 1;
        if after.last().is_some_and(|item| item.success) {
            recovered += 1;
        }
        access_points.extend(failures.iter().filter_map(|item| item.access_point.clone()));
    }
    Some((affected, recovered, access_points.into_iter().collect()))
}

/// The changed authentication attributes of a WLAN that still exists. A deleted WLAN is a lifecycle change, and every
/// other changed attribute stays unclaimed.
fn auth_atoms<'c>(
    change: &'c ChangeSet,
    changed: &ChangedObject,
    gaps: &mut Vec<String>,
) -> Vec<&'c ChangeAtom> {
    if changed.change_kind == ObjectChangeKind::Deleted {
        return Vec::new();
    }
    let atoms = base::atoms_of(change, changed)
        .into_iter()
        .filter(|atom| AUTH_ATTRIBUTES.contains(&atom.attribute.as_str()))
        .collect();
    wlan::claimable(changed, atoms, "authentication events", gaps)
}

fn read(plan: &Wlan<'_>, window: WindowName) -> RuleRead {
    wlan::read(
        ID,
        plan,
        "Authentication events",
        "clients/events/search",
        EVENT_LIMIT,
        window,
    )
}
