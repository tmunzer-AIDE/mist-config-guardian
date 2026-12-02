//! `guardian/plugins/switch_port.py`: a port that was administratively disabled or lost PoE, and what was attached
//! to it.
//!
//! Only an exact, concrete port is resolved; an empty or truncated event history never establishes health;
//! contradictory events in one second cannot be ordered; link loss needs a prior up event and PoE loss needs measured
//! power before the change, because an enable event is administrative state, not delivered power; and enabling PoE
//! again never establishes restored delivery.
//!
//! The neighbour is the organization's own access point whose LLDP names this switch and port. A MAC belonging to no
//! managed access point is never read, stored or shown, and the port snapshot drops the neighbour fields before they
//! can reach evidence.

use super::base::{self, PlanTarget, PluginError, PluginPlan, RulePlugin, RuleReading};
use crate::guardian::change::ChangeSet;
use crate::guardian::contracts::{
    Band, Conclusion, DeviceImpact, EvidenceKind, ExpectedDevice, Finding, Obligation,
    ObligationKind, ObligationRole, ObligationStatus, RulePlan, StatusValue, Target,
};
use crate::guardian::moment::Moment;
use crate::guardian::reader::{BoxFuture, Reader, RuleRead, WindowName};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const ID: &str = "switch-port";
pub const VERSION: &str = "1";
pub const MAX_READS: i64 = 3;
const EVENT_LIMIT: &str = "1000";
const AP_LIMIT: usize = 50;
const AP_FIELDS: &str = "mac,type,org_id,site_id,status,last_seen,lldp_stat,lldp_stats,port_stat";
/// Five minutes, in microseconds.
const POWER_BASELINE_MICROS: i64 = 5 * 60 * 1_000_000;
const PORT_PATH_SEGMENTS: usize = 3;

pub const CONTAINERS: [&str; 2] = ["port_config", "port_config_overwrite"];
/// Fields naming a device Guardian does not manage: they never reach evidence, so nothing can keep them.
pub const NEIGHBOUR_FIELDS: [&str; 4] = [
    "neighbor_mac",
    "neighbor_chassis_id",
    "neighbor_port_id",
    "neighbor_system_name",
];

pub const AGENT_HINT: &str = "Investigate the exact changed port: its ordered up/down events, and its power delivery separately. Require prior active service; an empty event list cannot establish current health, and simultaneous contradictory events cannot be ordered by position. A later up event supports link recovery. Alternate paths and planned removal are counterevidence only when evidenced; do not invent VLAN, routing or forwarding dependencies. PoE enabled/disabled events describe administrative state, not a powered client: require comparable measured power, and never infer restored delivery from enablement. Inventory membership does not verify an LLDP claim, a historical physical relationship or a sole power source. Do not dismiss confirmed port-power loss because no wireless client was present, and keep port service loss separate from access-point failure.";

const UNKNOWN_DEVICE_GAP: &str = "A changed device had no audit-linked configuration change, so its device type is unknown and its ports were not resolved.";
const SELECTOR_GAP: &str =
    "Port ranges, aggregates and dynamic selectors require additional resolution.";
const CONTRADICTION_REASON: &str = "Contradictory same-time port events prevent state ordering";
const OUT_OF_WINDOW_REASON: &str = "A port event fell outside the window it was read for";
const FOREIGN_EVENT_REASON: &str = "A port event named another device or carried no time";
const NO_LOSS_REASON: &str =
    "No scoped loss event was observed; absence of events does not establish service health";
const NO_BASELINE_LINK_REASON: &str =
    "A scoped down event occurred, but prior active service is not established";
const NO_BASELINE_POWER_REASON: &str =
    "A scoped PoE disable occurred, but measured power before the change is not established";
const LINK_TEXT: &str = "Previously active port went down after the change; alternate paths and causes remain unresolved.";
const POWER_TEXT: &str =
    "Previously powered port was disabled after the change; AP failure is not established.";
const ATTACHED_TEXT: &str = "Past dependency, sole power path and impact remain unproven.";
const UNATTACHED_TEXT: &str = "No managed access point reports this port as its uplink.";
const BOUNDED_LIST_REASON: &str = "The organization's access-point list came back at its row limit, so no access point in it naming this port does not establish that none does";
/// Python raises here (`datetime.fromtimestamp`), with a platform-dependent message.
const TIME_RANGE_ERROR: &str = "A port timestamp is outside the representable range";

/// `ATTRIBUTES`: each handled attribute with the events that describe its service and the severity losing it carries.
struct Attribute {
    down: &'static str,
    up: &'static str,
    severity: Band,
}

fn attribute(name: &str) -> Option<Attribute> {
    match name {
        "disabled" => Some(Attribute {
            down: "SW_PORT_DOWN",
            up: "SW_PORT_UP",
            severity: Band::Warning,
        }),
        "poe_disabled" => Some(Attribute {
            down: "SW_POE_PORT_DISABLED",
            up: "SW_POE_PORT_ENABLED",
            severity: Band::Critical,
        }),
        _ => None,
    }
}

const EVENT_TYPES: [&str; 4] = [
    "SW_PORT_DOWN",
    "SW_PORT_UP",
    "SW_POE_PORT_DISABLED",
    "SW_POE_PORT_ENABLED",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PortEvent {
    at: Moment,
    kind: String,
}

/// `PortHistory`: the exact-port events of the combined window, or the one reason they cannot be relied on.
#[derive(Debug, Default)]
struct PortHistory {
    reason: String,
    events: Vec<PortEvent>,
    changed_at: Option<Moment>,
    end: Option<Moment>,
    cited: Vec<String>,
}

impl PortHistory {
    /// The events of one kind at or after the change, which are the only ones this rule attributes.
    fn losses(&self, kind: &str) -> Vec<&PortEvent> {
        let (Some(changed_at), Some(end)) = (self.changed_at, self.end) else {
            return Vec::new();
        };
        self.events
            .iter()
            .filter(|event| event.kind == kind && changed_at <= event.at && event.at <= end)
            .collect()
    }
}

/// `PortSnapshot`: the port's most recent reported state. Its observation time may precede the change.
#[derive(Debug, Default)]
struct PortSnapshot {
    cited: Vec<String>,
    poe_on: bool,
    power_draw: Option<f64>,
    observed_at: Option<Moment>,
}

impl PortSnapshot {
    /// Measured power delivery in the five minutes before the change, never an administrative enable.
    fn powered(&self, changed_at: Option<Moment>) -> bool {
        let (Some(changed_at), Some(observed)) = (changed_at, self.observed_at) else {
            return false;
        };
        self.poe_on
            && self.power_draw.is_some_and(|draw| draw > 0.0)
            && Moment::from_micros(changed_at.micros() - POWER_BASELINE_MICROS) <= observed
            && observed < changed_at
    }
}

/// `Neighbour`: what the organization's own access points say about this port, when they were read. `settled` is
/// false when the question could not be answered at all.
#[derive(Debug)]
struct Neighbour {
    cited: Vec<String>,
    text: String,
    settled: bool,
}

impl Default for Neighbour {
    fn default() -> Self {
        Self {
            cited: Vec::new(),
            text: String::new(),
            settled: true,
        }
    }
}

struct Outcome {
    status: ObligationStatus,
    finding: Option<Finding>,
    peak: Band,
    current: Band,
}

impl Outcome {
    fn unsatisfied(reason: &str, evidence_ids: Vec<String>) -> Self {
        Self {
            status: ObligationStatus {
                status: StatusValue::Unsatisfied,
                reason: Some(reason.to_string()),
                evidence_ids,
            },
            finding: None,
            peak: Band::None,
            current: Band::None,
        }
    }
}

/// The port a plan reads.
struct Port<'p> {
    site_id: Option<&'p str>,
    device_mac: Option<&'p str>,
    port_id: Option<&'p str>,
}

impl Port<'_> {
    fn device(&self) -> &str {
        self.device_mac.unwrap_or("None")
    }

    /// `base.mac(plan.device_mac)`.
    fn normalized(&self) -> Option<String> {
        self.device_mac
            .and_then(|mac| base::mac(Some(&Value::String(mac.to_string()))))
    }
}

fn port(plan: &PluginPlan) -> Result<Port<'_>, PluginError> {
    match &plan.target {
        PlanTarget::Port {
            site_id,
            device_mac,
            port_id,
        } => Ok(Port {
            site_id: site_id.as_deref(),
            device_mac: device_mac.as_deref(),
            port_id: port_id.as_deref(),
        }),
        _ => Err(PluginError(format!(
            "{ID} was given another plug-in's plan"
        ))),
    }
}

/// `SwitchPortPlugin`: `port_config`/`port_config_overwrite` `disabled` and `poe_disabled` on one concrete port.
pub struct SwitchPortPlugin;

type Claims = BTreeMap<(String, String, String), BTreeMap<(String, String), Vec<Vec<String>>>>;

impl RulePlugin for SwitchPortPlugin {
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
        let claims = claims(change, &base::cohort(devices, "switch", None), &mut gaps);
        let Some(((site_id, device_mac, port_id), items)) = claims.iter().next() else {
            return Ok((!gaps.is_empty()).then(|| PluginPlan {
                rule: RulePlan::default(),
                gaps: base::gaps_within(&gaps),
                target: PlanTarget::Port {
                    site_id: None,
                    device_mac: None,
                    port_id: None,
                },
            }));
        };
        if claims.len() > 1 {
            gaps.push(format!(
                "{} further changed port(s) were not checked; this attempt reads one port.",
                claims.len() - 1
            ));
        }
        let obligations = items
            .iter()
            .map(|((atom_id, _), paths)| Obligation {
                id: "O1".into(),
                owner: ID.into(),
                change_ref: Some(atom_id.clone()),
                paths: paths.clone(),
                role: ObligationRole::Observation,
                kind: ObligationKind::Rule,
                target: Target {
                    device_mac: Some(device_mac.clone()),
                    site_id: Some(site_id.clone()),
                    port_id: Some(port_id.clone()),
                    ..Target::default()
                },
                metric: None,
                empty_policy: None,
            })
            .collect();
        Ok(Some(PluginPlan {
            rule: RulePlan {
                obligations: base::numbered(obligations),
                exclusions: Vec::new(),
                incident_types: Vec::new(),
                finding_kinds: ["port_down", "occupied_port_down", "poe_power_lost"]
                    .map(String::from)
                    .to_vec(),
            },
            gaps: base::gaps_within(&gaps),
            target: PlanTarget::Port {
                site_id: Some(site_id.clone()),
                device_mac: Some(device_mac.clone()),
                port_id: Some(port_id.clone()),
            },
        }))
    }

    fn collect<'a, 'r: 'a>(
        &'a self,
        plan: &'a PluginPlan,
        reader: &'a mut Reader<'r>,
    ) -> BoxFuture<'a, Result<Vec<RuleReading>, PluginError>> {
        Box::pin(async move {
            let target = port(plan)?;
            if target.port_id.is_none() || plan.rule.obligations.is_empty() {
                return Ok(Vec::new());
            }
            let mut readings = vec![
                base::read(reader, events_read(&target)).await?,
                base::read(reader, snapshot_read(&target)).await?,
            ];
            let history = history(&target, &readings)?;
            // The managed neighbour only ever qualifies a loss, so it costs a read only when there is one to qualify.
            let mut lost = false;
            for name in attributes(&plan.rule) {
                if !history.losses(handled(name)?.down).is_empty() {
                    lost = true;
                    break;
                }
            }
            if lost {
                let org_id = reader.org_id().to_string();
                readings.push(base::read(reader, neighbour_read(&target, &org_id)).await?);
            }
            Ok(readings)
        })
    }

    fn evaluate(
        &self,
        plan: &PluginPlan,
        readings: &[RuleReading],
    ) -> Result<Conclusion, PluginError> {
        let target = port(plan)?;
        let history = history(&target, readings)?;
        let snapshot = snapshot(readings)?;
        let neighbour = neighbour(&target, readings);
        let mut statuses = IndexMap::new();
        let mut findings = Vec::new();
        let mut peak = Band::None;
        let mut current = Band::None;
        for obligation in &plan.rule.obligations {
            let name = obligation
                .paths
                .first()
                .and_then(|path| path.last())
                .map_or("", String::as_str);
            let outcome = outcome(name, &history, &snapshot, &neighbour)?;
            statuses.insert(obligation.id.clone(), outcome.status);
            if let Some(finding) = outcome.finding {
                findings.push(finding);
                peak = peak.max_rank(outcome.peak);
                current = current.max_rank(outcome.current);
            }
        }
        let impacted_devices = match target.device_mac {
            Some(mac) if !findings.is_empty() && !mac.is_empty() => vec![DeviceImpact {
                mac: mac.to_string(),
                severity: peak,
                evidence_ids: history.cited.clone(),
            }],
            _ => Vec::new(),
        };
        Ok(Conclusion {
            statuses,
            peak,
            current,
            findings,
            impacted_devices,
            gaps: plan.gaps.clone(),
        })
    }
}

trait MaxRank {
    fn max_rank(self, other: Self) -> Self;
}

impl MaxRank for Band {
    /// Python's `max(a, b, key=band_rank)`: the first of equals.
    fn max_rank(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

fn handled(name: &str) -> Result<Attribute, PluginError> {
    // Python raises `KeyError`, whose text is the quoted key.
    attribute(name).ok_or_else(|| PluginError(format!("'{name}'")))
}

/// One attribute's judgement, exactly as the ported domain rule reached it.
fn outcome(
    name: &str,
    history: &PortHistory,
    snapshot: &PortSnapshot,
    neighbour: &Neighbour,
) -> Result<Outcome, PluginError> {
    let Attribute { down, up, severity } = handled(name)?;
    if !history.reason.is_empty() {
        return Ok(Outcome::unsatisfied(
            &base::text(&history.reason),
            Vec::new(),
        ));
    }
    let losses = history.losses(down);
    let Some(first) = losses.first() else {
        return Ok(Outcome::unsatisfied(NO_LOSS_REASON, history.cited.clone()));
    };
    let (mut cited, recovered, text) = if name == "poe_disabled" {
        let cited: Vec<String> = history
            .cited
            .iter()
            .chain(&snapshot.cited)
            .cloned()
            .collect();
        if !snapshot.powered(history.changed_at) {
            return Ok(Outcome::unsatisfied(NO_BASELINE_POWER_REASON, cited));
        }
        // Enabling PoE alone never establishes restored delivery.
        (cited, false, POWER_TEXT)
    } else {
        let cited = history.cited.clone();
        let earlier = history
            .events
            .iter()
            .rfind(|event| history.changed_at.is_some_and(|at| event.at < at));
        if earlier.is_none_or(|event| event.kind != up) {
            return Ok(Outcome::unsatisfied(NO_BASELINE_LINK_REASON, cited));
        }
        let later = history.events.iter().rfind(|event| event.at > first.at);
        (
            cited,
            later.is_some_and(|event| event.kind == up),
            LINK_TEXT,
        )
    };
    cited.extend(neighbour.cited.iter().cloned());
    // The loss stands on its own evidence; the observation is only fully covered when what was attached to the port
    // was established too, so an unanswerable neighbour question leaves the status unsatisfied beside it.
    let status = if neighbour.settled {
        ObligationStatus::satisfied(cited.clone())
    } else {
        ObligationStatus {
            status: StatusValue::Unsatisfied,
            reason: Some(base::text(&neighbour.text)),
            evidence_ids: cited.clone(),
        }
    };
    Ok(Outcome {
        status,
        finding: Some(Finding {
            text: base::text(py_strip(&format!("{text} {}", neighbour.text))),
            severity,
            evidence_ids: cited,
        }),
        peak: severity,
        current: if recovered { Band::None } else { severity },
    })
}

/// Python's `str.strip()`: `isspace` also takes the four information separators Rust's whitespace does not.
fn py_strip(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// Every concrete port whose `disabled` or `poe_disabled` a switch's own configuration changed.
fn claims(change: &ChangeSet, switches: &[String], gaps: &mut Vec<String>) -> Claims {
    let mut claims = Claims::new();
    let mut found = BTreeSet::new();
    for changed in &change.objects {
        let atoms: Vec<_> = base::atoms_of(change, changed)
            .into_iter()
            .filter(|atom| CONTAINERS.contains(&atom.attribute.as_str()))
            .collect();
        let (Some(device_mac), Some(site_id)) = (&changed.device_mac, &changed.site_id) else {
            continue;
        };
        if site_id.is_empty() || atoms.is_empty() {
            continue;
        }
        if !switches.contains(device_mac) {
            found.insert(UNKNOWN_DEVICE_GAP);
            continue;
        }
        for atom in atoms {
            for path in &atom.paths {
                if path.len() != PORT_PATH_SEGMENTS || attribute(&path[2]).is_none() {
                    continue;
                }
                if !concrete_port(&path[1]) {
                    found.insert(SELECTOR_GAP);
                    continue;
                }
                claims
                    .entry((site_id.clone(), device_mac.clone(), path[1].clone()))
                    .or_default()
                    .entry((atom.id.clone(), path[2].clone()))
                    .or_default()
                    .push(path.clone());
            }
        }
    }
    gaps.extend(found.into_iter().map(str::to_string));
    claims
}

/// `PORT`: `^(ge|xe|et)-[0-9]{1,3}/[0-9]{1,3}/[0-9]{1,3}$`, one concrete interface name.
fn concrete_port(name: &str) -> bool {
    let Some(rest) = ["ge-", "xe-", "et-"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
    else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
}

fn attributes(plan: &RulePlan) -> Vec<&str> {
    plan.obligations
        .iter()
        .map(|obligation| {
            obligation
                .paths
                .first()
                .and_then(|path| path.last())
                .map_or("", String::as_str)
        })
        .collect()
}

/// The exact-port events of the combined window, rejecting anything that cannot be ordered.
fn history(plan: &Port<'_>, readings: &[RuleReading]) -> Result<PortHistory, PluginError> {
    let item = readings.first();
    let reading = base::read_rows(item, "results");
    // A read that answered something unusable is still worth citing beside the reason it could not be relied on.
    let cited: Vec<String> = item
        .filter(|item| item.evidence.citable())
        .map(|item| vec![item.id().to_string()])
        .unwrap_or_default();
    let failed = |reason: &str| PortHistory {
        reason: reason.to_string(),
        cited: cited.clone(),
        ..PortHistory::default()
    };
    let window = item.and_then(|item| item.evidence.window);
    let Some(window) = window.filter(|_| reading.complete()) else {
        return Ok(failed(if reading.reason.is_empty() {
            base::NOT_READ_REASON
        } else {
            &reading.reason
        }));
    };
    let device = plan.normalized();
    let mut events = BTreeSet::new();
    for row in &reading.rows {
        let Some(kind) = base::string(row.get("type")).filter(|kind| EVENT_TYPES.contains(kind))
        else {
            continue;
        };
        if base::string(row.get("port_id")) != plan.port_id {
            continue;
        }
        let at = base::number(row.get("timestamp"));
        let (Some(at), true) = (at, base::mac(row.get("mac")) == device) else {
            return Ok(failed(FOREIGN_EVENT_REASON));
        };
        let moment = from_seconds(at)?;
        if !(window.start <= moment && moment <= window.end) {
            return Ok(failed(OUT_OF_WINDOW_REASON));
        }
        events.insert(PortEvent {
            at: moment,
            kind: kind.to_string(),
        });
    }
    let ordered: Vec<PortEvent> = events.into_iter().collect();
    if ordered.windows(2).any(|pair| pair[0].at == pair[1].at) {
        return Ok(failed(CONTRADICTION_REASON));
    }
    Ok(PortHistory {
        reason: String::new(),
        events: ordered,
        changed_at: Some(base::changed_at(&window)),
        end: Some(window.end),
        cited,
    })
}

fn from_seconds(seconds: f64) -> Result<Moment, PluginError> {
    base::moment_from_seconds(seconds).ok_or_else(|| PluginError(TIME_RANGE_ERROR.into()))
}

/// The one unique port row; anything else is not a state this rule may rely on.
fn snapshot(readings: &[RuleReading]) -> Result<PortSnapshot, PluginError> {
    let item = readings.get(1);
    let reading = base::read_rows(item, "results");
    let (Some(item), true, [row]) = (item, reading.complete(), reading.rows.as_slice()) else {
        return Ok(PortSnapshot::default());
    };
    let observed_at = match base::number(row.get("timestamp")) {
        Some(observed) if observed > 0.0 => Some(from_seconds(observed)?),
        _ => None,
    };
    Ok(PortSnapshot {
        cited: if item.evidence.citable() {
            vec![item.id().to_string()]
        } else {
            Vec::new()
        },
        poe_on: row.get("poe_on") == Some(&Value::Bool(true)),
        power_draw: base::number(row.get("power_draw")),
        observed_at,
    })
}

/// The managed access point whose own LLDP names this switch and port, when the access points were read. The read
/// returns a bare array, so only a list shorter than its own limit can carry the negative that none names this port.
fn neighbour(plan: &Port<'_>, readings: &[RuleReading]) -> Neighbour {
    let Some(item) = readings.get(2) else {
        return Neighbour::default();
    };
    let reading = base::read_rows(Some(item), "result");
    let cited = if item.evidence.citable() {
        vec![item.id().to_string()]
    } else {
        Vec::new()
    };
    if !reading.complete() {
        // A list as long as its own limit is one page of a longer one, which is why the Reader called it partial.
        let bounded = item
            .result
            .get("result")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.len() >= AP_LIMIT);
        let text = if bounded {
            BOUNDED_LIST_REASON.to_string()
        } else {
            base::text(&reading.reason)
        };
        return Neighbour {
            cited,
            text,
            settled: false,
        };
    }
    let attached: BTreeSet<String> = reading
        .rows
        .iter()
        .filter(|row| is_attached(row, plan))
        .filter_map(|row| base::mac(row.get("mac")))
        .collect();
    let text = if attached.is_empty() {
        UNATTACHED_TEXT.to_string()
    } else {
        format!(
            "Managed access point {} reports this port as its uplink. {ATTACHED_TEXT}",
            attached.into_iter().collect::<Vec<_>>().join(", ")
        )
    };
    Neighbour {
        cited,
        text,
        settled: true,
    }
}

/// Whether this access point's own LLDP names the changed switch and port.
fn is_attached(row: &Map<String, Value>, plan: &Port<'_>) -> bool {
    let links: Vec<Option<&Value>> = match row.get("lldp_stats") {
        Some(Value::Object(stats)) => stats.values().map(Some).collect(),
        _ => vec![row.get("lldp_stat")],
    };
    let device = plan.normalized();
    links.into_iter().any(|link| match link {
        Some(Value::Object(link)) => {
            base::mac(link.get("chassis_id")) == device
                && base::string(link.get("port_id")) == plan.port_id
        }
        _ => false,
    })
}

fn events_read(plan: &Port<'_>) -> RuleRead {
    let device = plan.device();
    RuleRead {
        plugin: ID.into(),
        title: base::text(&format!("Port events of {device} around the change")),
        kind: EvidenceKind::ServiceHealth,
        path: format!(
            "/api/v1/sites/{}/devices/events/search",
            plan.site_id.unwrap_or("None")
        ),
        params: IndexMap::from([
            ("mac".to_string(), device.to_string()),
            ("limit".to_string(), EVENT_LIMIT.to_string()),
            ("sort".to_string(), "timestamp".to_string()),
        ]),
        site_id: plan.site_id.map(str::to_string),
        device_macs: vec![device.to_string()],
        window: Some(WindowName::Combined),
        omit_fields: Vec::new(),
        org_neutral: false,
    }
}

fn snapshot_read(plan: &Port<'_>) -> RuleRead {
    let device = plan.device();
    let port_id = plan.port_id.unwrap_or("None");
    RuleRead {
        plugin: ID.into(),
        title: base::text(&format!("Current state of port {port_id} on {device}")),
        kind: EvidenceKind::ServiceHealth,
        path: format!(
            "/api/v1/sites/{}/stats/ports/search",
            plan.site_id.unwrap_or("None")
        ),
        params: IndexMap::from([
            ("device_type".to_string(), "switch".to_string()),
            ("mac".to_string(), device.to_string()),
            ("port_id".to_string(), port_id.to_string()),
            ("limit".to_string(), "2".to_string()),
        ]),
        site_id: plan.site_id.map(str::to_string),
        device_macs: vec![device.to_string()],
        window: None,
        omit_fields: NEIGHBOUR_FIELDS.map(String::from).to_vec(),
        org_neutral: false,
    }
}

fn neighbour_read(plan: &Port<'_>, org_id: &str) -> RuleRead {
    RuleRead {
        plugin: ID.into(),
        title: base::text(&format!(
            "Managed access points at the site of {}",
            plan.device()
        )),
        kind: EvidenceKind::ServiceHealth,
        path: format!("/api/v1/orgs/{org_id}/stats/devices"),
        params: IndexMap::from([
            ("type".to_string(), "ap".to_string()),
            ("status".to_string(), "all".to_string()),
            (
                "site_id".to_string(),
                plan.site_id.unwrap_or("None").to_string(),
            ),
            ("limit".to_string(), AP_LIMIT.to_string()),
            ("fields".to_string(), AP_FIELDS.to_string()),
        ]),
        site_id: plan.site_id.map(str::to_string),
        device_macs: Vec::new(),
        window: None,
        omit_fields: Vec::new(),
        org_neutral: false,
    }
}
