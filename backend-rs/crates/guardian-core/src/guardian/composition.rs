//! `guardian/composition.py`: the one pure function that turns separate conclusions into one verdict.
//!
//! The outage phase (in the `monitoring` slot), deployment pairing, the rule plug-ins and the agent each conclude on
//! their own and are stored that way. This module never re-derives any of them: it applies the spec's numbered rules
//! over what they said.
//!
//! The base comes from deterministic coverage, the floor from the deterministic sources counting warning and above
//! alone, and the agent contributes only when its report cites service-health evidence. Nothing here reads a
//! network, a database or a clock.
//!
//! [`device_rows`] has no Python equivalent: Python's per-device rows are its monitoring replay's, which this backend
//! replaces with the outage phase, so the rows are built from the expected devices and the outage verdicts instead.

use std::collections::{BTreeMap, BTreeSet};

use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

use super::contracts::{
    AgentConclusion, Band, Checked, CompactImpactedDevice, Conclusion, Confidence, ContractError,
    Coverage, DeviceImpact, Evidence, EvidenceKind, ExpectedDevice, Gap, MAX_TEXT_CHARS, Validate,
    Verdict, check_identifier, check_pattern, recovery_for,
};
use super::evidence::{Bounded, IMPACTED_DEVICES_BUDGET, bounded};
use super::outage::OutageReplay;

/// The spec's own sentence for a change nothing exercised; every other summary is built from the composed state.
pub const NOT_EXERCISED_SUMMARY: &str = "The change was not exercised during the window";
pub const MAX_VERDICT_GAPS: usize = 24;
/// A device is listed on the verdict when it reached the floor bands, which is what the root and the site overlay
/// show.
pub const LISTED_FLOOR: Band = Band::Warning;

/// `DeviceSeverity`: one targeted device with its own peak and current.
///
/// Rule and agent conclusions name a device with one severity, which is a peak claim; [`compose`] pairs it with its
/// source's current.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSeverity {
    pub mac: String,
    pub site_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "band_none")]
    pub peak: Band,
    #[serde(default = "band_none")]
    pub current: Band,
}

fn band_none() -> Band {
    Band::None
}

impl Validate for DeviceSeverity {
    fn validate(&self) -> Checked {
        check_pattern("device mac", &self.mac)?;
        check_identifier("site id", &self.site_id)?;
        if self.current > self.peak {
            return Err(ContractError(format!(
                "A device's current ({}) cannot exceed peak ({})",
                self.current.as_str(),
                self.peak.as_str()
            )));
        }
        Ok(())
    }
}

/// The inputs of one composition.
#[derive(Debug, Clone, Default)]
pub struct Inputs<'a> {
    pub monitoring: Option<&'a Conclusion>,
    pub deployment: Option<&'a Conclusion>,
    pub rules: Option<&'a IndexMap<String, Conclusion>>,
    pub agent: Option<&'a AgentConclusion>,
    pub evidence: &'a [Evidence],
    pub devices: &'a [DeviceSeverity],
    pub core_gaps: &'a [String],
}

/// `compose`: one attempt's verdict from its stored conclusions, in the spec's numbered order.
///
/// `devices` are the deterministic per-device bands, and they also identify a device a rule or the agent names.
/// `evidence` decides one thing only: whether the agent cited a service-health item, which is what lets its
/// assessment contribute at all. `core_gaps` are what the attempt itself could not see or could not finish.
pub fn compose(coverage: Coverage, inputs: &Inputs) -> Result<Verdict, ContractError> {
    let plugins: BTreeMap<&String, &Conclusion> = inputs
        .rules
        .map(|rules| rules.iter().collect())
        .unwrap_or_default();
    let base = if coverage == Coverage::Complete {
        Band::None
    } else {
        Band::Info
    };
    let floor = Floor::new(
        inputs.monitoring,
        inputs.deployment,
        &plugins,
        inputs.devices,
    );
    let contribution = Contribution::of(inputs.agent, inputs.evidence);
    let peak = base.max(floor.peak).max(contribution.peak);
    let current = base.max(floor.current).max(contribution.current);
    // Rule 5: only a contributing report that concurs with the published peak raises confidence above low.
    let confidence = if contribution.contributes && contribution.peak == peak {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let (listed, unidentified) = impacted(inputs, &plugins, &contribution)?;
    let gaps = gaps(inputs, &plugins, &contribution, peak, unidentified);
    let verdict = Verdict {
        peak,
        current,
        recovery: recovery_for(peak, current),
        confidence,
        coverage,
        sources: sources(base, &floor, &contribution, peak, current),
        summary: summary(peak, current, coverage, base, &listed),
        gaps,
        impacted_devices_omitted: listed.omitted_count(),
        impacted_devices: listed.items,
    };
    verdict.validate()?;
    Ok(verdict)
}

/// `_Floor`, rule 2: the maximum over the deterministic sources, counting warning and critical alone.
///
/// The per-device rows belong to this floor too. Folding them back in changes nothing for a consistent outage phase,
/// whose conclusion already carries the maximum over its own devices, and it keeps composition total: a verdict can
/// never list a device it did not account for.
struct Floor {
    /// Each floor input by its verdict source name, with its peak and current.
    inputs: Vec<(String, Band, Band)>,
    peak: Band,
    current: Band,
}

fn worst(bands: impl IntoIterator<Item = Band>) -> Band {
    bands.into_iter().max().unwrap_or(Band::None)
}

/// `_above_info`: a floor counts warning and critical alone; anything below them sets no floor.
fn above_info(band: Band) -> Band {
    if band >= LISTED_FLOOR {
        band
    } else {
        Band::None
    }
}

impl Floor {
    fn new(
        monitoring: Option<&Conclusion>,
        deployment: Option<&Conclusion>,
        rules: &BTreeMap<&String, &Conclusion>,
        devices: &[DeviceSeverity],
    ) -> Self {
        let measured = (
            worst(devices.iter().map(|row| row.peak)),
            worst(devices.iter().map(|row| row.current)),
        );
        let mut inputs = Vec::new();
        if let Some(monitoring) = monitoring {
            let (peak, current) = if devices.is_empty() {
                (monitoring.peak, monitoring.current)
            } else {
                (
                    monitoring.peak.max(measured.0),
                    monitoring.current.max(measured.1),
                )
            };
            inputs.push(("monitoring".to_string(), peak, current));
        }
        if let Some(deployment) = deployment {
            inputs.push((
                "deployment".to_string(),
                deployment.peak,
                deployment.current,
            ));
        }
        for (plugin, conclusion) in rules {
            inputs.push((
                format!("rule:{plugin}"),
                conclusion.peak,
                conclusion.current,
            ));
        }
        let peak = worst(
            inputs
                .iter()
                .map(|(_, peak, _)| above_info(*peak))
                .chain([above_info(measured.0)]),
        );
        let current = worst(
            inputs
                .iter()
                .map(|(_, _, current)| above_info(*current))
                .chain([above_info(measured.1)]),
        );
        Self {
            inputs,
            peak,
            current,
        }
    }

    /// The floor inputs whose own contribution is exactly `band`.
    fn setting(&self, band: Band) -> Vec<String> {
        self.inputs
            .iter()
            .filter(|(_, peak, current)| {
                band != Band::None && (above_info(*peak) == band || above_info(*current) == band)
            })
            .map(|(name, _, _)| name.clone())
            .collect()
    }
}

/// `_Contribution`, rule 3: what an accepted agent report adds, which is nothing unless it cited a service-health
/// item.
struct Contribution<'a> {
    agent: Option<&'a AgentConclusion>,
    contributes: bool,
    peak: Band,
    current: Band,
}

impl<'a> Contribution<'a> {
    fn of(agent: Option<&'a AgentConclusion>, evidence: &[Evidence]) -> Self {
        let contributes = agent.is_some_and(|agent| {
            agent.concluded && {
                let health: BTreeSet<&str> = evidence
                    .iter()
                    .filter(|item| item.kind == EvidenceKind::ServiceHealth && item.citable())
                    .map(|item| item.id.as_str())
                    .collect();
                cited(agent).iter().any(|id| health.contains(id.as_str()))
            }
        });
        let band = |value: Option<Band>| value.filter(|_| contributes).unwrap_or(Band::None);
        Self {
            agent,
            contributes,
            peak: band(agent.and_then(|a| a.peak)),
            current: band(agent.and_then(|a| a.current)),
        }
    }
}

/// `cited`: every evidence id an agent report cites, from the report itself, its findings and its devices.
pub fn cited(agent: &AgentConclusion) -> BTreeSet<String> {
    agent
        .evidence_ids
        .iter()
        .chain(agent.findings.iter().flat_map(|f| &f.evidence_ids))
        .chain(agent.impacted_devices.iter().flat_map(|d| &d.evidence_ids))
        .cloned()
        .collect()
}

/// `_impacted`: the devices at or above the listed floor, worst first, within the impacted-devices budget.
///
/// A device a conclusion names but no row identifies has no site, so it cannot be one of these rows; it is counted
/// instead, and [`gaps`] says so.
fn impacted(
    inputs: &Inputs,
    rules: &BTreeMap<&String, &Conclusion>,
    contribution: &Contribution,
) -> Result<(Bounded<CompactImpactedDevice>, usize), ContractError> {
    let mut known: IndexMap<&str, &DeviceSeverity> = IndexMap::new();
    for row in inputs.devices {
        known.insert(&row.mac, row);
    }
    let mut bands: IndexMap<&str, (Band, Band)> = known
        .iter()
        .map(|(mac, row)| (*mac, (row.peak, row.current)))
        .collect();
    let mut unidentified: BTreeSet<&str> = BTreeSet::new();
    let mut sources: Vec<(&[DeviceImpact], Band)> = Vec::new();
    for source in [inputs.monitoring, inputs.deployment]
        .into_iter()
        .flatten()
        .chain(rules.values().copied())
    {
        sources.push((&source.impacted_devices, source.current));
    }
    if let (true, Some(agent)) = (contribution.contributes, contribution.agent) {
        sources.push((&agent.impacted_devices, agent.current.unwrap_or(Band::None)));
    }
    for (devices, source_current) in sources {
        // A conclusion's device severity is that device's peak; it cannot be worse now than its source's current.
        for device in devices {
            let Some((peak, current)) = bands.get_mut(device.mac.as_str()) else {
                unidentified.insert(&device.mac);
                continue;
            };
            *peak = (*peak).max(device.severity);
            *current = (*current).max(device.severity.min(source_current));
        }
    }
    let rows: Vec<CompactImpactedDevice> = bands
        .iter()
        .filter(|(_, (peak, _))| *peak >= LISTED_FLOOR)
        .map(|(mac, (peak, current))| CompactImpactedDevice {
            mac: mac.to_string(),
            site_id: known[mac].site_id.clone(),
            name: known[mac].name.clone(),
            peak: *peak,
            current: *current,
        })
        .collect();
    let listed = bounded(
        rows,
        IMPACTED_DEVICES_BUDGET,
        |row| {
            (
                -(row.peak.rank() as i64),
                -(row.current.rank() as i64),
                row.mac.clone(),
            )
        },
        |row| row.peak.as_str().to_string(),
        Bounded::new,
    )
    .map_err(|error| ContractError(error.0))?;
    Ok((listed, unidentified.len()))
}

/// `_sources`, rule 7: the inputs that set the published bands, in a fixed order.
///
/// When the base decides a band, every coverage input decided it, because coverage is resolved over all of them
/// together. Otherwise it was the floor inputs that reached that band, or the agent.
fn sources(
    base: Band,
    floor: &Floor,
    contribution: &Contribution,
    peak: Band,
    current: Band,
) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for band in [peak, current] {
        if band == base {
            names.extend(floor.inputs.iter().map(|(name, _, _)| name.clone()));
        } else {
            names.extend(floor.setting(band));
            if contribution.contributes
                && (band == contribution.peak || band == contribution.current)
            {
                names.insert("agent".to_string());
            }
        }
    }
    floor
        .inputs
        .iter()
        .map(|(name, _, _)| name.as_str())
        .chain(["agent"])
        .filter(|name| names.contains(*name))
        .map(str::to_string)
        .collect()
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// `_gaps`: every source's gaps under its own name, then what composition itself found, deduplicated and bounded.
fn gaps(
    inputs: &Inputs,
    rules: &BTreeMap<&String, &Conclusion>,
    contribution: &Contribution,
    peak: Band,
    unidentified: usize,
) -> Vec<Gap> {
    let mut collected: IndexSet<(String, String)> = IndexSet::new();
    let mut add = |source: &str, text: &str| {
        collected.insert((source.to_string(), text.to_string()));
    };
    for text in inputs.core_gaps {
        add("core", text);
    }
    for (name, conclusion) in [
        ("monitoring", inputs.monitoring),
        ("deployment", inputs.deployment),
    ] {
        for text in conclusion.map(|c| c.gaps.as_slice()).unwrap_or_default() {
            add(name, text);
        }
    }
    for (plugin, conclusion) in rules {
        for text in &conclusion.gaps {
            add(&format!("rule:{plugin}"), text);
        }
    }
    if let Some(agent) = inputs.agent {
        for text in &agent.gaps {
            add("agent", text);
        }
        match (&agent.reason, agent.concluded) {
            (Some(reason), false) => add("agent", &format!("AI agent did not conclude: {reason}")),
            _ if contribution.contributes && contribution.peak < peak => add(
                "agent",
                &format!(
                    "AI assessment ({}) was below the published verdict ({})",
                    contribution.peak.as_str(),
                    peak.as_str()
                ),
            ),
            _ => {}
        }
    }
    if unidentified > 0 {
        add(
            "core",
            &format!(
                "{unidentified} impacted device{} named by a conclusion could not be listed: no site identifies them",
                plural(unidentified)
            ),
        );
    }
    let mut kept: Vec<Gap> = collected
        .iter()
        .take(MAX_VERDICT_GAPS)
        .map(|(source, text)| Gap {
            source: source.clone(),
            text: text_line(text),
        })
        .collect();
    if collected.len() > MAX_VERDICT_GAPS {
        let rest = collected.len() - MAX_VERDICT_GAPS;
        kept.push(Gap {
            source: "core".to_string(),
            text: format!(
                "{rest} further gap{} were recorded and not listed",
                plural(rest)
            ),
        });
    }
    kept
}

/// `_summary`: one deterministic sentence, built from the composed state alone.
///
/// The spec's own wording is used for a change nothing exercised, and only while nothing raised the verdict above
/// that base; a floor or an agent assessment describes what it found instead.
fn summary(
    peak: Band,
    current: Band,
    coverage: Coverage,
    base: Band,
    listed: &Bounded<CompactImpactedDevice>,
) -> String {
    if coverage == Coverage::NotApplicable && peak == base {
        return NOT_EXERCISED_SUMMARY.to_string();
    }
    let observed = match peak {
        Band::None => "No service impact was observed".to_string(),
        Band::Info => "No service impact was established".to_string(),
        other => format!("Peak impact {}", other.as_str()),
    };
    let mut parts = vec![format!("{observed} (coverage {})", coverage.as_str())];
    if peak >= LISTED_FLOOR {
        parts.push(format!("current {}", current.as_str()));
    }
    let count = listed.items.len() + listed.omitted_count() as usize;
    if count > 0 {
        parts.push(format!("{count} impacted device{}", plural(count)));
    }
    parts.join("; ") + "."
}

/// `_text`: one gap line within the stored bound; every input here is already a bounded contract field.
fn text_line(value: &str) -> String {
    if value.chars().count() <= MAX_TEXT_CHARS {
        value.to_string()
    } else {
        let mut text: String = value.chars().take(MAX_TEXT_CHARS - 1).collect();
        text.push('…');
        text
    }
}

/// The per-device rows composition reads, from the outage phase instead of Python's monitoring replay.
///
/// Every expected device is a row, at `none` unless an outage verdict named it, so a device a rule or the agent names
/// has its site. A named device takes its verdict's severity as its peak and its site's current, at most that peak;
/// a device named at several sites takes the worst. A named device that is not expected has no row here: the outage
/// phase names only devices that received the change, which are the expected ones.
pub fn device_rows(expected: &[ExpectedDevice], outage: &OutageReplay) -> Vec<DeviceSeverity> {
    let current: BTreeMap<Option<&str>, Band> = outage
        .sites
        .iter()
        .map(|site| (site.site_id.as_deref(), site.current.unwrap_or(Band::None)))
        .collect();
    let mut rows: IndexMap<&str, DeviceSeverity> = IndexMap::new();
    for device in expected {
        rows.entry(device.mac.as_str())
            .or_insert_with(|| DeviceSeverity {
                mac: device.mac.clone(),
                site_id: device.site_id.clone(),
                name: String::new(),
                peak: Band::None,
                current: Band::None,
            });
    }
    for (mac, site, severity) in &outage.impacted {
        let Some(row) = rows.get_mut(mac.as_str()) else {
            continue;
        };
        let now = current.get(&site.as_deref()).copied().unwrap_or(Band::None);
        row.peak = row.peak.max(*severity);
        row.current = row.current.max(now.min(*severity));
    }
    rows.into_values().collect()
}
