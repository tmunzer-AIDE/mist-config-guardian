//! Guardian's coverage ledger (`guardian/ledger.py`): every change atom on every applicable target, and what
//! addresses it.
//!
//! The ledger takes the plug-ins' plans as they are and adds what only the core may add: the anchor precondition, the
//! deployment preconditions and an unsatisfied observation for every uncovered row. It numbers every obligation
//! `O<n>` once, in a deterministic order, and maps each plug-in's own ids onto those numbers. Coverage is always
//! evaluated over the full ledger; the views only decide what is shown within their budgets.

use super::change::{ChangeSet, covers};
use super::contracts::{
    AnchorSource, CORE_OWNER, ChangeAtom, Coverage, EmptyPolicy, Exclusion, ExpectedDevice,
    LedgerResolution, LedgerRow, MAX_TEXT_CHARS, Obligation, ObligationKind, ObligationRole,
    ObligationStatus, RulePlan, StatusValue, Target,
};
use super::evidence::{Bounded, BudgetError, Counts, bounded};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const ANCHOR_REASON: &str = "change time is unknown";
pub const NO_STATUS_REASON: &str = "No status was reported";
pub const VIEW_REFERENCES: usize = 3;

/// The plans or devices given to the ledger break its contract: a programming error, never a data condition.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LedgerError(pub String);

pub type Statuses = IndexMap<String, ObligationStatus>;

/// `Ledger`: rows, every obligation numbered once, the statuses the core already knows, and each plug-in's id map.
///
/// `gaps` are the core gaps this ledger raised, each one paired with an unsatisfied core observation above.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    #[serde(default)]
    pub rows: Vec<LedgerRow>,
    #[serde(default)]
    pub obligations: Vec<Obligation>,
    #[serde(default)]
    pub statuses: Statuses,
    #[serde(default)]
    pub plan_ids: IndexMap<String, IndexMap<String, String>>,
    #[serde(default)]
    pub gaps: Vec<String>,
}

impl Ledger {
    /// `with_gaps`: this ledger plus one unsatisfied core observation per gap found after it was built. These
    /// reasons lead `gaps`; the obligations keep ledger numbering order.
    pub fn with_gaps(&self, reasons: &[String]) -> Result<Ledger, LedgerError> {
        let late: Vec<String> = reasons.iter().map(|r| bounded_reason(r)).collect();
        if late.is_empty() {
            return Ok(self.clone());
        }
        let mut ledger = self.clone();
        append_gaps(&mut ledger.obligations, &mut ledger.statuses, &late)?;
        ledger.gaps = late.into_iter().chain(self.gaps.iter().cloned()).collect();
        Ok(ledger)
    }

    /// `rule_statuses`: a plug-in's statuses, keyed by its own ids, re-keyed to ledger ids. Only its rule obligations
    /// qualify.
    pub fn rule_statuses(
        &self,
        plugin: &str,
        statuses: &Statuses,
    ) -> Result<Statuses, LedgerError> {
        let Some(ids) = self.plan_ids.get(plugin) else {
            return Err(LedgerError(format!("{plugin} has no plan in this ledger")));
        };
        let own_rules: BTreeSet<&str> = self
            .obligations
            .iter()
            .filter(|o| o.owner == plugin && o.kind == ObligationKind::Rule)
            .map(|o| o.id.as_str())
            .collect();
        let mut mapped = Statuses::new();
        for (local, value) in statuses {
            match ids.get(local) {
                Some(global) if own_rules.contains(global.as_str()) => {
                    mapped.insert(global.clone(), value.clone());
                }
                _ => {
                    return Err(LedgerError(format!(
                        "{local} is not a rule obligation {plugin} planned"
                    )));
                }
            }
        }
        Ok(mapped)
    }
}

/// `build_ledger`: resolve every atom-target row and number every obligation.
///
/// Ids follow one order: the anchor precondition, plug-in obligations (plug-ins by id, each in plan order, a
/// duplicate monitoring obligation folded into the first), deployment preconditions by MAC, one unsatisfied
/// observation per uncovered row in row order, and last one unsatisfied `input` observation per input the attempt
/// could not see in full and one for the atoms that resolved to no row at all.
pub fn build_ledger(
    change: &ChangeSet,
    devices: &[ExpectedDevice],
    plans: &IndexMap<String, RulePlan>,
    anchor: AnchorSource,
    inputs: &[String],
) -> Result<Ledger, LedgerError> {
    let expected = expected_devices(devices)?;
    check_plans(plans, change)?;
    let mut obligations: Vec<Obligation> = Vec::new();
    let mut statuses = Statuses::new();
    if anchor == AnchorSource::Receipt {
        obligations.push(Obligation {
            id: "O1".into(),
            owner: CORE_OWNER.into(),
            change_ref: None,
            paths: Vec::new(),
            role: ObligationRole::Precondition,
            kind: ObligationKind::Anchor,
            target: Target::default(),
            metric: None,
            empty_policy: None,
        });
        statuses.insert("O1".into(), ObligationStatus::unsatisfied(ANCHOR_REASON));
    }

    let (plan_ids, claims) = number_plan_obligations(plans, &mut obligations);
    let placed: Vec<Vec<Target>> = change
        .atoms
        .iter()
        .map(|atom| row_targets(change, atom, &expected))
        .collect();
    let rows: Vec<(&ChangeAtom, Target)> = change
        .atoms
        .iter()
        .zip(&placed)
        .flat_map(|(atom, targets)| targets.iter().map(move |t| (atom, t.clone())))
        .collect();
    let untargeted: Vec<&ChangeAtom> = change
        .atoms
        .iter()
        .zip(&placed)
        .filter(|(_, targets)| targets.is_empty())
        .map(|(atom, _)| atom)
        .collect();
    let untargeted = untargeted_reason(change, &untargeted);
    let mut targeted = ByTarget::default();
    for (global_id, obligation) in &claims {
        targeted.add(&obligation.target, global_id.clone());
    }
    let row_devices = RowDevices::new(rows.iter().map(|(_, target)| target));
    for target in row_devices.targets().values() {
        if !targeted.reaching(target).is_empty() {
            obligations.push(Obligation {
                id: format!("O{}", obligations.len() + 1),
                owner: CORE_OWNER.into(),
                change_ref: None,
                paths: Vec::new(),
                role: ObligationRole::Precondition,
                kind: ObligationKind::Deployment,
                target: target.clone(),
                metric: None,
                empty_policy: None,
            });
        }
    }

    let exclusions: Vec<&Exclusion> = sorted_plugins(plans)
        .into_iter()
        .flat_map(|plugin| &plans[plugin].exclusions)
        .collect();
    let mut resolver = RowResolver::new(&claims, &exclusions);
    let mut ledger_rows = Vec::new();
    for (atom, target) in rows {
        let row = resolver.resolve(atom, &target);
        if row.resolution == LedgerResolution::Uncovered {
            let observation = Obligation {
                id: format!("O{}", obligations.len() + 1),
                owner: CORE_OWNER.into(),
                change_ref: Some(atom.id.clone()),
                paths: row.uncovered_paths.clone(),
                role: ObligationRole::Observation,
                kind: ObligationKind::Rule,
                target: target.clone(),
                metric: None,
                empty_policy: None,
            };
            statuses.insert(
                observation.id.clone(),
                ObligationStatus::unsatisfied(uncovered_reason(atom, &row)),
            );
            obligations.push(observation);
        }
        ledger_rows.push(row);
    }
    let gaps: Vec<String> = inputs
        .iter()
        .chain(&untargeted)
        .map(|reason| bounded_reason(reason))
        .collect();
    append_gaps(&mut obligations, &mut statuses, &gaps)?;
    Ok(Ledger {
        rows: ledger_rows,
        obligations,
        statuses,
        plan_ids,
        gaps,
    })
}

/// `resolve_statuses`: a status for every obligation; the core's own statuses win, and an obligation nobody
/// reported is unsatisfied.
pub fn resolve_statuses(ledger: &Ledger, reported: &Statuses) -> Statuses {
    ledger
        .obligations
        .iter()
        .map(|o| {
            let status = ledger
                .statuses
                .get(&o.id)
                .or_else(|| reported.get(&o.id))
                .cloned()
                .unwrap_or_else(|| ObligationStatus::unsatisfied(NO_STATUS_REASON));
            (o.id.clone(), status)
        })
        .collect()
}

/// `coverage`: the deterministic coverage table, in its order. A precondition that is anything but satisfied leaves
/// coverage partial.
pub fn coverage(ledger: &Ledger, reported: &Statuses) -> Coverage {
    let statuses = resolve_statuses(ledger, reported);
    let of_role = |role: ObligationRole| -> Vec<StatusValue> {
        ledger
            .obligations
            .iter()
            .filter(|o| o.role == role)
            .map(|o| statuses[&o.id].status)
            .collect()
    };
    let observations = of_role(ObligationRole::Observation);
    let preconditions = of_role(ObligationRole::Precondition);
    if observations.is_empty() {
        return Coverage::Insufficient;
    }
    if observations.contains(&StatusValue::Unsatisfied)
        || preconditions.iter().any(|v| *v != StatusValue::Satisfied)
    {
        return Coverage::Partial;
    }
    if observations.iter().all(|v| *v == StatusValue::NotExercised) {
        return Coverage::NotApplicable;
    }
    Coverage::Complete
}

/// `RowView`: a ledger row for display, its first few obligation ids and uncovered paths, with their totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowView {
    pub atom_id: String,
    #[serde(default)]
    pub device_mac: Option<String>,
    #[serde(default)]
    pub site_id: Option<String>,
    pub resolution: LedgerResolution,
    #[serde(default)]
    pub obligation_ids: Vec<String>,
    pub obligation_count: i64,
    #[serde(default)]
    pub uncovered_paths: Vec<Vec<String>>,
    pub uncovered_count: i64,
}

/// `ObligationView`: an obligation with its resolved status, without its paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationView {
    pub id: String,
    pub owner: String,
    pub kind: ObligationKind,
    pub role: ObligationRole,
    #[serde(default)]
    pub change_ref: Option<String>,
    pub target: Target,
    #[serde(default)]
    pub metric: Option<String>,
    pub status: StatusValue,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerView {
    #[serde(default)]
    pub rows: Bounded<RowView>,
    #[serde(default)]
    pub obligations: Bounded<ObligationView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeterministicView {
    pub coverage: Coverage,
    #[serde(default)]
    pub unsatisfied: Bounded<ObligationView>,
}

fn resolution_rank(resolution: LedgerResolution) -> usize {
    match resolution {
        LedgerResolution::Uncovered => 0,
        LedgerResolution::Claimed => 1,
        LedgerResolution::Excluded => 2,
    }
}

fn atom_number(id: &str) -> u64 {
    id[1..].parse().unwrap_or(u64::MAX)
}

/// `ledger_view`: rows (uncovered first) within half the budget, then obligation statuses (unsatisfied first) in
/// the rest.
pub fn ledger_view(
    ledger: &Ledger,
    reported: &Statuses,
    budget: i64,
) -> Result<LedgerView, BudgetError> {
    let rows = bounded(
        ledger.rows.iter().map(row_view).collect(),
        budget.div_euclid(2),
        |row: &RowView| {
            (
                resolution_rank(row.resolution),
                atom_number(&row.atom_id),
                row.device_mac.clone().unwrap_or_default(),
            )
        },
        |row| row.resolution.as_str().to_string(),
        |kept, omitted| LedgerView {
            rows: Bounded::new(kept, omitted),
            obligations: Bounded::default(),
        },
    )?
    .rows;
    bounded(
        obligation_views(ledger, reported),
        budget,
        obligation_priority,
        obligation_category,
        |kept, omitted| LedgerView {
            rows: rows.clone(),
            obligations: Bounded::new(kept, omitted),
        },
    )
}

/// `deterministic_view`: coverage and the unsatisfied obligations behind it, the anchor and uncovered rows first.
pub fn deterministic_view(
    ledger: &Ledger,
    reported: &Statuses,
    budget: i64,
) -> Result<DeterministicView, BudgetError> {
    let covered = coverage(ledger, reported);
    bounded(
        obligation_views(ledger, reported)
            .into_iter()
            .filter(|view| view.status == StatusValue::Unsatisfied)
            .collect(),
        budget,
        obligation_priority,
        obligation_category,
        |kept, omitted: &Counts| DeterministicView {
            coverage: covered,
            unsatisfied: Bounded::new(kept, omitted),
        },
    )
}

/// `reaches`: the one targeting rule, whether an obligation or exclusion target reaches a row's device.
///
/// A device target reaches the row of that device, unless it names another site. A site target with no device
/// reaches every row device at that site. A target naming neither reaches no row.
pub fn reaches(target: &Target, row: &Target) -> bool {
    if let Some(mac) = &target.device_mac {
        return Some(mac) == row.device_mac.as_ref()
            && (target.site_id.is_none() || target.site_id == row.site_id);
    }
    target.site_id.is_some() && target.site_id == row.site_id
}

/// `RowDevices`: every device a ledger row targets, and the row devices a target reaches under [`reaches`].
#[derive(Debug, Clone, Default)]
pub struct RowDevices {
    targets: BTreeMap<String, Target>,
    by_site: HashMap<String, Vec<String>>,
}

impl RowDevices {
    pub fn new<'a>(row_targets: impl IntoIterator<Item = &'a Target>) -> Self {
        let mut targets = BTreeMap::new();
        for target in row_targets {
            if let Some(mac) = &target.device_mac {
                targets.insert(mac.clone(), target.clone());
            }
        }
        let mut by_site: HashMap<String, Vec<String>> = HashMap::new();
        for (mac, target) in &targets {
            if let Some(site) = &target.site_id {
                by_site.entry(site.clone()).or_default().push(mac.clone());
            }
        }
        Self { targets, by_site }
    }

    pub fn of(ledger: &Ledger) -> Self {
        Self::new(ledger.rows.iter().map(|row| &row.target))
    }

    /// Each row device's target, by MAC in order.
    pub fn targets(&self) -> &BTreeMap<String, Target> {
        &self.targets
    }

    /// `reached_by`: the row devices `target` reaches, by MAC.
    pub fn reached_by(&self, target: &Target) -> Vec<String> {
        let indexed: Vec<String> = match &target.device_mac {
            Some(mac) if self.targets.contains_key(mac) => vec![mac.clone()],
            Some(_) => Vec::new(),
            None => self
                .by_site
                .get(target.site_id.as_deref().unwrap_or(""))
                .cloned()
                .unwrap_or_default(),
        };
        indexed
            .into_iter()
            .filter(|mac| reaches(target, &self.targets[mac]))
            .collect()
    }
}

/// `_ByTarget`: items indexed by the device or site their target names.
struct ByTarget<T> {
    devices: HashMap<String, Vec<(Target, T)>>,
    sites: HashMap<String, Vec<(Target, T)>>,
}

impl<T> Default for ByTarget<T> {
    fn default() -> Self {
        Self {
            devices: HashMap::new(),
            sites: HashMap::new(),
        }
    }
}

impl<T: Clone> ByTarget<T> {
    fn add(&mut self, target: &Target, item: T) {
        if let Some(mac) = &target.device_mac {
            self.devices
                .entry(mac.clone())
                .or_default()
                .push((target.clone(), item));
        } else if let Some(site) = &target.site_id {
            self.sites
                .entry(site.clone())
                .or_default()
                .push((target.clone(), item));
        }
    }

    fn reaching(&self, row: &Target) -> Vec<T> {
        let none = Vec::new();
        let devices = self
            .devices
            .get(row.device_mac.as_deref().unwrap_or(""))
            .unwrap_or(&none);
        let sites = self
            .sites
            .get(row.site_id.as_deref().unwrap_or(""))
            .unwrap_or(&none);
        devices
            .iter()
            .chain(sites)
            .filter(|(target, _)| reaches(target, row))
            .map(|(_, item)| item.clone())
            .collect()
    }
}

type Prefixes = BTreeSet<Vec<String>>;

/// `_RowResolver`: resolves rows from claims and exclusions indexed by atom and target.
struct RowResolver {
    claims: HashMap<String, ByTarget<(String, Prefixes)>>,
    exclusions: HashMap<String, ByTarget<Prefixes>>,
    missing: HashMap<(String, Prefixes), Vec<Vec<String>>>,
}

impl RowResolver {
    fn new(claims: &[(String, Obligation)], exclusions: &[&Exclusion]) -> Self {
        let mut by_atom: HashMap<String, ByTarget<(String, Prefixes)>> = HashMap::new();
        for (global_id, obligation) in claims {
            if let Some(atom) = &obligation.change_ref {
                by_atom.entry(atom.clone()).or_default().add(
                    &obligation.target,
                    (
                        global_id.clone(),
                        obligation.paths.iter().cloned().collect(),
                    ),
                );
            }
        }
        let mut excluded: HashMap<String, ByTarget<Prefixes>> = HashMap::new();
        for exclusion in exclusions {
            excluded
                .entry(exclusion.change_ref.clone())
                .or_default()
                .add(&exclusion.target, exclusion.paths.iter().cloned().collect());
        }
        Self {
            claims: by_atom,
            exclusions: excluded,
            missing: HashMap::new(),
        }
    }

    fn resolve(&mut self, atom: &ChangeAtom, target: &Target) -> LedgerRow {
        let claims = self
            .claims
            .get(&atom.id)
            .map(|c| c.reaching(target))
            .unwrap_or_default();
        let mut contributing: Vec<String> = Vec::new();
        for (obligation_id, paths) in &claims {
            if self.uncovered(atom, paths) != atom.paths && !contributing.contains(obligation_id) {
                contributing.push(obligation_id.clone());
            }
        }
        contributing.sort_by_key(|id| atom_number(id));
        let mut prefixes: Prefixes = claims.iter().flat_map(|(_, paths)| paths.clone()).collect();
        if let Some(exclusions) = self.exclusions.get(&atom.id) {
            prefixes.extend(exclusions.reaching(target).into_iter().flatten());
        }
        let missing = self.uncovered(atom, &prefixes);
        if !atom.paths_complete || !missing.is_empty() {
            let uncovered = if atom.paths_complete {
                missing
            } else {
                vec![vec![atom.attribute.clone()]]
            };
            return LedgerRow {
                atom_id: atom.id.clone(),
                target: target.clone(),
                resolution: LedgerResolution::Uncovered,
                obligation_ids: contributing,
                uncovered_paths: uncovered,
            };
        }
        let resolution = if contributing.is_empty() {
            LedgerResolution::Excluded
        } else {
            LedgerResolution::Claimed
        };
        LedgerRow {
            atom_id: atom.id.clone(),
            target: target.clone(),
            resolution,
            obligation_ids: contributing,
            uncovered_paths: Vec::new(),
        }
    }

    fn uncovered(&mut self, atom: &ChangeAtom, prefixes: &Prefixes) -> Vec<Vec<String>> {
        self.missing
            .entry((atom.id.clone(), prefixes.clone()))
            .or_insert_with(|| {
                atom.paths
                    .iter()
                    .filter(|path| !prefixes.iter().any(|prefix| covers(prefix, path)))
                    .cloned()
                    .collect()
            })
            .clone()
    }
}

fn expected_devices(
    devices: &[ExpectedDevice],
) -> Result<BTreeMap<String, ExpectedDevice>, LedgerError> {
    let mut expected = BTreeMap::new();
    for item in devices {
        if expected.insert(item.mac.clone(), item.clone()).is_some() {
            return Err(LedgerError(format!(
                "Expected device {} appears more than once",
                item.mac
            )));
        }
    }
    Ok(expected)
}

fn check_plans(plans: &IndexMap<String, RulePlan>, change: &ChangeSet) -> Result<(), LedgerError> {
    let is_atom =
        |id: Option<&String>| id.is_some_and(|id| change.atoms.iter().any(|atom| atom.id == *id));
    for (plugin, plan) in plans {
        if plugin == CORE_OWNER {
            return Err(LedgerError(format!(
                "{CORE_OWNER} owns core obligations and cannot be a plug-in"
            )));
        }
        let items = plan
            .obligations
            .iter()
            .map(|o| (&o.owner, o.change_ref.as_ref()))
            .chain(
                plan.exclusions
                    .iter()
                    .map(|e| (&e.owner, Some(&e.change_ref))),
            );
        for (owner, change_ref) in items {
            if owner != plugin {
                return Err(LedgerError(format!(
                    "{plugin}'s plan holds an item owned by {owner}"
                )));
            }
            if !is_atom(change_ref) {
                return Err(LedgerError(format!(
                    "{plugin} refers to {}, which is not an atom of this change",
                    change_ref.map_or("None", String::as_str)
                )));
            }
        }
    }
    Ok(())
}

fn sorted_plugins(plans: &IndexMap<String, RulePlan>) -> Vec<&String> {
    let mut plugins: Vec<&String> = plans.keys().collect();
    plugins.sort();
    plugins
}

fn strictness(policy: Option<EmptyPolicy>) -> i32 {
    match policy {
        None => -1,
        Some(EmptyPolicy::NotExercised) => 0,
        Some(EmptyPolicy::Incomplete) => 1,
    }
}

/// `_number_plan_obligations`: append plug-in obligations under ledger ids; return each plug-in's id map and every
/// obligation as planned.
#[allow(clippy::type_complexity)]
fn number_plan_obligations(
    plans: &IndexMap<String, RulePlan>,
    obligations: &mut Vec<Obligation>,
) -> (
    IndexMap<String, IndexMap<String, String>>,
    Vec<(String, Obligation)>,
) {
    let mut plan_ids: IndexMap<String, IndexMap<String, String>> = IndexMap::new();
    let mut claims = Vec::new();
    let mut monitored: HashMap<(Target, Option<String>), usize> = HashMap::new();
    for plugin in sorted_plugins(plans) {
        let mut ids = IndexMap::new();
        for obligation in &plans[plugin].obligations {
            let key = (obligation.target.clone(), obligation.metric.clone());
            let index = match monitored.get(&key) {
                Some(&index) if obligation.kind == ObligationKind::Monitoring => {
                    let merged = &mut obligations[index];
                    // `max` keeps the first of equally strict policies.
                    if strictness(obligation.empty_policy) > strictness(merged.empty_policy) {
                        merged.empty_policy = obligation.empty_policy;
                    }
                    index
                }
                _ => {
                    if obligation.kind == ObligationKind::Monitoring {
                        monitored.insert(key, obligations.len());
                    }
                    let mut numbered = obligation.clone();
                    numbered.id = format!("O{}", obligations.len() + 1);
                    obligations.push(numbered);
                    obligations.len() - 1
                }
            };
            ids.insert(obligation.id.clone(), obligations[index].id.clone());
            claims.push((obligations[index].id.clone(), obligation.clone()));
        }
        plan_ids.insert(plugin.clone(), ids);
    }
    (plan_ids, claims)
}

fn row_targets(
    change: &ChangeSet,
    atom: &ChangeAtom,
    expected: &BTreeMap<String, ExpectedDevice>,
) -> Vec<Target> {
    let changed = change.object_of(atom);
    if changed.device_mac.is_some() {
        return vec![Target {
            device_mac: changed.device_mac.clone(),
            site_id: changed.site_id.clone(),
            ..Target::default()
        }];
    }
    expected
        .values()
        .map(|item| Target {
            device_mac: Some(item.mac.clone()),
            site_id: Some(item.site_id.clone()),
            ..Target::default()
        })
        .collect()
}

/// `_append_gaps`: one unsatisfied core `input` observation per gap reason, numbered after every obligation already
/// there.
fn append_gaps(
    obligations: &mut Vec<Obligation>,
    statuses: &mut Statuses,
    reasons: &[String],
) -> Result<(), LedgerError> {
    for reason in reasons {
        if reason.is_empty() {
            return Err(LedgerError("A gap reason cannot be empty".into()));
        }
        let missing = Obligation {
            id: format!("O{}", obligations.len() + 1),
            owner: CORE_OWNER.into(),
            change_ref: None,
            paths: Vec::new(),
            role: ObligationRole::Observation,
            kind: ObligationKind::Input,
            target: Target::default(),
            metric: None,
            empty_policy: None,
        };
        statuses.insert(
            missing.id.clone(),
            ObligationStatus::unsatisfied(reason.clone()),
        );
        obligations.push(missing);
    }
    Ok(())
}

/// `_untargeted_reason`: the one reason covering every atom that sat on no row, or nothing when they all did.
fn untargeted_reason(change: &ChangeSet, atoms: &[&ChangeAtom]) -> Vec<String> {
    if atoms.is_empty() {
        return Vec::new();
    }
    let named = atoms
        .iter()
        .take(VIEW_REFERENCES)
        .map(|atom| {
            let object = change.object_of(atom);
            let name = if object.name.is_empty() {
                &object.logical_object_id
            } else {
                &object.name
            };
            format!("{} {} on {name}", atom.id, atom.attribute)
        })
        .collect::<Vec<_>>()
        .join(", ");
    let more = atoms.len() as i64 - VIEW_REFERENCES as i64;
    let count = atoms.len();
    vec![format!(
        "{count} change{} ({}) apply to this audit's expected devices, of which it linked none; no ledger row covers {}",
        if count == 1 { "" } else { "s" },
        if more > 0 {
            format!("{named} and {more} more")
        } else {
            named
        },
        if count == 1 { "it" } else { "them" },
    )]
}

/// `_bounded`: one stored reason within what a contract holds.
pub fn bounded_reason(reason: &str) -> String {
    if reason.chars().count() <= MAX_TEXT_CHARS {
        reason.to_string()
    } else {
        let kept: String = reason.chars().take(MAX_TEXT_CHARS - 1).collect();
        format!("{kept}…")
    }
}

fn uncovered_reason(atom: &ChangeAtom, row: &LedgerRow) -> String {
    let paths = if atom.paths_complete {
        let shown = row
            .uncovered_paths
            .iter()
            .take(VIEW_REFERENCES)
            .map(|path| path.join("."))
            .collect::<Vec<_>>()
            .join(", ");
        let more = row.uncovered_paths.len() as i64 - VIEW_REFERENCES as i64;
        if more > 0 {
            format!("{shown} and {more} more")
        } else {
            shown
        }
    } else {
        format!("{} (changed paths truncated)", atom.attribute)
    };
    bounded_reason(&format!(
        "no plugin addressed {} {paths} on {}",
        atom.id,
        row.target.device_mac.as_deref().unwrap_or("None")
    ))
}

fn row_view(row: &LedgerRow) -> RowView {
    RowView {
        atom_id: row.atom_id.clone(),
        device_mac: row.target.device_mac.clone(),
        site_id: row.target.site_id.clone(),
        resolution: row.resolution,
        obligation_ids: row
            .obligation_ids
            .iter()
            .take(VIEW_REFERENCES)
            .cloned()
            .collect(),
        obligation_count: row.obligation_ids.len() as i64,
        uncovered_paths: row
            .uncovered_paths
            .iter()
            .take(VIEW_REFERENCES)
            .cloned()
            .collect(),
        uncovered_count: row.uncovered_paths.len() as i64,
    }
}

fn obligation_views(ledger: &Ledger, reported: &Statuses) -> Vec<ObligationView> {
    let statuses = resolve_statuses(ledger, reported);
    ledger
        .obligations
        .iter()
        .map(|o| {
            let status = &statuses[&o.id];
            ObligationView {
                id: o.id.clone(),
                owner: o.owner.clone(),
                kind: o.kind,
                role: o.role,
                change_ref: o.change_ref.clone(),
                target: o.target.clone(),
                metric: o.metric.clone(),
                status: status.status,
                reason: status.reason.clone(),
                evidence_ids: status.evidence_ids.clone(),
            }
        })
        .collect()
}

/// `_label`: how a view names an obligation; an input names itself.
fn label(view: &ObligationView) -> &'static str {
    if view.kind == ObligationKind::Input {
        return "input";
    }
    if view.owner == CORE_OWNER && view.role == ObligationRole::Observation {
        "uncovered"
    } else {
        view.kind.as_str()
    }
}

fn label_rank(label: &str) -> usize {
    [
        "anchor",
        "input",
        "uncovered",
        "rule",
        "monitoring",
        "deployment",
    ]
    .iter()
    .position(|l| *l == label)
    .expect("a known label")
}

fn status_rank(status: StatusValue) -> usize {
    match status {
        StatusValue::Unsatisfied => 0,
        StatusValue::NotExercised => 1,
        StatusValue::Satisfied => 2,
    }
}

fn obligation_priority(view: &ObligationView) -> (usize, usize, u64) {
    (
        status_rank(view.status),
        label_rank(label(view)),
        atom_number(&view.id),
    )
}

fn obligation_category(view: &ObligationView) -> String {
    format!("{}:{}", label(view), view.status.as_str())
}
