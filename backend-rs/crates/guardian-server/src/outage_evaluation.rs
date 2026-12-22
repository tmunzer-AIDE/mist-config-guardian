//! The redesigned outage detection's per-change evaluation (`OUTAGE_DETECTION`, off by default).
//!
//! Every five minutes, `outage.evaluate_due` looks for recent change groups and opens one evaluation per site the
//! change reached: the sites the change named, those of the device events that carry its audit id, and the sites an
//! organization object reaches through what holds it ([`guardian_core::change_reach`]). Each
//! evaluation is then checked every fifteen minutes from fifteen minutes after the push until the hour after it is
//! fully settled:
//!
//! 1. the change's scope at the site, from the object versions before and after it ([`scope_change`]);
//! 2. the devices that received it, and when they applied it, from its device events: the first configured event at
//!    the site, else the first event at all, else the change itself;
//! 3. failed or reverted pushes on those devices, the outages their own device events report after the push, and,
//!    when the scope watches one of those, what the same devices reported in the day before it: an event counts only
//!    on a port the change set or on a device that received it, and not when the device was already reporting it;
//! 4. the other changes made at the site meanwhile;
//! 5. the site-level SLE measurements ([`collect`]) and the verdict ([`judge`]), which keeps the previous check's
//!    verdict for the persistence test.
//!
//! A flag is over when a later check no longer grades the change as a cause, or when every device event it stands on
//! has its recovery (the port came back up). It is taken back, not recovered, when it never rose above possibly and
//! the tests then place the drop outside the change's reach. Verdicts that device events settled under older rules
//! are weighed again from what they stored ([`Evaluator::regrade`]), which takes back the flags those events alone
//! held up.
//!
//! The Impact list and detail read the latest scope, devices and verdict from `outage_evaluations`.

use crate::capture::{db_error, is_duplicate_key, service_token};
use crate::mist::MistEndpoint;
use crate::outage_collection::{Device, Plan, collect};
use crate::outage_reads::SleReads;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::PyError;
use guardian_core::change_reach::{Changed, Holder, Inventory};
use guardian_core::change_scope::{
    Family, ObjectChange, ObjectEvent, ScopeItem, families, scope_change,
};
use guardian_core::outage_verdict::{
    DeviceEvidence, Grade, Inputs, PRIOR_WINDOW, SignalMeasurement, Thresholds, Verdict, judge,
    reconsider,
};
use guardian_core::vault::{Vault, webhook_payload_context};
use guardian_store::Store;
use guardian_store::common::now;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::outage::{OutageDevice, OutageEvaluation, OutageEvaluationStatus};
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use guardian_store::documents::webhook::{
    AuditChangeGroup, DeploymentDeviceType, DeploymentOutcome, WebhookReceipt,
};
use mongodb::options::FindOptions;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The version of the rules that tie a device event to a change. Verdicts weighed under an older one are weighed
/// again from what they stored ([`Evaluator::regrade`]). 2: an event counts only on a port the change set or on a
/// device that received it, and not when the device was already reporting it before the push.
pub const RULES_VERSION: i64 = 2;

/// How many stored verdicts one sweep weighs again.
const REGRADE_BATCH: i64 = 25;

/// The job kind, scheduled by this backend alone.
pub const EVALUATE_JOB: &str = "outage.evaluate_due";
pub const EVALUATE_EVERY: Duration = Duration::from_secs(300);

/// When checks run, in seconds after the push, and how long discovery and an evaluation last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// The first check: settling plus one slice of measurements.
    pub first_check: i64,
    pub check_every: i64,
    /// The last check: the hour after the push is fully settled.
    pub last_check: i64,
    /// Changes created longer ago than this are not picked up any more.
    pub discovery_window: i64,
    /// An evaluation whose devices never applied the change ends this long after it opened.
    pub give_up_after: i64,
    /// A check claims its evaluation for this long, so a concurrent sweep skips it.
    pub claim: i64,
    /// Evaluations checked per sweep.
    pub batch: i64,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            first_check: 900,
            check_every: 900,
            last_check: 3900,
            discovery_window: 2 * 3600,
            give_up_after: 6 * 3600,
            claim: 600,
            batch: 50,
        }
    }
}

/// What a check does at an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Too early after the push: wait until `next`, unless this is the `last` chance.
    Wait { next: i64, last: bool },
    /// Measure and grade now; `next` is the following check, unless this is the `last` one.
    Check { last: bool, next: i64 },
}

impl Schedule {
    /// What a check at `now` does, for a change pushed at `pushed_at` whose evaluation gives up at `give_up_at`.
    pub fn step(&self, now: i64, pushed_at: i64, give_up_at: i64) -> Step {
        let expired = now >= give_up_at;
        if now < pushed_at + self.first_check {
            Step::Wait {
                next: (pushed_at + self.first_check).min(give_up_at),
                last: expired,
            }
        } else {
            Step::Check {
                last: now >= pushed_at + self.last_check || expired,
                next: (now + self.check_every).min(pushed_at + self.last_check),
            }
        }
    }
}

/// What a check read about a change at one site.
#[derive(Debug, Clone, PartialEq)]
pub struct Gathered {
    /// When the devices applied the change, epoch seconds.
    pub pushed_at: i64,
    /// The devices that received it, by MAC.
    pub devices: BTreeMap<String, Family>,
    pub scope: Vec<ScopeItem>,
    /// Failed or reverted pushes, and the events the reached devices reported since the push.
    pub device_events: Vec<DeviceEvidence>,
    /// What the reached devices reported in the day before the push, read only when the scope watches one of the
    /// events since.
    pub prior_events: Vec<DeviceEvidence>,
    /// Other changes at the site in the window.
    pub overlapping: usize,
}

impl Gathered {
    /// The devices as an evaluation stores them.
    pub fn stored_devices(&self) -> Vec<OutageDevice> {
        self.devices
            .iter()
            .map(|(mac, family)| OutageDevice {
                device_type: match family {
                    Family::Ap => "ap",
                    Family::Switch => "switch",
                    Family::Gateway => "gateway",
                }
                .to_string(),
                device_mac: mac.clone(),
            })
            .collect()
    }
}

/// Mist's id for a device, from its MAC.
pub fn device_id(mac: &str) -> String {
    format!("00000000-0000-0000-1000-{mac}")
}

fn family(device_type: DeploymentDeviceType) -> Family {
    match device_type {
        DeploymentDeviceType::Ap => Family::Ap,
        DeploymentDeviceType::Switch => Family::Switch,
        DeploymentDeviceType::Gateway => Family::Gateway,
    }
}

/// A device event's site, stored as a UUID (binary subtype 4) or as text, in Mist's hyphenated spelling.
fn site_text(site: &Bson) -> Option<String> {
    match site {
        Bson::Binary(binary) => uuid::Uuid::from_slice(&binary.bytes)
            .ok()
            .map(|u| u.hyphenated().to_string()),
        Bson::String(text) => uuid::Uuid::parse_str(text)
            .ok()
            .map(|u| u.hyphenated().to_string()),
        _ => None,
    }
}

/// The port a device event names: its `port_id`, or the `ifName` of the SNMP trap text Mist relays for a port going
/// down (`… ifOperStatus down(2), ifName ge-0/0/3`).
pub fn event_port(event: &serde_json::Map<String, Value>) -> Option<String> {
    let text = |key: &str| event.get(key).and_then(Value::as_str).unwrap_or_default();
    let named = text("port_id").trim();
    if !named.is_empty() {
        return Some(named.to_string());
    }
    let (_, rest) = text("text").split_once("ifName")?;
    let name = rest
        .trim_start_matches([' ', ':', '='])
        .split([' ', ',', ';'])
        .next()
        .unwrap_or_default()
        .trim_matches(['"', '\'']);
    (!name.is_empty()).then(|| name.to_string())
}

fn seconds(at: DateTime) -> i64 {
    at.timestamp_millis().div_euclid(1000)
}

fn at_seconds(seconds: i64) -> DateTime {
    DateTime::from_millis(seconds * 1000)
}

/// What the change's own device events said at one site.
#[derive(Debug, Default)]
struct Deployment {
    devices: BTreeMap<String, Family>,
    configured: Option<i64>,
    first_event: Option<i64>,
    failures: Vec<DeviceEvidence>,
}

pub struct Evaluator {
    pub store: Store,
    pub vault: Vault,
    pub mist: MistEndpoint,
    pub plan: Plan,
    pub thresholds: Thresholds,
    pub evidence_days: u32,
    pub schedule: Schedule,
    /// The sites each change group's organization objects reach, by group and projection revision: the walk reads
    /// the organization's configuration, so each sweep reuses what an earlier one found.
    reached: Mutex<HashMap<(ObjectId, i64), BTreeSet<String>>>,
}

/// Most sites an organization object's change is evaluated at, besides those it named or its device events did.
pub const MAX_REACHED_SITES: usize = 10;

/// Object types the walk to the sites never passes through: Mist keeps them for the cloud alone, and some are many.
const NOT_HOLDERS: &[&str] = &[
    "alarmtemplates",
    "assetfilters",
    "assets",
    "beacons",
    "data",
    "maps",
    "psks",
    "pskportals",
    "rssizones",
    "ssoroles",
    "ssos",
    "vbeacons",
    "webhooks",
    "zones",
];

/// One object of an organization's current configuration, as the walk to the sites reads it.
struct StoredHolder {
    object_type: String,
    mist_id: String,
    site_id: Option<String>,
    references: Vec<String>,
    configuration: Document,
}

/// What one sweep did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sweep {
    pub opened: usize,
    pub checked: usize,
    pub failed: usize,
}

impl Evaluator {
    pub fn new(store: Store, vault: Vault, mist: MistEndpoint) -> Self {
        Self {
            store,
            vault,
            mist,
            plan: Plan::default(),
            thresholds: Thresholds::default(),
            evidence_days: 0,
            schedule: Schedule::default(),
            reached: Mutex::new(HashMap::new()),
        }
    }

    /// Open evaluations for recent changes, then run the checks that are due.
    pub async fn sweep(&self, at: DateTime) -> Result<Sweep, PyError> {
        if let Err(error) = self.regrade(at).await {
            tracing::warn!(error = %error.message, "could not weigh stored verdicts again");
        }
        let opened = self.discover(at).await?;
        let due = self.due(at).await?;
        let sweep = Sweep {
            opened,
            ..self.run(due, at).await?
        };
        if let Err(error) = self.trim_evidence(at).await {
            tracing::warn!(%error, "could not trim closed evaluation evidence");
        }
        Ok(sweep)
    }

    /// Compact only final evaluations whose incident either cleared or never
    /// opened. Match the same eligibility conditions again when writing.
    pub async fn trim_evidence(&self, at: DateTime) -> mongodb::error::Result<u64> {
        if self.evidence_days < 31 {
            return Ok(0);
        }
        let cutoff = DateTime::from_millis(
            at.timestamp_millis()
                .saturating_sub(i64::from(self.evidence_days) * 86_400_000),
        );
        let mut filter = doc! {"status":"final", "updated_at":{"$lt":cutoff},
        "verdict":{"$type":"object"},"verdict.evidence_pruned_at":{"$exists":false},
        "$or":[{"flagged":null},{"recovered_at":{"$type":"date"}}]};
        let collection = self.store.raw("outage_evaluations");
        let mut cursor = collection
            .find(filter.clone())
            .projection(doc! {"_id":1})
            .limit(100)
            .await?;
        let mut ids = Vec::new();
        while let Some(row) = cursor.try_next().await? {
            if let Ok(id) = row.get_object_id("_id") {
                ids.push(id);
            }
        }
        if ids.is_empty() {
            return Ok(0);
        }
        filter.insert("_id", doc! {"$in":ids});
        Ok(collection.update_many(filter,vec![doc!{"$set":{
            "verdict.device_count":{"$size":{"$ifNull":["$devices",[]]}},
            "verdict.evidence_pruned_at":at, "devices":[], "scope":[],
            "verdict.signals":[], "verdict.device_evidence":[], "verdict.discounted_evidence":[],
            "verdict.client_evidence":[],
            "verdict.expected":[], "last_error":null
        }}]).await?.modified_count)
    }

    /// Weigh again the stored verdicts that device events settled under older rules ([`RULES_VERSION`]), a batch a
    /// sweep: the events they kept are matched afresh against the change's scope and against what the devices were
    /// already reporting before the push. A flag that only such events held up is taken back. Returns how many
    /// verdicts it weighed.
    pub async fn regrade(&self, at: DateTime) -> Result<usize, PyError> {
        let stale: Vec<OutageEvaluation> = self
            .store
            .collection::<OutageEvaluation>()
            .find(doc! {
                "rules_version": { "$ne": RULES_VERSION },
                "verdict.device_evidence.0": { "$exists": true },
            })
            .with_options(FindOptions::builder().limit(REGRADE_BATCH).build())
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let mut weighed = 0;
        for evaluation in stale {
            let set = match self.regraded(&evaluation, at).await {
                Ok(Some(set)) => set,
                // Nothing to weigh it against any more: it keeps its verdict and is not looked at again.
                Ok(None) => doc! { "rules_version": RULES_VERSION },
                Err(error) => {
                    tracing::warn!(evaluation = %evaluation.id, error = %error.message, "verdict not weighed again");
                    continue;
                }
            };
            // Only if no check wrote to it meanwhile; a check weighs under the present rules itself.
            let written = self
                .store
                .collection::<OutageEvaluation>()
                .update_one(
                    doc! { "_id": evaluation.id, "updated_at": evaluation.updated_at, "checks": evaluation.checks },
                    doc! { "$set": set },
                )
                .await
                .map_err(db_error)?;
            weighed += usize::from(written.modified_count == 1);
        }
        if weighed > 0 {
            tracing::info!(
                weighed,
                "stored outage verdicts weighed under the present evidence rules"
            );
        }
        Ok(weighed)
    }

    /// What weighing one stored verdict again changes, or none when its change or organization is gone.
    async fn regraded(
        &self,
        evaluation: &OutageEvaluation,
        at: DateTime,
    ) -> Result<Option<Document>, PyError> {
        let Some(old) = evaluation
            .verdict
            .clone()
            .and_then(|v| bson::from_document::<Verdict>(v).ok())
        else {
            return Ok(None);
        };
        let Some(pushed_at) = evaluation.pushed_at.map(seconds) else {
            return Ok(None);
        };
        let Some(group) = self
            .store
            .collection::<AuditChangeGroup>()
            .find_one(doc! { "_id": evaluation.change_group_id })
            .await
            .map_err(db_error)?
        else {
            return Ok(None);
        };
        let Some(organization) = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": evaluation.organization_id })
            .await
            .map_err(db_error)?
        else {
            return Ok(None);
        };
        let site = evaluation.site_id.as_str();
        let devices: BTreeMap<String, Family> = evaluation
            .devices
            .iter()
            .map(|d| {
                let family = match d.device_type.as_str() {
                    "ap" => Family::Ap,
                    "gateway" => Family::Gateway,
                    _ => Family::Switch,
                };
                (d.device_mac.clone(), family)
            })
            .collect();
        let scope = self.scope(&group, site).await?;
        // The latest check read up to when it wrote, and no earlier than the last event it kept.
        let checked_at = old
            .device_evidence
            .iter()
            .map(|e| e.at)
            .chain([seconds(evaluation.updated_at), pushed_at])
            .max()
            .unwrap_or(pushed_at);
        let events = self
            .outages(&organization, site, &devices, pushed_at, checked_at)
            .await?;
        let mut prior = self
            .outages(
                &organization,
                site,
                &devices,
                pushed_at - PRIOR_WINDOW,
                pushed_at,
            )
            .await?;
        prior.retain(|e| e.at < pushed_at);
        let verdict = reconsider(&old, &scope, &events, &prior, pushed_at, checked_at);
        let before = Flag::of(evaluation);
        let attention = matches!(verdict.grade, Grade::Likely | Grade::Possibly);
        // The events were what held the flag up at the latest check; without them it is taken back.
        let withdrawn = before.grade.is_some() && !attention;
        let flag = if withdrawn {
            Flag::default()
        } else if attention {
            Flag {
                // The grade the flag stands at now, which may be lower than the one the old rules gave.
                grade: Some(verdict.grade),
                at: before.at.or(Some(at)),
                recovered_at: before.recovered_at,
            }
            .ended(verdict.evidence_ended_at)
        } else {
            before
        };
        let mut set = doc! {
            "verdict": to_document(&verdict)?,
            "scope": scope.iter().map(to_document).collect::<Result<Vec<_>, _>>()?,
            "flagged": flag.grade.map(grade_name),
            "flagged_at": flag.at,
            "recovered_at": flag.recovered_at,
            "rules_version": RULES_VERSION,
        };
        if withdrawn {
            set.insert("withdrawn", before.grade.map(grade_name));
            set.insert("withdrawn_at", at);
        }
        Ok(Some(set))
    }

    /// The active evaluations whose next check is due, earliest first.
    pub async fn due(&self, at: DateTime) -> Result<Vec<OutageEvaluation>, PyError> {
        self.store
            .collection::<OutageEvaluation>()
            .find(doc! { "status": OutageEvaluationStatus::Active.as_str(), "next_check_at": { "$lte": at } })
            .with_options(
                FindOptions::builder()
                    .sort(doc! { "next_check_at": 1 })
                    .limit(self.schedule.batch)
                    .build(),
            )
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)
    }

    /// Check each evaluation that no other sweep claimed since it was read.
    pub async fn run(&self, due: Vec<OutageEvaluation>, at: DateTime) -> Result<Sweep, PyError> {
        let mut sweep = Sweep::default();
        for evaluation in due {
            if !self.claim(&evaluation, at).await? {
                continue;
            }
            let org = evaluation.organization_id;
            let started = std::time::Instant::now();
            let result = self.check(evaluation, at).await;
            crate::metrics::evaluation(org, started.elapsed().as_secs_f64());
            crate::api::diagnostics::record(&self.store, org, doc! {"impact":1_i64}).await;
            match result {
                Ok(()) => sweep.checked += 1,
                Err(error) => {
                    tracing::warn!(error = %error.message, "outage evaluation check failed");
                    sweep.failed += 1;
                }
            }
        }
        Ok(sweep)
    }

    /// Push the evaluation's next check past the claim period, unless another sweep already did.
    async fn claim(&self, evaluation: &OutageEvaluation, at: DateTime) -> Result<bool, PyError> {
        let claimed = self
            .store
            .collection::<OutageEvaluation>()
            .update_one(
                doc! { "_id": evaluation.id, "next_check_at": evaluation.next_check_at },
                doc! { "$set": { "next_check_at": at_seconds(seconds(at) + self.schedule.claim) } },
            )
            .await
            .map_err(db_error)?;
        Ok(claimed.modified_count == 1)
    }

    /// One evaluation per site each recent change reached.
    async fn discover(&self, at: DateTime) -> Result<usize, PyError> {
        let since = at_seconds(seconds(at) - self.schedule.discovery_window);
        let groups = self
            .store
            .collection::<AuditChangeGroup>()
            .find(doc! { "created_at": { "$gte": since } })
            .await
            .map_err(db_error)?
            .try_collect::<Vec<_>>()
            .await
            .map_err(db_error)?;
        let current: BTreeSet<(ObjectId, i64)> = groups
            .iter()
            .map(|g| (g.id, g.projection_revision))
            .collect();
        if let Ok(mut reached) = self.reached.lock() {
            reached.retain(|key, _| current.contains(key));
        }
        let mut opened = 0;
        for group in groups {
            let changed_at = group.occurred_at.unwrap_or(group.created_at);
            for site in self.sites(&group).await? {
                let evaluation = OutageEvaluation {
                    id: ObjectId::new(),
                    organization_id: group.organization_id,
                    change_group_id: group.id,
                    audit_id: group.audit_id.clone(),
                    site_id: site,
                    status: OutageEvaluationStatus::Active,
                    checks: 0,
                    next_check_at: at_seconds(seconds(changed_at) + self.schedule.first_check),
                    pushed_at: None,
                    devices: Vec::new(),
                    scope: Vec::new(),
                    verdict: None,
                    flagged: None,
                    flagged_at: None,
                    recovered_at: None,
                    withdrawn: None,
                    withdrawn_at: None,
                    rules_version: Some(RULES_VERSION),
                    last_error: None,
                    created_at: at,
                    updated_at: at,
                };
                match self
                    .store
                    .collection::<OutageEvaluation>()
                    .insert_one(&evaluation)
                    .await
                {
                    Ok(_) => opened += 1,
                    Err(error) if is_duplicate_key(&error) => {}
                    Err(error) => return Err(db_error(error)),
                }
            }
        }
        Ok(opened)
    }

    /// The sites a change reached: those it named, and those of the device events that carry its audit id.
    pub async fn sites(&self, group: &AuditChangeGroup) -> Result<BTreeSet<String>, PyError> {
        let mut sites: BTreeSet<String> = group
            .affected_site_ids
            .iter()
            .chain(
                group
                    .changed_objects
                    .iter()
                    .filter_map(|o| o.site_mist_id.as_ref()),
            )
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        for receipt in self.device_receipts(group, None).await? {
            if let Some(site) = receipt
                .deployment
                .as_ref()
                .and_then(|d| d.site_id.as_ref())
                .and_then(site_text)
            {
                sites.insert(site);
            }
        }
        sites.extend(self.reached_sites(group).await?);
        Ok(sites)
    }

    /// The sites the group's organization objects reach through what holds them, at most [`MAX_REACHED_SITES`].
    async fn reached_sites(&self, group: &AuditChangeGroup) -> Result<BTreeSet<String>, PyError> {
        let key = (group.id, group.projection_revision);
        if let Some(found) = self.reached.lock().ok().and_then(|r| r.get(&key).cloned()) {
            return Ok(found);
        }
        let org_objects: Vec<_> = group
            .changed_objects
            .iter()
            .filter(|o| o.site_mist_id.as_deref().is_none_or(str::is_empty))
            .collect();
        let mut found = BTreeSet::new();
        if !org_objects.is_empty() {
            let logical: HashMap<ObjectId, LogicalObject> = self
                .store
                .collection::<LogicalObject>()
                .find(doc! { "_id": { "$in": org_objects.iter().map(|o| o.logical_object_id).collect::<Vec<_>>() } })
                .await
                .map_err(db_error)?
                .try_collect::<Vec<_>>()
                .await
                .map_err(db_error)?
                .into_iter()
                .map(|l| (l.id, l))
                .collect();
            if logical.is_empty() {
                return Ok(found);
            }
            let versions = self
                .versions(
                    org_objects
                        .iter()
                        .flat_map(|o| [o.before_version_id, o.after_version_id])
                        .flatten()
                        .collect(),
                )
                .await?;
            let stored = self.holders(group.organization_id).await?;
            let holders: Vec<Holder<'_>> = stored
                .iter()
                .map(|h| Holder {
                    object_type: &h.object_type,
                    mist_id: &h.mist_id,
                    site_id: h.site_id.as_deref(),
                    references: &h.references,
                    configuration: &h.configuration,
                })
                .collect();
            let inventory = Inventory::new(&holders);
            let mut reached = BTreeSet::new();
            let mut reached_families = BTreeSet::new();
            for object in org_objects {
                let Some(logical) = logical.get(&object.logical_object_id) else {
                    continue;
                };
                let before = object.before_version_id.and_then(|id| versions.get(&id));
                let after = object.after_version_id.and_then(|id| versions.get(&id));
                reached.extend(inventory.reach(&Changed {
                    object_type: &object.object_type,
                    mist_id: &logical.current_mist_id,
                    name: &object.object_name,
                    before,
                    after,
                }));
                if let Some(event) = ObjectEvent::parse(&object.event) {
                    reached_families.extend(families(&ObjectChange {
                        object_type: &object.object_type,
                        event,
                        before,
                        after,
                    }));
                }
            }
            let reached_families: Vec<Family> = reached_families.into_iter().collect();
            found = inventory
                .rank(&reached, &reached_families, MAX_REACHED_SITES)
                .into_iter()
                .collect();
        }
        if let Ok(mut reached) = self.reached.lock() {
            reached.insert(key, found.clone());
        }
        Ok(found)
    }

    /// Object versions by id.
    async fn versions(&self, ids: Vec<ObjectId>) -> Result<BTreeMap<ObjectId, Document>, PyError> {
        Ok(self
            .store
            .collection::<ObjectVersion>()
            .find(doc! { "_id": { "$in": ids } })
            .await
            .map_err(db_error)?
            .try_collect::<Vec<_>>()
            .await
            .map_err(db_error)?
            .into_iter()
            .map(|v| (v.id, v.configuration))
            .collect())
    }

    /// The organization's current configuration, less the objects that hold nothing a site applies.
    async fn holders(&self, organization_id: ObjectId) -> Result<Vec<StoredHolder>, PyError> {
        let objects: Vec<LogicalObject> = self
            .store
            .collection::<LogicalObject>()
            .find(doc! {
                "organization_id": organization_id,
                "is_deleted": false,
                "object_type": { "$nin": NOT_HOLDERS },
            })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let by_id: HashMap<ObjectId, &LogicalObject> = objects.iter().map(|o| (o.id, o)).collect();
        let mut holders = Vec::with_capacity(objects.len());
        for chunk in objects.chunks(500) {
            let pairs: Vec<Document> = chunk
                .iter()
                .map(|o| doc! { "logical_object_id": o.id, "version": o.current_version })
                .collect();
            let mut cursor = self
                .store
                .collection::<ObjectVersion>()
                .find(doc! { "organization_id": organization_id, "$or": pairs })
                .await
                .map_err(db_error)?;
            while let Some(version) = cursor.try_next().await.map_err(db_error)? {
                let Some(object) = by_id.get(&version.logical_object_id) else {
                    continue;
                };
                holders.push(StoredHolder {
                    object_type: object.object_type.clone(),
                    mist_id: object.current_mist_id.clone(),
                    site_id: object.site_mist_id.clone().filter(|s| !s.is_empty()),
                    references: version
                        .references
                        .into_iter()
                        .map(|r| r.target_mist_id)
                        .collect(),
                    configuration: version.configuration,
                });
            }
        }
        Ok(holders)
    }

    /// The device events that carry the change's audit id, received by `until` when given.
    async fn device_receipts(
        &self,
        group: &AuditChangeGroup,
        until: Option<i64>,
    ) -> Result<Vec<WebhookReceipt>, PyError> {
        let mut filter = doc! {
            "organization_id": group.organization_id,
            "topic": "device-events",
            "audit_id": &group.audit_id,
        };
        if let Some(until) = until {
            filter.insert("created_at", doc! { "$lte": at_seconds(until) });
        }
        self.store
            .collection::<WebhookReceipt>()
            .find(filter)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)
    }

    /// The devices the change reached at the site and when they applied it, from its own device events.
    async fn deployment(
        &self,
        group: &AuditChangeGroup,
        site: &str,
        at: i64,
    ) -> Result<Deployment, PyError> {
        let mut deployment = Deployment::default();
        for receipt in self.device_receipts(group, Some(at)).await? {
            let Some(signal) = receipt.deployment else {
                continue;
            };
            if signal.site_id.as_ref().and_then(site_text).as_deref() != Some(site) {
                continue;
            }
            let Some(mac) = signal.device_mac else {
                continue;
            };
            let at = signal.occurred_at.unwrap_or(receipt.created_at);
            let at = seconds(at);
            deployment
                .devices
                .insert(mac.clone(), family(signal.device_type));
            deployment.first_event = Some(deployment.first_event.map_or(at, |f| f.min(at)));
            match signal.outcome {
                DeploymentOutcome::Configured => {
                    deployment.configured = Some(deployment.configured.map_or(at, |c| c.min(at)));
                }
                DeploymentOutcome::Failed | DeploymentOutcome::Reverted => {
                    deployment.failures.push(DeviceEvidence {
                        event_type: signal.event_type,
                        device_mac: mac,
                        at,
                        ..DeviceEvidence::default()
                    });
                }
                DeploymentOutcome::Pending | DeploymentOutcome::Unknown => {}
            }
        }
        Ok(deployment)
    }

    /// The change's scope at the site: every object it changed there or at the organization.
    async fn scope(&self, group: &AuditChangeGroup, site: &str) -> Result<Vec<ScopeItem>, PyError> {
        let ids: Vec<ObjectId> = group
            .changed_objects
            .iter()
            .flat_map(|o| [o.before_version_id, o.after_version_id])
            .flatten()
            .collect();
        let versions = self.versions(ids).await?;
        let (positions, changes): (Vec<usize>, Vec<ObjectChange>) = group
            .changed_objects
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.site_mist_id
                    .as_deref()
                    .is_none_or(|s| s.is_empty() || s == site)
            })
            .filter_map(|(position, o)| {
                Some((
                    position,
                    ObjectChange {
                        object_type: &o.object_type,
                        event: ObjectEvent::parse(&o.event)?,
                        before: o.before_version_id.and_then(|id| versions.get(&id)),
                        after: o.after_version_id.and_then(|id| versions.get(&id)),
                    },
                ))
            })
            .unzip();
        // Each item names its object by its place in the change group, which is what readers of the scope have.
        let mut scope = scope_change(&changes);
        for item in &mut scope {
            item.object = positions[item.object];
        }
        Ok(scope)
    }

    /// Events that the reached devices reported at the site, received from `from` to `at`. The verdict keeps those
    /// its scope names that happened after the push, and discounts those the devices also reported before it.
    async fn outages(
        &self,
        organization: &Organization,
        site: &str,
        devices: &BTreeMap<String, Family>,
        from: i64,
        at: i64,
    ) -> Result<Vec<DeviceEvidence>, PyError> {
        if devices.is_empty() {
            return Ok(Vec::new());
        }
        let mut receipts = self
            .store
            .collection::<WebhookReceipt>()
            .find(doc! {
                "organization_id": organization.id,
                "topic": "device-events",
                "deployment": null,
                "created_at": { "$gte": at_seconds(from), "$lte": at_seconds(at) },
            })
            .await
            .map_err(db_error)?;
        let context = webhook_payload_context(&organization.mist_org_id);
        let mut found = Vec::new();
        // Configuration events belong to their own change: this one's are read from its deployment signals.
        while let Some(receipt) = receipts.try_next().await.map_err(db_error)? {
            let Ok(serialized) = self
                .vault
                .decrypt_for_context(&receipt.encrypted_payload, &context)
            else {
                continue;
            };
            let Ok(Value::Object(event)) = guardian_core::pyjson::loads(&serialized) else {
                continue;
            };
            let text = |key: &str| event.get(key).and_then(Value::as_str).unwrap_or_default();
            let event_type = text("type");
            let mac = ["mac", "device_mac", "ap_mac"]
                .iter()
                .map(|k| crate::device_impact::normalized_mac(text(k)))
                .find(|m| !m.is_empty())
                .unwrap_or_default();
            let at = event
                .get("timestamp")
                .and_then(Value::as_f64)
                .map(|t| if t > 100_000_000_000.0 { t / 1000.0 } else { t } as i64)
                .unwrap_or_else(|| seconds(receipt.created_at));
            if devices.contains_key(&mac) && text("site_id").eq_ignore_ascii_case(site) {
                found.push(DeviceEvidence {
                    event_type: event_type.to_string(),
                    device_mac: mac,
                    at,
                    port: event_port(&event),
                    device_name: ["device_name", "ap_name"]
                        .iter()
                        .map(|k| text(k))
                        .find(|n| !n.is_empty())
                        .map(str::to_string),
                    ..DeviceEvidence::default()
                });
            }
        }
        Ok(found)
    }

    /// Other changes made at the site from the start of the window before the push until now.
    async fn overlapping(
        &self,
        group: &AuditChangeGroup,
        site: &str,
        pushed_at: i64,
        at: i64,
    ) -> Result<usize, PyError> {
        let count = self
            .store
            .collection::<AuditChangeGroup>()
            .count_documents(doc! {
                "organization_id": group.organization_id,
                // A change can name the site only through an object it changed, as site-level objects do.
                "$or": [{ "affected_site_ids": site }, { "changed_objects.site_mist_id": site }],
                "_id": { "$ne": group.id },
                "occurred_at": { "$gt": at_seconds(pushed_at - self.plan.max_window), "$lte": at_seconds(at) },
            })
            .await
            .map_err(db_error)?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Record why a check could not run; the next one tries again, until the evaluation gives up.
    async fn record_error(
        &self,
        evaluation: &OutageEvaluation,
        at: DateTime,
        error: &str,
        last: bool,
    ) -> Result<(), PyError> {
        let next = at_seconds(seconds(at) + self.schedule.check_every);
        let status = if last {
            OutageEvaluationStatus::Final
        } else {
            OutageEvaluationStatus::Active
        };
        self.store
            .collection::<OutageEvaluation>()
            .update_one(
                doc! { "_id": evaluation.id },
                doc! { "$set": { "last_error": error, "status": status.as_str(), "next_check_at": next, "updated_at": now() } },
            )
            .await
            .map_err(db_error)?;
        Ok(())
    }

    /// What a check reads as of `at`, epoch seconds: only what had been received by then.
    pub async fn gather(
        &self,
        organization: &Organization,
        group: &AuditChangeGroup,
        site: &str,
        at: i64,
    ) -> Result<Gathered, PyError> {
        let deployment = self.deployment(group, site, at).await?;
        let changed_at = seconds(group.occurred_at.unwrap_or(group.created_at));
        let pushed_at = deployment
            .configured
            .or(deployment.first_event)
            .unwrap_or(changed_at);
        let scope = self.scope(group, site).await?;
        let mut device_events = deployment.failures;
        device_events.extend(
            self.outages(organization, site, &deployment.devices, pushed_at, at)
                .await?,
        );
        let prior_events = self
            .prior(
                organization,
                site,
                &deployment.devices,
                &scope,
                &device_events,
                pushed_at,
            )
            .await?;
        let overlapping = self.overlapping(group, site, pushed_at, at).await?;
        Ok(Gathered {
            pushed_at,
            devices: deployment.devices,
            scope,
            device_events,
            prior_events,
            overlapping,
        })
    }

    /// What the reached devices reported in the day before the push. Read only when one of the events since is of
    /// a kind the scope watches: most checks have none, and the day's events are many.
    async fn prior(
        &self,
        organization: &Organization,
        site: &str,
        devices: &BTreeMap<String, Family>,
        scope: &[ScopeItem],
        events: &[DeviceEvidence],
        pushed_at: i64,
    ) -> Result<Vec<DeviceEvidence>, PyError> {
        let watched = events.iter().any(|e| {
            scope
                .iter()
                .any(|i| i.device_events.contains(&e.event_type.as_str()))
        });
        if !watched {
            return Ok(Vec::new());
        }
        let mut prior = self
            .outages(
                organization,
                site,
                devices,
                pushed_at - PRIOR_WINDOW,
                pushed_at,
            )
            .await?;
        prior.retain(|e| e.at < pushed_at);
        Ok(prior)
    }

    /// The site-level measurements for what was gathered, as of `at`.
    pub async fn measure(
        &self,
        reads: &SleReads,
        site: &str,
        gathered: &Gathered,
        at: i64,
    ) -> Vec<SignalMeasurement> {
        let reached: Vec<Device> = gathered
            .devices
            .iter()
            .map(|(mac, family)| Device {
                family: *family,
                id: device_id(mac),
                mac: mac.clone(),
            })
            .collect();
        collect(
            reads,
            site,
            &gathered.scope,
            &reached,
            gathered.pushed_at,
            at,
            &self.plan,
        )
        .await
    }

    /// The verdict for what was gathered and measured, as of `at`.
    pub fn grade(
        &self,
        gathered: &Gathered,
        measurements: &[SignalMeasurement],
        at: i64,
        previous: Option<&Verdict>,
        thresholds: Thresholds,
    ) -> Verdict {
        judge(&Inputs {
            scope: &gathered.scope,
            measurements,
            device_events: &gathered.device_events,
            prior_events: &gathered.prior_events,
            client_counts: &[],
            pushed_at: gathered.pushed_at,
            now: at,
            overlapping_changes: gathered.overlapping,
            previous,
            thresholds,
        })
    }

    /// The SLE reads for an organization. The token is decrypted without re-sealing it, so nothing is written.
    pub fn reads(&self, organization: &Organization) -> Result<SleReads, String> {
        let (token, _) = self
            .vault
            .decrypt_with_migration(&organization.encrypted_service_token)
            .map_err(|e| e.python_message())?;
        SleReads::new(&token, organization.cloud_region, &self.mist)
            .map_err(|_| "The service token is not a valid header value.".to_string())
    }

    /// Run one check of one evaluation.
    pub async fn check(&self, evaluation: OutageEvaluation, at: DateTime) -> Result<(), PyError> {
        let now_s = seconds(at);
        let give_up_at = seconds(evaluation.created_at) + self.schedule.give_up_after;
        let Some(group) = self
            .store
            .collection::<AuditChangeGroup>()
            .find_one(doc! { "_id": evaluation.change_group_id })
            .await
            .map_err(db_error)?
        else {
            return self
                .record_error(&evaluation, at, "The change group no longer exists.", true)
                .await;
        };
        let Some(organization) = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": evaluation.organization_id })
            .await
            .map_err(db_error)?
        else {
            return self
                .record_error(&evaluation, at, "The organization no longer exists.", true)
                .await;
        };
        let site = evaluation.site_id.as_str();
        let gathered = self.gather(&organization, &group, site, now_s).await?;
        let devices_doc = bson::to_bson(&gathered.stored_devices())
            .map_err(|e| PyError::new("ValueError", e.to_string()))?;
        let (last, next) = match self.schedule.step(now_s, gathered.pushed_at, give_up_at) {
            Step::Wait { next, last } => {
                // The devices applied the change later than first thought: wait for its first full slice.
                let status = if last {
                    OutageEvaluationStatus::Final
                } else {
                    OutageEvaluationStatus::Active
                };
                self.store
                    .collection::<OutageEvaluation>()
                    .update_one(
                        doc! { "_id": evaluation.id },
                        doc! { "$set": {
                            "pushed_at": at_seconds(gathered.pushed_at),
                            "devices": devices_doc,
                            "status": status.as_str(),
                            "next_check_at": at_seconds(next),
                            "updated_at": now(),
                        } },
                    )
                    .await
                    .map_err(db_error)?;
                return Ok(());
            }
            Step::Check { last, next } => (last, next),
        };
        let reads = match service_token(&self.store, &self.vault, &organization).await {
            Ok(token) => match SleReads::new(&token, organization.cloud_region, &self.mist) {
                Ok(reads) => reads.for_org(organization.id),
                Err(_) => {
                    return self
                        .record_error(
                            &evaluation,
                            at,
                            "The service token is not a valid header value.",
                            now_s >= give_up_at,
                        )
                        .await;
                }
            },
            Err(error) => {
                return self
                    .record_error(&evaluation, at, &error.message, now_s >= give_up_at)
                    .await;
            }
        };
        let measurements = self.measure(&reads, site, &gathered, now_s).await;
        let previous: Option<Verdict> = evaluation
            .verdict
            .clone()
            .and_then(|v| bson::from_document(v).ok());
        let verdict = self.grade(
            &gathered,
            &measurements,
            now_s,
            previous.as_ref(),
            self.thresholds,
        );
        let scope_docs: Vec<Document> = gathered
            .scope
            .iter()
            .map(to_document)
            .collect::<Result<_, _>>()?;
        let verdict_doc = to_document(&verdict)?;
        let before = Flag::of(&evaluation);
        let withdrawn = before.withdrawn_by(verdict.grade);
        let flag = if withdrawn {
            Flag::default()
        } else {
            before
                .next(verdict.grade, at)
                .ended(verdict.evidence_ended_at)
        };
        let mut set = doc! {
            "pushed_at": at_seconds(gathered.pushed_at),
            "devices": devices_doc,
            "scope": scope_docs,
            "verdict": verdict_doc,
            "flagged": flag.grade.map(grade_name),
            "flagged_at": flag.at,
            "recovered_at": flag.recovered_at,
            "rules_version": RULES_VERSION,
            "last_error": Bson::Null,
            "updated_at": now(),
        };
        if withdrawn {
            set.insert("withdrawn", before.grade.map(grade_name));
            set.insert("withdrawn_at", at);
        }
        let status = if last {
            OutageEvaluationStatus::Final
        } else {
            OutageEvaluationStatus::Active
        };
        set.insert("status", status.as_str());
        set.insert("next_check_at", at_seconds(next));
        self.store
            .collection::<OutageEvaluation>()
            .update_one(
                doc! { "_id": evaluation.id },
                doc! { "$set": set, "$inc": { "checks": 1 } },
            )
            .await
            .map_err(db_error)?;
        if let Some(transition) = impact_transition(Flag::of(&evaluation), flag) {
            let site_name = crate::api::change_groups::site_names(
                &self.store,
                organization.id,
                std::slice::from_ref(&evaluation.site_id),
            )
            .await
            .ok()
            .and_then(|names| names.get(&evaluation.site_id).cloned())
            .unwrap_or_else(|| format!("Site {}", evaluation.site_id));
            // The verdict is stored; an alert that cannot be written is logged, never a failed check.
            if let Err(error) = crate::alerts::notify_impact(
                &self.store,
                organization.id,
                &group,
                &site_name,
                transition,
            )
            .await
            {
                tracing::error!(change_group = %group.id, %error, "impact notification lost");
            }
        }
        Ok(())
    }
}

/// What one check changed in a flag that is worth announcing: a first flag, a raise from possibly to likely, the
/// first recovery since the latest flag, or the flag being taken back.
pub fn impact_transition(before: Flag, after: Flag) -> Option<crate::alerts::ImpactTransition> {
    use crate::alerts::ImpactTransition;
    match (before.grade, after.grade) {
        (Some(_), None) => Some(ImpactTransition::Withdrawn),
        (None, Some(grade)) => Some(ImpactTransition::Flagged {
            likely: grade == Grade::Likely,
        }),
        (Some(old), Some(Grade::Likely)) if old != Grade::Likely => {
            Some(ImpactTransition::Flagged { likely: true })
        }
        (Some(_), Some(_)) if before.recovered_at.is_none() && after.recovered_at.is_some() => {
            Some(ImpactTransition::Recovered)
        }
        _ => None,
    }
}

/// Whether a change at a site was ever flagged, and whether it has recovered since.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Flag {
    /// The most alarming of likely and possibly seen so far.
    pub grade: Option<Grade>,
    /// The first check that flagged it.
    pub at: Option<DateTime>,
    /// The first check since the latest flag that no longer flagged it.
    pub recovered_at: Option<DateTime>,
}

impl Flag {
    pub fn of(evaluation: &OutageEvaluation) -> Self {
        Self {
            grade: evaluation.flagged.as_deref().and_then(parse_grade),
            at: evaluation.flagged_at,
            recovered_at: evaluation.recovered_at,
        }
    }

    /// The flag after a check graded `grade` at `at`.
    pub fn next(self, grade: Grade, at: DateTime) -> Self {
        if matches!(grade, Grade::Likely | Grade::Possibly) {
            Self {
                grade: Some(self.grade.map_or(grade, |g| g.min(grade))),
                at: self.at.or(Some(at)),
                recovered_at: None,
            }
        } else if matches!(grade, Grade::NotEnoughData | Grade::NotMonitored) {
            // An inconclusive check can neither establish recovery nor reopen a cleared flag.
            self
        } else if self.grade.is_some() {
            Self {
                recovered_at: self.recovered_at.or(Some(at)),
                ..self
            }
        } else {
            self
        }
    }
}

impl Flag {
    /// Whether a check that graded `grade` takes the flag back: it was only ever a possible cause, it is still
    /// open, and the tests now place the drop outside the change's reach. A flag that reached likely, or that
    /// already recovered, stays as the record of what was seen.
    pub fn withdrawn_by(self, grade: Grade) -> bool {
        self.grade == Some(Grade::Possibly)
            && self.recovered_at.is_none()
            && grade == Grade::Unrelated
    }

    /// The flag once the device events it stands on have all ended, at epoch seconds `ended`: recovered then.
    pub fn ended(self, ended: Option<i64>) -> Self {
        match (self.grade, ended) {
            (Some(_), Some(ended)) => Self {
                recovered_at: Some(self.recovered_at.unwrap_or(at_seconds(ended))),
                ..self
            },
            _ => self,
        }
    }
}

/// A grade's stored name.
pub fn grade_name(grade: Grade) -> String {
    match bson::to_bson(&grade) {
        Ok(Bson::String(name)) => name,
        _ => unreachable!("a grade serializes to its name"),
    }
}

/// A grade from its stored name.
pub fn parse_grade(name: &str) -> Option<Grade> {
    bson::from_bson(Bson::String(name.to_string())).ok()
}

fn to_document<T: serde::Serialize>(value: &T) -> Result<Document, PyError> {
    bson::to_document(value).map_err(|e| PyError::new("ValueError", e.to_string()))
}

/// The job handler: one sweep.
pub fn evaluate_handler(evaluator: Arc<Evaluator>) -> guardian_jobs::Handler {
    use futures_util::FutureExt as _;
    Arc::new(move |_job, _cancel| {
        let evaluator = evaluator.clone();
        async move {
            let sweep = evaluator
                .sweep(now())
                .await
                .map_err(|e| guardian_jobs::HandlerError::new(e.message))?;
            if sweep != Sweep::default() {
                tracing::info!(
                    opened = sweep.opened,
                    checked = sweep.checked,
                    failed = sweep.failed,
                    "outage evaluations"
                );
            }
            Ok(())
        }
        .boxed()
    })
}
