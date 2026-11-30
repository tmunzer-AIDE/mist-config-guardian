//! The redesigned outage detection's per-change evaluation (`OUTAGE_DETECTION`, off by default).
//!
//! Every five minutes, `outage.evaluate_due` looks for recent change groups and opens one evaluation per site the
//! change reached: the sites the change named, and those of the device events that carry its audit id. Each
//! evaluation is then checked every fifteen minutes from fifteen minutes after the push until the hour after it is
//! fully settled:
//!
//! 1. the change's scope at the site, from the object versions before and after it ([`scope_change`]);
//! 2. the devices that received it, and when they applied it, from its device events: the first configured event at
//!    the site, else the first event at all, else the change itself;
//! 3. failed or reverted pushes on those devices, and the outages their own device events report after the push;
//! 4. the other changes made at the site meanwhile;
//! 5. the site-level SLE measurements ([`collect`]) and the verdict ([`judge`]), which keeps the previous check's
//!    verdict for the persistence test.
//!
//! The evaluation keeps the latest scope, devices and verdict in `outage_evaluations`, a collection Python neither
//! creates nor reads. Nothing reads them yet; the API that shows them comes later. Python's monitoring is unchanged.

use crate::capture::{db_error, is_duplicate_key, service_token};
use crate::mist::MistEndpoint;
use crate::outage_collection::{Device, Plan, collect};
use crate::outage_reads::SleReads;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::PyError;
use guardian_core::change_scope::{Family, ObjectChange, ObjectEvent, ScopeItem, scope_change};
use guardian_core::outage_verdict::{DeviceEvidence, Inputs, Thresholds, Verdict, judge};
use guardian_core::vault::{Vault, webhook_payload_context};
use guardian_store::Store;
use guardian_store::common::now;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::outage::{OutageDevice, OutageEvaluation, OutageEvaluationStatus};
use guardian_store::documents::snapshot::ObjectVersion;
use guardian_store::documents::webhook::{
    AuditChangeGroup, DeploymentDeviceType, DeploymentOutcome, WebhookReceipt,
};
use mongodb::options::FindOptions;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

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
    pub schedule: Schedule,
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
            schedule: Schedule::default(),
        }
    }

    /// Open evaluations for recent changes, then run the checks that are due.
    pub async fn sweep(&self, at: DateTime) -> Result<Sweep, PyError> {
        let opened = self.discover(at).await?;
        let due = self.due(at).await?;
        Ok(Sweep {
            opened,
            ..self.run(due, at).await?
        })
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
            match self.check(evaluation, at).await {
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
        let mut opened = 0;
        for group in groups {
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
            for receipt in self.device_receipts(&group).await? {
                if let Some(site) = receipt
                    .deployment
                    .as_ref()
                    .and_then(|d| d.site_id.as_ref())
                    .and_then(site_text)
                {
                    sites.insert(site);
                }
            }
            let changed_at = group.occurred_at.unwrap_or(group.created_at);
            for site in sites {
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

    /// The device events that carry the change's audit id.
    async fn device_receipts(
        &self,
        group: &AuditChangeGroup,
    ) -> Result<Vec<WebhookReceipt>, PyError> {
        self.store
            .collection::<WebhookReceipt>()
            .find(doc! {
                "organization_id": group.organization_id,
                "topic": "device-events",
                "audit_id": &group.audit_id,
            })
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
    ) -> Result<Deployment, PyError> {
        let mut deployment = Deployment::default();
        for receipt in self.device_receipts(group).await? {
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
        let versions: BTreeMap<ObjectId, Document> = self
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
            .collect();
        let changes: Vec<ObjectChange> = group
            .changed_objects
            .iter()
            .filter(|o| {
                o.site_mist_id
                    .as_deref()
                    .is_none_or(|s| s.is_empty() || s == site)
            })
            .filter_map(|o| {
                Some(ObjectChange {
                    object_type: &o.object_type,
                    event: ObjectEvent::parse(&o.event)?,
                    before: o.before_version_id.and_then(|id| versions.get(&id)),
                    after: o.after_version_id.and_then(|id| versions.get(&id)),
                })
            })
            .collect();
        Ok(scope_change(&changes))
    }

    /// Events that the reached devices reported at the site, received since the push. The verdict keeps those its
    /// scope names that happened after the push.
    async fn outages(
        &self,
        organization: &Organization,
        site: &str,
        devices: &BTreeMap<String, Family>,
        pushed_at: i64,
    ) -> Result<Vec<DeviceEvidence>, PyError> {
        if devices.is_empty() {
            return Ok(Vec::new());
        }
        let receipts: Vec<WebhookReceipt> = self
            .store
            .collection::<WebhookReceipt>()
            .find(doc! {
                "organization_id": organization.id,
                "topic": "device-events",
                "created_at": { "$gte": at_seconds(pushed_at) },
            })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let context = webhook_payload_context(&organization.mist_org_id);
        let mut found = Vec::new();
        // Configuration events belong to their own change: this one's are read from its deployment signals.
        for receipt in receipts.into_iter().filter(|r| r.deployment.is_none()) {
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
                "affected_site_ids": site,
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

    /// Run one check of one evaluation.
    pub async fn check(&self, evaluation: OutageEvaluation, at: DateTime) -> Result<(), PyError> {
        let now_s = seconds(at);
        let give_up_at = seconds(evaluation.created_at) + self.schedule.give_up_after;
        let expired = now_s >= give_up_at;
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
        let deployment = self.deployment(&group, site).await?;
        let changed_at = seconds(group.occurred_at.unwrap_or(group.created_at));
        let pushed_at = deployment
            .configured
            .or(deployment.first_event)
            .unwrap_or(changed_at);
        let devices: Vec<OutageDevice> = deployment
            .devices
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
            .collect();
        let devices_doc =
            bson::to_bson(&devices).map_err(|e| PyError::new("ValueError", e.to_string()))?;
        if now_s < pushed_at + self.schedule.first_check {
            // The devices applied the change later than first thought: wait for its first full slice.
            let status = if expired {
                OutageEvaluationStatus::Final
            } else {
                OutageEvaluationStatus::Active
            };
            self.store
                .collection::<OutageEvaluation>()
                .update_one(
                    doc! { "_id": evaluation.id },
                    doc! { "$set": {
                        "pushed_at": at_seconds(pushed_at),
                        "devices": devices_doc,
                        "status": status.as_str(),
                        "next_check_at": at_seconds((pushed_at + self.schedule.first_check).min(give_up_at)),
                        "updated_at": now(),
                    } },
                )
                .await
                .map_err(db_error)?;
            return Ok(());
        }
        let scope = self.scope(&group, site).await?;
        let mut device_events: Vec<DeviceEvidence> = deployment.failures.clone();
        device_events.extend(
            self.outages(&organization, site, &deployment.devices, pushed_at)
                .await?,
        );
        let overlapping = self.overlapping(&group, site, pushed_at, now_s).await?;
        let previous: Option<Verdict> = evaluation
            .verdict
            .clone()
            .and_then(|v| bson::from_document(v).ok());
        let reached: Vec<Device> = deployment
            .devices
            .iter()
            .map(|(mac, family)| Device {
                family: *family,
                id: device_id(mac),
                mac: mac.clone(),
            })
            .collect();
        let measurements = match service_token(&self.store, &self.vault, &organization).await {
            Ok(token) => match SleReads::new(&token, organization.cloud_region, &self.mist) {
                Ok(reads) => {
                    collect(&reads, site, &scope, &reached, pushed_at, now_s, &self.plan).await
                }
                Err(_) => {
                    return self
                        .record_error(
                            &evaluation,
                            at,
                            "The service token is not a valid header value.",
                            expired,
                        )
                        .await;
                }
            },
            Err(error) => {
                return self
                    .record_error(&evaluation, at, &error.message, expired)
                    .await;
            }
        };
        let verdict = judge(&Inputs {
            scope: &scope,
            measurements: &measurements,
            device_events: &device_events,
            client_counts: &[],
            pushed_at,
            now: now_s,
            overlapping_changes: overlapping,
            previous: previous.as_ref(),
            thresholds: self.thresholds,
        });
        let last = now_s >= pushed_at + self.schedule.last_check || expired;
        let next = (now_s + self.schedule.check_every).min(pushed_at + self.schedule.last_check);
        let scope_docs: Vec<Document> = scope.iter().map(to_document).collect::<Result<_, _>>()?;
        let verdict_doc = to_document(&verdict)?;
        let status = if last {
            OutageEvaluationStatus::Final
        } else {
            OutageEvaluationStatus::Active
        };
        self.store
            .collection::<OutageEvaluation>()
            .update_one(
                doc! { "_id": evaluation.id },
                doc! {
                    "$set": {
                        "pushed_at": at_seconds(pushed_at),
                        "devices": devices_doc,
                        "scope": scope_docs,
                        "verdict": verdict_doc,
                        "last_error": Bson::Null,
                        "status": status.as_str(),
                        "next_check_at": at_seconds(next),
                        "updated_at": now(),
                    },
                    "$inc": { "checks": 1 },
                },
            )
            .await
            .map_err(db_error)?;
        Ok(())
    }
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
