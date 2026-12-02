//! The change-group projection: `ChangeGroupProjector.rebuild` and the templates it fills (`services/change_groups.py`),
//! the network-impact exclusions (`services/network_impact_policy.py`), and the `change_groups.backfill_projections`
//! job (`tasks/change_groups.py`).
//!
//! A projection is recomputed from its sources every time, never mutated, so duplicate and out-of-order deliveries
//! converge on the same result; a write lands only if nobody saved one since it was read.
//!
//! Ported for change groups that no monitoring session is correlated with, which is every group the Rust backend
//! records until deployment monitoring is ported (phase 5). A group that has sessions is refused, not projected
//! without them.

use crate::capture::db_error;
use crate::processing::Processor;
use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::audits::resolve_audit_target;
use guardian_core::capture::{PyError, first_string};
use guardian_jobs::{Handler, HandlerError};
use guardian_store::common::now;
use guardian_store::documents::monitoring::ImpactSeverity;
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use guardian_store::documents::webhook::{
    AuditChangeGroup, BaselineConfidence, ChangeEvidence, ChangedObjectRef, RecoveryState,
    WebhookReceipt,
};
use mongodb::options::FindOptions;
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// The Celery task name, reused as the job kind.
pub const BACKFILL_JOB: &str = "change_groups.backfill_projections";
const BACKFILL_BATCH_SIZE: i64 = 200;
/// A rebuild that loses the write to a concurrent one starts over from the sources, this many times in all.
const PROJECTION_ATTEMPTS: usize = 3;
/// Policy version 2: what a projection written today records; older ones are rebuilt by the backfill.
const IMPACT_POLICY_VERSION: i32 = 2;

/// Object types outside network service, in Python's order.
const EXCLUDED_OBJECTS: &[(&str, &str)] = &[
    (
        "assetfilters",
        "Asset filters categorize BLE assets; they do not configure network service.",
    ),
    (
        "assets",
        "Asset records describe tracked BLE assets; they do not configure network service.",
    ),
    (
        "zones",
        "Location zones define reporting areas; they do not configure network service.",
    ),
    (
        "rssizones",
        "RSSI zones define location reporting areas; they do not configure network service.",
    ),
    (
        "alarmtemplates",
        "Alarm templates control notifications; they do not configure network service.",
    ),
    (
        "webhooks",
        "Webhooks control event delivery; they do not configure network service.",
    ),
    (
        "ssos",
        "Administrator SSO settings control portal access; they do not configure client network access.",
    ),
    (
        "ssoroles",
        "Administrator SSO roles control portal permissions; they do not configure client network access.",
    ),
];

/// Fields whose change alone leaves network settings as they were, per object type, in Python's order.
const METADATA_FIELDS: &[(&str, &[&str])] = &[
    ("devices", &["name", "notes"]),
    ("sites", &["name", "notes", "address", "latlng"]),
    ("data", &["name"]),
];

const METADATA_ONLY: &str = "Only descriptive metadata changed; network settings are unchanged.";

fn excluded_object(object_type: &str) -> Option<&'static str> {
    EXCLUDED_OBJECTS
        .iter()
        .find(|(kind, _)| *kind == object_type)
        .map(|(_, reason)| *reason)
}

/// `object_exclusion`: why one changed object cannot affect network service, if it cannot.
fn object_exclusion(object: &ChangedObjectRef) -> Option<&'static str> {
    if let Some(reason) = excluded_object(&object.object_type) {
        return Some(reason);
    }
    let metadata = METADATA_FIELDS
        .iter()
        .find(|(kind, _)| *kind == object.object_type)
        .map_or(&[][..], |(_, fields)| *fields);
    (object.event == "updated"
        && !object.changed_fields.is_empty()
        && object
            .changed_fields
            .iter()
            .all(|f| metadata.contains(&f.as_str())))
    .then_some(METADATA_ONLY)
}

/// `exclusion_reason`: a group is left out of impact validation only when every changed object is demonstrably
/// outside network service, or, with nothing captured, when its message names such a type.
pub fn exclusion_reason(objects: &[ChangedObjectRef], message: Option<&str>) -> Option<String> {
    if !objects.is_empty() {
        let mut reasons: Vec<&str> = Vec::new();
        for object in objects {
            let reason = object_exclusion(object)?;
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        return Some(reasons.join(" "));
    }
    let message = message.filter(|m| !m.is_empty())?;
    let mut payload = Map::new();
    payload.insert("message".into(), Value::String(message.into()));
    let target = resolve_audit_target(&payload)?;
    excluded_object(&target.definition.key).map(str::to_string)
}

/// `excluded_expression`: the same rule as an aggregation expression over a stored group.
pub fn excluded_expression() -> Document {
    let mut types: Vec<&str> = EXCLUDED_OBJECTS.iter().map(|(kind, _)| *kind).collect();
    types.sort_unstable();
    let mut alternatives = vec![Bson::Document(doc! { "$in": ["$$ref.object_type", types] })];
    for (kind, fields) in METADATA_FIELDS {
        let mut fields = fields.to_vec();
        fields.sort_unstable();
        alternatives.push(Bson::Document(doc! { "$and": [
            { "$eq": ["$$ref.object_type", *kind] },
            { "$eq": ["$$ref.event", "updated"] },
            { "$gt": [{ "$size": { "$ifNull": ["$$ref.changed_fields", []] } }, 0] },
            { "$setIsSubset": [{ "$ifNull": ["$$ref.changed_fields", []] }, fields] },
        ] }));
    }
    let refs = doc! { "$ifNull": ["$changed_objects", []] };
    doc! { "$and": [
        { "$gt": [{ "$size": refs.clone() }, 0] },
        { "$allElementsTrue": [{ "$map": { "input": refs, "as": "ref", "in": { "$or": alternatives } } }] },
    ] }
}

/// `revision_predicate`: match one projection revision, a missing field counting as revision zero.
fn revision_predicate(expected: i64) -> Document {
    if expected != 0 {
        doc! { "projection_revision": expected }
    } else {
        doc! { "$or": [{ "projection_revision": 0 }, { "projection_revision": { "$exists": false } }] }
    }
}

pub fn event_verb(event: &str) -> Option<&'static str> {
    Some(match event {
        "initial" => "captured",
        "created" => "created",
        "updated" => "updated",
        "deleted" => "deleted",
        "restored" => "restored",
        _ => return None,
    })
}

/// `build_summary` for a group no monitoring was correlated with.
fn unmonitored_summary(group: &AuditChangeGroup, site_labels: &[String]) -> String {
    let actor = group
        .actor
        .as_deref()
        .filter(|a| !a.is_empty())
        .unwrap_or("An unattributed actor");
    let verb = group
        .changed_objects
        .first()
        .map_or("changed", |o| event_verb(&o.event).unwrap_or("changed"));
    let count = group.changed_objects.len();
    let noun = if count == 1 { "object" } else { "objects" };
    let scope = match site_labels {
        [] => "organization-wide".to_string(),
        [one] => format!("at {one}"),
        many => format!("across {} sites", many.len()),
    };
    format!(
        "{actor} {verb} {count} {noun} {scope}. No device monitoring was correlated with this change."
    )
}

/// `build_evidence` for a group no monitoring was correlated with: no samples, metrics or incidents.
fn unmonitored_evidence(competing: u64) -> Vec<ChangeEvidence> {
    let line = |label: String, severity| ChangeEvidence { label, severity };
    vec![
        line("Degraded metrics: none".into(), ImpactSeverity::None),
        line(
            "Infrastructure incidents in window: none".into(),
            ImpactSeverity::None,
        ),
        line(
            format!(
                "Competing changes at this site: {}",
                if competing == 0 {
                    "none".to_string()
                } else {
                    competing.to_string()
                }
            ),
            if competing == 0 {
                ImpactSeverity::None
            } else {
                ImpactSeverity::Warning
            },
        ),
        // Only high confidence is unremarkable.
        line(
            "Baseline confidence: none · no samples".into(),
            ImpactSeverity::Warning,
        ),
    ]
}

const UNMONITORED_ASSESSMENT: &str =
    "No device monitoring was correlated with this change group, so no impact could be measured.";

enum Attempt {
    Missing,
    Saved(Box<AuditChangeGroup>),
    Contended,
}

impl Processor {
    /// `ChangeGroupProjector.rebuild`: recompute one change group's projection idempotently. `None` when the group
    /// does not exist, or when every attempt lost its write to a concurrent rebuild.
    pub async fn rebuild_projection(
        &self,
        organization_id: ObjectId,
        audit_id: &str,
    ) -> Result<Option<AuditChangeGroup>, PyError> {
        for _ in 0..PROJECTION_ATTEMPTS {
            match self.rebuild_once(organization_id, audit_id).await? {
                Attempt::Missing => return Ok(None),
                Attempt::Saved(group) => return Ok(Some(*group)),
                Attempt::Contended => {}
            }
        }
        tracing::warn!(
            audit_id,
            attempts = PROJECTION_ATTEMPTS,
            "gave up rebuilding the change-group projection"
        );
        Ok(None)
    }

    async fn rebuild_once(
        &self,
        organization_id: ObjectId,
        audit_id: &str,
    ) -> Result<Attempt, PyError> {
        let groups = self.store.collection::<AuditChangeGroup>();
        let Some(mut group) = groups
            .find_one(doc! { "organization_id": organization_id, "audit_id": audit_id })
            .await
            .map_err(db_error)?
        else {
            return Ok(Attempt::Missing);
        };

        let changed_objects = self.project_objects(organization_id, audit_id).await?;
        let excluded = exclusion_reason(&changed_objects, group.message.as_deref());
        if excluded.is_none() {
            let sessions = self
                .store
                .database()
                .collection::<Document>("monitoring_sessions")
                .count_documents(doc! { "organization_id": organization_id, "audit_ids": audit_id })
                .await
                .map_err(db_error)?;
            if sessions > 0 {
                return Err(PyError::new(
                    "NotImplementedError",
                    "Change groups with monitoring sessions are projected once deployment monitoring is ported",
                ));
            }
        }

        let sites: BTreeSet<String> = group
            .affected_site_ids
            .iter()
            .chain(
                changed_objects
                    .iter()
                    .filter_map(|o| o.site_mist_id.as_ref()),
            )
            .filter(|site| !site.is_empty())
            .cloned()
            .collect();
        group.changed_objects = changed_objects;
        group.affected_devices = Vec::new();
        group.monitoring_session_ids = Vec::new();
        group.affected_site_ids = sites.into_iter().collect();
        group.occurred_at = Some(group.occurred_at.unwrap_or(group.created_at));
        group.impact_severity = ImpactSeverity::None;
        group.recovery_state = RecoveryState::NotApplicable;
        group.baseline_confidence = BaselineConfidence::None;
        group.degraded_metrics = Vec::new();

        let competing = self.competing_groups(&group).await?;
        let site_labels = self
            .site_labels(organization_id, &group.affected_site_ids)
            .await?;
        match excluded {
            Some(reason) => {
                group.summary = Some(format!(
                    "{} configuration objects changed. Network impact validation skipped: {reason}",
                    group.changed_objects.len()
                ));
                group.evidence = vec![ChangeEvidence {
                    label: reason.clone(),
                    severity: ImpactSeverity::None,
                }];
                group.deterministic_assessment = Some(reason);
            }
            None => {
                group.deterministic_assessment = Some(UNMONITORED_ASSESSMENT.into());
                group.evidence = unmonitored_evidence(competing);
                group.summary = Some(unmonitored_summary(&group, &site_labels));
            }
        }
        group.projection_updated_at = Some(now());
        group.impact_policy_version = IMPACT_POLICY_VERSION.into();
        group.updated_at = now();

        // Every field but the identifier and the revision, as `model_dump(exclude={"id", "projection_revision"})`.
        let mut fields =
            bson::to_document(&group).map_err(|e| PyError::new("ValueError", e.to_string()))?;
        fields.remove("_id");
        fields.remove("projection_revision");
        let mut filter = doc! { "_id": group.id };
        filter.extend(revision_predicate(group.projection_revision));
        let result = groups
            .update_one(
                filter,
                doc! { "$set": fields, "$inc": { "projection_revision": 1_i32 } },
            )
            .await
            .map_err(db_error)?;
        if result.matched_count == 0 {
            return Ok(Attempt::Contended);
        }
        group.projection_revision += 1;
        // Impact is announced only when monitoring measured a critical one, which needs sessions.
        Ok(Attempt::Saved(Box::new(group)))
    }

    /// `_project_objects`: the newest version the audit produced for each object, against the version before it.
    async fn project_objects(
        &self,
        organization_id: ObjectId,
        audit_id: &str,
    ) -> Result<Vec<ChangedObjectRef>, PyError> {
        let versions: Vec<ObjectVersion> = self
            .store
            .collection::<ObjectVersion>()
            .find(doc! { "organization_id": organization_id, "audit_id": audit_id })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if versions.is_empty() {
            return Ok(Vec::new());
        }
        // In the order objects first appear, as a dict keeps them: ties in the final sort keep it.
        let mut newest: Vec<ObjectVersion> = Vec::new();
        for version in versions {
            match newest
                .iter_mut()
                .find(|v| v.logical_object_id == version.logical_object_id)
            {
                Some(current) if version.version > current.version => *current = version,
                Some(_) => {}
                None => newest.push(version),
            }
        }
        let ids: Vec<ObjectId> = newest.iter().map(|v| v.logical_object_id).collect();
        let logicals: Vec<LogicalObject> = self
            .store
            .collection::<LogicalObject>()
            .find(doc! { "organization_id": organization_id, "_id": { "$in": &ids } })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let by_id: HashMap<ObjectId, LogicalObject> =
            logicals.into_iter().map(|l| (l.id, l)).collect();
        let pairs: Vec<Document> = newest
            .iter()
            .filter(|v| v.version > 1)
            .map(|v| doc! { "logical_object_id": v.logical_object_id, "version": v.version - 1 })
            .collect();
        let previous: Vec<ObjectVersion> = if pairs.is_empty() {
            Vec::new()
        } else {
            self.store
                .collection::<ObjectVersion>()
                .find(doc! { "organization_id": organization_id, "$or": pairs })
                .await
                .map_err(db_error)?
                .try_collect()
                .await
                .map_err(db_error)?
        };
        let before: HashMap<(ObjectId, i64), &ObjectVersion> = previous
            .iter()
            .map(|v| ((v.logical_object_id, v.version), v))
            .collect();

        let mut refs = Vec::new();
        for version in &newest {
            let Some(logical) = by_id.get(&version.logical_object_id) else {
                continue;
            };
            let prior = before.get(&(version.logical_object_id, version.version - 1));
            let mut changed_fields = version.changed_fields.clone();
            changed_fields.sort();
            refs.push(ChangedObjectRef {
                logical_object_id: version.logical_object_id,
                object_type: logical.object_type.clone(),
                object_name: logical.name.clone(),
                scope: logical.scope.as_str().to_string(),
                site_mist_id: logical.site_mist_id.clone(),
                event: version.event.as_str().to_string(),
                before_version_id: prior.map(|p| p.id),
                after_version_id: (!version.is_deleted).then_some(version.id),
                before_version: prior.map(|p| p.version),
                after_version: (!version.is_deleted).then_some(version.version),
                changed_fields,
            });
        }
        // The object that moved the most leads, so the templated title names it.
        refs.sort_by(|a, b| {
            (
                std::cmp::Reverse(a.changed_fields.len()),
                &a.object_type,
                &a.object_name,
            )
                .cmp(&(
                    std::cmp::Reverse(b.changed_fields.len()),
                    &b.object_type,
                    &b.object_name,
                ))
        });
        Ok(refs)
    }

    /// `groups_touching_sites` over the window of a group without monitoring: from when it occurred until now.
    async fn competing_groups(&self, group: &AuditChangeGroup) -> Result<u64, PyError> {
        if group.affected_site_ids.is_empty() {
            return Ok(0);
        }
        let start = group.occurred_at.unwrap_or(group.created_at);
        self.store
            .collection::<AuditChangeGroup>()
            .count_documents(doc! {
                "organization_id": group.organization_id,
                "affected_site_ids": { "$in": &group.affected_site_ids },
                "audit_id": { "$ne": &group.audit_id },
                "occurred_at": { "$gte": start, "$lte": now() },
                "changed_objects.0": { "$exists": true },
                "$expr": { "$not": [excluded_expression()] },
            })
            .await
            .map_err(db_error)
    }

    /// Each site as its stored name, or its Mist identifier when none is known.
    async fn site_labels(
        &self,
        organization_id: ObjectId,
        site_ids: &[String],
    ) -> Result<Vec<String>, PyError> {
        if site_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sites: Vec<LogicalObject> = self
            .store
            .collection::<LogicalObject>()
            .find(doc! {
                "organization_id": organization_id, "object_type": "sites", "current_mist_id": { "$in": site_ids },
            })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let mut names = HashMap::new();
        for site in sites {
            if !site.name.is_empty() {
                names.insert(site.current_mist_id, site.name);
            }
        }
        Ok(site_ids
            .iter()
            .map(|id| names.get(id).unwrap_or(id).clone())
            .collect())
    }

    /// `WebhookProcessingService.project`: rebuild every projection a receipt can affect, and return the receipt's
    /// own audit's group as rebuilt, if any.
    pub async fn project(
        &self,
        receipt: &WebhookReceipt,
        payload: &Map<String, Value>,
    ) -> Result<Option<AuditChangeGroup>, PyError> {
        let mut audit_ids = BTreeSet::new();
        match receipt.audit_id.as_deref().filter(|a| !a.is_empty()) {
            Some(audit_id) => {
                audit_ids.insert(audit_id.to_string());
            }
            None => {
                // A device event without an audit belongs to the action its device's newest session was opened for.
                if let (true, Some(mac)) = (
                    receipt.topic == "device-events",
                    first_string(payload, &["mac", "device_mac", "ap_mac"]),
                ) {
                    let mac = mac.replace([':', '-'], "").to_lowercase();
                    let session = self
                        .store
                        .database()
                        .collection::<Document>("monitoring_sessions")
                        .find_one(
                            doc! { "organization_id": receipt.organization_id, "device_mac": mac },
                        )
                        .sort(doc! { "active": -1, "created_at": -1 })
                        .projection(doc! { "audit_ids": 1 })
                        .await
                        .map_err(db_error)?;
                    if let Some(Ok(ids)) = session.as_ref().map(|s| s.get_array("audit_ids")) {
                        audit_ids
                            .extend(ids.iter().filter_map(|id| id.as_str().map(str::to_string)));
                    }
                }
            }
        }
        let mut projected = None;
        for audit_id in audit_ids {
            let group = self
                .rebuild_projection(receipt.organization_id, &audit_id)
                .await?;
            if receipt.audit_id.as_deref() == Some(audit_id.as_str()) {
                projected = group;
            }
        }
        Ok(projected)
    }

    /// `change_groups.backfill_projections`: rebuild a bounded batch of missing or outdated projections, newest first.
    pub async fn backfill_projections(&self) -> Result<i64, PyError> {
        let pending: Vec<AuditChangeGroup> = self
            .store
            .collection::<AuditChangeGroup>()
            .find(doc! { "$or": [
                { "projection_updated_at": Bson::Null },
                { "impact_policy_version": { "$ne": IMPACT_POLICY_VERSION } },
            ] })
            .with_options(
                FindOptions::builder()
                    .sort(doc! { "created_at": -1 })
                    .limit(BACKFILL_BATCH_SIZE)
                    .build(),
            )
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let mut rebuilt = 0;
        for group in pending {
            match self
                .rebuild_projection(group.organization_id, &group.audit_id)
                .await
            {
                Ok(_) => rebuilt += 1,
                Err(error) => tracing::error!(
                    audit_id = group.audit_id,
                    %error,
                    "unable to project change group"
                ),
            }
        }
        Ok(rebuilt)
    }
}

/// `change_groups.backfill_projections`, every 15 minutes.
pub fn backfill_handler(processor: Arc<Processor>) -> Handler {
    Arc::new(move |_job, _cancel| {
        let processor = processor.clone();
        async move {
            let rebuilt = processor
                .backfill_projections()
                .await
                .map_err(|e| HandlerError::new(e.to_string()))?;
            tracing::info!(rebuilt, "change-group projections backfilled");
            Ok(())
        }
        .boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_store::documents::snapshot::VersionEvent;

    fn object(object_type: &str, event: &str, fields: &[&str]) -> ChangedObjectRef {
        ChangedObjectRef {
            logical_object_id: ObjectId::new(),
            object_type: object_type.into(),
            object_name: "x".into(),
            scope: "org".into(),
            site_mist_id: None,
            event: event.into(),
            before_version_id: None,
            after_version_id: None,
            before_version: None,
            after_version: None,
            changed_fields: fields.iter().map(|f| f.to_string()).collect(),
        }
    }

    #[test]
    fn only_objects_outside_network_service_are_excluded() {
        let webhook = object("webhooks", "updated", &["url"]);
        let rename = object("sites", "updated", &["name"]);
        let wlan = object("wlans", "updated", &["ssid"]);
        assert_eq!(
            exclusion_reason(&[webhook.clone(), webhook.clone()], None).as_deref(),
            excluded_object("webhooks")
        );
        assert_eq!(
            exclusion_reason(&[webhook.clone(), rename.clone()], None).unwrap(),
            format!("{} {METADATA_ONLY}", excluded_object("webhooks").unwrap())
        );
        assert_eq!(exclusion_reason(&[webhook, wlan], None), None);
        assert_eq!(
            exclusion_reason(&[object("sites", "updated", &["name", "timezone"])], None),
            None
        );
        assert_eq!(
            exclusion_reason(&[object("sites", "created", &["name"])], None),
            None
        );
        assert_eq!(
            exclusion_reason(&[object("sites", "updated", &[])], None),
            None
        );
        assert_eq!(exclusion_reason(&[], Some("")), None);
        assert_eq!(exclusion_reason(&[], None), None);
    }

    #[test]
    fn evidence_counts_competing_changes() {
        assert_eq!(
            unmonitored_evidence(0)[2].label,
            "Competing changes at this site: none"
        );
        let two = &unmonitored_evidence(2)[2];
        assert_eq!(two.label, "Competing changes at this site: 2");
        assert_eq!(two.severity, ImpactSeverity::Warning);
    }

    #[test]
    fn a_missing_revision_counts_as_zero() {
        assert_eq!(revision_predicate(3), doc! { "projection_revision": 3_i64 });
        assert!(revision_predicate(0).contains_key("$or"));
    }

    #[test]
    fn unused_verbs_fall_back() {
        assert_eq!(event_verb(VersionEvent::Initial.as_str()), Some("captured"));
        assert_eq!(event_verb("other"), None);
    }
}
