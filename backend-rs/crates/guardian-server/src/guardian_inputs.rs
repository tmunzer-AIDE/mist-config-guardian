//! `load_attempt_inputs` (`services/guardian.py`): every database input of one attempt, read once at its evidence
//! instant.
//!
//! Python reads the monitoring sessions linked to the audit; this backend reads the audit's outage evaluations
//! instead, and takes the device-event candidates Python found through those sessions from the devices the audit
//! itself names. Every read cap that fires is carried out as a gap rather than swallowed.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::guardian::attempt::{
    AttemptInputs, MAX_AUDIT_VERSIONS, MAX_DEVICE_RECEIPTS, MAX_OUTAGE_EVALUATIONS,
    SupersededObject, device_identity, outage_cap_gap, protected_configuration, receipt_cap_gap,
    unidentified_gap, version_cap_gap,
};
use guardian_core::guardian::change::{ObjectChange, Scope};
use guardian_core::guardian::deployment::{DeviceEventReceipt, PAIRING_BOUND_MINUTES};
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::outage::{EvaluationStatus, OutageRecord, ReceivingDevice};
use guardian_core::outage_verdict::{Grade, Verdict};
use guardian_core::registry::get_definition;
use guardian_store::Store;
use guardian_store::documents::guardian::GuardianInvestigation;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::outage::{OutageEvaluation, OutageEvaluationStatus};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectIncarnation, ObjectScope, ObjectVersion,
};
use mongodb::options::FindOptions;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A stored instant as the core reads it.
pub fn moment(at: DateTime) -> Moment {
    Moment::from_millis(at.timestamp_millis())
}

/// `_audit_versions`: this audit's object versions in `(logical object, version)` order, and the cap's own gap.
///
/// When the cap cuts an object's own versions, that object is dropped whole rather than half-read: its net change
/// would otherwise be taken from an arbitrary surviving version.
async fn audit_versions(
    store: &Store,
    organization_id: ObjectId,
    audit_id: &str,
) -> anyhow::Result<(Vec<ObjectVersion>, Vec<String>)> {
    let mut rows: Vec<ObjectVersion> = store
        .collection::<ObjectVersion>()
        .find(doc! { "organization_id": organization_id, "audit_id": audit_id })
        .with_options(
            FindOptions::builder()
                .sort(doc! { "logical_object_id": 1, "version": 1 })
                .limit(MAX_AUDIT_VERSIONS as i64 + 1)
                .build(),
        )
        .await?
        .try_collect()
        .await?;
    if rows.len() <= MAX_AUDIT_VERSIONS {
        return Ok((rows, Vec::new()));
    }
    let overflow = rows.pop().expect("one row past the cap");
    if rows.last().map(|row| row.logical_object_id) == Some(overflow.logical_object_id) {
        rows.retain(|row| row.logical_object_id != overflow.logical_object_id);
    }
    Ok((rows, vec![version_cap_gap(MAX_AUDIT_VERSIONS)]))
}

/// What [`object_changes`] loaded: the net changes, what a cap or a missing identity dropped, and the objects whose
/// net change may have elided something.
#[derive(Debug, Default)]
pub struct LoadedChanges {
    pub changes: Vec<ObjectChange>,
    pub gaps: Vec<String>,
    pub superseded: Vec<SupersededObject>,
}

fn scope_name(scope: ObjectScope) -> &'static str {
    match scope {
        ObjectScope::Org => "org",
        ObjectScope::Site => "site",
    }
}

/// `_object_changes`: every logical object this audit changed, as its net change, from protected configurations.
pub async fn object_changes(
    store: &Store,
    organization_id: ObjectId,
    audit_id: &str,
) -> anyhow::Result<LoadedChanges> {
    let (versions, mut gaps) = audit_versions(store, organization_id, audit_id).await?;
    if versions.is_empty() {
        return Ok(LoadedChanges {
            gaps,
            ..LoadedChanges::default()
        });
    }
    let mut spans: BTreeMap<ObjectId, Vec<&ObjectVersion>> = BTreeMap::new();
    for version in &versions {
        spans
            .entry(version.logical_object_id)
            .or_default()
            .push(version);
    }
    let keys: Vec<ObjectId> = spans.keys().copied().collect();
    let logicals: HashMap<ObjectId, LogicalObject> = store
        .collection::<LogicalObject>()
        .find(doc! { "organization_id": organization_id, "_id": { "$in": &keys } })
        .await?
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .map(|item| (item.id, item))
        .collect();
    let earliest: BTreeMap<ObjectId, i64> = spans
        .iter()
        .map(|(key, items)| {
            (
                *key,
                items.iter().map(|item| item.version).min().unwrap_or(0),
            )
        })
        .collect();
    let wanted: Vec<Document> = earliest
        .iter()
        .filter(|(_, version)| **version > 1)
        .map(|(key, version)| doc! { "logical_object_id": key, "version": version - 1 })
        .collect();
    let priors: HashMap<(ObjectId, i64), ObjectVersion> = if wanted.is_empty() {
        HashMap::new()
    } else {
        store
            .collection::<ObjectVersion>()
            .find(doc! { "organization_id": organization_id, "$or": wanted })
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|item| ((item.logical_object_id, item.version), item))
            .collect()
    };
    let incarnation_ids: BTreeSet<ObjectId> = versions
        .iter()
        .map(|version| version.incarnation_id)
        .collect();
    let incarnations: HashMap<ObjectId, ObjectIncarnation> = store
        .collection::<ObjectIncarnation>()
        .find(doc! {
            "organization_id": organization_id,
            "_id": { "$in": incarnation_ids.into_iter().collect::<Vec<_>>() },
        })
        .await?
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .map(|item| (item.id, item))
        .collect();

    let mut loaded = LoadedChanges::default();
    let mut unidentified = 0;
    // `str(key)` order, which for an ObjectId is its hex spelling's order.
    let mut ordered: Vec<(&ObjectId, &Vec<&ObjectVersion>)> = spans.iter().collect();
    ordered.sort_by_key(|(key, _)| key.to_hex());
    for (key, items) in ordered {
        let Some(logical) = logicals.get(key) else {
            // Nothing can say what the object is or where it applies; silence would read as "not touched".
            unidentified += items.len();
            continue;
        };
        let after = items
            .iter()
            .max_by_key(|item| item.version)
            .expect("a span holds a version");
        let first = earliest[key];
        if items.len() > 1 {
            let touched: BTreeSet<&String> =
                items.iter().flat_map(|item| &item.changed_fields).collect();
            loaded.superseded.push(SupersededObject {
                logical_object_id: key.to_hex(),
                name: logical.name.clone(),
                versions: items.len(),
                attributes: touched.into_iter().cloned().collect(),
            });
        }
        let prior = priors
            .get(&(*key, first - 1))
            .filter(|prior| !prior.is_deleted);
        let scope = scope_name(logical.scope);
        let definition = get_definition(scope, &logical.object_type);
        let incarnation = incarnations.get(&after.incarnation_id);
        // One provider identity holds only while every version shares an incarnation with its baseline.
        let shared: BTreeSet<ObjectId> = items.iter().map(|item| item.incarnation_id).collect();
        let single = shared.len() == 1
            && prior.is_none_or(|prior| prior.incarnation_id == after.incarnation_id);
        let identity = definition
            .filter(|definition| definition.family.as_deref() == Some("device"))
            .and_then(|_| device_identity(&after.configuration));
        let site_id = incarnation
            .and_then(|incarnation| incarnation.site_mist_id.clone())
            .filter(|site| !site.is_empty())
            .or_else(|| logical.site_mist_id.clone());
        loaded.changes.push(ObjectChange {
            logical_object_id: key.to_hex(),
            scope: if scope == "site" {
                Scope::Site
            } else {
                Scope::Org
            },
            object_type: logical.object_type.clone(),
            name: logical.name.clone(),
            version: after.version,
            before: prior
                .map(|prior| protected_configuration(Some(&prior.configuration), definition))
                .unwrap_or_default(),
            after: if after.is_deleted {
                Document::new()
            } else {
                protected_configuration(Some(&after.configuration), definition)
            },
            site_id,
            device_mac: identity.map(|(mac, _)| mac),
            mist_id: incarnation
                .filter(|_| single)
                .map(|incarnation| incarnation.mist_object_id.clone()),
        });
    }
    if unidentified > 0 {
        gaps.push(unidentified_gap(unidentified));
    }
    loaded.gaps = gaps;
    Ok(loaded)
}

/// A stored device event's site, a UUID kept as binary or as text, in Mist's hyphenated spelling.
fn site_text(site: &Bson) -> Option<String> {
    match site {
        Bson::Binary(binary) => uuid::Uuid::from_slice(&binary.bytes)
            .ok()
            .map(|uuid| uuid.hyphenated().to_string()),
        Bson::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

/// `device_receipt`: one normalized device-event receipt, or `None` when it names no device, site or event.
pub fn device_receipt(row: &Document) -> Option<DeviceEventReceipt> {
    let signal = row.get_document("deployment").ok()?;
    let mac = signal.get_str("device_mac").ok()?;
    let site = signal.get("site_id").and_then(site_text)?;
    let event_type = signal.get_str("event_type").ok()?;
    Some(DeviceEventReceipt {
        receipt_id: match row.get("_id")? {
            Bson::ObjectId(id) => id.to_hex(),
            other => other.to_string(),
        },
        received_at: moment(*row.get_datetime("created_at").ok()?),
        event_type: event_type.to_string(),
        device_mac: mac.to_string(),
        site_id: site,
        occurred_at: signal
            .get_datetime("occurred_at")
            .ok()
            .map(|at| moment(*at)),
        audit_id: row.get_str("audit_id").ok().map(str::to_string),
    })
}

/// `_device_receipts`: the audit's own device events and, as pairing candidates, every device event of a device the
/// audit names from the pairing window on, oldest first and never carrying a payload.
///
/// Python found its candidates through the monitoring sessions; here they are the events of the devices the audit's
/// triggers and outage evaluations name, from 30 minutes before the earliest moment the anchor can take.
pub async fn device_receipts(
    store: &Store,
    organization_id: ObjectId,
    audit_id: &str,
    devices: &BTreeSet<String>,
    changed_at: DateTime,
    as_of: DateTime,
) -> anyhow::Result<(Vec<DeviceEventReceipt>, Vec<String>)> {
    let receipts = store.raw("webhook_receipts");
    let base = doc! {
        "organization_id": organization_id,
        "topic": "device-events",
        "signature_valid": true,
        "created_at": { "$lte": as_of },
        "deployment": { "$ne": Bson::Null },
    };
    let projection = doc! { "audit_id": 1, "created_at": 1, "deployment": 1 };
    let mut linked = base.clone();
    linked.insert("audit_id", audit_id);
    let own: Vec<Document> = receipts
        .find(linked)
        .with_options(
            FindOptions::builder()
                .projection(projection.clone())
                .sort(doc! { "created_at": 1, "_id": 1 })
                .limit(MAX_DEVICE_RECEIPTS as i64 + 1)
                .build(),
        )
        .await?
        .try_collect()
        .await?;
    let mut macs = devices.clone();
    let mut earliest = changed_at;
    for row in &own {
        if let Some(receipt) = device_receipt(row) {
            macs.insert(receipt.device_mac.clone());
            if let Some(occurred) = row
                .get_document("deployment")
                .ok()
                .and_then(|signal| signal.get_datetime("occurred_at").ok())
            {
                earliest = earliest.min(*occurred);
            }
        }
    }
    // One extra minute covers the provider-second rounding of the anchor.
    let since =
        DateTime::from_millis(earliest.timestamp_millis() - (PAIRING_BOUND_MINUTES + 1) * 60_000);
    let mut filter = base;
    filter.insert(
        "$or",
        vec![
            doc! { "audit_id": audit_id },
            doc! {
                "deployment.device_mac": { "$in": macs.into_iter().collect::<Vec<_>>() },
                "created_at": { "$gte": since },
            },
        ],
    );
    let rows: Vec<Document> = receipts
        .find(filter)
        .with_options(
            FindOptions::builder()
                .projection(projection)
                .sort(doc! { "created_at": 1, "_id": 1 })
                .limit(MAX_DEVICE_RECEIPTS as i64 + 1)
                .build(),
        )
        .await?
        .try_collect()
        .await?;
    let gaps = if rows.len() > MAX_DEVICE_RECEIPTS {
        vec![receipt_cap_gap(MAX_DEVICE_RECEIPTS)]
    } else {
        Vec::new()
    };
    Ok((
        rows.iter()
            .take(MAX_DEVICE_RECEIPTS)
            .filter_map(device_receipt)
            .collect(),
        gaps,
    ))
}

/// One stored outage evaluation as the outage phase reads it. A verdict or grade this backend cannot read is left
/// out, which the phase reports as an evaluation with no verdict rather than guessing one.
pub fn outage_record(evaluation: &OutageEvaluation) -> OutageRecord {
    let grade = |text: &Option<String>| {
        text.as_ref().and_then(|text| {
            serde_json::from_value::<Grade>(serde_json::Value::String(text.clone())).ok()
        })
    };
    OutageRecord {
        evaluation_id: evaluation.id.to_hex(),
        audit_id: evaluation.audit_id.clone(),
        site_id: evaluation.site_id.clone(),
        status: match evaluation.status {
            OutageEvaluationStatus::Active => EvaluationStatus::Active,
            OutageEvaluationStatus::Final => EvaluationStatus::Final,
        },
        created_at: moment(evaluation.created_at),
        updated_at: moment(evaluation.updated_at),
        checks: evaluation.checks,
        pushed_at: evaluation.pushed_at.map(moment),
        devices: evaluation
            .devices
            .iter()
            .map(|device| ReceivingDevice {
                device_type: device.device_type.clone(),
                device_mac: device.device_mac.clone(),
            })
            .collect(),
        verdict: evaluation
            .verdict
            .as_ref()
            .and_then(|verdict| bson::from_document::<Verdict>(verdict.clone()).ok()),
        flagged: grade(&evaluation.flagged),
        flagged_at: evaluation.flagged_at.map(moment),
        recovered_at: evaluation.recovered_at.map(moment),
        last_error: evaluation.last_error.clone(),
    }
}

/// The audit's outage evaluations, the newest first so the cap keeps the latest of each site, and the cap's gap.
pub async fn outage_evaluations(
    store: &Store,
    organization_id: ObjectId,
    audit_id: &str,
) -> anyhow::Result<(Vec<OutageEvaluation>, Vec<String>)> {
    let mut rows: Vec<OutageEvaluation> = store
        .collection::<OutageEvaluation>()
        .find(doc! { "organization_id": organization_id, "audit_id": audit_id })
        .with_options(
            FindOptions::builder()
                .sort(doc! { "created_at": -1, "_id": -1 })
                .limit(MAX_OUTAGE_EVALUATIONS as i64 + 1)
                .build(),
        )
        .await?
        .try_collect()
        .await?;
    let gaps = if rows.len() > MAX_OUTAGE_EVALUATIONS {
        rows.truncate(MAX_OUTAGE_EVALUATIONS);
        vec![outage_cap_gap(MAX_OUTAGE_EVALUATIONS)]
    } else {
        Vec::new()
    };
    Ok((rows, gaps))
}

/// `load_attempt_inputs`: every database input of one attempt, at the attempt's fixed evidence instant.
///
/// An organization that is gone leaves no Mist identity, and its attempt has no transport either, so every read it
/// would make fails as a gap.
pub async fn load_attempt_inputs(
    store: &Store,
    root: &GuardianInvestigation,
    organization: Option<&Organization>,
    as_of: DateTime,
) -> anyhow::Result<AttemptInputs> {
    let (evaluations, outage_gaps) =
        outage_evaluations(store, root.organization_id, &root.audit_id).await?;
    let devices: BTreeSet<String> = evaluations
        .iter()
        .flat_map(|evaluation| {
            evaluation
                .devices
                .iter()
                .map(|device| device.device_mac.clone())
        })
        .collect();
    let loaded = object_changes(store, root.organization_id, &root.audit_id).await?;
    let (receipts, receipt_gaps) = device_receipts(
        store,
        root.organization_id,
        &root.audit_id,
        &devices,
        root.changed_at,
        as_of,
    )
    .await?;
    Ok(AttemptInputs {
        mist_org_id: organization
            .map(|org| org.mist_org_id.clone())
            .unwrap_or_default(),
        audit_id: root.audit_id.clone(),
        received_at: moment(root.changed_at),
        audit_time: root.anchor_known.then(|| moment(root.changed_at)),
        changes: loaded.changes,
        receipts,
        outages: evaluations.iter().map(outage_record).collect(),
        gaps: loaded
            .gaps
            .into_iter()
            .chain(outage_gaps)
            .chain(receipt_gaps)
            .collect(),
        superseded: loaded.superseded,
    })
}
