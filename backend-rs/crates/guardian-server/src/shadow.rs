//! The shadow run: the Rust service fed by a second webhook of the lab organization, writing to its own database,
//! compared with what the Python backend recorded from the same events.
//!
//! `seed` copies one organization from the Python database into the shadow database. `compare` reads both, writes
//! nothing, and reports events one side lost, receipts the two processed differently, and every object an audit
//! changed whose resulting digest, changed fields or event differ. The phase 1 gate is a run of these reports with
//! nothing lost and nothing different.

use anyhow::{Context, Result, bail};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::vault::{Vault, webhook_signature_context};
use guardian_store::Store;
use guardian_store::common::StoredDocument;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use guardian_store::documents::webhook::{
    AuditChangeGroup, WebhookProcessingStatus, WebhookReceipt,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

/// How many examples of each kind of difference a report keeps.
const EXAMPLES: usize = 20;

/// Copy the organization with this Mist id from `primary` into `shadow`, keeping its database id (the webhook URL
/// names it) and its encrypted credentials, but not its first-snapshot mark: the shadow database takes its own.
/// With `webhook_secret`, the shadow copy verifies deliveries with that secret instead, for a second webhook whose
/// secret is not the first one's. Returns the organization's id and whether it was copied now; an organization
/// already seeded is kept, its webhook secret replaced when one is given.
pub async fn seed(
    primary: &Store,
    shadow: &Store,
    mist_org_id: &str,
    webhook_secret: Option<(&str, &Vault)>,
) -> Result<(ObjectId, bool)> {
    if primary.database().name() == shadow.database().name() {
        bail!("the shadow database must not be the Python backend's database");
    }
    let mut organization = primary
        .raw(Organization::COLLECTION)
        .find_one(doc! { "mist_org_id": mist_org_id })
        .await?
        .with_context(|| {
            format!("no organization with Mist id {mist_org_id} in the Python database")
        })?;
    let id = organization.get_object_id("_id")?;
    let secret = match webhook_secret {
        Some(("", _)) => bail!("the webhook secret is empty"),
        Some((secret, vault)) => {
            let chars: Vec<char> = secret.chars().collect();
            let last_four: String = chars[chars.len().saturating_sub(4)..].iter().collect();
            let sealed = vault
                .encrypt_for_context(secret, &webhook_signature_context(mist_org_id))
                .map_err(|e| anyhow::anyhow!("encrypting the webhook secret: {e}"))?;
            Some(doc! { "encrypted_webhook_secret": sealed, "webhook_secret_last_four": last_four })
        }
        None => None,
    };
    let target = shadow.raw(Organization::COLLECTION);
    if target.find_one(doc! { "_id": id }).await?.is_some() {
        if let Some(secret) = secret {
            target
                .update_one(doc! { "_id": id }, doc! { "$set": secret })
                .await?;
        }
        return Ok((id, false));
    }
    if target.count_documents(doc! {}).await? > 0 {
        bail!(
            "the shadow database already holds another organization; it must hold only the lab organization"
        );
    }
    organization.insert("initial_snapshot_completed_at", Bson::Null);
    if let Some(secret) = secret {
        organization.extend(secret);
    }
    target.insert_one(organization).await?;
    Ok((id, true))
}

/// One difference between the two sides, as a report lists it.
#[derive(Debug, Clone, Serialize)]
pub struct Difference {
    pub key: String,
    pub detail: String,
}

/// A list of differences of one kind: how many, and the first few.
#[derive(Debug, Default, Serialize)]
pub struct Differences {
    pub count: usize,
    pub examples: Vec<Difference>,
}

impl Differences {
    fn push(&mut self, key: impl Into<String>, detail: impl Into<String>) {
        self.count += 1;
        if self.examples.len() < EXAMPLES {
            self.examples.push(Difference {
                key: key.into(),
                detail: detail.into(),
            });
        }
    }
}

/// What `compare` found.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub since_ms: i64,
    pub until_ms: i64,
    pub primary_receipts: usize,
    pub shadow_receipts: usize,
    pub matched_receipts: usize,
    pub audits_compared: usize,
    pub objects_compared: usize,
    /// Events the Python backend received and the Rust service did not: the gate's "no event lost".
    pub lost_by_shadow: Differences,
    /// Events only the Rust service received. Reported, not counted against the gate.
    pub lost_by_primary: Differences,
    /// Receipts both finished, one processed and one failed.
    pub status_differs: Differences,
    /// Objects an audit changed on one side only.
    pub object_missing: Differences,
    pub hash_differs: Differences,
    pub changed_fields_differ: Differences,
    pub event_differs: Differences,
    /// Change groups whose changed objects differ.
    pub change_group_differs: Differences,
}

impl Report {
    /// Nothing lost and nothing different.
    pub fn passed(&self) -> bool {
        [
            &self.lost_by_shadow,
            &self.status_differs,
            &self.object_missing,
            &self.hash_differs,
            &self.changed_fields_differ,
            &self.event_differs,
            &self.change_group_differs,
        ]
        .iter()
        .all(|d| d.count == 0)
    }

    pub fn render(&self) -> String {
        let at = |ms: i64| {
            DateTime::from_millis(ms)
                .try_to_rfc3339_string()
                .unwrap_or_default()
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Shadow run, {} to {}",
            at(self.since_ms),
            at(self.until_ms)
        );
        let _ = writeln!(
            out,
            "Receipts: {} Python, {} Rust, {} matched; {} audits and {} changed objects compared\n",
            self.primary_receipts,
            self.shadow_receipts,
            self.matched_receipts,
            self.audits_compared,
            self.objects_compared
        );
        for (label, differences) in [
            ("Events the Rust service lost", &self.lost_by_shadow),
            (
                "Receipts processed on one side, failed on the other",
                &self.status_differs,
            ),
            (
                "Changed objects recorded on one side only",
                &self.object_missing,
            ),
            ("Digests that differ", &self.hash_differs),
            ("Changed fields that differ", &self.changed_fields_differ),
            ("Version events that differ", &self.event_differs),
            (
                "Change groups whose objects differ",
                &self.change_group_differs,
            ),
            (
                "Events only the Rust service received (not a failure)",
                &self.lost_by_primary,
            ),
        ] {
            let _ = writeln!(out, "{label}: {}", differences.count);
            for example in &differences.examples {
                let _ = writeln!(out, "    {}: {}", example.key, example.detail);
            }
        }
        let _ = writeln!(
            out,
            "\nShadow comparison: {}",
            if self.passed() {
                "PASSED"
            } else {
                "DIFFERENCES FOUND"
            }
        );
        out
    }
}

type ReceiptKey = (String, String, String);

async fn receipts(store: &Store, filter: Document) -> Result<Vec<WebhookReceipt>> {
    Ok(store
        .collection::<WebhookReceipt>()
        .find(filter)
        .sort(doc! { "created_at": 1, "_id": 1 })
        .await?
        .try_collect()
        .await?)
}

fn receipt_key(receipt: &WebhookReceipt) -> ReceiptKey {
    (
        receipt.topic.clone(),
        receipt.event_id.clone(),
        receipt.payload_hash.clone(),
    )
}

/// What an audit left on one object: the newest version it produced.
#[derive(Debug, Clone, PartialEq)]
struct Outcome {
    hash: String,
    changed_fields: Vec<String>,
    event: String,
}

/// An object as both databases can name it: scope, type and source key, never a database id.
type ObjectKey = (String, String, String);

async fn audit_outcomes(
    store: &Store,
    organization_id: ObjectId,
    audit_id: &str,
) -> Result<BTreeMap<ObjectKey, Outcome>> {
    let versions: Vec<ObjectVersion> = store
        .collection::<ObjectVersion>()
        .find(doc! { "organization_id": organization_id, "audit_id": audit_id })
        .await?
        .try_collect()
        .await?;
    let ids: Vec<ObjectId> = versions.iter().map(|v| v.logical_object_id).collect();
    let logicals: HashMap<ObjectId, LogicalObject> = store
        .collection::<LogicalObject>()
        .find(doc! { "_id": { "$in": &ids } })
        .await?
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .map(|l| (l.id, l))
        .collect();
    let mut newest: HashMap<ObjectId, &ObjectVersion> = HashMap::new();
    for version in &versions {
        let current = newest.entry(version.logical_object_id).or_insert(version);
        if version.version > current.version {
            *current = version;
        }
    }
    let mut outcomes = BTreeMap::new();
    for (logical_id, version) in newest {
        let Some(logical) = logicals.get(&logical_id) else {
            continue;
        };
        let mut changed_fields = version.changed_fields.clone();
        changed_fields.sort();
        outcomes.insert(
            (
                logical.scope.as_str().to_string(),
                logical.object_type.clone(),
                logical.source_key.clone(),
            ),
            Outcome {
                hash: version.configuration_hash.clone(),
                changed_fields,
                event: version.event.as_str().to_string(),
            },
        );
    }
    Ok(outcomes)
}

/// The changed objects a change group lists, named without database ids.
async fn group_objects(
    store: &Store,
    organization_id: ObjectId,
    audit_id: &str,
) -> Result<Option<BTreeSet<String>>> {
    let Some(group) = store
        .collection::<AuditChangeGroup>()
        .find_one(doc! { "organization_id": organization_id, "audit_id": audit_id })
        .await?
    else {
        return Ok(None);
    };
    let ids: Vec<ObjectId> = group
        .changed_objects
        .iter()
        .map(|o| o.logical_object_id)
        .collect();
    let keys: HashMap<ObjectId, String> = store
        .collection::<LogicalObject>()
        .find(doc! { "_id": { "$in": &ids } })
        .await?
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .map(|l| (l.id, l.source_key))
        .collect();
    Ok(Some(
        group
            .changed_objects
            .iter()
            .map(|o| {
                format!(
                    "{} {} {} {} [{}]",
                    o.scope,
                    o.object_type,
                    keys.get(&o.logical_object_id).map_or("?", String::as_str),
                    o.event,
                    o.changed_fields.join(",")
                )
            })
            .collect(),
    ))
}

fn finished(status: WebhookProcessingStatus) -> bool {
    matches!(
        status,
        WebhookProcessingStatus::Processed | WebhookProcessingStatus::Failed
    )
}

/// Compare what both databases recorded for one organization from receipts created between `since` and `until`.
/// Receipts newer than `until` are left out on both sides, so deliveries still in flight are not counted as lost.
pub async fn compare(
    primary: &Store,
    shadow: &Store,
    organization_id: ObjectId,
    since: DateTime,
    until: DateTime,
) -> Result<Report> {
    let window = doc! {
        "organization_id": organization_id,
        "created_at": { "$gte": since, "$lt": until },
    };
    let python = receipts(primary, window.clone()).await?;
    let rust = receipts(shadow, window).await?;
    let mut report = Report {
        since_ms: since.timestamp_millis(),
        until_ms: until.timestamp_millis(),
        primary_receipts: python.len(),
        shadow_receipts: rust.len(),
        ..Report::default()
    };
    let rust_by_key: HashMap<ReceiptKey, &WebhookReceipt> =
        rust.iter().map(|r| (receipt_key(r), r)).collect();
    let python_keys: BTreeSet<ReceiptKey> = python.iter().map(receipt_key).collect();

    // A receipt just outside the other side's window (it arrived a moment earlier or later there) is not lost.
    let find = |store: &Store, key: &ReceiptKey| {
        let filter = doc! {
            "organization_id": organization_id, "topic": &key.0, "event_id": &key.1, "payload_hash": &key.2,
        };
        let collection = store.collection::<WebhookReceipt>();
        async move { collection.find_one(filter).await }
    };
    let mut audits = BTreeSet::new();
    for receipt in &python {
        let key = receipt_key(receipt);
        let other = match rust_by_key.get(&key) {
            Some(other) => Some((*other).clone()),
            None => find(shadow, &key).await?,
        };
        let Some(other) = other else {
            report.lost_by_shadow.push(
                format!("{} {}", receipt.topic, receipt.event_id),
                format!("received by Python at {}", receipt.created_at),
            );
            continue;
        };
        report.matched_receipts += 1;
        if finished(receipt.status) && finished(other.status) && receipt.status != other.status {
            report.status_differs.push(
                format!("{} {}", receipt.topic, receipt.event_id),
                format!(
                    "Python {} ({}), Rust {} ({})",
                    receipt.status.as_str(),
                    receipt.processing_error.as_deref().unwrap_or("no error"),
                    other.status.as_str(),
                    other.processing_error.as_deref().unwrap_or("no error"),
                ),
            );
        }
        if let Some(audit_id) = receipt.audit_id.as_deref().filter(|a| !a.is_empty()) {
            audits.insert(audit_id.to_string());
        }
    }
    for receipt in &rust {
        let key = receipt_key(receipt);
        if !python_keys.contains(&key) && find(primary, &key).await?.is_none() {
            report.lost_by_primary.push(
                format!("{} {}", receipt.topic, receipt.event_id),
                format!("received by Rust at {}", receipt.created_at),
            );
        }
    }

    for audit_id in &audits {
        report.audits_compared += 1;
        let python = audit_outcomes(primary, organization_id, audit_id).await?;
        let rust = audit_outcomes(shadow, organization_id, audit_id).await?;
        for key in python.keys().chain(rust.keys()).collect::<BTreeSet<_>>() {
            let label = format!("{audit_id} {} {} {}", key.0, key.1, key.2);
            match (python.get(key), rust.get(key)) {
                (Some(p), Some(r)) => {
                    report.objects_compared += 1;
                    if p.hash != r.hash {
                        report
                            .hash_differs
                            .push(&label, format!("Python {}, Rust {}", p.hash, r.hash));
                    }
                    if p.changed_fields != r.changed_fields {
                        report.changed_fields_differ.push(
                            &label,
                            format!("Python {:?}, Rust {:?}", p.changed_fields, r.changed_fields),
                        );
                    }
                    if p.event != r.event {
                        report
                            .event_differs
                            .push(&label, format!("Python {}, Rust {}", p.event, r.event));
                    }
                }
                (Some(_), None) => report
                    .object_missing
                    .push(&label, "recorded by Python only"),
                (None, Some(_)) => report.object_missing.push(&label, "recorded by Rust only"),
                (None, None) => {}
            }
        }
        let python = group_objects(primary, organization_id, audit_id).await?;
        let rust = group_objects(shadow, organization_id, audit_id).await?;
        if python != rust {
            report.change_group_differs.push(
                audit_id.clone(),
                format!("Python {python:?}, Rust {rust:?}"),
            );
        }
    }
    Ok(report)
}
