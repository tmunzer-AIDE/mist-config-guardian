//! Processing stored webhook receipts (`services/webhook_processing.py`, `tasks/webhooks.py`).
//!
//! Ported so far: the receipt's status transitions, the change-group membership merge, the audit's version capture,
//! the change-group projection rebuild and, with `GUARDIAN_ENABLED`, the creation of the audit's Guardian
//! investigation. Deployment monitoring (phase 5) is not ported; Guardian reads the outage evaluations instead.

use crate::capture::{Recorder, db_error, is_duplicate_key};
use crate::mist::MistEndpoint;
use crate::projection::exclusion_reason;
use crate::side_content::SideContentSettings;
use crate::webhooks::{PROCESS_JOB, queue_receipt};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::canonical::HashKey;
use guardian_core::capture::{PyError, event_time, first_string};
use guardian_core::vault::{Vault, webhook_payload_context};
use guardian_jobs::{Handler, HandlerError, JobQueue};
use guardian_store::Store;
use guardian_store::common::{StoredDocument, now};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::webhook::{
    AuditChangeGroup, WebhookProcessingStatus, WebhookReceipt,
};
use mongodb::options::{FindOptions, ReplaceOptions};
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::Duration;

/// The retry sweep's Celery task name.
pub const RETRY_JOB: &str = "webhooks.retry_pending";
/// A failed receipt is tried again after a delay that doubles with each attempt, this many times in all.
pub const MAX_PROCESSING_ATTEMPTS: i64 = 5;
const RETRY_BASE_DELAY: Duration = Duration::from_secs(5 * 60);
/// A receipt still queued or in progress this long after it was last touched has lost its job or its worker.
const STALE_AFTER: Duration = Duration::from_secs(30 * 60);
/// Past this age the object as Mist holds it now may not reflect the action, so the next snapshot records it.
const RETRY_WINDOW: Duration = Duration::from_secs(24 * 3600);
pub const RETRY_BATCH_SIZE: i64 = 100;
const PROCESSING_ERROR_LIMIT: usize = 500;

/// Everything processing needs, shared by the job handlers.
pub struct Processor {
    pub store: Store,
    pub vault: Vault,
    pub hash_key: HashKey,
    pub mist: MistEndpoint,
    /// `DELETION_TRACKING` (see `Recorder::track_deletions`).
    pub track_deletions: bool,
    /// `EXTENDED_COVERAGE`: snapshots collect the types Python never backed up too.
    pub extended_coverage: bool,
    /// `SIDE_CONTENT`: snapshots also back up what objects keep behind a URL; how it is read. None while off.
    pub side_content: Option<SideContentSettings>,
    /// `GUARDIAN_ENABLED`: an audit that can affect the network opens its Guardian investigation.
    pub guardian_enabled: bool,
}

fn receipt_not_found(message: &str) -> PyError {
    PyError::new("WebhookReceiptNotFoundError", message)
}

fn ago(now: DateTime, duration: Duration) -> DateTime {
    DateTime::from_millis(now.timestamp_millis() - duration.as_millis() as i64)
}

impl Processor {
    fn recorder(&self) -> Recorder<'_> {
        Recorder {
            store: &self.store,
            vault: &self.vault,
            hash_key: &self.hash_key,
            track_deletions: self.track_deletions,
        }
    }

    async fn save_receipt(&self, receipt: &WebhookReceipt) -> Result<(), PyError> {
        self.store
            .collection::<WebhookReceipt>()
            .replace_one(doc! { "_id": receipt.id }, receipt)
            .with_options(ReplaceOptions::builder().upsert(true).build())
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    /// `WebhookProcessingService.process`: process one receipt idempotently, recording the failure on it.
    pub async fn process(&self, receipt_id: ObjectId) -> Result<(), PyError> {
        let receipts = self.store.collection::<WebhookReceipt>();
        let Some(mut receipt) = receipts
            .find_one(doc! { "_id": receipt_id })
            .await
            .map_err(db_error)?
        else {
            return Err(receipt_not_found("Webhook receipt not found"));
        };
        if receipt.status == WebhookProcessingStatus::Processed {
            return Ok(());
        }
        let Some(organization) = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": receipt.organization_id })
            .await
            .map_err(db_error)?
        else {
            return Err(receipt_not_found("Webhook organization not found"));
        };

        receipt.status = WebhookProcessingStatus::Processing;
        receipt.processing_attempts += 1;
        receipt.processing_error = None;
        receipt.updated_at = now();
        self.save_receipt(&receipt).await?;

        if let Err(error) = self.process_receipt(&receipt, &organization).await {
            // Recorded rather than left in progress, so the retry sweep finds it and the reason is kept.
            receipt.status = WebhookProcessingStatus::Failed;
            receipt.processing_error = Some(
                error
                    .to_string()
                    .chars()
                    .take(PROCESSING_ERROR_LIMIT)
                    .collect(),
            );
            receipt.updated_at = now();
            self.save_receipt(&receipt).await?;
            return Err(error);
        }
        receipt.status = WebhookProcessingStatus::Processed;
        receipt.processed_at = Some(now());
        receipt.updated_at = now();
        self.save_receipt(&receipt).await
    }

    async fn process_receipt(
        &self,
        receipt: &WebhookReceipt,
        organization: &Organization,
    ) -> Result<(), PyError> {
        let serialized = self
            .vault
            .decrypt_for_context(
                &receipt.encrypted_payload,
                &webhook_payload_context(&organization.mist_org_id),
            )
            .map_err(|e| PyError::new("CredentialDecryptionError", e.python_message()))?;
        let payload = match guardian_core::pyjson::loads(&serialized) {
            Ok(Value::Object(payload)) => payload,
            Ok(_) => {
                return Err(PyError::new(
                    "TypeError",
                    "Stored webhook payload must be an object",
                ));
            }
            Err(error) => return Err(PyError::new("JSONDecodeError", error.to_string())),
        };
        if receipt.audit_id.is_some() {
            self.add_to_change_group(receipt, &payload).await?;
        }
        self.recorder()
            .apply_audit(receipt, &payload, organization, &self.mist)
            .await?;
        // Python's deployment monitoring runs here; this backend does not port it (Guardian reads the outage
        // evaluations instead). The projection is rebuilt from scratch, so the order and number of deliveries do
        // not matter.
        let projected = self.project(receipt, &payload).await?;
        self.ensure_investigation(receipt, &payload, organization, projected.as_ref())
            .await?;
        if receipt.topic == "audits" || projected.is_some() {
            crate::api::diagnostics::record(&self.store, organization.id, doc! {"changes":1_i64})
                .await;
        }
        Ok(())
    }

    /// Open the audit's Guardian investigation when Guardian is on and the audit can affect the network: an audit
    /// receipt whose group changed something, unless every change is demonstrably excluded from impact validation.
    async fn ensure_investigation(
        &self,
        receipt: &WebhookReceipt,
        payload: &Map<String, Value>,
        organization: &Organization,
        projected: Option<&AuditChangeGroup>,
    ) -> Result<(), PyError> {
        let Some(audit_id) = receipt.audit_id.as_deref().filter(|a| !a.is_empty()) else {
            return Ok(());
        };
        if receipt.topic != "audits" {
            return Ok(());
        }
        let occurred_ms = event_time(payload)?;
        if !self.guardian_enabled || projected.is_some_and(|g| g.changed_objects.is_empty()) {
            return Ok(());
        }
        let excluded = match projected {
            Some(group) => exclusion_reason(&group.changed_objects, group.message.as_deref()),
            None => exclusion_reason(&[], first_string(payload, &["message"])),
        };
        if excluded.is_some() {
            return Ok(());
        }
        crate::guardian_service::ensure_investigation(
            &self.store,
            organization,
            audit_id,
            occurred_ms.map_or(receipt.created_at, DateTime::from_millis),
            occurred_ms.is_some(),
        )
        .await
        .map_err(db_error)
    }

    /// Open the audit's change group if needed and merge this receipt into it, in place: a whole-document save would
    /// overwrite what a projection rebuild computed meanwhile, and the revision bump makes a rebuild in flight retry.
    async fn add_to_change_group(
        &self,
        receipt: &WebhookReceipt,
        payload: &Map<String, Value>,
    ) -> Result<(), PyError> {
        let Some(audit_id) = receipt.audit_id.as_deref() else {
            return Ok(());
        };
        // Python reads the time while building the group and again for the merge; either raises before any write.
        let occurred_ms = event_time(payload)?;
        let occurred = occurred_ms.map(DateTime::from_millis);
        let actor = first_string(payload, &["admin_name", "admin_id", "user"]);
        let method = first_string(payload, &["method", "src"]);
        let message = first_string(payload, &["message"]);
        let groups = self.store.collection::<AuditChangeGroup>();
        let identity = doc! { "organization_id": receipt.organization_id, "audit_id": audit_id };
        let group_id = match groups.find_one(identity.clone()).await.map_err(db_error)? {
            Some(group) => group.id,
            None => {
                let group: AuditChangeGroup = bson::from_document(doc! {
                    "_id": ObjectId::new(),
                    "organization_id": receipt.organization_id,
                    "audit_id": audit_id,
                    "actor": actor,
                    "method": method,
                    "message": message,
                    "occurred_at": occurred.unwrap_or(receipt.created_at),
                })
                .map_err(|e| PyError::new("ValidationError", e.to_string()))?;
                match groups.insert_one(&group).await {
                    Ok(_) => group.id,
                    Err(error) if is_duplicate_key(&error) => {
                        groups
                            .find_one(identity)
                            .await
                            .map_err(db_error)?
                            .ok_or_else(|| db_error(error))?
                            .id
                    }
                    Err(error) => return Err(db_error(error)),
                }
            }
        };
        let site_id = first_string(payload, &["site_id"]);
        let object_id = first_string(payload, &["object_id", "device_id", "id"]);
        let union = |field: &str, values: Vec<Bson>| doc! { "$setUnion": [{ "$ifNull": [field, []] }, values] };
        let fill = |field: &str, value: Option<&str>| doc! { "$ifNull": [field, value] };
        // The audit's own time wins over a device event's, which may have opened the group first at its own time.
        let occurred_at = match (receipt.topic.as_str(), occurred) {
            ("audits", Some(at)) => Bson::DateTime(at),
            _ => Bson::Document(doc! { "$ifNull": ["$occurred_at", occurred] }),
        };
        let pipeline: Vec<Document> = vec![doc! { "$set": {
            "receipt_ids": union("$receipt_ids", vec![Bson::ObjectId(receipt.id)]),
            "actor": fill("$actor", actor),
            "method": fill("$method", method),
            "message": fill("$message", message),
            "occurred_at": occurred_at,
            "affected_site_ids": union("$affected_site_ids", site_id.into_iter().map(Bson::from).collect()),
            "affected_object_ids": union("$affected_object_ids", object_id.into_iter().map(Bson::from).collect()),
            "projection_revision": { "$add": [{ "$ifNull": ["$projection_revision", 0] }, 1] },
            "updated_at": now(),
        } }];
        groups
            .update_one(doc! { "_id": group_id }, pipeline)
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    /// `claim_retryable_receipts`: mark the receipts due another attempt as queued and return them. Each is claimed
    /// only if unchanged since it was read, so overlapping sweeps cannot queue it twice.
    pub async fn claim_retryable_receipts(
        &self,
        now: DateTime,
        limit: i64,
    ) -> Result<Vec<ObjectId>, PyError> {
        let collection = self.store.raw(WebhookReceipt::COLLECTION);
        let mut due = vec![doc! { "status": "received" }];
        for attempts in 1..MAX_PROCESSING_ATTEMPTS {
            let delay = RETRY_BASE_DELAY * 2u32.pow((attempts - 1) as u32);
            due.push(doc! {
                "status": "failed",
                "processing_attempts": attempts as i32,
                "updated_at": { "$lte": ago(now, delay) },
            });
        }
        due.push(doc! {
            "status": { "$in": ["queued", "processing"] },
            "updated_at": { "$lte": ago(now, STALE_AFTER) },
        });
        let candidates: Vec<Document> = collection
            .find(doc! {
                "created_at": { "$gte": ago(now, RETRY_WINDOW) },
                "processing_attempts": { "$lt": MAX_PROCESSING_ATTEMPTS as i32 },
                "$or": due,
            })
            .with_options(
                FindOptions::builder()
                    .projection(doc! { "status": 1, "updated_at": 1 })
                    .sort(doc! { "updated_at": 1 })
                    .limit(limit)
                    .build(),
            )
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let mut claimed = Vec::new();
        for candidate in candidates {
            let (Some(id), Some(status), Some(updated_at)) = (
                candidate.get("_id"),
                candidate.get("status"),
                candidate.get("updated_at"),
            ) else {
                continue;
            };
            let result = collection
                .update_one(
                    doc! { "_id": id.clone(), "status": status.clone(), "updated_at": updated_at.clone() },
                    doc! { "$set": { "status": "queued", "updated_at": now } },
                )
                .await
                .map_err(db_error)?;
            if result.modified_count > 0
                && let Bson::ObjectId(id) = id
            {
                claimed.push(*id);
            }
        }
        Ok(claimed)
    }
}

/// `webhooks.process`: one receipt. A failure is recorded on the receipt and left to the retry sweep, as Celery
/// does not retry the task either; the job queue gives it one attempt.
pub fn process_handler(processor: Arc<Processor>) -> Handler {
    Arc::new(move |job, _cancel| {
        let processor = processor.clone();
        async move {
            let receipt_id = job
                .payload
                .get_object_id("receipt_id")
                .or_else(|_| {
                    job.payload
                        .get_str("receipt_id")
                        .map_err(|_| ())
                        .and_then(|s| s.parse().map_err(|_| ()))
                })
                .map_err(|_| HandlerError::new("job payload has no receipt_id"))?;
            processor
                .process(receipt_id)
                .await
                .map_err(|e| HandlerError::new(e.to_string()))
        }
        .boxed()
    })
}

/// `webhooks.retry_pending`: requeue receipts that failed, never reached the queue, or lost their worker.
pub fn retry_handler(processor: Arc<Processor>, queue: JobQueue) -> Handler {
    Arc::new(move |_job, _cancel| {
        let processor = processor.clone();
        let queue = queue.clone();
        async move {
            let claimed = processor
                .claim_retryable_receipts(DateTime::now(), RETRY_BATCH_SIZE)
                .await
                .map_err(|e| HandlerError::new(e.to_string()))?;
            let mut queued = 0;
            for receipt_id in claimed {
                if queue_receipt(&processor.store, &queue, receipt_id).await {
                    queued += 1;
                }
            }
            tracing::info!(queued, job = PROCESS_JOB, "requeued webhook receipts");
            Ok(())
        }
        .boxed()
    })
}
