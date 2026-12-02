//! Deleted-organization cleanup for the two Guardian collections (`services/guardian_retention.py`,
//! `tasks/guardian_retention.py`).
//!
//! Guardian roots and runs are written with `retained_until` already set, so the TTL monitor expires them without
//! help and nothing here backfills one. What a TTL cannot do is notice that the organization a document belongs to is
//! gone: those documents would sit until their own expiry. This deletes them, in bounded batches, after a one-day
//! grace so a document written moments ago is never judged against a lookup that has not caught up.

use bson::{Bson, DateTime, Document, doc};
use futures_util::{FutureExt as _, TryStreamExt as _};
use guardian_jobs::{Handler, HandlerError};
use guardian_store::documents::guardian::{GuardianInvestigation, GuardianRun};
use guardian_store::{Store, StoredDocument};
use std::sync::Arc;
use std::time::Duration;

/// The Celery beat entry `guardian-retention`, hourly.
pub const RETENTION_JOB: &str = "guardian.maintain_retention";
const BATCH: i64 = 100;
const GRACE: Duration = Duration::from_secs(86_400);
const MAX_TIME: Duration = Duration::from_millis(5_000);

/// `maintain_guardian_retention`: delete up to one batch of orphaned documents from each collection; how many were.
pub async fn maintain_guardian_retention(store: &Store) -> anyhow::Result<u64> {
    let mut changed = 0;
    let cutoff =
        DateTime::from_millis(DateTime::now().timestamp_millis() - GRACE.as_millis() as i64);
    for name in [GuardianInvestigation::COLLECTION, GuardianRun::COLLECTION] {
        let collection = store.raw(name);
        let rows: Vec<Document> = collection
            .aggregate(vec![
                doc! { "$match": { "created_at": { "$lt": cutoff } } },
                doc! { "$lookup": {
                    "from": "organizations",
                    "localField": "organization_id",
                    "foreignField": "_id",
                    "as": "retention_org",
                } },
                doc! { "$match": { "retention_org": { "$size": 0 } } },
                doc! { "$limit": BATCH },
                doc! { "$project": { "_id": 1 } },
            ])
            .max_time(MAX_TIME)
            .await?
            .try_collect()
            .await?;
        let ids: Vec<Bson> = rows.iter().filter_map(|r| r.get("_id").cloned()).collect();
        if !ids.is_empty() {
            changed += collection
                .delete_many(doc! { "_id": { "$in": ids } })
                .await?
                .deleted_count;
        }
    }
    Ok(changed)
}

/// The `guardian.maintain_retention` job.
pub fn retention_handler(store: Store) -> Handler {
    Arc::new(move |_job, _cancel| {
        let store = store.clone();
        async move {
            let removed = maintain_guardian_retention(&store)
                .await
                .map_err(|e| HandlerError::new(e.to_string()))?;
            if removed > 0 {
                tracing::info!(removed, "orphaned Guardian documents deleted");
            }
            Ok(())
        }
        .boxed()
    })
}
