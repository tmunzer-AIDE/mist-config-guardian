//! The `jobs` collection and its state transitions.
//!
//! ```text
//! queued --claim--> running --complete--> done
//!   ^                  |  \--fail, attempts left--> queued (later run_at)
//!   |                  |   \-fail, none left------> dead
//!   +--lease expired---+   (or dead, when no attempts are left)
//! ```
//!
//! `active_key` is set while a job is queued or running and removed when it ends. A unique partial index on it
//! refuses a second live job with the same key, which is how duplicates and pile-ups are prevented.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use mongodb::options::{FindOneAndUpdateOptions, IndexOptions, ReturnDocument};
use mongodb::{Collection, Database, IndexModel};
use std::time::Duration;

/// The collection name.
pub const COLLECTION: &str = "jobs";
/// How long finished jobs stay visible before MongoDB removes them.
pub const FINISHED_RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);

/// A job to enqueue.
#[derive(Debug, Clone)]
pub struct NewJob {
    pub kind: String,
    pub payload: Document,
    /// When it may run. Defaults to now.
    pub run_at: Option<DateTime>,
    /// At most one queued or running job holds a given key.
    pub key: Option<String>,
    pub max_attempts: i32,
}

impl NewJob {
    pub fn new(kind: impl Into<String>, payload: Document) -> Self {
        Self {
            kind: kind.into(),
            payload,
            run_at: None,
            key: None,
            max_attempts: 5,
        }
    }

    pub fn key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    pub fn run_at(mut self, at: DateTime) -> Self {
        self.run_at = Some(at);
        self
    }

    pub fn max_attempts(mut self, attempts: i32) -> Self {
        self.max_attempts = attempts.max(1);
        self
    }
}

/// What `enqueue` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enqueued {
    Created(ObjectId),
    /// A live job with the same key already exists.
    Duplicate,
}

/// A job this runner holds the lease on.
#[derive(Debug, Clone)]
pub struct ClaimedJob {
    pub id: ObjectId,
    pub kind: String,
    pub payload: Document,
    /// Including this one.
    pub attempts: i32,
    pub max_attempts: i32,
}

/// What `fail` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    Retrying,
    Dead,
    /// The lease was no longer ours; someone else owns the job now.
    LeaseLost,
}

/// The queue, bound to one runner identity.
#[derive(Debug, Clone)]
pub struct JobQueue {
    jobs: Collection<Document>,
    owner: String,
    lease: Duration,
}

fn after(duration: Duration) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() + duration.as_millis() as i64)
}

fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    match &*error.kind {
        ErrorKind::Write(WriteFailure::WriteError(e)) => e.code == 11000,
        ErrorKind::Command(e) => e.code == 11000,
        _ => error.to_string().contains("E11000"),
    }
}

impl JobQueue {
    /// `owner` names this runner in leases; it must be unique per process.
    pub fn new(db: &Database, owner: impl Into<String>, lease: Duration) -> Self {
        Self {
            jobs: db.collection(COLLECTION),
            owner: owner.into(),
            lease,
        }
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// The indexes the queue relies on.
    pub fn indexes() -> Vec<IndexModel> {
        let named = |name: &str| IndexOptions::builder().name(name.to_string());
        vec![
            IndexModel::builder()
                .keys(doc! { "status": 1, "run_at": 1 })
                .options(named("job_due").build())
                .build(),
            IndexModel::builder()
                .keys(doc! { "status": 1, "lease_until": 1 })
                .options(named("job_lease").build())
                .build(),
            IndexModel::builder()
                .keys(doc! { "active_key": 1 })
                .options(
                    named("job_active_key_unique")
                        .unique(true)
                        .partial_filter_expression(doc! { "active_key": { "$type": "string" } })
                        .build(),
                )
                .build(),
            IndexModel::builder()
                .keys(doc! { "expire_at": 1 })
                .options(named("job_retention").expire_after(Duration::ZERO).build())
                .build(),
        ]
    }

    pub async fn ensure_indexes(&self) -> mongodb::error::Result<()> {
        self.jobs.create_indexes(Self::indexes()).await.map(|_| ())
    }

    /// Add a job, unless a live job holds the same key.
    pub async fn enqueue(&self, job: NewJob) -> mongodb::error::Result<Enqueued> {
        let now = DateTime::now();
        let id = ObjectId::new();
        let document = doc! {
            "_id": id,
            "kind": job.kind,
            "payload": job.payload,
            "status": "queued",
            "key": job.key.clone(),
            "active_key": job.key,
            "run_at": job.run_at.unwrap_or(now),
            "attempts": 0,
            "max_attempts": job.max_attempts,
            "lease_owner": Bson::Null,
            "lease_until": Bson::Null,
            "last_error": Bson::Null,
            "created_at": now,
            "updated_at": now,
            "finished_at": Bson::Null,
        };
        match self.jobs.insert_one(document).await {
            Ok(_) => Ok(Enqueued::Created(id)),
            Err(error) if is_duplicate_key(&error) => Ok(Enqueued::Duplicate),
            Err(error) => Err(error),
        }
    }

    /// Claim the job that has waited longest among `kinds`, if one is due.
    pub async fn claim(&self, kinds: &[String]) -> mongodb::error::Result<Option<ClaimedJob>> {
        let now = DateTime::now();
        let options = FindOneAndUpdateOptions::builder()
            .sort(doc! { "run_at": 1 })
            .return_document(ReturnDocument::After)
            .build();
        let claimed = self
            .jobs
            .find_one_and_update(
                doc! { "status": "queued", "run_at": { "$lte": now }, "kind": { "$in": kinds } },
                doc! {
                    "$set": { "status": "running", "lease_owner": &self.owner, "lease_until": after(self.lease), "updated_at": now },
                    "$inc": { "attempts": 1 },
                },
            )
            .with_options(options)
            .await?;
        Ok(claimed.map(|d| ClaimedJob {
            id: d.get_object_id("_id").expect("jobs have an ObjectId"),
            kind: d.get_str("kind").unwrap_or_default().to_string(),
            payload: d.get_document("payload").cloned().unwrap_or_default(),
            attempts: d.get_i32("attempts").unwrap_or(1),
            max_attempts: d.get_i32("max_attempts").unwrap_or(1),
        }))
    }

    fn held(&self, job: &ClaimedJob) -> Document {
        doc! { "_id": job.id, "status": "running", "lease_owner": &self.owner }
    }

    /// Extend the lease. `false` means it was lost and the handler must stop.
    pub async fn heartbeat(&self, job: &ClaimedJob) -> mongodb::error::Result<bool> {
        let result = self
            .jobs
            .update_one(self.held(job), doc! { "$set": { "lease_until": after(self.lease), "updated_at": DateTime::now() } })
            .await?;
        Ok(result.matched_count == 1)
    }

    /// Mark the job done. `false` means the lease was lost before the handler finished.
    pub async fn complete(&self, job: &ClaimedJob) -> mongodb::error::Result<bool> {
        let now = DateTime::now();
        let result = self
            .jobs
            .update_one(
                self.held(job),
                doc! {
                    "$set": { "status": "done", "finished_at": now, "updated_at": now, "expire_at": after(FINISHED_RETENTION), "lease_until": Bson::Null },
                    "$unset": { "active_key": "" },
                },
            )
            .await?;
        Ok(result.matched_count == 1)
    }

    /// Record a failure: retry after `retry_in` while attempts remain, otherwise end the job.
    pub async fn fail(
        &self,
        job: &ClaimedJob,
        error: &str,
        retry_in: Duration,
    ) -> mongodb::error::Result<FailOutcome> {
        let now = DateTime::now();
        let error: String = error.chars().take(2000).collect();
        let update = if job.attempts < job.max_attempts {
            doc! { "$set": { "status": "queued", "run_at": after(retry_in), "last_error": error, "lease_owner": Bson::Null, "lease_until": Bson::Null, "updated_at": now } }
        } else {
            doc! {
                "$set": { "status": "dead", "last_error": error, "finished_at": now, "updated_at": now, "expire_at": after(FINISHED_RETENTION), "lease_until": Bson::Null },
                "$unset": { "active_key": "" },
            }
        };
        let result = self.jobs.update_one(self.held(job), update).await?;
        Ok(
            match (result.matched_count, job.attempts < job.max_attempts) {
                (0, _) => FailOutcome::LeaseLost,
                (_, true) => FailOutcome::Retrying,
                (_, false) => FailOutcome::Dead,
            },
        )
    }

    /// Return jobs whose runner stopped renewing to the queue, or end them when no attempts are left.
    pub async fn reclaim_expired(&self) -> mongodb::error::Result<u64> {
        let now = DateTime::now();
        let expired = doc! { "status": "running", "lease_until": { "$lt": now } };
        let mut exhausted = expired.clone();
        exhausted.insert("$expr", doc! { "$gte": ["$attempts", "$max_attempts"] });
        let dead = self
            .jobs
            .update_many(
                exhausted,
                doc! {
                    "$set": { "status": "dead", "last_error": "lease expired: the runner stopped", "finished_at": now, "updated_at": now,
                              "expire_at": after(FINISHED_RETENTION), "lease_owner": Bson::Null, "lease_until": Bson::Null },
                    "$unset": { "active_key": "" },
                },
            )
            .await?;
        let requeued = self
            .jobs
            .update_many(
                expired,
                doc! { "$set": { "status": "queued", "run_at": now, "last_error": "lease expired: the runner stopped",
                                 "lease_owner": Bson::Null, "lease_until": Bson::Null, "updated_at": now } },
            )
            .await?;
        Ok(dead.modified_count + requeued.modified_count)
    }
}
