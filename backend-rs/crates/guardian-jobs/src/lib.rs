//! A durable job queue and scheduler kept in MongoDB.
//!
//! This replaces Celery, Celery beat and Redis. A job is a document in the `jobs` collection. A runner claims it
//! with a lease that it renews while the handler runs. A runner that dies stops renewing, its lease expires, and
//! another runner claims the job again, so handlers must be safe to run twice (the Python tasks already are, since
//! Celery runs them with `acks_late`). Periodic work is enqueued by a scheduler that any number of processes may
//! run: one schedule slot is taken by exactly one of them, and a periodic job never queues behind itself.

pub mod queue;
pub mod runner;
pub mod scheduler;

pub use queue::{ClaimedJob, Enqueued, JobQueue, NewJob};
pub use runner::{Handler, HandlerError, Runner, RunnerConfig};
pub use scheduler::{Schedule, Scheduler};
