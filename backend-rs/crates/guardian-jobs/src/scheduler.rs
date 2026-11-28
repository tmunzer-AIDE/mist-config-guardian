//! Periodic and cron-scheduled jobs, safe to run in every process.
//!
//! Each schedule has a slot number (the interval or cron occurrence it is in). A process takes a slot by moving the
//! schedule's stored slot forward with a conditional write; only one process can win a slot. The job it enqueues
//! carries the key `schedule:{name}`, so a run that is still queued or running is never doubled by the next slot.

use crate::queue::{Enqueued, JobQueue, NewJob};
use bson::{DateTime, Document, doc};
use chrono::{TimeZone, Utc};
use croner::Cron;
use mongodb::options::UpdateOptions;
use mongodb::{Collection, Database};
use std::str::FromStr;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// How late a cron occurrence may still start, for a process that was busy or restarting at that minute.
pub const CRON_CATCH_UP: Duration = Duration::from_secs(300);

/// The collection holding each schedule's last taken slot.
pub const COLLECTION: &str = "job_schedules";

/// When a schedule fires.
#[derive(Debug, Clone)]
pub enum When {
    Every(Duration),
    Cron(Box<Cron>),
}

/// One scheduled job.
#[derive(Debug, Clone)]
pub struct Schedule {
    pub name: String,
    pub kind: String,
    pub payload: Document,
    pub when: When,
}

impl Schedule {
    pub fn every(name: impl Into<String>, kind: impl Into<String>, interval: Duration) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            payload: Document::new(),
            when: When::Every(interval),
        }
    }

    /// A five-field cron expression, evaluated in UTC like Celery beat's default.
    pub fn cron(
        name: impl Into<String>,
        kind: impl Into<String>,
        expression: &str,
    ) -> Result<Self, croner::errors::CronError> {
        Ok(Self {
            name: name.into(),
            kind: kind.into(),
            payload: Document::new(),
            when: When::Cron(Box::new(Cron::from_str(expression)?)),
        })
    }

    pub fn payload(mut self, payload: Document) -> Self {
        self.payload = payload;
        self
    }

    /// The slot `now_ms` falls in, when that slot started, and when the next one starts (milliseconds).
    pub fn slot(&self, now_ms: i64) -> (i64, i64, i64) {
        match &self.when {
            When::Every(interval) => {
                let step = interval.as_millis().max(1) as i64;
                let slot = now_ms.div_euclid(step);
                (slot, slot * step, (slot + 1) * step)
            }
            When::Cron(cron) => {
                let now = Utc
                    .timestamp_millis_opt(now_ms)
                    .single()
                    .unwrap_or_else(Utc::now);
                let previous = cron
                    .find_previous_occurrence(&now, true)
                    .map(|t| t.timestamp_millis())
                    .unwrap_or(0);
                let next = cron
                    .find_next_occurrence(&now, false)
                    .map(|t| t.timestamp_millis())
                    .unwrap_or(i64::MAX);
                (previous / 1000, previous, next)
            }
        }
    }

    /// Whether a slot taken at `now_ms` should still run. An interval slot always runs. A cron occurrence runs only
    /// close to its time, so a process that starts at 13:00 does not run the 02:00 job of that day.
    fn due(&self, start_ms: i64, now_ms: i64) -> bool {
        match self.when {
            When::Every(_) => true,
            When::Cron(_) => now_ms - start_ms <= CRON_CATCH_UP.as_millis() as i64,
        }
    }
}

/// Enqueues scheduled jobs when their slot comes.
pub struct Scheduler {
    schedules: Vec<Schedule>,
    state: Collection<Document>,
    queue: JobQueue,
}

impl Scheduler {
    pub fn new(db: &Database, queue: JobQueue, schedules: Vec<Schedule>) -> Self {
        Self {
            schedules,
            state: db.collection(COLLECTION),
            queue,
        }
    }

    /// Take the current slot of every schedule this process wins, and enqueue its job. Returns what was enqueued.
    pub async fn tick(&self, now_ms: i64) -> mongodb::error::Result<Vec<String>> {
        let mut fired = Vec::new();
        for schedule in &self.schedules {
            let (slot, start, _) = schedule.slot(now_ms);
            if self.take_slot(&schedule.name, slot).await? && schedule.due(start, now_ms) {
                let job = NewJob::new(&schedule.kind, schedule.payload.clone())
                    .key(format!("schedule:{}", schedule.name))
                    .max_attempts(1);
                match self.queue.enqueue(job).await? {
                    Enqueued::Created(_) => fired.push(schedule.name.clone()),
                    Enqueued::Duplicate => {
                        tracing::debug!(schedule = %schedule.name, "previous run still queued or running; slot skipped")
                    }
                }
            }
        }
        Ok(fired)
    }

    async fn take_slot(&self, name: &str, slot: i64) -> mongodb::error::Result<bool> {
        let result = self
            .state
            .update_one(
                doc! { "_id": name, "slot": { "$lt": slot } },
                doc! { "$set": { "slot": slot, "taken_at": DateTime::now() } },
            )
            .with_options(UpdateOptions::builder().upsert(true).build())
            .await;
        match result {
            Ok(r) => Ok(r.modified_count == 1 || r.upserted_id.is_some()),
            // The upsert collides with the existing document when its slot is already this one or later.
            Err(e) if e.to_string().contains("E11000") => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Tick at every slot boundary until shut down.
    pub async fn run(self, shutdown: CancellationToken) {
        tracing::info!(schedules = self.schedules.len(), "scheduler started");
        loop {
            let now = DateTime::now().timestamp_millis();
            match self.tick(now).await {
                Ok(fired) if !fired.is_empty() => tracing::info!(?fired, "scheduled jobs enqueued"),
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "scheduler tick failed"),
            }
            let next = self
                .schedules
                .iter()
                .map(|s| s.slot(now).2)
                .min()
                .unwrap_or(now + 60_000);
            let wait = Duration::from_millis(
                (next - DateTime::now().timestamp_millis()).clamp(50, 60_000) as u64,
            );
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = shutdown.cancelled() => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_slots() {
        let s = Schedule::every("a", "k", Duration::from_secs(60));
        assert_eq!(s.slot(0), (0, 0, 60_000));
        assert_eq!(s.slot(59_999), (0, 0, 60_000));
        assert_eq!(s.slot(60_000), (1, 60_000, 120_000));
    }

    #[test]
    fn cron_slots() {
        let s = Schedule::cron("r", "k", "0 2 * * *").unwrap();
        let at = |h: u32, m: u32| {
            Utc.with_ymd_and_hms(2026, 11, 28, h, m, 0)
                .unwrap()
                .timestamp_millis()
        };
        let (slot_before, _, next_before) = s.slot(at(1, 59));
        let (slot_after, start_after, next_after) = s.slot(at(2, 0));
        assert_ne!(slot_before, slot_after);
        assert_eq!(next_before, at(2, 0));
        assert_eq!(start_after, at(2, 0));
        assert_eq!(next_after, at(2, 0) + 86_400_000);
        assert_eq!(s.slot(at(13, 0)).0, slot_after);
        assert!(s.due(start_after, at(2, 4)));
        assert!(!s.due(start_after, at(13, 0)));
    }
}
