//! The periodic work of the Python backend (`worker.py`, Celery beat), and which of it the Rust service runs.
//!
//! A schedule is enabled once its job handler is ported. Until then the Python worker keeps running it.

use guardian_jobs::Schedule;
use std::time::Duration;

/// One Celery beat entry.
pub struct PeriodicTask {
    /// The Celery task name, reused as the job kind.
    pub kind: &'static str,
    pub every: Duration,
    /// The phase that ports the handler.
    pub phase: u8,
}

/// Every Celery beat entry, with its interval.
pub const PYTHON_BEAT: &[PeriodicTask] = &[
    PeriodicTask {
        kind: "monitoring.poll_active",
        every: Duration::from_secs(60),
        phase: 5,
    },
    PeriodicTask {
        kind: "restores.expire_credentials",
        every: Duration::from_secs(60),
        phase: 4,
    },
    PeriodicTask {
        kind: "restores.recover_interrupted",
        every: Duration::from_secs(60),
        phase: 4,
    },
    PeriodicTask {
        kind: "restores.expire_approvals",
        every: Duration::from_secs(300),
        phase: 4,
    },
    PeriodicTask {
        kind: "webhooks.retry_pending",
        every: Duration::from_secs(60),
        phase: 1,
    },
    PeriodicTask {
        kind: "change_groups.backfill_projections",
        every: Duration::from_secs(900),
        phase: 1,
    },
    PeriodicTask {
        kind: "hashes.backfill_configuration_hashes",
        every: Duration::from_secs(900),
        phase: 1,
    },
    PeriodicTask {
        kind: "guardian.maintain_retention",
        every: Duration::from_secs(3600),
        phase: 7,
    },
];

/// Periodic work the Python backend does not have.
pub const RUST_ONLY: &[PeriodicTask] = &[
    PeriodicTask {
        kind: crate::alerts::DISPATCH_JOB,
        every: crate::alerts::DISPATCH_EVERY,
        phase: 8,
    },
    PeriodicTask {
        kind: crate::alerts::WATCH_JOB,
        every: crate::alerts::WATCH_EVERY,
        phase: 8,
    },
    PeriodicTask {
        kind: crate::git_mirror::SYNC_JOB,
        every: crate::git_mirror::SYNC_EVERY,
        phase: 8,
    },
    PeriodicTask {
        kind: crate::policy::EVALUATE_JOB,
        every: crate::policy::EVALUATE_EVERY,
        phase: 8,
    },
    PeriodicTask {
        kind: crate::freeze::WATCH_JOB,
        every: crate::freeze::WATCH_EVERY,
        phase: 8,
    },
    PeriodicTask {
        // Each organization's reconciliation schedule, which Python stores but never runs.
        kind: crate::reconciliation::SCHEDULE_JOB,
        every: crate::reconciliation::SCHEDULE_EVERY,
        phase: 1,
    },
    PeriodicTask {
        // The redesigned outage detection (`OUTAGE_DETECTION`): registered only while the flag is on.
        kind: crate::outage_evaluation::EVALUATE_JOB,
        every: crate::outage_evaluation::EVALUATE_EVERY,
        phase: 5,
    },
    PeriodicTask {
        // Guardian's tick (`GUARDIAN_ENABLED`), which Python runs at the end of `monitoring.poll_active`.
        kind: crate::guardian_service::POLL_JOB,
        every: crate::guardian_service::POLL_EVERY,
        phase: 7,
    },
];

/// The schedules whose handlers are registered.
pub fn enabled(registered: &[String]) -> Vec<Schedule> {
    PYTHON_BEAT
        .iter()
        .chain(RUST_ONLY)
        .filter(|t| registered.iter().any(|k| k == t.kind))
        .map(|t| Schedule::every(t.kind, t.kind, t.every))
        .collect()
}
