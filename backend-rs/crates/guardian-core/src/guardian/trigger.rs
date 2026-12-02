//! When an investigation root is due an attempt: the read-only trigger evaluation of the one-minute tick.
//!
//! Python's `due_kind` and `degraded` (`services/guardian.py`) read the per-device monitoring sessions linked to the
//! audit. This backend does not port those sessions, so the same two questions are answered from the per-change
//! outage evaluations (`outage_evaluations`) instead:
//!
//! - **Early.** Due while no early run is published, early attempts remain, the change is less than
//!   [`EARLY_CUTOFF`] old, and an evaluation of the change has flagged it `likely` or `possibly` at or after the
//!   change. An evaluation keeps its most alarming flag when a later check clears it, so a flag once seen stays
//!   true, as Python's append-only degradation transitions do.
//! - **Final.** Due once final attempts remain and the change is at least [`FINAL_MINIMUM`] old, and either it is at
//!   least [`FINAL_FORCED`] old or no evaluation of the change is still active (still monitoring).
//!
//! `final` wins when both are due, so a late early run merges into the final one. Every root-local condition here is
//! repeated on server time by the lease write, and the early cutoff again by the commit, so a worker clock that is
//! ahead or behind only changes which candidate is looked at.

use super::contracts::RunKind;
use super::repository::{EARLY_CUTOFF, FINAL_FORCED, FINAL_MINIMUM, MAX_ATTEMPTS_PER_KIND};
use bson::DateTime;
use std::time::Duration;

/// The flags an outage evaluation keeps that count as a degradation: the grades `likely` and `possibly`.
pub const DEGRADATION_FLAGS: [&str; 2] = ["likely", "possibly"];
/// The evaluation status that means it still has checks to run.
pub const OPEN_STATUS: &str = "active";

/// What the trigger reads of a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootTiming {
    pub changed_at: DateTime,
    pub early_attempts: i64,
    pub final_attempts: i64,
    /// Whether an early run is already published (`early_run_id` is set).
    pub early_published: bool,
}

/// What the trigger reads of one outage evaluation linked to the root's change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationSignal {
    /// The evaluation still has checks to run (`status == "active"`).
    pub open: bool,
    /// The most alarming grade any check flagged, as stored (`flagged`).
    pub flagged: Option<String>,
    /// The first check that flagged the change (`flagged_at`).
    pub flagged_at: Option<DateTime>,
}

impl EvaluationSignal {
    /// From the stored `status`, `flagged` and `flagged_at` of one evaluation.
    pub fn from_stored(status: &str, flagged: Option<&str>, flagged_at: Option<DateTime>) -> Self {
        Self {
            open: status == OPEN_STATUS,
            flagged: flagged.map(str::to_string),
            flagged_at,
        }
    }

    fn flagged_since(&self, changed_at: DateTime) -> bool {
        self.flagged
            .as_deref()
            .is_some_and(|flag| DEGRADATION_FLAGS.contains(&flag))
            && self.flagged_at.is_some_and(|at| at >= changed_at)
    }
}

fn plus(at: DateTime, delay: Duration) -> DateTime {
    DateTime::from_millis(
        at.timestamp_millis()
            .saturating_add(delay.as_millis() as i64),
    )
}

/// `degraded`: whether an evaluation of the change flagged it `likely` or `possibly` at or after the change.
pub fn degraded(evaluations: &[EvaluationSignal], changed_at: DateTime) -> bool {
    evaluations.iter().any(|e| e.flagged_since(changed_at))
}

/// Whether any evaluation of the change is still monitoring it. Python asks the same of its linked sessions.
pub fn monitoring_open(evaluations: &[EvaluationSignal]) -> bool {
    evaluations.iter().any(|e| e.open)
}

/// `due_kind`: the kind of attempt the root is due, on worker time, or none.
pub fn due_kind(
    root: &RootTiming,
    now: DateTime,
    evaluations: &[EvaluationSignal],
) -> Option<RunKind> {
    let final_due =
        root.final_attempts < MAX_ATTEMPTS_PER_KIND && now >= plus(root.changed_at, FINAL_MINIMUM);
    if final_due && (now >= plus(root.changed_at, FINAL_FORCED) || !monitoring_open(evaluations)) {
        return Some(RunKind::Final);
    }
    if !root.early_published
        && root.early_attempts < MAX_ATTEMPTS_PER_KIND
        && now < plus(root.changed_at, EARLY_CUTOFF)
        && degraded(evaluations, root.changed_at)
    {
        return Some(RunKind::Early);
    }
    None
}

/// The kind's cross-collection condition, read again under the lease (`_revalidated`). A final attempt uses the
/// forced branch the server took when it wrote the lease, never the worker's own evaluation.
pub fn revalidated(
    kind: RunKind,
    forced: bool,
    changed_at: DateTime,
    evaluations: &[EvaluationSignal],
) -> bool {
    match kind {
        RunKind::Final => forced || !monitoring_open(evaluations),
        RunKind::Early => degraded(evaluations, changed_at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000;
    const CHANGED: i64 = 1_764_547_200_000;

    fn at(minutes: i64) -> DateTime {
        DateTime::from_millis(CHANGED + minutes * MINUTE)
    }

    fn ms(minutes: i64, millis: i64) -> DateTime {
        DateTime::from_millis(CHANGED + minutes * MINUTE + millis)
    }

    fn root() -> RootTiming {
        RootTiming {
            changed_at: at(0),
            early_attempts: 0,
            final_attempts: 0,
            early_published: false,
        }
    }

    fn open() -> EvaluationSignal {
        EvaluationSignal::from_stored("active", None, None)
    }

    fn settled() -> EvaluationSignal {
        EvaluationSignal::from_stored("final", None, None)
    }

    fn flagged(grade: &str, minutes: i64, status: &str) -> EvaluationSignal {
        EvaluationSignal::from_stored(status, Some(grade), Some(at(minutes)))
    }

    #[test]
    fn nothing_is_due_without_a_flag_before_the_final_minimum() {
        assert_eq!(due_kind(&root(), at(5), &[]), None);
        assert_eq!(due_kind(&root(), at(5), &[open()]), None);
        assert_eq!(due_kind(&root(), at(5), &[settled()]), None);
    }

    #[test]
    fn a_likely_or_possibly_flag_makes_the_early_run_due() {
        for grade in ["likely", "possibly"] {
            let evaluations = [open(), flagged(grade, 3, "active")];
            assert_eq!(due_kind(&root(), at(5), &evaluations), Some(RunKind::Early));
            // A settled evaluation keeps its flag.
            assert_eq!(
                due_kind(&root(), at(5), &[flagged(grade, 3, "final")]),
                Some(RunKind::Early)
            );
        }
    }

    #[test]
    fn other_grades_never_trigger_the_early_run() {
        for grade in [
            "expected_effect",
            "unrelated",
            "no_impact",
            "not_enough_data",
            "not_monitored",
            "",
        ] {
            assert_eq!(
                due_kind(&root(), at(5), &[flagged(grade, 3, "active")]),
                None,
                "{grade}"
            );
        }
        // A flag with no time recorded is not known to follow the change.
        let untimed = EvaluationSignal::from_stored("active", Some("likely"), None);
        assert_eq!(due_kind(&root(), at(5), &[untimed]), None);
    }

    #[test]
    fn a_flag_before_the_change_is_ignored_and_one_exactly_at_it_counts() {
        let before = EvaluationSignal::from_stored("active", Some("likely"), Some(ms(0, -1)));
        assert_eq!(due_kind(&root(), at(5), &[before]), None);
        let exactly = EvaluationSignal::from_stored("active", Some("likely"), Some(at(0)));
        assert_eq!(due_kind(&root(), at(5), &[exactly]), Some(RunKind::Early));
    }

    #[test]
    fn the_early_run_stops_exactly_at_its_cutoff() {
        let evaluations = [flagged("likely", 1, "active")];
        assert_eq!(
            due_kind(&root(), ms(45, -1), &evaluations),
            Some(RunKind::Early)
        );
        assert_eq!(due_kind(&root(), at(45), &evaluations), None);
        assert_eq!(due_kind(&root(), at(50), &evaluations), None);
    }

    #[test]
    fn the_early_run_needs_attempts_left_and_no_published_early_run() {
        let evaluations = [flagged("likely", 1, "active")];
        let one_left = RootTiming {
            early_attempts: 1,
            ..root()
        };
        assert_eq!(
            due_kind(&one_left, at(5), &evaluations),
            Some(RunKind::Early)
        );
        let spent = RootTiming {
            early_attempts: 2,
            ..root()
        };
        assert_eq!(due_kind(&spent, at(5), &evaluations), None);
        let published = RootTiming {
            early_published: true,
            ..root()
        };
        assert_eq!(due_kind(&published, at(5), &evaluations), None);
    }

    #[test]
    fn the_final_run_starts_exactly_at_its_minimum_once_monitoring_settled() {
        for evaluations in [vec![], vec![settled()], vec![settled(), settled()]] {
            assert_eq!(due_kind(&root(), ms(60, -1), &evaluations), None);
            assert_eq!(
                due_kind(&root(), at(60), &evaluations),
                Some(RunKind::Final)
            );
        }
    }

    #[test]
    fn an_open_evaluation_holds_the_final_run_until_it_is_forced() {
        let evaluations = [settled(), open()];
        assert_eq!(due_kind(&root(), at(60), &evaluations), None);
        assert_eq!(due_kind(&root(), ms(120, -1), &evaluations), None);
        assert_eq!(
            due_kind(&root(), at(120), &evaluations),
            Some(RunKind::Final)
        );
    }

    #[test]
    fn the_final_run_needs_attempts_left_even_when_forced() {
        let one_left = RootTiming {
            final_attempts: 1,
            ..root()
        };
        assert_eq!(due_kind(&one_left, at(60), &[]), Some(RunKind::Final));
        let spent = RootTiming {
            final_attempts: 2,
            ..root()
        };
        assert_eq!(due_kind(&spent, at(60), &[]), None);
        assert_eq!(due_kind(&spent, at(200), &[open()]), None);
    }

    #[test]
    fn final_wins_when_both_are_due() {
        // With these constants the two windows never overlap, so the order is pinned through the constants
        // themselves, and a flagged change past the final minimum gets the final run.
        let evaluations = [flagged("likely", 1, "final")];
        assert_eq!(
            due_kind(&root(), at(60), &evaluations),
            Some(RunKind::Final)
        );
        assert!(EARLY_CUTOFF < FINAL_MINIMUM && FINAL_MINIMUM < FINAL_FORCED);
    }

    #[test]
    fn revalidation_repeats_each_kind_condition() {
        assert!(revalidated(RunKind::Final, false, at(0), &[settled()]));
        assert!(revalidated(RunKind::Final, false, at(0), &[]));
        assert!(!revalidated(RunKind::Final, false, at(0), &[open()]));
        assert!(revalidated(RunKind::Final, true, at(0), &[open()]));
        assert!(revalidated(
            RunKind::Early,
            false,
            at(0),
            &[flagged("possibly", 0, "active")]
        ));
        assert!(!revalidated(RunKind::Early, true, at(0), &[open()]));
        assert!(!revalidated(
            RunKind::Early,
            false,
            at(0),
            &[EvaluationSignal::from_stored(
                "final",
                Some("likely"),
                Some(ms(0, -1))
            )]
        ));
    }

    #[test]
    fn the_flag_names_match_the_outage_grades() {
        use crate::outage_verdict::Grade;
        assert_eq!(
            DEGRADATION_FLAGS,
            [
                super::super::outage::grade_name(Grade::Likely),
                super::super::outage::grade_name(Grade::Possibly)
            ]
        );
    }
}
