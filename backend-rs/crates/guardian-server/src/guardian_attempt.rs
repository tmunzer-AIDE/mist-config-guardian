//! The seam between Guardian's tick (`crate::guardian_service`) and one attempt's execution.
//!
//! Python's tick calls `load_attempt_inputs` and `execute_attempt` (`services/guardian.py`) directly. Here the tick
//! calls an [`AttemptRunner`], so attempt execution lives on its own and the tick is tested with a scripted one.

use async_trait::async_trait;
use guardian_store::documents::guardian::{GuardianInvestigation, GuardianRun};
use serde_json::{Map, Value};
use std::time::Instant;

/// `AttemptOutcome`: one attempt's terminal state and the run fields it produced, ready for finalization.
///
/// `state` is `succeeded` or anything else, which the tick stores as `failed`. `fields` are run outcome fields
/// (`guardian_core::guardian::repository::RUN_OUTCOME_FIELDS`) in the JSON form the core contracts serialize to;
/// the tick validates them and stores datetimes as BSON dates. A failed outcome carries its bounded reason.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AttemptOutcome {
    pub state: String,
    pub fields: Map<String, Value>,
    pub failure_reason: Option<String>,
}

/// Executes one committed attempt. It never fails: whatever goes wrong becomes a failed outcome with its reason.
///
/// `root` is the investigation as the tick read it, `run` the running run the tick inserted after the commit (its
/// `_id` is the claim token, `started_at` and `deadline_at` the server's), and `started` the local monotonic instant
/// taken just before the commit was sent, from which the attempt's phase deadlines count.
#[async_trait]
pub trait AttemptRunner: Send + Sync {
    async fn run(
        &self,
        root: &GuardianInvestigation,
        run: &GuardianRun,
        started: Instant,
    ) -> AttemptOutcome;
}
