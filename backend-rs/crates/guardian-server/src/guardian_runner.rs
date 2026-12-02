//! `GuardianService._execute` (`services/guardian.py`): one committed attempt, from loading its inputs to the run
//! fields the tick finalizes.
//!
//! Inputs are loaded at the attempt's own evidence instant, the tools are built for the attempt and dropped with it,
//! and an attempt that cannot load its inputs fails alone with the reason; the root retries.

use crate::config::Settings;
use crate::guardian_inputs::{load_attempt_inputs, moment};
use crate::guardian_tools::guardian_tools;
use crate::mist::MistEndpoint;
use bson::{DateTime, doc};
use guardian_core::guardian::attempt::{
    AttemptOutcome, RunFields, attempt_failed, execute_attempt,
};
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::guardian::GuardianInvestigation;
use guardian_store::documents::organization::Organization;
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::Instant;

/// Everything one attempt needs beyond the root it runs for.
#[derive(Clone)]
pub struct GuardianAttempts {
    pub store: Store,
    pub settings: Arc<Settings>,
    pub vault: Vault,
    pub mist: MistEndpoint,
}

impl GuardianAttempts {
    /// Run one committed attempt. `started` is the instant taken just before the attempt commit was sent, from which
    /// the phase deadlines count.
    pub async fn attempt(&self, root: &GuardianInvestigation, started: Instant) -> AttemptOutcome {
        let as_of = DateTime::now();
        match self.execute(root, started, as_of).await {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::error!(audit = %root.audit_id, "Guardian attempt failed: {error:#}");
                AttemptOutcome::Failed(attempt_failed(error))
            }
        }
    }

    async fn execute(
        &self,
        root: &GuardianInvestigation,
        started: Instant,
        as_of: DateTime,
    ) -> anyhow::Result<AttemptOutcome> {
        let organization = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": root.organization_id })
            .await?;
        let inputs = load_attempt_inputs(&self.store, root, organization.as_ref(), as_of).await?;
        let tools = guardian_tools(
            &self.store,
            &self.settings,
            &self.vault,
            organization.as_ref(),
            self.mist.base_url_override.as_deref(),
        )
        .await;
        // The clock counts from the commit, so the deadlines are offsets from zero.
        let clock = Arc::new(move || started.elapsed().as_secs_f64());
        Ok(execute_attempt(&inputs, tools, moment(as_of), 0.0, clock).await)
    }
}

/// A succeeded attempt's run outcome fields in the JSON form the core contracts write, in stored order.
pub fn stored_fields(fields: &RunFields) -> Map<String, Value> {
    match serde_json::to_value(fields) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

/// The tick's seam: a succeeded attempt hands over its stored fields, a failed one its reason.
#[async_trait::async_trait]
impl crate::guardian_attempt::AttemptRunner for GuardianAttempts {
    async fn run(
        &self,
        root: &GuardianInvestigation,
        _run: &guardian_store::documents::guardian::GuardianRun,
        started: Instant,
    ) -> crate::guardian_attempt::AttemptOutcome {
        match self.attempt(root, started).await {
            AttemptOutcome::Succeeded(fields) => crate::guardian_attempt::AttemptOutcome {
                state: "succeeded".into(),
                fields: stored_fields(&fields),
                failure_reason: None,
            },
            AttemptOutcome::Failed(reason) => crate::guardian_attempt::AttemptOutcome {
                state: "failed".into(),
                fields: Map::new(),
                failure_reason: Some(reason),
            },
        }
    }
}
