//! Guardian's one-minute tick (`GuardianService` in `services/guardian.py`): recover, exhaust, evaluate, lease,
//! revalidate, commit, execute, finalize, publish.
//!
//! Every root and run mutation is a builder from [`guardian_core::guardian::repository`]; this module never writes
//! its own filter or update. Each publication fence is built from the finalized run itself, never from the root's
//! claim. Attempt execution is behind [`AttemptRunner`].
//!
//! Python decides when a root is due from the monitoring sessions linked to the audit. This backend does not port
//! those sessions, so the trigger reads the change's outage evaluations instead ([`guardian_core::guardian::trigger`]).
//! Python runs the tick inside `monitoring.poll_active`; here it is its own job, [`POLL_JOB`], every minute.
//!
//! Guardian stays dormant unless `GUARDIAN_ENABLED` is set: webhook processing gates root creation
//! ([`ensure_investigation`]) and `serve` gates the tick.

use crate::capture::is_duplicate_key;
use crate::guardian_attempt::{AttemptOutcome, AttemptRunner};
use anyhow::{Context as _, anyhow};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::{FutureExt as _, TryStreamExt as _};
use guardian_core::guardian::contracts::{
    AgentConclusion, ChangeAtom, Conclusion, Evidence, LedgerRow, MAX_REASON_CHARS,
    MAX_ROOT_IMPACTED_DEVICES, MAX_STATUS_REASON_CHARS, ObligationOutcome, RunAnchor, RunBudget,
    RunKind, Validate, Verdict as ContractVerdict, bound_reason, check_pattern, py_space,
};
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::repository::{
    self as repo, ClaimFence, CommittedAttempt, Outcome, RUN_OUTCOME_FIELDS, Update, Write,
};
use guardian_core::guardian::second_opinion::SecondOpinion;
use guardian_core::guardian::trigger::{self, EvaluationSignal, RootTiming};
use guardian_jobs::{Handler, HandlerError};
use guardian_store::documents::guardian::{
    GuardianInvestigation, GuardianResult, GuardianRun, RunState, Verdict,
};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::outage::OutageEvaluation;
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use indexmap::IndexMap;
use mongodb::Collection;
use mongodb::options::ReturnDocument;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// The tick's job kind. Python runs the tick at the end of `monitoring.poll_active`, which this backend does not
/// port, so the tick is scheduled on its own at the same interval.
pub const POLL_JOB: &str = "guardian.poll_due";
pub const POLL_EVERY: Duration = Duration::from_secs(60);

pub const NO_FAILURE_REASON: &str = "The final run recorded no failure reason";
pub const ATTEMPT_FAILED: &str = "The attempt could not be completed: {detail}";
pub const RUN_TOO_LARGE: &str = "The run document exceeded its asserted bound: {detail}";
pub const NO_SUMMARY: &str = "no summary was recorded";
/// `RUN_DOCUMENT_MAX_BYTES`.
pub const RUN_DOCUMENT_MAX_BYTES: usize = 256_000;
pub const MAX_RETENTION_DAYS: i64 = 36_500;

type Result<T> = anyhow::Result<T>;

/// `_retained_until`: the organization's monitoring retention, pinned when a document is written. No organization,
/// or a policy outside 1 to 36,500 days, keeps it one day.
pub fn retained_until(retention_days: Option<i64>, now: DateTime) -> DateTime {
    let days = retention_days
        .filter(|days| (1..=MAX_RETENTION_DAYS).contains(days))
        .unwrap_or(1);
    DateTime::from_millis(now.timestamp_millis() + days * 86_400_000)
}

/// `_status_reason`: the root's completion reason for a published final run, within the status-reason bound.
pub fn status_reason(verdict: &Verdict) -> String {
    let summary = if verdict.summary.trim_matches(py_space).is_empty() {
        NO_SUMMARY.to_string()
    } else {
        bound_reason(&verdict.summary)
    };
    format!(
        "Final run: {} impact, {} coverage. {summary}",
        verdict.peak.as_str(),
        verdict.coverage.as_str()
    )
    .chars()
    .take(MAX_STATUS_REASON_CHARS)
    .collect()
}

/// `GuardianResult.from_verdict`, as Beanie stores it.
pub fn result_document(
    run_id: ObjectId,
    kind: RunKind,
    evaluated_at: DateTime,
    verdict: &Verdict,
) -> Result<Document> {
    let result = GuardianResult {
        run_id,
        run_kind: match kind {
            RunKind::Early => guardian_store::documents::guardian::RunKind::Early,
            RunKind::Final => guardian_store::documents::guardian::RunKind::Final,
        },
        evaluated_at,
        peak: verdict.peak,
        current: verdict.current,
        recovery: verdict.recovery,
        confidence: verdict.confidence,
        coverage: verdict.coverage,
        sources: verdict.sources.clone(),
        impacted_devices: verdict
            .impacted_devices
            .iter()
            .take(MAX_ROOT_IMPACTED_DEVICES)
            .cloned()
            .collect(),
        impacted_device_count: verdict.impacted_devices.len() as i64
            + verdict.impacted_devices_omitted,
        summary: verdict.summary.clone(),
    };
    Ok(bson::to_document(&result)?)
}

fn core_kind(kind: guardian_store::documents::guardian::RunKind) -> RunKind {
    match kind {
        guardian_store::documents::guardian::RunKind::Early => RunKind::Early,
        guardian_store::documents::guardian::RunKind::Final => RunKind::Final,
    }
}

// Executing builders -------------------------------------------------------------------------------------------------

/// Executes one conditional write as `update_one`.
async fn apply(
    collection: &Collection<Document>,
    write: Write,
) -> Result<mongodb::results::UpdateResult> {
    Ok(match write.update {
        Update::Pipeline(stages) => {
            collection
                .update_one(write.filter, stages)
                .upsert(write.upsert)
                .await?
        }
        Update::Document(update) => {
            collection
                .update_one(write.filter, update)
                .upsert(write.upsert)
                .await?
        }
    })
}

/// Executes one conditional write as `find_one_and_update`, returning the document after it.
async fn apply_returning(
    collection: &Collection<Document>,
    write: Write,
) -> mongodb::error::Result<Option<Document>> {
    match write.update {
        Update::Pipeline(stages) => {
            collection
                .find_one_and_update(write.filter, stages)
                .return_document(ReturnDocument::After)
                .await
        }
        Update::Document(update) => {
            collection
                .find_one_and_update(write.filter, update)
                .return_document(ReturnDocument::After)
                .await
        }
    }
}

fn integer(value: Option<&Bson>) -> Option<i64> {
    match value? {
        Bson::Int32(n) => Some(i64::from(*n)),
        Bson::Int64(n) => Some(*n),
        _ => None,
    }
}

// Root creation ------------------------------------------------------------------------------------------------------

/// `GuardianService.ensure`: create this audit's root once. The first check time is a worker hint that every
/// server-time write checks again. A concurrent creation that loses the unique index to another is already done.
pub async fn ensure_investigation(
    store: &Store,
    organization: &Organization,
    audit_id: &str,
    changed_at: DateTime,
    anchor_known: bool,
) -> mongodb::error::Result<()> {
    let now = DateTime::now();
    let write = repo::ensure_investigation(
        organization.id,
        audit_id,
        changed_at,
        anchor_known,
        now,
        Some(retained_until(
            Some(organization.monitoring_retention_days),
            now,
        )),
    );
    let collection = store.raw(GuardianInvestigation::COLLECTION);
    let result = match write.update {
        Update::Document(update) => {
            collection
                .update_one(write.filter, update)
                .upsert(write.upsert)
                .await
        }
        Update::Pipeline(stages) => {
            collection
                .update_one(write.filter, stages)
                .upsert(write.upsert)
                .await
        }
    };
    match result {
        Ok(_) => Ok(()),
        Err(error) if is_duplicate_key(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

// Outcome validation and storage -------------------------------------------------------------------------------------

/// A JSON value as PyMongo stores it: integers at the width the driver picks, everything else as is.
fn json_to_bson(value: &Value) -> Bson {
    match value {
        Value::Null => Bson::Null,
        Value::Bool(b) => Bson::Boolean(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i32::try_from(i).map_or(Bson::Int64(i), Bson::Int32),
            None => Bson::Double(n.as_f64().unwrap_or(f64::NAN)),
        },
        Value::String(s) => Bson::String(s.clone()),
        Value::Array(items) => Bson::Array(items.iter().map(json_to_bson).collect()),
        Value::Object(map) => Bson::Document(
            map.iter()
                .map(|(key, child)| (key.clone(), json_to_bson(child)))
                .collect(),
        ),
    }
}

/// An aware datetime in the contracts' JSON form, as a BSON date (milliseconds, as the driver stores it).
fn date(value: &mut Bson) {
    if let Bson::String(text) = value
        && let Some(moment) = Moment::parse(text)
    {
        *value = Bson::DateTime(DateTime::from_millis(moment.millis()));
    }
}

fn date_at(document: &mut Bson, key: &str) {
    if let Bson::Document(map) = document
        && let Some(value) = map.get_mut(key)
    {
        date(value);
    }
}

/// One validated contract value in stored form: every field written, in the model's order, with its datetimes as
/// BSON dates, as Beanie's encoder writes the Python model.
fn stored<T: serde::Serialize>(name: &str, value: &T) -> std::result::Result<Bson, String> {
    let json = serde_json::to_value(value).map_err(|e| format!("{name}: {e}"))?;
    let mut bson = json_to_bson(&json);
    match name {
        "anchor" => date_at(&mut bson, "changed_at"),
        "as_of" => date(&mut bson),
        "evidence" => {
            if let Bson::Array(items) = &mut bson {
                for item in items {
                    date_at(item, "captured_at");
                    if let Bson::Document(map) = item
                        && let Some(window) = map.get_mut("window")
                    {
                        date_at(window, "start");
                        date_at(window, "end");
                    }
                }
            }
        }
        _ => {}
    }
    Ok(bson)
}

fn parse<T: DeserializeOwned>(name: &str, value: &Value) -> std::result::Result<T, String> {
    serde_json::from_value(value.clone()).map_err(|e| format!("{name}: {e}"))
}

fn checked<T: Validate>(name: &str, value: &T) -> std::result::Result<(), String> {
    value.validate().map_err(|e| format!("{name}: {e}"))
}

fn each<T: Validate>(name: &str, values: &[T]) -> std::result::Result<(), String> {
    values.iter().try_for_each(|value| checked(name, value))
}

/// One run outcome field, validated against its contract and converted to stored form. A name that is not a run
/// outcome field passes through, and the finalization builder refuses it, as in Python.
fn stored_field(name: &str, value: &Value) -> std::result::Result<Bson, String> {
    match name {
        "anchor" => {
            let anchor: Option<RunAnchor> = parse(name, value)?;
            if let Some(anchor) = &anchor {
                checked(name, anchor)?;
            }
            stored(name, &anchor)
        }
        "as_of" => stored(name, &parse::<Option<Moment>>(name, value)?),
        "change" => {
            let atoms: Vec<ChangeAtom> = parse(name, value)?;
            each(name, &atoms)?;
            stored(name, &atoms)
        }
        "evidence" => {
            let evidence: Vec<Evidence> = parse(name, value)?;
            each(name, &evidence)?;
            let numbers: Vec<u64> = evidence
                .iter()
                .map(|item| item.id[1..].parse().unwrap_or(0))
                .collect();
            if numbers.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err("Run evidence is stored in E-id order without duplicates".into());
            }
            stored(name, &evidence)
        }
        "ledger" => {
            let rows: Vec<LedgerRow> = parse(name, value)?;
            each(name, &rows)?;
            stored(name, &rows)
        }
        "obligations" => {
            let outcomes: Vec<ObligationOutcome> = parse(name, value)?;
            each(name, &outcomes)?;
            stored(name, &outcomes)
        }
        "monitoring" | "deployment" => {
            let conclusion: Option<Conclusion> = parse(name, value)?;
            if let Some(conclusion) = &conclusion {
                checked(name, conclusion)?;
            }
            stored(name, &conclusion)
        }
        "rules" => {
            let rules: IndexMap<String, Conclusion> = parse(name, value)?;
            for (plugin, conclusion) in &rules {
                check_pattern("plugin id", plugin).map_err(|e| format!("{name}: {e}"))?;
                checked(name, conclusion)?;
            }
            stored(name, &rules)
        }
        "agent" => {
            let agent: Option<AgentConclusion> = parse(name, value)?;
            if let Some(agent) = &agent {
                checked(name, agent)?;
            }
            stored(name, &agent)
        }
        "verdict" => {
            let verdict: Option<ContractVerdict> = parse(name, value)?;
            if let Some(verdict) = &verdict {
                checked(name, verdict)?;
            }
            stored(name, &verdict)
        }
        "steps" => stored(name, &parse::<Vec<Map<String, Value>>>(name, value)?),
        "second_opinion" => {
            let opinion: Option<SecondOpinion> = parse(name, value)?;
            if let Some(opinion) = &opinion {
                checked(name, opinion)?;
            }
            stored(name, &opinion)
        }
        "budget" => {
            let budget: RunBudget = parse(name, value)?;
            checked(name, &budget)?;
            stored(name, &budget)
        }
        "change_omitted" | "ledger_omitted" | "obligations_omitted" | "steps_omitted" => {
            let count: i64 = parse(name, value)?;
            if count < 0 {
                return Err(format!("{name}: must be greater than or equal to 0"));
            }
            stored(name, &count)
        }
        _ => Ok(json_to_bson(value)),
    }
}

/// `SafeReason`: one non-empty line of at most `MAX_REASON_CHARS` characters without control characters.
fn safe_reason(text: &str) -> bool {
    let count = text.chars().count();
    (1..=MAX_REASON_CHARS).contains(&count) && !text.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
}

/// What finalization stores: the terminal state, the outcome fields in stored form and the failure reason, and the
/// whole run as it will read back, for publication.
#[derive(Debug, Clone)]
pub struct FinalRun {
    pub state: Outcome,
    pub fields: Document,
    pub failure_reason: Option<String>,
    pub run: GuardianRun,
}

/// `_validated`: the whole run as it will be stored, validated and measured before anything is written.
pub fn validated_run(
    committed: &CommittedAttempt,
    outcome: &AttemptOutcome,
    now: DateTime,
) -> std::result::Result<FinalRun, String> {
    let state = if outcome.state == "succeeded" {
        Outcome::Succeeded
    } else {
        Outcome::Failed
    };
    let mut fields = Document::new();
    for (name, value) in &outcome.fields {
        fields.insert(name.clone(), stored_field(name, value)?);
    }
    match (&state, outcome.failure_reason.as_deref()) {
        (Outcome::Failed, None) | (Outcome::Succeeded, Some(_)) => {
            return Err(
                "A failed or abandoned run has a failure reason, and no other run does".into(),
            );
        }
        (Outcome::Failed, Some(reason)) if !safe_reason(reason) => {
            return Err(format!(
                "failure_reason must be one line of 1 to {MAX_REASON_CHARS} characters"
            ));
        }
        _ => {}
    }
    if state == Outcome::Succeeded && matches!(fields.get("verdict"), None | Some(Bson::Null)) {
        return Err("A succeeded run has a verdict".into());
    }
    let mut document = repo::running_run_document(committed, now);
    document.insert(
        "state",
        match state {
            Outcome::Succeeded => "succeeded",
            Outcome::Failed => "failed",
        },
    );
    document.insert("finished_at", now);
    document.insert("failure_reason", outcome.failure_reason.as_deref());
    for (name, value) in &fields {
        if RUN_OUTCOME_FIELDS.contains(&name.as_str()) {
            document.insert(name.clone(), value.clone());
        }
    }
    let size = bson::to_vec(&document).map_err(|e| e.to_string())?.len();
    if size > RUN_DOCUMENT_MAX_BYTES {
        return Err(format!(
            "Guardian run {} serializes to {size} bytes, above the {RUN_DOCUMENT_MAX_BYTES}-byte bound",
            committed.token
        ));
    }
    let run: GuardianRun = bson::from_document(document).map_err(|e| e.to_string())?;
    Ok(FinalRun {
        state,
        fields,
        failure_reason: outcome.failure_reason.clone(),
        run,
    })
}

/// The run a validation failure stores instead: failed, with the reason, and no outcome fields.
fn too_large(detail: &str) -> AttemptOutcome {
    AttemptOutcome {
        state: "failed".into(),
        fields: Map::new(),
        failure_reason: Some(bound_reason(&RUN_TOO_LARGE.replace("{detail}", detail))),
    }
}

// The service --------------------------------------------------------------------------------------------------------

/// The tick, over one store and one attempt runner.
#[derive(Clone)]
pub struct GuardianService {
    store: Store,
    runner: Arc<dyn AttemptRunner>,
}

impl GuardianService {
    pub fn new(store: Store, runner: Arc<dyn AttemptRunner>) -> Self {
        Self { store, runner }
    }

    fn roots(&self) -> Collection<Document> {
        self.store.raw(GuardianInvestigation::COLLECTION)
    }

    fn runs(&self) -> Collection<Document> {
        self.store.raw(GuardianRun::COLLECTION)
    }

    /// `poll_due`: one tick over the candidates the due query selects, longest waiting first. Each root is isolated
    /// from the others: a failure is logged and the next root still runs. Returns how many ticks completed.
    pub async fn poll_due(&self, cancel: &CancellationToken) -> Result<usize> {
        let candidates: Vec<Document> = self
            .roots()
            .find(repo::due_candidates_filter(DateTime::now()))
            .sort(repo::due_sort())
            .limit(repo::DUE_LIMIT)
            .await?
            .try_collect()
            .await?;
        let mut handled = 0;
        for candidate in candidates {
            if cancel.is_cancelled() {
                break;
            }
            let id = candidate.get_object_id("_id").ok();
            let outcome = match bson::from_document::<GuardianInvestigation>(candidate) {
                Ok(root) => self.tick(&root).await,
                Err(error) => Err(anyhow!(error).context("reading the investigation")),
            };
            match outcome {
                Ok(()) => handled += 1,
                Err(error) => {
                    tracing::error!(investigation = ?id, error = format!("{error:#}"), "Guardian tick failed for investigation");
                }
            }
        }
        Ok(handled)
    }

    /// `tick`: one root, in the design's numbered order. Every step checks its own server-time conditions again.
    pub async fn tick(&self, root: &GuardianInvestigation) -> Result<()> {
        let organization = self
            .store
            .collection::<Organization>()
            .find_one(doc! { "_id": root.organization_id })
            .await
            .context("reading the organization")?;
        let retention = organization.as_ref().map(|o| o.monitoring_retention_days);
        if root.claim.is_some() {
            return self.recover(root, retention).await;
        }
        if root.attempts.r#final >= repo::MAX_ATTEMPTS_PER_KIND && root.final_run_id.is_none() {
            return self.exhaust(root).await;
        }
        let evaluations = self.evaluations(root).await?;
        let timing = RootTiming {
            changed_at: root.changed_at,
            early_attempts: root.attempts.early,
            final_attempts: root.attempts.r#final,
            early_published: root.early_run_id.is_some(),
        };
        match trigger::due_kind(&timing, DateTime::now(), &evaluations) {
            None => {
                apply(&self.roots(), repo::nothing_due(root.id)).await?;
                Ok(())
            }
            Some(kind) => self.attempt(root, retention, kind).await,
        }
    }

    /// The outage evaluations of the root's change, as the trigger reads them: through its change group, inside its
    /// organization. No change group means no evaluation yet.
    async fn evaluations(&self, root: &GuardianInvestigation) -> Result<Vec<EvaluationSignal>> {
        let group = self
            .store
            .raw(AuditChangeGroup::COLLECTION)
            .find_one(doc! { "organization_id": root.organization_id, "audit_id": &root.audit_id })
            .projection(doc! { "_id": 1 })
            .await?;
        let Some(group_id) = group.and_then(|g| g.get_object_id("_id").ok()) else {
            return Ok(Vec::new());
        };
        let rows: Vec<Document> = self
            .store
            .raw(OutageEvaluation::COLLECTION)
            .find(doc! { "organization_id": root.organization_id, "change_group_id": group_id })
            .projection(doc! { "status": 1, "flagged": 1, "flagged_at": 1 })
            .await?
            .try_collect()
            .await?;
        Ok(rows
            .iter()
            .map(|row| {
                EvaluationSignal::from_stored(
                    row.get_str("status").unwrap_or_default(),
                    row.get_str("flagged").ok(),
                    row.get_datetime("flagged_at").ok().copied(),
                )
            })
            .collect())
    }

    /// Steps 4 to 10: lease, revalidate, commit, insert the run, execute, finalize and publish.
    async fn attempt(
        &self,
        root: &GuardianInvestigation,
        retention: Option<i64>,
        kind: RunKind,
    ) -> Result<()> {
        let token = ObjectId::new();
        let fence = ClaimFence::new(root.id, token, None)?;
        let Some(leased) =
            apply_returning(&self.roots(), repo::lease(root.id, kind, token)).await?
        else {
            return Ok(());
        };
        // The forced branch is the server's, taken when the lease was written, never the worker's own evaluation.
        let forced = leased
            .get_document("claim")
            .ok()
            .and_then(|claim| claim.get_bool("final_forced").ok())
            .unwrap_or(false);
        let evaluations = self.evaluations(root).await?;
        if !trigger::revalidated(kind, forced, root.changed_at, &evaluations) {
            return self.release(&fence).await;
        }
        // The attempt deadline starts here, just before the commit is sent, so a slow or ambiguous response
        // shortens the usable time instead of extending it past the server-side lease.
        let started = Instant::now();
        let Some(committed) = self.commit(&fence, root, retention, kind).await? else {
            return Ok(());
        };
        let running = repo::running_run_document(&committed, DateTime::now());
        let run: GuardianRun = bson::from_document(running.clone())?;
        match self.runs().insert_one(running).await {
            Ok(_) => {}
            Err(error) if is_duplicate_key(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let outcome = self.execute(root, &run, started).await;
        if let Some(finalized) = self.finalize(&committed, &outcome).await? {
            self.publish(&finalized).await?;
        }
        Ok(())
    }

    /// Consume one attempt. An ambiguous response is resolved by reading the root, never by retrying.
    ///
    /// A definite no-match frees the uncommitted lease, so a later tick proceeds without waiting it out. An
    /// ambiguous response only stops: the update may have applied after all, and the lease's own expiry resolves it.
    async fn commit(
        &self,
        fence: &ClaimFence,
        root: &GuardianInvestigation,
        retention: Option<i64>,
        kind: RunKind,
    ) -> Result<Option<CommittedAttempt>> {
        let write = repo::commit_attempt(fence, kind)?;
        let (claimed, ambiguous) = match apply_returning(&self.roots(), write).await {
            Ok(claimed) => (claimed, false),
            Err(error) => {
                tracing::warn!(%error, token = %fence.token, "Guardian commit response was ambiguous");
                let applied = self
                    .roots()
                    .find_one(repo::commit_applied_filter(fence)?)
                    .await?;
                (applied, true)
            }
        };
        let Some(claimed) = claimed else {
            if !ambiguous {
                self.release(fence).await?;
            }
            return Ok(None);
        };
        let claim = claimed.get_document("claim").ok();
        let attempt = integer(claim.and_then(|c| c.get("attempt")));
        let started_at = claim
            .and_then(|c| c.get_datetime("started_at").ok())
            .copied();
        let (Some(attempt), Some(started_at)) = (attempt, started_at) else {
            return Ok(None);
        };
        Ok(Some(CommittedAttempt {
            token: fence.token,
            organization_id: root.organization_id,
            investigation_id: fence.root_id,
            audit_id: root.audit_id.clone(),
            kind,
            attempt,
            started_at,
            retained_until: Some(retained_until(retention, DateTime::now())),
        }))
    }

    /// `_execute`: the runner's outcome. A runner that panics fails its attempt alone, as an exception does in Python.
    async fn execute(
        &self,
        root: &GuardianInvestigation,
        run: &GuardianRun,
        started: Instant,
    ) -> AttemptOutcome {
        match std::panic::AssertUnwindSafe(self.runner.run(root, run, started))
            .catch_unwind()
            .await
        {
            Ok(outcome) => outcome,
            Err(panic) => {
                let detail = panic
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "the attempt panicked".to_string());
                tracing::error!(token = %run.id, %detail, "Guardian attempt failed");
                AttemptOutcome {
                    state: "failed".into(),
                    fields: Map::new(),
                    failure_reason: Some(bound_reason(
                        &ATTEMPT_FAILED.replace("{detail}", &detail),
                    )),
                }
            }
        }
    }

    /// `_finalize`: validate the whole run and its size, then move it out of `running`. No match means recovery
    /// abandoned it meanwhile, and nothing is published.
    async fn finalize(
        &self,
        committed: &CommittedAttempt,
        outcome: &AttemptOutcome,
    ) -> Result<Option<GuardianRun>> {
        let now = DateTime::now();
        let finalized = match validated_run(committed, outcome, now) {
            Ok(finalized) => finalized,
            Err(detail) => validated_run(committed, &too_large(&detail), now)
                .map_err(|e| anyhow!("the replacement failed run is invalid: {e}"))?,
        };
        let write = repo::finalize_run(
            committed.token,
            finalized.state,
            &finalized.fields,
            finalized.failure_reason.as_deref(),
        )?;
        let result = apply(&self.runs(), write).await?;
        Ok((result.modified_count > 0).then_some(finalized.run))
    }

    /// `_publish`: publish one terminal run behind a fence built from the run itself, never from the root's claim.
    async fn publish(&self, run: &GuardianRun) -> Result<()> {
        let fence = ClaimFence::new(run.investigation_id, run.id, Some(run.attempt))?;
        let kind = core_kind(run.kind);
        let write = match (&run.state, &run.verdict) {
            (RunState::Succeeded, Some(verdict)) => {
                let result = result_document(
                    run.id,
                    kind,
                    run.finished_at.unwrap_or_else(DateTime::now),
                    verdict,
                )?;
                let reason = (kind == RunKind::Final).then(|| status_reason(verdict));
                repo::publish_succeeded_run(&fence, kind, &result, reason.as_deref())?
            }
            _ => repo::publish_failed_run(&fence)?,
        };
        apply(&self.roots(), write).await?;
        Ok(())
    }

    async fn release(&self, fence: &ClaimFence) -> Result<()> {
        apply(&self.roots(), repo::release(fence)?).await?;
        Ok(())
    }

    /// `_recover`: resolve an expired claim while the root still holds its exact token, then stop for this tick.
    async fn recover(&self, root: &GuardianInvestigation, retention: Option<i64>) -> Result<()> {
        let Some(claim) = &root.claim else {
            return Ok(());
        };
        let fence = ClaimFence::new(root.id, claim.token, claim.attempt)?;
        if claim.attempt.is_none() {
            apply(&self.roots(), repo::recover_uncommitted_claim(&fence)?).await?;
            return Ok(());
        }
        if self
            .roots()
            .find_one(repo::expired_committed_claim_filter(&fence)?)
            .await?
            .is_none()
        {
            return Ok(());
        }
        if let Some(run) = self.resolved_run(root, &fence, retention).await? {
            self.publish(&run).await?;
        }
        Ok(())
    }

    /// `_resolved_run`: the committed attempt's terminal run, inserted, marked abandoned, or read back. Two passes
    /// suffice. The read is scoped to the organization and investigation as well as the token.
    async fn resolved_run(
        &self,
        root: &GuardianInvestigation,
        fence: &ClaimFence,
        retention: Option<i64>,
    ) -> Result<Option<GuardianRun>> {
        let Some(claim) = &root.claim else {
            return Ok(None);
        };
        let (Some(attempt), Some(started_at)) = (claim.attempt, claim.started_at) else {
            return Ok(None);
        };
        let scope = repo::claimed_run(fence, root.organization_id)?;
        let committed = CommittedAttempt {
            token: fence.token,
            organization_id: root.organization_id,
            investigation_id: fence.root_id,
            audit_id: root.audit_id.clone(),
            kind: core_kind(claim.kind),
            attempt,
            started_at,
            retained_until: Some(retained_until(retention, DateTime::now())),
        };
        for _pass in 0..2 {
            let Some(run) = self.find_run(&scope).await? else {
                // A duplicate key means another worker inserted it first, which the next pass reads back.
                match self
                    .runs()
                    .insert_one(repo::abandoned_run_document(&committed, DateTime::now()))
                    .await
                {
                    Ok(_) => {}
                    Err(error) if is_duplicate_key(&error) => {}
                    Err(error) => return Err(error.into()),
                }
                continue;
            };
            if run.state != RunState::Running {
                return Ok(Some(run));
            }
            apply(&self.runs(), repo::abandon_running_run(fence.token)).await?;
        }
        self.find_run(&scope).await
    }

    async fn find_run(&self, scope: &Document) -> Result<Option<GuardianRun>> {
        match self.runs().find_one(scope.clone()).await? {
            Some(document) => Ok(Some(bson::from_document(document)?)),
            None => Ok(None),
        }
    }

    /// `_exhaust`: complete a root whose final attempts all failed, with the last final run's own recorded reason.
    async fn exhaust(&self, root: &GuardianInvestigation) -> Result<()> {
        let read = repo::last_failed_final_run(root.id, root.organization_id);
        let runs = self.runs();
        let mut find = runs.find(read.filter).sort(read.sort);
        if let Some(projection) = read.projection {
            find = find.projection(projection);
        }
        let rows: Vec<Document> = find
            .limit(repo::MAX_ATTEMPTS_PER_KIND)
            .await?
            .try_collect()
            .await?;
        let reason = match rows.first().and_then(|row| row.get("failure_reason")) {
            Some(Bson::String(text)) => text.clone(),
            Some(other) => other.to_string(),
            None => NO_FAILURE_REASON.to_string(),
        };
        let write = repo::exhaust_final_attempts(root.id, &bound_reason(&reason))?;
        apply(&self.roots(), write).await?;
        Ok(())
    }
}

/// The `guardian.poll_due` job: one tick over the due roots.
pub fn poll_handler(service: Arc<GuardianService>) -> Handler {
    Arc::new(move |_job, cancel| {
        let service = service.clone();
        async move {
            let handled = service
                .poll_due(&cancel)
                .await
                .map_err(|e| HandlerError::new(format!("{e:#}")))?;
            if handled > 0 {
                tracing::info!(handled, "Guardian investigations ticked");
            }
            Ok(())
        }
        .boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_store::documents::guardian::{Band, Confidence, Coverage, Recovery};
    use serde_json::json;

    fn verdict(summary: &str) -> Verdict {
        Verdict {
            peak: Band::Warning,
            current: Band::None,
            recovery: Recovery::Recovered,
            confidence: Confidence::Low,
            coverage: Coverage::Partial,
            sources: vec!["monitoring".into()],
            summary: summary.into(),
            gaps: vec![],
            impacted_devices: vec![],
            impacted_devices_omitted: 0,
        }
    }

    fn committed() -> CommittedAttempt {
        CommittedAttempt {
            token: ObjectId::new(),
            organization_id: ObjectId::new(),
            investigation_id: ObjectId::new(),
            audit_id: "audit-1".into(),
            kind: RunKind::Final,
            attempt: 1,
            started_at: DateTime::from_millis(1_764_547_200_000),
            retained_until: None,
        }
    }

    fn contract_verdict() -> Value {
        json!({
            "peak": "warning", "current": "none", "recovery": "recovered", "confidence": "low",
            "coverage": "complete", "sources": ["monitoring"], "summary": "One site dropped",
            "gaps": [], "impacted_devices": [], "impacted_devices_omitted": 0,
        })
    }

    fn outcome(state: &str, fields: Value, reason: Option<&str>) -> AttemptOutcome {
        AttemptOutcome {
            state: state.into(),
            fields: fields.as_object().cloned().unwrap_or_default(),
            failure_reason: reason.map(str::to_string),
        }
    }

    #[test]
    fn retention_is_the_policy_within_bounds_else_one_day() {
        let now = DateTime::from_millis(0);
        let day = 86_400_000;
        assert_eq!(retained_until(None, now).timestamp_millis(), day);
        assert_eq!(retained_until(Some(90), now).timestamp_millis(), 90 * day);
        assert_eq!(retained_until(Some(1), now).timestamp_millis(), day);
        assert_eq!(
            retained_until(Some(36_500), now).timestamp_millis(),
            36_500 * day
        );
        for bad in [0, -3, 36_501] {
            assert_eq!(retained_until(Some(bad), now).timestamp_millis(), day);
        }
    }

    #[test]
    fn the_status_reason_names_peak_coverage_and_summary() {
        assert_eq!(
            status_reason(&verdict("One  site\ndropped\u{2003}x\u{1c}")),
            "Final run: warning impact, partial coverage. One site dropped x"
        );
        assert_eq!(
            status_reason(&verdict(" \n ")),
            "Final run: warning impact, partial coverage. no summary was recorded"
        );
        // Python's own result: the summary is bounded to a reason first, so the whole stays under the status bound.
        let long = status_reason(&verdict(&"x".repeat(2_000)));
        assert_eq!(long.chars().count(), 345);
        assert!(long.starts_with("Final run: warning impact, partial coverage. xxx"));
        assert!(long.ends_with("xxxx…"));
    }

    #[test]
    fn a_result_keeps_twenty_devices_and_counts_them_all() {
        let mut v = verdict("s");
        v.impacted_devices = (0..25)
            .map(
                |i| guardian_store::documents::guardian::CompactImpactedDevice {
                    mac: format!("{i:012x}"),
                    site_id: "site".into(),
                    name: String::new(),
                    peak: Band::Warning,
                    current: Band::None,
                },
            )
            .collect();
        v.impacted_devices_omitted = 3;
        let run_id = ObjectId::new();
        let at = DateTime::from_millis(5);
        let result = result_document(run_id, RunKind::Early, at, &v).unwrap();
        let keys: Vec<&str> = result.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "run_id",
                "run_kind",
                "evaluated_at",
                "peak",
                "current",
                "recovery",
                "confidence",
                "coverage",
                "sources",
                "impacted_devices",
                "impacted_device_count",
                "summary"
            ]
        );
        assert_eq!(result.get_array("impacted_devices").unwrap().len(), 20);
        assert_eq!(result.get("impacted_device_count"), Some(&Bson::Int32(28)));
        assert_eq!(result.get_str("run_kind").unwrap(), "early");
        assert_eq!(result.get_datetime("evaluated_at").unwrap(), &at);
    }

    #[test]
    fn a_valid_outcome_is_stored_with_dates_and_python_integer_widths() {
        let fields = json!({
            "anchor": { "changed_at": "2025-12-01T00:00:00.123456Z", "source": "audit" },
            "as_of": "2025-12-01T01:00:00Z",
            "evidence": [{
                "id": "E1", "source": "monitoring", "kind": "service_health", "title": "Site health",
                "captured_at": "2025-12-01T01:00:00Z",
                "window": { "start": "2025-12-01T00:00:00Z", "end": "2025-12-01T01:00:00Z" },
                "collection": "complete", "representation": "full",
            }],
            "verdict": contract_verdict(),
            "change_omitted": 3_000_000_000_i64,
            "budget": { "model_turns": 2 },
        });
        let final_run = validated_run(
            &committed(),
            &outcome("succeeded", fields, None),
            DateTime::now(),
        )
        .unwrap();
        assert_eq!(final_run.state, Outcome::Succeeded);
        let f = &final_run.fields;
        let keys: Vec<&str> = f.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "anchor",
                "as_of",
                "evidence",
                "verdict",
                "change_omitted",
                "budget"
            ]
        );
        assert_eq!(
            f.get_document("anchor")
                .unwrap()
                .get_datetime("changed_at")
                .unwrap(),
            &DateTime::from_millis(1_764_547_200_123)
        );
        assert!(f.get_datetime("as_of").is_ok());
        let evidence = f.get_array("evidence").unwrap()[0].as_document().unwrap();
        assert!(evidence.get_datetime("captured_at").is_ok());
        assert!(
            evidence
                .get_document("window")
                .unwrap()
                .get_datetime("end")
                .is_ok()
        );
        // Defaults are written, as Beanie writes every model field.
        assert_eq!(evidence.get_str("detail").unwrap(), "");
        assert_eq!(f.get("change_omitted"), Some(&Bson::Int64(3_000_000_000)));
        assert_eq!(
            f.get_document("budget").unwrap(),
            &doc! { "model_turns": 2, "mcp_calls": 0, "rule_reads": 0 }
        );
        assert_eq!(final_run.run.state, RunState::Succeeded);
        assert!(final_run.run.verdict.is_some());
    }

    #[test]
    fn an_invalid_outcome_is_refused_with_its_reason() {
        let succeeded_without_verdict = outcome("succeeded", json!({}), None);
        assert_eq!(
            validated_run(&committed(), &succeeded_without_verdict, DateTime::now()).unwrap_err(),
            "A succeeded run has a verdict"
        );
        let failed_without_reason = outcome("failed", json!({}), None);
        assert!(validated_run(&committed(), &failed_without_reason, DateTime::now()).is_err());
        let succeeded_with_reason = outcome(
            "succeeded",
            json!({ "verdict": contract_verdict() }),
            Some("no"),
        );
        assert!(validated_run(&committed(), &succeeded_with_reason, DateTime::now()).is_err());
        let multiline = outcome("failed", json!({}), Some("two\nlines"));
        assert!(validated_run(&committed(), &multiline, DateTime::now()).is_err());
        let mut bad = contract_verdict();
        bad["current"] = json!("critical");
        let disordered = outcome("succeeded", json!({ "verdict": bad }), None);
        assert!(validated_run(&committed(), &disordered, DateTime::now()).is_err());
        let evidence = |id: &str| {
            json!({
                "id": id, "source": "monitoring", "kind": "service_health", "title": "t",
                "captured_at": "2025-12-01T01:00:00Z", "collection": "complete", "representation": "full",
            })
        };
        let unordered = outcome(
            "failed",
            json!({ "evidence": [evidence("E2"), evidence("E1")] }),
            Some("x"),
        );
        assert_eq!(
            validated_run(&committed(), &unordered, DateTime::now()).unwrap_err(),
            "Run evidence is stored in E-id order without duplicates"
        );
        let duplicated = outcome(
            "failed",
            json!({ "evidence": [evidence("E1"), evidence("E1")] }),
            Some("x"),
        );
        assert!(validated_run(&committed(), &duplicated, DateTime::now()).is_err());
        let ordered = outcome(
            "failed",
            json!({ "evidence": [evidence("E1"), evidence("E3")] }),
            Some("x"),
        );
        assert!(validated_run(&committed(), &ordered, DateTime::now()).is_ok());
        let negative = outcome("failed", json!({ "steps_omitted": -1 }), Some("x"));
        assert!(validated_run(&committed(), &negative, DateTime::now()).is_err());
        let bad_plugin = outcome("failed", json!({ "rules": { "Bad": {} } }), Some("x"));
        assert!(validated_run(&committed(), &bad_plugin, DateTime::now()).is_err());
    }

    #[test]
    fn a_second_opinion_is_checked_and_stored_with_the_run() {
        let opinion = json!({
            "state": "disagreed", "model": "gemma",
            "fields": [{ "field": "peak_impact", "agent": "info", "decision": "warning", "score": 0.97 }],
        });
        let stored = outcome(
            "succeeded",
            json!({ "verdict": contract_verdict(), "second_opinion": opinion }),
            None,
        );
        let final_run = validated_run(&committed(), &stored, DateTime::now()).unwrap();
        let document = final_run.run.second_opinion.expect("the opinion is stored");
        assert_eq!(document.get_str("state").unwrap(), "disagreed");
        let mut lying = opinion.clone();
        lying["state"] = json!("agreed");
        let refused = outcome(
            "succeeded",
            json!({ "verdict": contract_verdict(), "second_opinion": lying }),
            None,
        );
        assert!(validated_run(&committed(), &refused, DateTime::now()).is_err());
    }

    #[test]
    fn an_oversized_run_is_refused_with_its_size() {
        let steps: Vec<Value> = (0..300)
            .map(|_| json!({ "text": "y".repeat(1_000) }))
            .collect();
        let big = outcome("failed", json!({ "steps": steps }), Some("x"));
        let error = validated_run(&committed(), &big, DateTime::now()).unwrap_err();
        assert!(
            error.contains("bytes, above the 256000-byte bound"),
            "{error}"
        );
        let replacement = too_large(&error);
        assert!(
            replacement
                .failure_reason
                .as_deref()
                .unwrap()
                .starts_with("The run document exceeded its asserted bound: Guardian run ")
        );
        assert!(validated_run(&committed(), &replacement, DateTime::now()).is_ok());
    }
}
