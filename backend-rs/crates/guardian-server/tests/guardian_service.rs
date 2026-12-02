//! Guardian's tick against MongoDB with a scripted attempt runner: the trigger read from outage evaluations,
//! leases, commits, finalization and publication, recovery, exhaustion, retention and root creation from webhook
//! processing. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB. Each test uses its own database.

use async_trait::async_trait;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::canonical::HashKey;
use guardian_core::guardian::repository::{self as repo, ABANDONED_REASON};
use guardian_core::vault::{MIST_CREDENTIAL_CONTEXT, Vault, webhook_payload_context};
use guardian_server::guardian_attempt::{AttemptOutcome, AttemptRunner};
use guardian_server::guardian_retention::maintain_guardian_retention;
use guardian_server::guardian_service::{
    GuardianService, NO_FAILURE_REASON, POLL_JOB, ensure_investigation,
};
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_store::Store;
use guardian_store::documents::guardian::{
    GuardianInvestigation, GuardianRun, RootStatus, RunKind, RunState,
};
use guardian_store::documents::organization::Organization;
use mongodb::Collection;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const MINUTE: i64 = 60_000;

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    let digest = test.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let name = format!("guardian_service_test_{digest:016x}");
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

fn roots(store: &Store) -> Collection<Document> {
    store.raw("guardian_investigations")
}

fn runs(store: &Store) -> Collection<Document> {
    store.raw("guardian_runs")
}

fn ago(minutes: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() - minutes * MINUTE)
}

fn after(at: DateTime, minutes: i64) -> DateTime {
    DateTime::from_millis(at.timestamp_millis() + minutes * MINUTE)
}

/// Milliseconds from now until `at`.
fn from_now(at: DateTime) -> i64 {
    at.timestamp_millis() - DateTime::now().timestamp_millis()
}

async fn organization(store: &Store, retention_days: i64) -> Organization {
    let vault = Vault::new("guardian-service-test-key-not-a-secret");
    let organization: Organization = bson::from_document(doc! {
        "_id": ObjectId::new(), "mist_org_id": "8a3e5f2c-1b2d-4c3e-9f40-0000000000cc", "name": "Guardian",
        "status": "verified", "monitoring_retention_days": retention_days,
        "encrypted_service_token": vault.encrypt_for_context("token-not-a-secret", MIST_CREDENTIAL_CONTEXT).unwrap(),
        "service_token_last_four": "cret",
    })
    .unwrap();
    store
        .collection::<Organization>()
        .insert_one(&organization)
        .await
        .unwrap();
    organization
}

async fn root(store: &Store, id: ObjectId) -> GuardianInvestigation {
    store
        .collection::<GuardianInvestigation>()
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap()
}

async fn all_runs(store: &Store) -> Vec<GuardianRun> {
    use futures_util::TryStreamExt;
    store
        .collection::<GuardianRun>()
        .find(doc! {})
        .sort(doc! { "kind": 1, "attempt": 1 })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

/// A root for a change `minutes` ago, created as webhook processing creates it and made due now.
async fn due_root(
    store: &Store,
    organization: &Organization,
    audit: &str,
    minutes: i64,
) -> ObjectId {
    ensure_investigation(store, organization, audit, ago(minutes), true)
        .await
        .unwrap();
    let id = roots(store)
        .find_one(doc! { "organization_id": organization.id, "audit_id": audit })
        .await
        .unwrap()
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    make_due(store, id).await;
    id
}

async fn make_due(store: &Store, id: ObjectId) {
    roots(store)
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "next_check_at": ago(1) } },
        )
        .await
        .unwrap();
}

/// The audit's change group, made once.
async fn change_group(store: &Store, organization: ObjectId, audit: &str) -> ObjectId {
    let groups = store.raw("audit_change_groups");
    if let Some(group) = groups
        .find_one(doc! { "organization_id": organization, "audit_id": audit })
        .await
        .unwrap()
    {
        return group.get_object_id("_id").unwrap();
    }
    let id = ObjectId::new();
    groups
        .insert_one(doc! { "_id": id, "organization_id": organization, "audit_id": audit, "receipt_ids": [] })
        .await
        .unwrap();
    id
}

/// One outage evaluation of the audit's change at one site.
async fn evaluation(
    store: &Store,
    organization: ObjectId,
    audit: &str,
    status: &str,
    flagged: Option<(&str, DateTime)>,
) {
    let group = change_group(store, organization, audit).await;
    store
        .raw("outage_evaluations")
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": organization, "change_group_id": group, "audit_id": audit,
            "site_id": ObjectId::new().to_hex(), "status": status, "checks": 1, "next_check_at": DateTime::now(),
            "pushed_at": Bson::Null, "devices": [], "scope": [], "verdict": Bson::Null,
            "flagged": flagged.map(|(grade, _)| grade), "flagged_at": flagged.map(|(_, at)| at),
            "recovered_at": Bson::Null, "last_error": Bson::Null,
            "created_at": DateTime::now(), "updated_at": DateTime::now(),
        })
        .await
        .unwrap();
}

fn verdict() -> Value {
    json!({
        "peak": "warning", "current": "none", "recovery": "recovered", "confidence": "low",
        "coverage": "complete", "sources": ["monitoring"], "summary": "One site dropped",
        "gaps": [], "impacted_devices": [], "impacted_devices_omitted": 0,
    })
}

fn succeeded() -> AttemptOutcome {
    AttemptOutcome {
        state: "succeeded".into(),
        fields: json!({
            "as_of": "2025-12-01T01:00:00Z",
            "verdict": verdict(),
            "budget": { "model_turns": 1, "mcp_calls": 0, "rule_reads": 2 },
        })
        .as_object()
        .cloned()
        .unwrap(),
        failure_reason: None,
    }
}

fn failed(reason: &str) -> AttemptOutcome {
    AttemptOutcome {
        state: "failed".into(),
        fields: Default::default(),
        failure_reason: Some(reason.into()),
    }
}

/// What the scripted runner does for one attempt.
enum Step {
    Return(AttemptOutcome),
    Panic,
    /// Recovery marks the run abandoned while it executes, but has not published it yet; the attempt then returns
    /// this.
    AbandonedMeanwhile(AttemptOutcome),
}

/// A runner that plays a script, one step per attempt, and records what it was asked to run.
struct Scripted {
    store: Store,
    steps: Mutex<VecDeque<Step>>,
    calls: Mutex<Vec<(ObjectId, ObjectId, RunKind, i64)>>,
}

impl Scripted {
    fn new(store: &Store, steps: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
            steps: Mutex::new(steps.into()),
            calls: Mutex::default(),
        })
    }

    fn calls(&self) -> Vec<(ObjectId, ObjectId, RunKind, i64)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl AttemptRunner for Scripted {
    async fn run(
        &self,
        root: &GuardianInvestigation,
        run: &GuardianRun,
        _started: Instant,
    ) -> AttemptOutcome {
        self.calls
            .lock()
            .unwrap()
            .push((root.id, run.id, run.kind, run.attempt));
        assert_eq!(run.state, RunState::Running);
        let step = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("the script has a step for every attempt");
        match step {
            Step::Return(outcome) => outcome,
            Step::Panic => panic!("the scripted attempt broke"),
            Step::AbandonedMeanwhile(outcome) => {
                runs(&self.store)
                    .update_one(
                        doc! { "_id": run.id },
                        doc! { "$set": { "state": "abandoned", "failure_reason": ABANDONED_REASON, "finished_at": DateTime::now() } },
                    )
                    .await
                    .unwrap();
                outcome
            }
        }
    }
}

async fn poll(store: &Store, runner: &Arc<Scripted>) -> usize {
    GuardianService::new(store.clone(), runner.clone())
        .poll_due(&CancellationToken::new())
        .await
        .unwrap()
}

// ---------- the trigger ----------

#[tokio::test]
async fn a_root_with_nothing_due_waits_another_minute() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "quiet", 5).await;
    // A flag before the change, a grade that is not a degradation and another organization's flag change nothing.
    evaluation(&store, org.id, "quiet", "active", Some(("likely", ago(6)))).await;
    evaluation(
        &store,
        org.id,
        "quiet",
        "active",
        Some(("unrelated", ago(4))),
    )
    .await;
    let other = ObjectId::new();
    evaluation(&store, other, "quiet", "active", Some(("likely", ago(4)))).await;
    let runner = Scripted::new(&store, vec![]);
    assert_eq!(poll(&store, &runner).await, 1);
    assert!(runner.calls().is_empty());
    let waited = root(&store, id).await;
    assert_eq!(waited.status, RootStatus::Waiting);
    assert_eq!((waited.attempts.early, waited.attempts.r#final), (0, 0));
    assert!(waited.claim.is_none());
    let wait = from_now(waited.next_check_at.unwrap());
    assert!((50_000..=61_000).contains(&wait), "{wait}");
    // Not due again until then.
    assert_eq!(poll(&store, &runner).await, 0);
    assert!(all_runs(&store).await.is_empty());
}

#[tokio::test]
async fn a_flagged_change_gets_an_early_run_that_is_published_and_keeps_waiting() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let changed = ago(10);
    ensure_investigation(&store, &org, "flagged", changed, true)
        .await
        .unwrap();
    let id = roots(&store)
        .find_one(doc! { "audit_id": "flagged" })
        .await
        .unwrap()
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    make_due(&store, id).await;
    evaluation(&store, org.id, "flagged", "final", None).await;
    evaluation(
        &store,
        org.id,
        "flagged",
        "active",
        Some(("possibly", after(changed, 5))),
    )
    .await;
    let runner = Scripted::new(&store, vec![Step::Return(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 1);

    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].0, calls[0].2, calls[0].3),
        (id, RunKind::Early, 1)
    );
    let runs = all_runs(&store).await;
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run.id, calls[0].1);
    assert_eq!(run.state, RunState::Succeeded);
    assert_eq!(run.failure_reason, None);
    assert!(run.finished_at.is_some());
    assert_eq!(run.verdict.as_ref().unwrap().summary, "One site dropped");
    assert_eq!(run.budget.rule_reads, 2);
    // Stored as a date, from the contract's text.
    assert_eq!(
        run.as_of.unwrap(),
        DateTime::parse_rfc3339_str("2025-12-01T01:00:00Z").unwrap()
    );
    // The run's retention is the organization's monitoring retention.
    let kept = from_now(run.retained_until.unwrap());
    assert!(
        (29 * 1440 * MINUTE..=30 * 1440 * MINUTE).contains(&kept),
        "{kept}"
    );

    let published = root(&store, id).await;
    assert_eq!(published.status, RootStatus::Waiting);
    assert_eq!(published.status_reason, None);
    assert_eq!(published.early_run_id, Some(run.id));
    assert_eq!(published.final_run_id, None);
    assert!(published.claim.is_none());
    assert_eq!(published.attempts.early, 1);
    let result = published.result.unwrap();
    assert_eq!(result.run_id, run.id);
    assert_eq!(result.run_kind, RunKind::Early);
    assert_eq!(result.summary, "One site dropped");
    assert_eq!(result.impacted_device_count, 0);
    let wait = from_now(published.next_check_at.unwrap());
    assert!((50_000..=61_000).contains(&wait), "{wait}");

    // Published, the early run is never due again: the root just waits another minute.
    make_due(&store, id).await;
    assert_eq!(poll(&store, &runner).await, 1);
    assert_eq!(runner.calls().len(), 1);
    let waited = root(&store, id).await;
    assert!(waited.claim.is_none());
    let wait = from_now(waited.next_check_at.unwrap());
    assert!((50_000..=61_000).contains(&wait), "{wait}");
}

#[tokio::test]
async fn the_final_run_waits_for_monitoring_to_settle_then_completes_the_root() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "settling", 61).await;
    evaluation(&store, org.id, "settling", "final", None).await;
    evaluation(&store, org.id, "settling", "active", None).await;
    let runner = Scripted::new(&store, vec![Step::Return(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 1);
    assert!(runner.calls().is_empty(), "an evaluation is still active");

    store
        .raw("outage_evaluations")
        .update_many(doc! {}, doc! { "$set": { "status": "final" } })
        .await
        .unwrap();
    make_due(&store, id).await;
    assert_eq!(poll(&store, &runner).await, 1);
    let calls = runner.calls();
    assert_eq!((calls[0].2, calls[0].3), (RunKind::Final, 1));
    let done = root(&store, id).await;
    assert_eq!(done.status, RootStatus::Done);
    assert_eq!(
        done.status_reason.as_deref(),
        Some("Final run: warning impact, complete coverage. One site dropped")
    );
    assert_eq!(done.final_run_id, Some(calls[0].1));
    assert_eq!(done.next_check_at, None);
    assert_eq!(done.result.unwrap().run_kind, RunKind::Final);
    // A completed root is never a candidate again.
    roots(&store)
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "next_check_at": ago(1) } },
        )
        .await
        .unwrap();
    assert_eq!(poll(&store, &runner).await, 0);
}

#[tokio::test]
async fn the_final_run_is_forced_two_hours_after_the_change() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let held = due_root(&store, &org, "held", 119).await;
    let forced = due_root(&store, &org, "forced", 121).await;
    for audit in ["held", "forced"] {
        evaluation(&store, org.id, audit, "active", None).await;
    }
    let runner = Scripted::new(&store, vec![Step::Return(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 2);
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!((calls[0].0, calls[0].2), (forced, RunKind::Final));
    assert_eq!(root(&store, forced).await.status, RootStatus::Done);
    assert_eq!(root(&store, held).await.status, RootStatus::Waiting);
    assert_eq!(root(&store, held).await.attempts.r#final, 0);
}

#[tokio::test]
async fn a_change_with_no_change_group_yet_runs_its_final_run_at_the_minimum() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let early = due_root(&store, &org, "ungrouped-early", 59).await;
    let late = due_root(&store, &org, "ungrouped", 60).await;
    let runner = Scripted::new(&store, vec![Step::Return(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 2);
    let calls = runner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, late);
    assert_eq!(root(&store, early).await.attempts.r#final, 0);
}

// ---------- failures and exhaustion ----------

#[tokio::test]
async fn failed_final_runs_are_retried_once_then_exhaust_the_root_with_the_last_reason() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "failing", 65).await;
    let runner = Scripted::new(
        &store,
        vec![
            Step::Return(failed("The first read timed out")),
            Step::Return(failed("The second read timed out")),
        ],
    );
    assert_eq!(poll(&store, &runner).await, 1);
    let waiting = root(&store, id).await;
    assert_eq!(waiting.status, RootStatus::Waiting);
    assert_eq!(waiting.attempts.r#final, 1);
    assert!(waiting.claim.is_none());
    assert_eq!(waiting.final_run_id, None);
    assert_eq!(waiting.result, None);
    let wait = from_now(waiting.next_check_at.unwrap());
    assert!((50_000..=61_000).contains(&wait), "{wait}");

    make_due(&store, id).await;
    assert_eq!(poll(&store, &runner).await, 1);
    assert_eq!(root(&store, id).await.attempts.r#final, 2);
    let runs = all_runs(&store).await;
    assert_eq!(runs.len(), 2);
    assert!(runs.iter().all(|r| r.state == RunState::Failed));
    assert_eq!(
        runs[1].failure_reason.as_deref(),
        Some("The second read timed out")
    );

    make_due(&store, id).await;
    assert_eq!(poll(&store, &runner).await, 1);
    assert_eq!(runner.calls().len(), 2);
    let exhausted = root(&store, id).await;
    assert_eq!(exhausted.status, RootStatus::Done);
    assert_eq!(
        exhausted.status_reason.as_deref(),
        Some("Final run failed after 2 attempts: The second read timed out")
    );
    assert_eq!(exhausted.next_check_at, None);
}

#[tokio::test]
async fn a_failed_run_that_carries_a_verdict_is_still_published_as_failed() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "failed-with-verdict", 65).await;
    let mut outcome = failed("The agent gave up");
    outcome.fields = succeeded().fields;
    let runner = Scripted::new(&store, vec![Step::Return(outcome)]);
    assert_eq!(poll(&store, &runner).await, 1);
    let runs = all_runs(&store).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].state, RunState::Failed);
    let waiting = root(&store, id).await;
    assert_eq!(waiting.status, RootStatus::Waiting);
    assert_eq!(waiting.attempts.r#final, 1);
    assert_eq!(waiting.final_run_id, None);
    assert_eq!(waiting.result, None);
    assert_eq!(waiting.status_reason, None);
}

#[tokio::test]
async fn exhaustion_without_a_recorded_reason_says_so() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "lost", 90).await;
    roots(&store)
        .update_one(doc! { "_id": id }, doc! { "$set": { "attempts.final": 2 } })
        .await
        .unwrap();
    let runner = Scripted::new(&store, vec![]);
    assert_eq!(poll(&store, &runner).await, 1);
    let exhausted = root(&store, id).await;
    assert_eq!(exhausted.status, RootStatus::Done);
    assert_eq!(
        exhausted.status_reason.unwrap(),
        format!("Final run failed after 2 attempts: {NO_FAILURE_REASON}")
    );
}

#[tokio::test]
async fn an_invalid_or_oversized_outcome_fails_its_run_with_the_bound_reason() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let invalid = due_root(&store, &org, "invalid", 61).await;
    let mut no_verdict = succeeded();
    no_verdict.fields.remove("verdict");
    let runner = Scripted::new(&store, vec![Step::Return(no_verdict)]);
    assert_eq!(poll(&store, &runner).await, 1);
    let run = &all_runs(&store).await[0];
    assert_eq!(run.state, RunState::Failed);
    assert_eq!(
        run.failure_reason.as_deref(),
        Some("The run document exceeded its asserted bound: A succeeded run has a verdict")
    );
    assert!(run.verdict.is_none() && run.as_of.is_none());
    let waiting = root(&store, invalid).await;
    assert_eq!(waiting.status, RootStatus::Waiting);
    assert_eq!(waiting.final_run_id, None);

    runs(&store).delete_many(doc! {}).await.unwrap();
    let oversized = due_root(&store, &org, "oversized", 61).await;
    let mut big = succeeded();
    big.fields.insert(
        "steps".into(),
        Value::Array(
            (0..300)
                .map(|_| json!({ "text": "y".repeat(1_000) }))
                .collect(),
        ),
    );
    let runner = Scripted::new(&store, vec![Step::Return(big)]);
    // The other root is not due yet: its failed attempt pushed its next check out.
    assert_eq!(poll(&store, &runner).await, 1);
    let run = &all_runs(&store).await[0];
    assert_eq!(run.investigation_id, oversized);
    assert_eq!(run.state, RunState::Failed);
    let reason = run.failure_reason.as_deref().unwrap();
    assert!(
        reason.starts_with(&format!(
            "The run document exceeded its asserted bound: Guardian run {} serializes to ",
            run.id
        )),
        "{reason}"
    );
    assert!(
        reason.ends_with("bytes, above the 256000-byte bound"),
        "{reason}"
    );
    assert!(run.steps.is_empty());
}

#[tokio::test]
async fn a_runner_that_panics_fails_its_attempt_alone() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let broken = due_root(&store, &org, "broken", 61).await;
    let fine = due_root(&store, &org, "fine", 62).await;
    // The longest-waiting root runs first.
    roots(&store)
        .update_one(
            doc! { "_id": broken },
            doc! { "$set": { "next_check_at": ago(3) } },
        )
        .await
        .unwrap();
    let runner = Scripted::new(&store, vec![Step::Panic, Step::Return(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 2);
    let runs = all_runs(&store).await;
    let broken_run = runs.iter().find(|r| r.investigation_id == broken).unwrap();
    assert_eq!(broken_run.state, RunState::Failed);
    assert_eq!(
        broken_run.failure_reason.as_deref(),
        Some("The attempt could not be completed: the scripted attempt broke")
    );
    assert_eq!(root(&store, broken).await.status, RootStatus::Waiting);
    assert_eq!(root(&store, fine).await.status, RootStatus::Done);
}

#[tokio::test]
async fn a_run_abandoned_while_it_executed_is_neither_finalized_nor_published() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "slow", 61).await;
    let runner = Scripted::new(&store, vec![Step::AbandonedMeanwhile(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 1);
    let run = &all_runs(&store).await[0];
    assert_eq!(run.state, RunState::Abandoned);
    assert!(run.verdict.is_none());
    let waiting = root(&store, id).await;
    assert_eq!(waiting.status, RootStatus::Waiting);
    assert_eq!(waiting.final_run_id, None);
    assert_eq!(waiting.result, None);
    // The claim is left for recovery to publish the abandoned run with.
    assert_eq!(waiting.claim.unwrap().token, run.id);
}

// ---------- recovery ----------

/// Puts a claim on the root as a worker that stopped would have left it, already expired.
async fn stale_claim(store: &Store, id: ObjectId, kind: &str, attempt: Option<i32>) -> ObjectId {
    let token = ObjectId::new();
    let mut set = doc! {
        "claim": {
            "token": token, "kind": kind, "lease_until": ago(1), "attempt": attempt,
            "started_at": attempt.map(|_| ago(6)), "final_forced": false,
        },
        "next_check_at": ago(2),
    };
    if let Some(attempt) = attempt {
        set.insert(format!("attempts.{kind}"), attempt);
    }
    roots(store)
        .update_one(doc! { "_id": id }, doc! { "$set": set })
        .await
        .unwrap();
    token
}

#[tokio::test]
async fn an_expired_uncommitted_claim_is_cleared_and_nothing_else_happens() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "uncommitted", 61).await;
    stale_claim(&store, id, "final", None).await;
    let runner = Scripted::new(&store, vec![]);
    assert_eq!(poll(&store, &runner).await, 1);
    let cleared = root(&store, id).await;
    assert!(cleared.claim.is_none());
    assert_eq!(cleared.attempts.r#final, 0);
    assert!(all_runs(&store).await.is_empty());
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn a_live_claim_is_left_to_its_worker() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "live", 61).await;
    stale_claim(&store, id, "final", Some(1)).await;
    roots(&store)
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "claim.lease_until": after(DateTime::now(), 4) } },
        )
        .await
        .unwrap();
    let runner = Scripted::new(&store, vec![]);
    // Not a candidate while its lease holds.
    assert_eq!(poll(&store, &runner).await, 0);
    assert!(root(&store, id).await.claim.is_some());
}

#[tokio::test]
async fn an_expired_committed_claim_without_a_run_is_recorded_abandoned() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 7).await;
    let id = due_root(&store, &org, "crashed", 61).await;
    let token = stale_claim(&store, id, "final", Some(1)).await;
    let runner = Scripted::new(&store, vec![]);
    assert_eq!(poll(&store, &runner).await, 1);
    let runs = all_runs(&store).await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].id, token);
    assert_eq!(runs[0].state, RunState::Abandoned);
    assert_eq!(runs[0].failure_reason.as_deref(), Some(ABANDONED_REASON));
    let kept = from_now(runs[0].retained_until.unwrap());
    assert!(
        (6 * 1440 * MINUTE..=7 * 1440 * MINUTE).contains(&kept),
        "{kept}"
    );
    let recovered = root(&store, id).await;
    assert!(recovered.claim.is_none());
    assert_eq!(recovered.attempts.r#final, 1);
    assert_eq!(recovered.status, RootStatus::Waiting);
    assert!(runner.calls().is_empty());

    // The next due tick runs the second final attempt.
    make_due(&store, id).await;
    let runner = Scripted::new(&store, vec![Step::Return(succeeded())]);
    assert_eq!(poll(&store, &runner).await, 1);
    assert_eq!(runner.calls()[0].3, 2);
    assert_eq!(root(&store, id).await.status, RootStatus::Done);
}

#[tokio::test]
async fn an_expired_committed_claim_with_a_running_run_abandons_it() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "hung", 61).await;
    let token = stale_claim(&store, id, "final", Some(1)).await;
    let attempt = repo::CommittedAttempt {
        token,
        organization_id: org.id,
        investigation_id: id,
        audit_id: "hung".into(),
        kind: guardian_core::guardian::contracts::RunKind::Final,
        attempt: 1,
        started_at: ago(6),
        retained_until: None,
    };
    runs(&store)
        .insert_one(repo::running_run_document(&attempt, ago(6)))
        .await
        .unwrap();
    let runner = Scripted::new(&store, vec![]);
    assert_eq!(poll(&store, &runner).await, 1);
    let run = &all_runs(&store).await[0];
    assert_eq!(run.state, RunState::Abandoned);
    assert_eq!(run.failure_reason.as_deref(), Some(ABANDONED_REASON));
    assert!(root(&store, id).await.claim.is_none());
}

#[tokio::test]
async fn an_expired_committed_claim_with_a_finished_run_publishes_it() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let id = due_root(&store, &org, "unpublished", 61).await;
    let token = stale_claim(&store, id, "early", Some(1)).await;
    let attempt = repo::CommittedAttempt {
        token,
        organization_id: org.id,
        investigation_id: id,
        audit_id: "unpublished".into(),
        kind: guardian_core::guardian::contracts::RunKind::Early,
        attempt: 1,
        started_at: ago(6),
        retained_until: None,
    };
    let mut run = repo::running_run_document(&attempt, ago(6));
    run.insert("state", "succeeded");
    run.insert("finished_at", ago(5));
    run.insert(
        "verdict",
        doc! {
            "peak": "critical", "current": "warning", "recovery": "unrecovered", "confidence": "medium",
            "coverage": "partial", "sources": ["monitoring"], "summary": "Still down", "gaps": [],
            "impacted_devices": [], "impacted_devices_omitted": 4,
        },
    );
    runs(&store).insert_one(run).await.unwrap();
    let finished = runs(&store)
        .find_one(doc! { "_id": token })
        .await
        .unwrap()
        .unwrap()
        .get_datetime("finished_at")
        .copied()
        .unwrap();
    let runner = Scripted::new(&store, vec![]);
    assert_eq!(poll(&store, &runner).await, 1);
    let published = root(&store, id).await;
    assert!(published.claim.is_none());
    assert_eq!(published.early_run_id, Some(token));
    assert_eq!(published.status, RootStatus::Waiting);
    let result = published.result.unwrap();
    assert_eq!(result.summary, "Still down");
    assert_eq!(result.impacted_device_count, 4);
    // The result is evaluated when the run finished, not when recovery published it.
    assert_eq!(result.evaluated_at, finished);
}

// ---------- the poll ----------

#[tokio::test]
async fn one_unreadable_root_does_not_stop_the_others_and_a_cancelled_poll_stops() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    roots(&store)
        .insert_one(doc! {
            "_id": ObjectId::new(), "organization_id": org.id, "audit_id": "broken", "status": "waiting",
            "next_check_at": ago(5), "claim": Bson::Null,
        })
        .await
        .unwrap();
    let id = due_root(&store, &org, "readable", 61).await;
    let runner = Scripted::new(&store, vec![Step::Return(succeeded())]);
    let service = GuardianService::new(store.clone(), runner.clone());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(service.poll_due(&cancelled).await.unwrap(), 0);
    assert!(runner.calls().is_empty());
    assert_eq!(
        service.poll_due(&CancellationToken::new()).await.unwrap(),
        1
    );
    assert_eq!(root(&store, id).await.status, RootStatus::Done);
}

#[tokio::test]
async fn the_tick_is_scheduled_every_minute_once_registered() {
    use guardian_server::schedules::enabled;
    assert!(enabled(&[]).iter().all(|s| s.kind != POLL_JOB));
    let on = enabled(&[
        POLL_JOB.to_string(),
        "guardian.maintain_retention".to_string(),
    ]);
    assert_eq!(on.len(), 2);
    let every = |kind: &str| match on.iter().find(|s| s.kind == kind).unwrap().when {
        guardian_jobs::scheduler::When::Every(d) => d,
        _ => unreachable!(),
    };
    assert_eq!(every(POLL_JOB), Duration::from_secs(60));
    assert_eq!(
        every("guardian.maintain_retention"),
        Duration::from_secs(3600)
    );
}

// ---------- retention ----------

#[tokio::test]
async fn retention_deletes_documents_of_deleted_organizations_after_a_day() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 30).await;
    let gone = ObjectId::new();
    let two_days = ago(2 * 1440);
    for (collection, name) in [(roots(&store), "root"), (runs(&store), "run")] {
        collection
            .insert_many([
                doc! { "_id": format!("{name}-orphan"), "organization_id": gone, "audit_id": "a", "created_at": two_days },
                doc! { "_id": format!("{name}-recent"), "organization_id": gone, "audit_id": "b", "created_at": ago(60) },
                doc! { "_id": format!("{name}-kept"), "organization_id": org.id, "audit_id": "c", "created_at": two_days },
            ])
            .await
            .unwrap();
    }
    assert_eq!(maintain_guardian_retention(&store).await.unwrap(), 2);
    for (collection, name) in [(roots(&store), "root"), (runs(&store), "run")] {
        let mut left: Vec<String> = collection
            .distinct("_id", doc! {})
            .await
            .unwrap()
            .into_iter()
            .map(|id| id.as_str().unwrap().to_string())
            .collect();
        left.sort();
        assert_eq!(left, [format!("{name}-kept"), format!("{name}-recent")]);
    }
    assert_eq!(maintain_guardian_retention(&store).await.unwrap(), 0);
}

#[tokio::test]
async fn retention_works_in_bounded_batches() {
    let Some(store) = store().await else { return };
    let gone = ObjectId::new();
    let old = ago(3 * 1440);
    let orphans: Vec<Document> = (0..105)
        .map(|i| doc! { "_id": ObjectId::new(), "organization_id": gone, "audit_id": i.to_string(), "created_at": old })
        .collect();
    roots(&store).insert_many(orphans).await.unwrap();
    assert_eq!(maintain_guardian_retention(&store).await.unwrap(), 100);
    assert_eq!(maintain_guardian_retention(&store).await.unwrap(), 5);
}

// ---------- root creation ----------

#[tokio::test]
async fn a_root_is_created_once_with_its_retention() {
    let Some(store) = store().await else { return };
    let org = organization(&store, 0).await;
    let changed = ago(3);
    for anchor in [false, true] {
        ensure_investigation(&store, &org, "once", changed, anchor)
            .await
            .unwrap();
    }
    assert_eq!(roots(&store).count_documents(doc! {}).await.unwrap(), 1);
    let created = store
        .collection::<GuardianInvestigation>()
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert!(!created.anchor_known);
    assert_eq!(created.changed_at, changed);
    // A policy outside its bounds keeps one day.
    let kept = from_now(created.retained_until.unwrap());
    assert!((1439 * MINUTE..=1440 * MINUTE).contains(&kept), "{kept}");
}

mod processing {
    use super::*;
    use guardian_core::registry::get_definition;
    use guardian_server::capture::{CaptureContext, Recorder};
    use guardian_store::documents::snapshot::VersionEvent;

    const KEY: &str = "guardian-service-test-key-not-a-secret";
    const WLAN: &str = "3f6e0b1c-0000-4000-8000-000000000001";

    struct World {
        store: Store,
        organization: Organization,
    }

    impl World {
        async fn new() -> Option<Self> {
            let store = store().await?;
            let organization = organization(&store, 30).await;
            let world = Self {
                store,
                organization,
            };
            // A WLAN the audits below delete: a deletion is recorded without reading Mist.
            let vault = Vault::new(KEY);
            let hash_key = HashKey::derive(KEY);
            Recorder {
                store: &world.store,
                vault: &vault,
                hash_key: &hash_key,
                track_deletions: false,
            }
            .capture_configuration(
                world.organization.id,
                get_definition("org", "wlans").unwrap(),
                json!({ "id": WLAN, "ssid": "Guest" }).as_object().unwrap(),
                &CaptureContext {
                    snapshot_id: None,
                    site_id: None,
                    new_event: VersionEvent::Initial,
                    actor: None,
                    audit_id: None,
                },
            )
            .await
            .unwrap();
            Some(world)
        }

        async fn process(&self, guardian_enabled: bool, topic: &str, audit: &str, payload: Value) {
            let vault = Vault::new(KEY);
            let receipt_id = ObjectId::new();
            let encrypted = vault
                .encrypt_for_context(
                    &payload.to_string(),
                    &webhook_payload_context(&self.organization.mist_org_id),
                )
                .unwrap();
            self.store
                .raw("webhook_receipts")
                .insert_one(doc! {
                    "_id": receipt_id, "organization_id": self.organization.id, "topic": topic,
                    "event_id": receipt_id.to_hex(), "audit_id": audit, "payload_hash": "h",
                    "encrypted_payload": encrypted, "signature_version": "v1", "status": "received",
                    "processing_attempts": 0, "created_at": ago(2), "updated_at": ago(2),
                })
                .await
                .unwrap();
            Processor {
                store: self.store.clone(),
                vault,
                hash_key: HashKey::derive(KEY),
                mist: MistEndpoint {
                    base_url_override: Some("http://127.0.0.1:9".into()),
                    retry_unit: Duration::from_millis(1),
                    use_proxy: false,
                },
                track_deletions: false,
                extended_coverage: false,
                side_content: None,
                guardian_enabled,
            }
            .process(receipt_id)
            .await
            .unwrap();
        }

        async fn root(&self, audit: &str) -> Option<GuardianInvestigation> {
            self.store
                .collection::<GuardianInvestigation>()
                .find_one(doc! { "organization_id": self.organization.id, "audit_id": audit })
                .await
                .unwrap()
        }
    }

    fn delete_wlan(timestamp: Option<i64>) -> Value {
        let mut payload = json!({ "message": "Delete WLAN \"Guest\"", "wlan_id": WLAN });
        if let Some(timestamp) = timestamp {
            payload["timestamp"] = json!(timestamp);
        }
        payload
    }

    #[tokio::test]
    async fn an_audit_that_changed_something_opens_its_investigation_at_the_audit_time() {
        let Some(world) = World::new().await else {
            return;
        };
        world
            .process(
                true,
                "audits",
                "audit-delete",
                delete_wlan(Some(1_764_547_200)),
            )
            .await;
        let root = world.root("audit-delete").await.expect("a root");
        assert_eq!(root.changed_at, DateTime::from_millis(1_764_547_200_000));
        assert!(root.anchor_known);
        assert_eq!(root.status, RootStatus::Waiting);
        let kept = from_now(root.retained_until.unwrap());
        assert!(
            (29 * 1440 * MINUTE..=30 * 1440 * MINUTE).contains(&kept),
            "{kept}"
        );
    }

    #[tokio::test]
    async fn without_an_audit_time_the_receipt_time_anchors_it_unknown() {
        let Some(world) = World::new().await else {
            return;
        };
        world
            .process(true, "audits", "audit-untimed", delete_wlan(None))
            .await;
        let root = world.root("audit-untimed").await.expect("a root");
        assert!(!root.anchor_known);
        let receipt = world
            .store
            .raw("webhook_receipts")
            .find_one(doc! { "audit_id": "audit-untimed" })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &root.changed_at,
            receipt.get_datetime("created_at").unwrap()
        );
    }

    #[tokio::test]
    async fn no_investigation_while_guardian_is_off_or_for_an_audit_that_changed_nothing() {
        let Some(world) = World::new().await else {
            return;
        };
        world
            .process(
                false,
                "audits",
                "audit-off",
                delete_wlan(Some(1_764_547_200)),
            )
            .await;
        assert!(world.root("audit-off").await.is_none());
        world
            .process(
                true,
                "audits",
                "audit-nothing",
                json!({ "message": "Logged in", "timestamp": 1_764_547_200 }),
            )
            .await;
        assert!(world.root("audit-nothing").await.is_none());
        assert_eq!(
            world
                .store
                .raw("guardian_investigations")
                .count_documents(doc! {})
                .await
                .unwrap(),
            0
        );
    }
}
