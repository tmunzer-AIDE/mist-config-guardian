//! The Guardian repository's conditional writes executed against MongoDB: the server-time trigger windows, fencing,
//! the immutability of terminal runs and recovery. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable
//! MongoDB. Each test uses its own database.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::guardian::contracts::RunKind;
use guardian_core::guardian::repository::{
    self as repo, ClaimFence, CommittedAttempt, Outcome, Update, Write,
};
use guardian_store::Store;
use guardian_store::documents::guardian::{
    GuardianInvestigation, GuardianRun, RootStatus, RunState,
};
use mongodb::Collection;
use std::time::Duration;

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
    let name = format!("guardian_lifecycle_test_{digest:016x}");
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

/// Executes one write and says whether it matched.
async fn apply(collection: &Collection<Document>, write: Write) -> bool {
    let result = match write.update {
        Update::Pipeline(stages) => {
            collection
                .update_one(write.filter, stages)
                .upsert(write.upsert)
                .await
        }
        Update::Document(update) => {
            collection
                .update_one(write.filter, update)
                .upsert(write.upsert)
                .await
        }
    }
    .unwrap();
    result.matched_count == 1 || result.upserted_id.is_some()
}

fn ago(minutes: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() - minutes * 60_000)
}

async fn root(store: &Store, id: ObjectId) -> GuardianInvestigation {
    store
        .collection::<GuardianInvestigation>()
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap()
}

/// A root for a change `minutes` ago, due now.
async fn due_root(store: &Store, organization: ObjectId, minutes: i64) -> ObjectId {
    let audit = ObjectId::new().to_hex();
    let write = repo::ensure_investigation(
        organization,
        &audit,
        ago(minutes),
        true,
        DateTime::now(),
        None,
    );
    assert!(apply(&roots(store), write).await);
    let id = roots(store)
        .find_one(doc! { "audit_id": &audit })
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

async fn expire_claim(store: &Store, id: ObjectId) {
    roots(store)
        .update_one(
            doc! { "_id": id },
            doc! { "$set": { "claim.lease_until": ago(1) } },
        )
        .await
        .unwrap();
}

/// Leases and commits one attempt, returning the committed fence and attempt record.
async fn committed(
    store: &Store,
    organization: ObjectId,
    id: ObjectId,
    kind: RunKind,
) -> (ClaimFence, CommittedAttempt) {
    let token = ObjectId::new();
    assert!(apply(&roots(store), repo::lease(id, kind, token)).await);
    let fence = ClaimFence::new(id, token, None).unwrap();
    assert!(apply(&roots(store), repo::commit_attempt(&fence, kind).unwrap()).await);
    let leased = root(store, id).await;
    let claim = leased.claim.unwrap();
    let attempt = CommittedAttempt {
        token,
        organization_id: organization,
        investigation_id: id,
        audit_id: leased.audit_id,
        kind,
        attempt: claim.attempt.unwrap(),
        started_at: claim.started_at.unwrap(),
        retained_until: None,
    };
    (
        ClaimFence::new(id, token, Some(attempt.attempt)).unwrap(),
        attempt,
    )
}

fn result(token: ObjectId, kind: RunKind) -> Document {
    doc! {
        "run_id": token, "run_kind": kind.as_str(), "evaluated_at": DateTime::now(), "peak": "warning",
        "current": "none", "recovery": "recovered", "confidence": "low", "coverage": "complete",
        "sources": ["monitoring"], "impacted_devices": [], "impacted_device_count": 0,
        "summary": "$peak warning (coverage complete)",
    }
}

fn verdict() -> Document {
    doc! {
        "peak": "warning", "current": "none", "recovery": "recovered", "confidence": "low", "coverage": "complete",
        "sources": ["monitoring"], "summary": "$peak", "gaps": [], "impacted_devices": [],
        "impacted_devices_omitted": 0,
    }
}

#[tokio::test]
async fn a_root_is_created_once_and_waits_a_minute() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let changed = ago(5);
    for anchor in [true, false] {
        let write = repo::ensure_investigation(
            organization,
            "audit-1",
            changed,
            anchor,
            DateTime::now(),
            None,
        );
        assert!(apply(&roots(&store), write).await);
    }
    assert_eq!(roots(&store).count_documents(doc! {}).await.unwrap(), 1);
    let stored = store
        .collection::<GuardianInvestigation>()
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert!(stored.anchor_known);
    assert_eq!(stored.status, RootStatus::Waiting);
    let wait =
        stored.next_check_at.unwrap().timestamp_millis() - DateTime::now().timestamp_millis();
    assert!((50_000..=61_000).contains(&wait), "{wait}");
    // Not due yet, then due once its check time passes.
    let due = |at: DateTime| repo::due_candidates_filter(at);
    assert_eq!(
        roots(&store)
            .count_documents(due(DateTime::now()))
            .await
            .unwrap(),
        0
    );
    make_due(&store, stored.id).await;
    assert_eq!(
        roots(&store)
            .count_documents(due(DateTime::now()))
            .await
            .unwrap(),
        1
    );
    assert!(apply(&roots(&store), repo::nothing_due(stored.id)).await);
    assert_eq!(
        roots(&store)
            .count_documents(due(DateTime::now()))
            .await
            .unwrap(),
        0
    );
    // A second "nothing due" before the new check time matches nothing.
    assert!(!apply(&roots(&store), repo::nothing_due(stored.id)).await);
}

#[tokio::test]
async fn leases_follow_the_server_time_windows() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let cases = [
        // minutes since the change, early allowed, final allowed, final forced
        (10, true, false, false),
        (50, false, false, false),
        (90, false, true, false),
        (130, false, true, true),
    ];
    for (minutes, early, last, forced) in cases {
        let id = due_root(&store, organization, minutes).await;
        let token = ObjectId::new();
        assert_eq!(
            apply(&roots(&store), repo::lease(id, RunKind::Early, token)).await,
            early,
            "early at {minutes}"
        );
        if early {
            let fence = ClaimFence::new(id, token, None).unwrap();
            assert!(apply(&roots(&store), repo::release(&fence).unwrap()).await);
            make_due(&store, id).await;
        }
        let token = ObjectId::new();
        assert_eq!(
            apply(&roots(&store), repo::lease(id, RunKind::Final, token)).await,
            last,
            "final at {minutes}"
        );
        if last {
            let claim = root(&store, id).await.claim.unwrap();
            assert_eq!(
                (claim.token, claim.final_forced, claim.attempt),
                (token, forced, None)
            );
            // A held lease blocks another one.
            assert!(
                !apply(
                    &roots(&store),
                    repo::lease(id, RunKind::Final, ObjectId::new())
                )
                .await
            );
        }
    }
}

#[tokio::test]
async fn an_early_attempt_runs_and_publishes_behind_its_fence() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let id = due_root(&store, organization, 10).await;
    let token = ObjectId::new();
    assert!(apply(&roots(&store), repo::lease(id, RunKind::Early, token)).await);
    let uncommitted = ClaimFence::new(id, token, None).unwrap();
    let applied = repo::commit_applied_filter(&uncommitted).unwrap();
    assert_eq!(
        roots(&store)
            .count_documents(applied.clone())
            .await
            .unwrap(),
        0
    );
    assert!(
        apply(
            &roots(&store),
            repo::commit_attempt(&uncommitted, RunKind::Early).unwrap()
        )
        .await
    );
    assert_eq!(roots(&store).count_documents(applied).await.unwrap(), 1);
    // The same commit cannot consume a second attempt.
    assert!(
        !apply(
            &roots(&store),
            repo::commit_attempt(&uncommitted, RunKind::Early).unwrap()
        )
        .await
    );
    let leased = root(&store, id).await;
    assert_eq!(leased.attempts.early, 1);
    let claim = leased.claim.unwrap();
    assert_eq!(claim.attempt, Some(1));
    let attempt = CommittedAttempt {
        token,
        organization_id: organization,
        investigation_id: id,
        audit_id: leased.audit_id.clone(),
        kind: RunKind::Early,
        attempt: 1,
        started_at: claim.started_at.unwrap(),
        retained_until: None,
    };
    runs(&store)
        .insert_one(repo::running_run_document(&attempt, DateTime::now()))
        .await
        .unwrap();
    // A second insert of the same token is a duplicate key: recovery already resolved it.
    assert!(
        runs(&store)
            .insert_one(repo::abandoned_run_document(&attempt, DateTime::now()))
            .await
            .is_err()
    );
    let mut fields = Document::new();
    fields.insert("verdict", verdict());
    fields.insert("steps_omitted", 0);
    let finalize = repo::finalize_run(token, Outcome::Succeeded, &fields, None).unwrap();
    assert!(apply(&runs(&store), finalize.clone()).await);
    // A terminal run never changes again.
    assert!(!apply(&runs(&store), finalize).await);
    assert!(!apply(&runs(&store), repo::abandon_running_run(token)).await);
    let run = store
        .collection::<GuardianRun>()
        .find_one(doc! { "_id": token })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state, RunState::Succeeded);
    assert!(run.finished_at.is_some());
    assert_eq!(run.verdict.unwrap().summary, "$peak");
    let fence = ClaimFence::new(id, token, Some(1)).unwrap();
    // Another token, or the uncommitted phase, publishes nothing.
    let stranger = ClaimFence::new(id, ObjectId::new(), Some(1)).unwrap();
    let foreign = repo::publish_succeeded_run(
        &stranger,
        RunKind::Early,
        &result(stranger.token, RunKind::Early),
        None,
    );
    assert!(!apply(&roots(&store), foreign.unwrap()).await);
    let publish =
        repo::publish_succeeded_run(&fence, RunKind::Early, &result(token, RunKind::Early), None)
            .unwrap();
    assert!(apply(&roots(&store), publish.clone()).await);
    assert!(!apply(&roots(&store), publish).await);
    let published = root(&store, id).await;
    assert_eq!(published.early_run_id, Some(token));
    assert!(published.claim.is_none());
    assert_eq!(published.status, RootStatus::Waiting);
    let stored = published.result.unwrap();
    assert_eq!(stored.summary, "$peak warning (coverage complete)");
    assert!(published.next_check_at.unwrap() > DateTime::now());
    // An early result is published once: no further early lease.
    make_due(&store, id).await;
    assert!(
        !apply(
            &roots(&store),
            repo::lease(id, RunKind::Early, ObjectId::new())
        )
        .await
    );
    let read = repo::run_in_investigation(token, id, organization);
    assert_eq!(runs(&store).count_documents(read.filter).await.unwrap(), 1);
    let other_tenant = repo::run_in_investigation(token, id, ObjectId::new());
    assert_eq!(
        runs(&store)
            .count_documents(other_tenant.filter)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn a_final_publication_completes_the_root() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let id = due_root(&store, organization, 90).await;
    let (fence, attempt) = committed(&store, organization, id, RunKind::Final).await;
    runs(&store)
        .insert_one(repo::running_run_document(&attempt, DateTime::now()))
        .await
        .unwrap();
    let publish = repo::publish_succeeded_run(
        &fence,
        RunKind::Final,
        &result(fence.token, RunKind::Final),
        Some("Final run: warning impact, complete coverage. $done"),
    )
    .unwrap();
    assert!(apply(&roots(&store), publish).await);
    let done = root(&store, id).await;
    assert_eq!(done.status, RootStatus::Done);
    assert_eq!(
        done.status_reason.as_deref(),
        Some("Final run: warning impact, complete coverage. $done")
    );
    assert_eq!(
        (done.next_check_at, done.final_run_id),
        (None, Some(fence.token))
    );
    let due = repo::due_candidates_filter(DateTime::from_millis(i64::MAX / 2));
    assert_eq!(roots(&store).count_documents(due).await.unwrap(), 0);
}

#[tokio::test]
async fn expired_claims_are_recovered_and_exhaustion_closes_the_root() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let id = due_root(&store, organization, 90).await;
    // An uncommitted lease is recovered only once it has expired.
    let token = ObjectId::new();
    assert!(apply(&roots(&store), repo::lease(id, RunKind::Final, token)).await);
    let uncommitted = ClaimFence::new(id, token, None).unwrap();
    assert!(
        !apply(
            &roots(&store),
            repo::recover_uncommitted_claim(&uncommitted).unwrap()
        )
        .await
    );
    expire_claim(&store, id).await;
    assert!(
        apply(
            &roots(&store),
            repo::recover_uncommitted_claim(&uncommitted).unwrap()
        )
        .await
    );
    assert!(root(&store, id).await.claim.is_none());
    // A committed attempt whose worker never inserted its run is recorded as abandoned and published as failed.
    for _ in 0..2 {
        make_due(&store, id).await;
        let (fence, attempt) = committed(&store, organization, id, RunKind::Final).await;
        let expired = repo::expired_committed_claim_filter(&fence).unwrap();
        assert_eq!(
            roots(&store)
                .count_documents(expired.clone())
                .await
                .unwrap(),
            0
        );
        expire_claim(&store, id).await;
        assert_eq!(roots(&store).count_documents(expired).await.unwrap(), 1);
        if attempt.attempt == 1 {
            runs(&store)
                .insert_one(repo::abandoned_run_document(&attempt, DateTime::now()))
                .await
                .unwrap();
        } else {
            runs(&store)
                .insert_one(repo::running_run_document(&attempt, DateTime::now()))
                .await
                .unwrap();
            assert!(apply(&runs(&store), repo::abandon_running_run(attempt.token)).await);
        }
        let claimed = repo::claimed_run(&fence, organization).unwrap();
        let run = store
            .collection::<GuardianRun>()
            .find_one(claimed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.state, RunState::Abandoned);
        assert_eq!(run.failure_reason.as_deref(), Some(repo::ABANDONED_REASON));
        assert!(apply(&roots(&store), repo::publish_failed_run(&fence).unwrap()).await);
    }
    let spent = root(&store, id).await;
    assert_eq!((spent.attempts.r#final, spent.claim.is_none()), (2, true));
    make_due(&store, id).await;
    assert!(
        !apply(
            &roots(&store),
            repo::lease(id, RunKind::Final, ObjectId::new())
        )
        .await
    );
    let read = repo::last_failed_final_run(id, organization);
    let last = runs(&store)
        .find_one(read.filter)
        .projection(read.projection.unwrap())
        .sort(read.sort)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(last.get_i32("attempt").unwrap(), 2);
    let exhaust =
        repo::exhaust_final_attempts(id, last.get_str("failure_reason").unwrap()).unwrap();
    assert!(apply(&roots(&store), exhaust.clone()).await);
    assert!(!apply(&roots(&store), exhaust).await);
    let done = root(&store, id).await;
    assert_eq!(done.status, RootStatus::Done);
    assert_eq!(
        done.status_reason.as_deref(),
        Some("Final run failed after 2 attempts: Lease expired before the attempt finished")
    );
}

#[tokio::test]
async fn reads_stay_inside_their_tenant_and_pointers() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let id = due_root(&store, organization, 10).await;
    let (fence, attempt) = committed(&store, organization, id, RunKind::Early).await;
    runs(&store)
        .insert_one(repo::running_run_document(&attempt, DateTime::now()))
        .await
        .unwrap();
    let mut other = attempt.clone();
    other.token = ObjectId::new();
    other.organization_id = ObjectId::new();
    runs(&store)
        .insert_one(repo::running_run_document(&other, DateTime::now()))
        .await
        .unwrap();
    let all = repo::investigation_runs(id, organization);
    assert_eq!(runs(&store).count_documents(all.filter).await.unwrap(), 1);
    let pointed = repo::published_runs(
        &[(fence.token, id), (other.token, ObjectId::new())],
        organization,
    );
    assert_eq!(
        runs(&store).count_documents(pointed.filter).await.unwrap(),
        1
    );
    let audit = root(&store, id).await.audit_id;
    let page = repo::investigations_for_audits(organization, &[audit.clone(), "missing".into()]);
    assert_eq!(roots(&store).count_documents(page.filter).await.unwrap(), 1);
    let foreign = repo::investigation_identity(ObjectId::new(), &audit);
    assert_eq!(
        roots(&store).count_documents(foreign.filter).await.unwrap(),
        0
    );
    let run = runs(&store)
        .find_one(doc! { "_id": fence.token })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.get("finished_at"), Some(&Bson::Null));
    let deadline = run.get_datetime("deadline_at").unwrap().timestamp_millis()
        - attempt.started_at.timestamp_millis();
    assert_eq!(deadline, 240_000);
}
