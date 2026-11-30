//! Queue and scheduler behaviour against a real MongoDB.
//!
//! Set `GUARDIAN_TEST_MONGODB_URL` (for example `mongodb://localhost:27017`) to run these; without it they pass
//! without checking anything and say so.

use bson::{Document, doc};
use guardian_jobs::queue::FailOutcome;
use guardian_jobs::{Enqueued, JobQueue, NewJob, Schedule, Scheduler};
use mongodb::{Client, Database};
use std::time::Duration;

async fn database(test: &str) -> Option<Database> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping {test}");
        return None;
    };
    let client = Client::with_uri_str(url).await.unwrap();
    let db = client.database(&format!("guardian_jobs_test_{test}_{}", std::process::id()));
    db.drop().await.unwrap();
    JobQueue::new(&db, "setup", Duration::from_secs(1))
        .ensure_indexes()
        .await
        .unwrap();
    Some(db)
}

fn kinds(k: &str) -> Vec<String> {
    vec![k.to_string()]
}

async fn job(db: &Database, id: bson::oid::ObjectId) -> Document {
    db.collection::<Document>("jobs")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn claim_complete_and_deduplicate() {
    let Some(db) = database("claim").await else {
        return;
    };
    let queue = JobQueue::new(&db, "runner-a", Duration::from_secs(30));
    let Enqueued::Created(id) = queue
        .enqueue(NewJob::new("k", doc! { "n": 1 }).key("only-one"))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        queue
            .enqueue(NewJob::new("k", doc! {}).key("only-one"))
            .await
            .unwrap(),
        Enqueued::Duplicate
    );
    assert!(
        queue.claim(&kinds("other")).await.unwrap().is_none(),
        "kinds filter"
    );
    let claimed = queue.claim(&kinds("k")).await.unwrap().unwrap();
    assert_eq!(
        (
            claimed.id,
            claimed.attempts,
            claimed.payload.get_i32("n").unwrap()
        ),
        (id, 1, 1)
    );
    assert!(
        queue.claim(&kinds("k")).await.unwrap().is_none(),
        "a running job is not claimed twice"
    );
    assert_eq!(
        queue
            .enqueue(NewJob::new("k", doc! {}).key("only-one"))
            .await
            .unwrap(),
        Enqueued::Duplicate,
        "running still holds the key"
    );
    assert!(queue.heartbeat(&claimed).await.unwrap());
    assert!(queue.complete(&claimed).await.unwrap());
    let stored = job(&db, id).await;
    assert_eq!(stored.get_str("status").unwrap(), "done");
    assert!(stored.get("active_key").is_none());
    assert!(
        matches!(
            queue
                .enqueue(NewJob::new("k", doc! {}).key("only-one"))
                .await
                .unwrap(),
            Enqueued::Created(_)
        ),
        "key free again"
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn future_jobs_wait_for_their_time() {
    let Some(db) = database("future").await else {
        return;
    };
    let queue = JobQueue::new(&db, "r", Duration::from_secs(30));
    let later = bson::DateTime::from_millis(bson::DateTime::now().timestamp_millis() + 60_000);
    queue
        .enqueue(NewJob::new("k", doc! {}).run_at(later))
        .await
        .unwrap();
    assert!(queue.claim(&kinds("k")).await.unwrap().is_none());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn failures_retry_then_die() {
    let Some(db) = database("fail").await else {
        return;
    };
    let queue = JobQueue::new(&db, "r", Duration::from_secs(30));
    let Enqueued::Created(id) = queue
        .enqueue(NewJob::new("k", doc! {}).max_attempts(2).key("x"))
        .await
        .unwrap()
    else {
        panic!()
    };
    let first = queue.claim(&kinds("k")).await.unwrap().unwrap();
    assert_eq!(
        queue.fail(&first, "boom", Duration::ZERO).await.unwrap(),
        FailOutcome::Retrying
    );
    let second = queue.claim(&kinds("k")).await.unwrap().unwrap();
    assert_eq!(second.attempts, 2);
    assert_eq!(
        queue
            .fail(&second, "boom again", Duration::ZERO)
            .await
            .unwrap(),
        FailOutcome::Dead
    );
    let stored = job(&db, id).await;
    assert_eq!(
        (
            stored.get_str("status").unwrap(),
            stored.get_str("last_error").unwrap()
        ),
        ("dead", "boom again")
    );
    assert!(stored.get("active_key").is_none());
    db.drop().await.unwrap();
}

#[tokio::test]
async fn an_expired_lease_is_reclaimed_and_the_old_holder_loses_it() {
    let Some(db) = database("lease").await else {
        return;
    };
    // Long enough that the first check below always runs inside it, even on a slow CI runner (300 ms was not:
    // the claim and the first reclaim query took longer there), and short enough to wait out.
    let a = JobQueue::new(&db, "runner-a", Duration::from_millis(2000));
    let b = JobQueue::new(&db, "runner-b", Duration::from_secs(30));
    let Enqueued::Created(id) = a.enqueue(NewJob::new("k", doc! {})).await.unwrap() else {
        panic!()
    };
    let held_by_a = a.claim(&kinds("k")).await.unwrap().unwrap();
    assert_eq!(b.reclaim_expired().await.unwrap(), 0, "lease still valid");
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(b.reclaim_expired().await.unwrap(), 1);
    let held_by_b = b.claim(&kinds("k")).await.unwrap().unwrap();
    assert_eq!(held_by_b.attempts, 2);
    assert!(
        !a.heartbeat(&held_by_a).await.unwrap(),
        "A learns it lost the lease"
    );
    assert!(
        !a.complete(&held_by_a).await.unwrap(),
        "A cannot complete B's job"
    );
    assert!(b.complete(&held_by_b).await.unwrap());
    assert_eq!(
        job(&db, id).await.get_str("lease_owner").unwrap(),
        "runner-b"
    );
    db.drop().await.unwrap();
}

#[tokio::test]
async fn a_schedule_slot_fires_once_across_processes_and_never_piles_up() {
    let Some(db) = database("schedule").await else {
        return;
    };
    let queue = JobQueue::new(&db, "r", Duration::from_secs(30));
    let schedules = || {
        vec![Schedule::every(
            "poll",
            "monitoring.poll_active",
            Duration::from_secs(60),
        )]
    };
    let one = Scheduler::new(&db, queue.clone(), schedules());
    let two = Scheduler::new(&db, queue.clone(), schedules());
    let t = 1_800_000_000_000_i64;
    assert_eq!(one.tick(t).await.unwrap(), vec!["poll"]);
    assert!(
        two.tick(t + 10).await.unwrap().is_empty(),
        "same slot, other process"
    );
    assert!(
        one.tick(t + 20).await.unwrap().is_empty(),
        "same slot, same process"
    );
    assert!(
        two.tick(t + 60_000).await.unwrap().is_empty(),
        "next slot, but the previous run is still queued"
    );
    let run = queue
        .claim(&kinds("monitoring.poll_active"))
        .await
        .unwrap()
        .unwrap();
    queue.complete(&run).await.unwrap();
    assert_eq!(one.tick(t + 120_000).await.unwrap(), vec!["poll"]);
    db.drop().await.unwrap();
}
