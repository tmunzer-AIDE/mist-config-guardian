//! Process-level tests of the job runner through the `guardian` binary.
//!
//! The kill test is the one the plan's phase 0 gate names: a worker killed with SIGKILL in the middle of a job must
//! not lose it, and a second worker must finish it exactly once. Set `GUARDIAN_TEST_MONGODB_URL` to run them.

use bson::{Document, doc};
use mongodb::{Client, Database};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Env {
    url: String,
    name: String,
    db: Database,
}

async fn env(test: &str) -> Option<Env> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping {test}");
        return None;
    };
    let name = format!("guardian_server_test_{test}_{}", std::process::id());
    let db = Client::with_uri_str(&url).await.unwrap().database(&name);
    db.drop().await.unwrap();
    Some(Env { url, name, db })
}

fn worker(env: &Env, lease_seconds: u64) -> Child {
    Command::new(env!("CARGO_BIN_EXE_guardian"))
        .args(["serve", "--role", "worker", "--selftest-jobs"])
        .env("MONGODB_URL", &env.url)
        .env("MONGODB_DB_NAME", &env.name)
        .env("GUARDIAN_JOB_LEASE_SECONDS", lease_seconds.to_string())
        .env("GUARDIAN_SHUTDOWN_GRACE_SECONDS", "20")
        .env("GUARDIAN_LOG", "warn")
        .stdin(Stdio::null())
        .spawn()
        .expect("start guardian")
}

async fn enqueue(env: &Env, seconds: f64) -> bson::oid::ObjectId {
    // A worker creates the indexes on start; insert in the shape `JobQueue::enqueue` writes.
    let now = bson::DateTime::now();
    let result = env
        .db
        .collection::<Document>("jobs")
        .insert_one(doc! {
            "kind": "selftest.sleep", "payload": { "seconds": seconds }, "status": "queued", "run_at": now,
            "attempts": 0, "max_attempts": 5, "created_at": now, "updated_at": now,
        })
        .await
        .unwrap();
    result.inserted_id.as_object_id().unwrap()
}

async fn job(env: &Env, id: bson::oid::ObjectId) -> Document {
    env.db
        .collection::<Document>("jobs")
        .find_one(doc! { "_id": id })
        .await
        .unwrap()
        .unwrap()
}

async fn wait_for(env: &Env, id: bson::oid::ObjectId, status: &str, timeout: Duration) -> Document {
    let start = Instant::now();
    loop {
        let job = job(env, id).await;
        if job.get_str("status").unwrap() == status {
            return job;
        }
        assert!(
            start.elapsed() < timeout,
            "job never reached {status}: {job}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn markers(env: &Env) -> Vec<Document> {
    use futures_util::TryStreamExt;
    env.db
        .collection::<Document>("selftest_markers")
        .find(doc! {})
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

fn signal(child: &Child, name: &str) {
    let status = Command::new("kill")
        .args([&format!("-{name}"), &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

fn wait_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(start.elapsed() < timeout, "guardian did not exit");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn a_killed_worker_loses_no_job_and_the_job_runs_to_completion_once() {
    let Some(env) = env("kill").await else { return };
    let id = enqueue(&env, 4.0).await;
    let mut a = worker(&env, 2);
    let running = wait_for(&env, id, "running", Duration::from_secs(20)).await;
    let owner_a = running.get_str("lease_owner").unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(500)).await;
    signal(&a, "KILL");
    wait_exit(&mut a, Duration::from_secs(5));
    assert!(
        markers(&env).await.is_empty(),
        "the killed attempt never finished"
    );

    let started = Instant::now();
    let mut b = worker(&env, 2);
    let done = wait_for(&env, id, "done", Duration::from_secs(30)).await;
    let took = started.elapsed();
    signal(&b, "TERM");
    assert!(wait_exit(&mut b, Duration::from_secs(10)).success());

    assert_eq!(done.get_i32("attempts").unwrap(), 2, "{done}");
    assert_eq!(
        done.get_str("last_error").unwrap(),
        "lease expired: the runner stopped"
    );
    let found = markers(&env).await;
    assert_eq!(found.len(), 1, "exactly one completed run: {found:?}");
    assert_eq!(found[0].get_i32("attempt").unwrap(), 2);
    assert_ne!(found[0].get_i64("pid").unwrap(), i64::from(a.id()));
    eprintln!(
        "job recovered from {owner_a} and finished {:.1} s after the second worker started",
        took.as_secs_f64()
    );
    env.db.drop().await.unwrap();
}

#[tokio::test]
async fn sigterm_lets_the_running_job_finish_before_exit() {
    let Some(env) = env("term").await else { return };
    let id = enqueue(&env, 3.0).await;
    let mut a = worker(&env, 30);
    wait_for(&env, id, "running", Duration::from_secs(20)).await;
    signal(&a, "TERM");
    let status = wait_exit(&mut a, Duration::from_secs(20));
    assert!(status.success(), "{status}");
    let done = job(&env, id).await;
    assert_eq!(
        (
            done.get_str("status").unwrap(),
            done.get_i32("attempts").unwrap()
        ),
        ("done", 1),
        "{done}"
    );
    assert_eq!(markers(&env).await.len(), 1);
    env.db.drop().await.unwrap();
}
