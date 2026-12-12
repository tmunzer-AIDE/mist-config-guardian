//! `guardian serve`: one process for the API, the job runner and the scheduler.

use crate::config::{Role, Settings};
use crate::hashes;
use crate::http::{AppState, Services, router};
use crate::mist::MistEndpoint;
use crate::processing::{self, Processor};
use crate::projection;
use crate::reconciliation;
use crate::schedules;
use crate::snapshots;
use crate::webhooks::PROCESS_JOB;
use anyhow::{Context, Result};
use bson::doc;
use futures_util::FutureExt;
use guardian_core::canonical::HashKey;
use guardian_core::vault::Vault;
use guardian_jobs::{Handler, HandlerError, JobQueue, Runner, RunnerConfig, Scheduler};
use guardian_store::Store;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Start the service and run until SIGTERM or Ctrl-C.
pub async fn serve(settings: Settings, role: Role, selftest_jobs: bool) -> Result<()> {
    let settings = Arc::new(settings);
    let shutdown = CancellationToken::new();
    tokio::spawn(stop_on_signal(shutdown.clone()));

    let store = Store::connect(
        &settings.mongodb_url,
        &settings.mongodb_db_name,
        settings.mongodb_connect_timeout,
    )
    .await
    .context("connecting to MongoDB")?;
    store
        .ensure_indexes(&[(guardian_jobs::queue::COLLECTION, JobQueue::indexes())])
        .await
        .context("creating indexes")?;
    let ready = Arc::new(AtomicBool::new(true));
    tracing::info!(database = %settings.mongodb_db_name, ?role, guardian_enabled = settings.guardian_enabled, "database ready");

    let mut tasks = tokio::task::JoinSet::new();
    let owner = format!("{}-{}-{:x}", hostname(), std::process::id(), rand_suffix());
    let queue = JobQueue::new(store.database(), owner, settings.job_lease);
    if role.runs_jobs() {
        let mut runner = Runner::new(
            queue.clone(),
            RunnerConfig {
                concurrency: settings.job_concurrency,
                shutdown_grace: settings.shutdown_grace,
                ..Default::default()
            },
        );
        let mut registered = Vec::new();
        let processor = Arc::new(Processor {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            hash_key: HashKey::derive(&settings.credential_encryption_key),
            mist: MistEndpoint::default(),
            track_deletions: settings.deletion_tracking,
            extended_coverage: settings.extended_coverage,
            side_content: settings.side_content.then(|| {
                crate::side_content::SideContentSettings::new(settings.side_content_hosts.clone())
            }),
            guardian_enabled: settings.guardian_enabled,
        });
        runner.handle(PROCESS_JOB, processing::process_handler(processor.clone()));
        runner.handle(
            processing::RETRY_JOB,
            processing::retry_handler(processor.clone(), queue.clone()),
        );
        runner.handle(
            snapshots::COLLECT_JOB,
            snapshots::collect_handler(processor.clone()),
        );
        runner.handle(
            projection::BACKFILL_JOB,
            projection::backfill_handler(processor.clone()),
        );
        runner.handle(
            hashes::BACKFILL_JOB,
            hashes::backfill_handler(processor.clone()),
        );
        runner.handle(
            reconciliation::SCHEDULE_JOB,
            reconciliation::schedule_handler(processor.clone(), queue.clone()),
        );
        runner.handle(
            crate::approvals::EXPIRE_JOB,
            crate::approvals::expire_handler(store.clone()),
        );
        let janitor = crate::restores::Janitor {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            endpoint: MistEndpoint::default(),
            heartbeat_timeout: Duration::from_secs(
                u64::try_from(settings.restore_worker_heartbeat_timeout_minutes).unwrap_or(15) * 60,
            ),
        };
        runner.handle(
            crate::restores::EXPIRE_CREDENTIALS_JOB,
            crate::restores::expire_credentials_handler(janitor.clone()),
        );
        runner.handle(
            crate::restore_executor::EXECUTE_JOB,
            crate::restore_executor::execute_handler(crate::restore_executor::ExecuteJob {
                store: store.clone(),
                vault: Vault::new(&settings.credential_encryption_key),
                hash: HashKey::derive(&settings.credential_encryption_key),
                endpoint: MistEndpoint::default(),
                queue: queue.clone(),
                lease_ttl: janitor.heartbeat_timeout,
            }),
        );
        runner.handle(
            crate::restores::RECOVER_JOB,
            crate::restores::recover_handler(janitor),
        );
        registered.extend([
            PROCESS_JOB.to_string(),
            crate::approvals::EXPIRE_JOB.to_string(),
            crate::restores::EXPIRE_CREDENTIALS_JOB.to_string(),
            crate::restores::RECOVER_JOB.to_string(),
            crate::restore_executor::EXECUTE_JOB.to_string(),
            processing::RETRY_JOB.to_string(),
            projection::BACKFILL_JOB.to_string(),
            hashes::BACKFILL_JOB.to_string(),
            reconciliation::SCHEDULE_JOB.to_string(),
        ]);
        if settings.outage_detection {
            let mut evaluator = crate::outage_evaluation::Evaluator::new(
                store.clone(),
                Vault::new(&settings.credential_encryption_key),
                MistEndpoint::default(),
            );
            evaluator.evidence_days = settings.outage_evidence_days;
            runner.handle(
                crate::outage_evaluation::EVALUATE_JOB,
                crate::outage_evaluation::evaluate_handler(Arc::new(evaluator)),
            );
            registered.push(crate::outage_evaluation::EVALUATE_JOB.to_string());
        }
        runner.handle(
            crate::alerts::DISPATCH_JOB,
            crate::alerts::dispatch_handler(store.clone(), queue.clone()),
        );
        runner.handle(
            crate::alerts::DELIVER_JOB,
            crate::alerts::deliver_handler(crate::alerts::Sender {
                store: store.clone(),
                vault: Vault::new(&settings.credential_encryption_key),
                settings: settings.clone(),
            }),
        );
        runner.handle(
            crate::alerts::WATCH_JOB,
            crate::alerts::watch_handler(store.clone()),
        );
        runner.handle(
            crate::git_mirror::SYNC_JOB,
            crate::git_mirror::sync_handler(store.clone(), settings.clone()),
        );
        registered.push(crate::git_mirror::SYNC_JOB.to_string());
        runner.handle(
            crate::freeze::WATCH_JOB,
            crate::freeze::watch_handler(store.clone()),
        );
        registered.push(crate::freeze::WATCH_JOB.to_string());
        registered.extend([
            crate::alerts::DISPATCH_JOB.to_string(),
            crate::alerts::DELIVER_JOB.to_string(),
            crate::alerts::WATCH_JOB.to_string(),
        ]);
        runner.handle(
            crate::policy::EVALUATE_JOB,
            crate::policy::evaluate_handler(store.clone()),
        );
        registered.push(crate::policy::EVALUATE_JOB.to_string());
        runner.handle(
            crate::guardian_retention::RETENTION_JOB,
            crate::guardian_retention::retention_handler(store.clone()),
        );
        registered.push(crate::guardian_retention::RETENTION_JOB.to_string());
        if settings.guardian_enabled {
            let service = crate::guardian_service::GuardianService::new(
                store.clone(),
                guardian_attempt_runner(&store, &settings),
            );
            runner.handle(
                crate::guardian_service::POLL_JOB,
                crate::guardian_service::poll_handler(Arc::new(service)),
            );
            registered.push(crate::guardian_service::POLL_JOB.to_string());
        }
        if selftest_jobs {
            runner.handle("selftest.sleep", selftest_sleep(store.clone()));
            registered.push("selftest.sleep".to_string());
        }
        for task in schedules::PYTHON_BEAT
            .iter()
            .filter(|t| !registered.iter().any(|k| k == t.kind))
        {
            tracing::debug!(
                kind = task.kind,
                phase = task.phase,
                "not ported yet; the Python worker still runs it"
            );
        }
        let scheduler = Scheduler::new(
            store.database(),
            queue.clone(),
            schedules::enabled(&registered),
        );
        tasks.spawn(scheduler.run(shutdown.clone()));
        tasks.spawn(runner.run(shutdown.clone()));
    }
    if role.serves_http() {
        let app = router(AppState {
            settings: settings.clone(),
            ready: ready.clone(),
            services: Some(Arc::new(Services {
                store: store.clone(),
                vault: Vault::new(&settings.credential_encryption_key),
                queue: queue.clone(),
                mist: MistEndpoint::default(),
                ai_summaries: Default::default(),
            })),
        });
        let listener = tokio::net::TcpListener::bind(settings.listen)
            .await
            .with_context(|| format!("listening on {}", settings.listen))?;
        tracing::info!(address = %settings.listen, "HTTP listening");
        let stop = shutdown.clone();
        tasks.spawn(async move {
            let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
            if let Err(error) = axum::serve(listener, app)
                .with_graceful_shutdown(async move { stop.cancelled().await })
                .await
            {
                tracing::error!(%error, "HTTP server stopped");
            }
        });
    }
    while tasks.join_next().await.is_some() {}
    ready.store(false, Ordering::Release);
    tracing::info!("stopped");
    Ok(())
}

/// The attempt runner Guardian's tick executes (`guardian_runner`: `load_attempt_inputs` and `execute_attempt`).
fn guardian_attempt_runner(
    store: &guardian_store::Store,
    settings: &Arc<Settings>,
) -> Arc<dyn crate::guardian_attempt::AttemptRunner> {
    Arc::new(crate::guardian_runner::GuardianAttempts {
        store: store.clone(),
        settings: settings.clone(),
        vault: Vault::new(&settings.credential_encryption_key),
        mist: MistEndpoint::default(),
    })
}

async fn stop_on_signal(shutdown: CancellationToken) {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
    tracing::info!("stop requested");
    shutdown.cancel();
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "guardian".to_string())
}

fn rand_suffix() -> u32 {
    bson::oid::ObjectId::new().bytes()[8..12]
        .iter()
        .fold(0u32, |a, b| (a << 8) | *b as u32)
}

/// A test-only handler used by the kill test: sleep, then record that the job finished, with who finished it.
fn selftest_sleep(store: Store) -> Handler {
    Arc::new(move |job, cancel| {
        let store = store.clone();
        async move {
            let seconds = job.payload.get_f64("seconds").or_else(|_| job.payload.get_i32("seconds").map(f64::from)).unwrap_or(1.0);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs_f64(seconds)) => {}
                _ = cancel.cancelled() => return Err(HandlerError::new("cancelled")),
            }
            store
                .raw("selftest_markers")
                .insert_one(doc! { "job_id": job.id, "attempt": job.attempts, "pid": std::process::id() as i64 })
                .await
                .map_err(|e| HandlerError::new(e.to_string()))?;
            Ok(())
        }
        .boxed()
    })
}
