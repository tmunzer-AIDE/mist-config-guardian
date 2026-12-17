//! Runs claimed jobs with a bounded number in flight, renews their leases, and stops cleanly.

use crate::queue::{ClaimedJob, FailOutcome, JobQueue};
use futures_util::future::BoxFuture;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

/// A handler failure, with how long to wait before the next attempt.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct HandlerError {
    pub message: String,
    pub retry_in: Option<Duration>,
}

impl HandlerError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retry_in: None,
        }
    }
}

/// A job handler. The token is cancelled when the lease is lost or the runner shuts down past its grace period.
pub type Handler = Arc<
    dyn Fn(ClaimedJob, CancellationToken) -> BoxFuture<'static, Result<(), HandlerError>>
        + Send
        + Sync,
>;

/// Runner tuning.
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub concurrency: usize,
    /// Longest pause between claims when the queue is empty.
    pub idle_poll: Duration,
    /// How long in-flight jobs may finish after shutdown is requested.
    pub shutdown_grace: Duration,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            idle_poll: Duration::from_secs(1),
            shutdown_grace: Duration::from_secs(30),
        }
    }
}

/// Claims and runs jobs until shut down.
pub struct Runner {
    queue: JobQueue,
    handlers: HashMap<String, Handler>,
    config: RunnerConfig,
    wake: Arc<Notify>,
}

/// Exponential back-off: 10 s, 20 s, 40 s ... capped at 10 minutes.
fn backoff(attempt: i32) -> Duration {
    Duration::from_secs((10u64 << attempt.clamp(1, 16).saturating_sub(1)).min(600))
}

impl Runner {
    pub fn new(queue: JobQueue, config: RunnerConfig) -> Self {
        Self {
            queue,
            handlers: HashMap::new(),
            config,
            wake: Arc::new(Notify::new()),
        }
    }

    /// Register the handler of one job kind.
    pub fn handle(&mut self, kind: impl Into<String>, handler: Handler) -> &mut Self {
        self.handlers.insert(kind.into(), handler);
        self
    }

    /// A handle that wakes the runner at once, for work enqueued in this process.
    pub fn waker(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    /// Run until `shutdown` is cancelled, then let in-flight jobs finish within the grace period.
    pub async fn run(self, shutdown: CancellationToken) {
        let kinds: Vec<String> = self.handlers.keys().cloned().collect();
        let handlers = Arc::new(self.handlers);
        let permits = Arc::new(Semaphore::new(self.config.concurrency));
        let hard_stop = CancellationToken::new();
        let mut tasks = JoinSet::new();
        let sweeper = tokio::spawn(sweep(self.queue.clone(), shutdown.clone()));
        tracing::info!(owner = self.queue.owner(), concurrency = self.config.concurrency, kinds = ?kinds, "job runner started");

        'claiming: while !shutdown.is_cancelled() {
            let permit = tokio::select! {
                p = permits.clone().acquire_owned() => p.expect("the semaphore is never closed"),
                _ = shutdown.cancelled() => break 'claiming,
            };
            while tasks.try_join_next().is_some() {}
            match self.queue.claim(&kinds).await {
                Ok(Some(job)) => {
                    let handler = handlers
                        .get(&job.kind)
                        .expect("only registered kinds are claimed")
                        .clone();
                    let queue = self.queue.clone();
                    let job_stop = hard_stop.child_token();
                    tasks.spawn(async move {
                        execute(queue, job, handler, job_stop).await;
                        drop(permit);
                    });
                }
                Ok(None) => {
                    drop(permit);
                    tokio::select! {
                        _ = tokio::time::sleep(self.config.idle_poll) => {}
                        _ = self.wake.notified() => {}
                        _ = shutdown.cancelled() => break 'claiming,
                    }
                }
                Err(error) => {
                    drop(permit);
                    tracing::warn!(%error, "claiming a job failed; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(self.config.idle_poll * 5) => {}
                        _ = shutdown.cancelled() => break 'claiming,
                    }
                }
            }
        }

        tracing::info!(in_flight = tasks.len(), "job runner stopping");
        let drained = tokio::time::timeout(self.config.shutdown_grace, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                left = tasks.len(),
                "grace period over; cancelling jobs, their leases will expire and they will run again"
            );
            hard_stop.cancel();
            tasks.shutdown().await;
        }
        sweeper.abort();
    }
}

async fn execute(queue: JobQueue, job: ClaimedJob, handler: Handler, stop: CancellationToken) {
    let span = tracing::info_span!("job", id = %job.id, kind = %job.kind, attempt = job.attempts);
    // The span is attached to each future with `instrument`, never entered: a guard held across an `.await` leaves
    // the span entered on whichever worker thread the task last ran on, which corrupts the subscriber's span stack
    // until it panics ("tried to clone a span that already closed"), and with `panic = "abort"` the process exits.
    let cancel = stop.child_token();
    let heartbeat = {
        let (queue, job, cancel) = (queue.clone(), job.clone(), cancel.clone());
        tokio::spawn(
            async move {
                let every = queue.lease() / 3;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(every) => {}
                        _ = cancel.cancelled() => return,
                    }
                    match queue.heartbeat(&job).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!("lease lost; stopping the handler");
                            cancel.cancel();
                            return;
                        }
                        Err(error) => tracing::warn!(%error, "lease renewal failed; will retry"),
                    }
                }
            }
            .instrument(span.clone()),
        )
    };
    let outcome = tokio::select! {
        result = handler(job.clone(), cancel.clone()).instrument(span.clone()) => Some(result),
        _ = cancel.cancelled() => None,
    };
    cancel.cancel();
    heartbeat.abort();
    match outcome {
        None => {}
        Some(Ok(())) => match queue.complete(&job).await {
            Ok(true) => tracing::info!(parent: &span, "job done"),
            Ok(false) => tracing::warn!(parent: &span, "job finished after its lease was lost"),
            Err(error) => {
                tracing::error!(parent: &span, %error, "recording completion failed; the job will run again")
            }
        },
        Some(Err(error)) => {
            let retry_in = error.retry_in.unwrap_or_else(|| backoff(job.attempts));
            match queue.fail(&job, &error.message, retry_in).await {
                Ok(FailOutcome::Retrying) => {
                    tracing::warn!(parent: &span, error = %error.message, ?retry_in, "job failed; will retry")
                }
                Ok(FailOutcome::Dead) => {
                    tracing::error!(parent: &span, error = %error.message, "job failed on its last attempt")
                }
                Ok(FailOutcome::LeaseLost) => {
                    tracing::warn!(parent: &span, "job failed after its lease was lost")
                }
                Err(e) => {
                    tracing::error!(parent: &span, %e, "recording failure failed; the lease will expire")
                }
            }
        }
    }
}

async fn sweep(queue: JobQueue, shutdown: CancellationToken) {
    let every = (queue.lease() / 2).max(Duration::from_secs(1));
    loop {
        match queue.reclaim_expired().await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(jobs = n, "reclaimed jobs whose runner stopped"),
            Err(error) => tracing::warn!(%error, "reclaiming expired leases failed"),
        }
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = shutdown.cancelled() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::backoff;
    use std::time::Duration;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff(1), Duration::from_secs(10));
        assert_eq!(backoff(2), Duration::from_secs(20));
        assert_eq!(backoff(4), Duration::from_secs(80));
        assert_eq!(backoff(12), Duration::from_secs(600));
    }
}
