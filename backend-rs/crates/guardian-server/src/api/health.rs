//! The service health tab (`api/routes/system_health.py`, `services/operational_health.py`): one row per
//! runtime component, each check bounded in time and never failing the request.
//!
//! The rows are this service's own. Redis, Celery and InfluxDB are gone: the job queue and the scheduler live in
//! MongoDB, so the queue row counts its jobs and the workers row reads when a runner last took a scheduled slot.
//! The API, MongoDB, storage and Mist rows check what Python checks, worded as Python words them.

use super::{ApiResult, Viewer, iso, services};
use crate::http::AppState;
use crate::mist::region_base_url;
use axum::Json;
use axum::extract::State;
use bson::{Bson, DateTime, doc};
use guardian_store::Store;
use guardian_store::documents::organization::MistCloudRegion;
use serde_json::{Value, json};
use std::future::Future;
use std::time::{Duration, Instant};

const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Every schedule ticks at least once a minute, so a live runner takes a slot well within this.
const RUNNER_SILENCE_MS: i64 = 3 * 60_000;
/// A due job no runner has claimed for this long means the runners are missing or saturated.
const OVERDUE_MS: i64 = 60_000;
const CRITICAL: &[&str] = &["api", "database"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Degraded,
    Failed,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }
}

struct Component {
    key: &'static str,
    label: &'static str,
    status: Status,
    detail: String,
    latency_ms: Option<u128>,
}

type Checked = Result<(Status, String), String>;

/// `_guarded`: run one check under the time bound; a broken dependency is a failed row, never an error.
async fn guarded(
    key: &'static str,
    label: &'static str,
    check: impl Future<Output = Checked>,
) -> Component {
    let started = Instant::now();
    let (status, detail) = match tokio::time::timeout(CHECK_TIMEOUT, check).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(reason)) => (Status::Failed, format!("Unavailable ({reason})")),
        Err(_) => (
            Status::Failed,
            format!("Timed out after {}s", CHECK_TIMEOUT.as_secs()),
        ),
    };
    Component {
        key,
        label,
        status,
        detail,
        latency_ms: Some(started.elapsed().as_millis()),
    }
}

fn failure(error: mongodb::error::Error) -> String {
    tracing::warn!(%error, "health check failed");
    "database error".into()
}

async fn database(store: &Store) -> Checked {
    store
        .database()
        .run_command(doc! { "ping": 1 })
        .await
        .map_err(failure)?;
    Ok((Status::Ok, "Ping acknowledged".into()))
}

async fn queue(store: &Store) -> Checked {
    let jobs = store.raw(guardian_jobs::queue::COLLECTION);
    let queued = jobs
        .count_documents(doc! { "status": "queued" })
        .await
        .map_err(failure)?;
    let running = jobs
        .count_documents(doc! { "status": "running" })
        .await
        .map_err(failure)?;
    Ok((
        Status::Ok,
        format!(
            "{} queued · {} running",
            thousands(queued),
            thousands(running)
        ),
    ))
}

async fn workers(store: &Store) -> Checked {
    let now = DateTime::now().timestamp_millis();
    let overdue = store
        .raw(guardian_jobs::queue::COLLECTION)
        .count_documents(doc! {
            "status": "queued",
            "run_at": { "$lt": DateTime::from_millis(now - OVERDUE_MS) },
        })
        .await
        .map_err(failure)?;
    if overdue > 0 {
        return Ok((
            Status::Degraded,
            format!(
                "{} {} waiting over a minute for a runner",
                thousands(overdue),
                if overdue == 1 { "job" } else { "jobs" }
            ),
        ));
    }
    let latest = store
        .raw(guardian_jobs::scheduler::COLLECTION)
        .find_one(doc! {})
        .sort(doc! { "taken_at": -1 })
        .await
        .map_err(failure)?;
    let taken = latest.and_then(|slot| match slot.get("taken_at") {
        Some(Bson::DateTime(at)) => Some(at.timestamp_millis()),
        _ => None,
    });
    match taken {
        Some(at) if now - at <= RUNNER_SILENCE_MS => Ok((
            Status::Ok,
            format!("Scheduler ran {}s ago", ((now - at) / 1000).max(0)),
        )),
        _ => Ok((
            Status::Degraded,
            "No runner has taken a scheduled slot in the last 3 minutes".into(),
        )),
    }
}

async fn storage(store: &Store) -> Checked {
    let database = store.database();
    let stats = database
        .run_command(doc! { "dbStats": 1 })
        .await
        .map_err(failure)?;
    let versions = store
        .raw("object_versions")
        .estimated_document_count()
        .await
        .map_err(failure)?;
    let sessions = store
        .raw("monitoring_sessions")
        .estimated_document_count()
        .await
        .map_err(failure)?;
    let narrowest = store
        .raw("organizations")
        .find_one(doc! {})
        .sort(doc! { "configuration_retention_days": 1 })
        .projection(doc! { "configuration_retention_days": 1 })
        .await
        .map_err(failure)?;
    let size = match stats.get("dataSize") {
        Some(Bson::Int32(n)) => f64::from(*n),
        Some(Bson::Int64(n)) => *n as f64,
        Some(Bson::Double(n)) => *n,
        _ => 0.0,
    };
    let mut parts = vec![
        format!("{} versions", thousands(versions)),
        format!("{} monitoring sessions", thousands(sessions)),
        human_bytes(size),
    ];
    if let Some(organization) = narrowest {
        // A document without the field takes the model's default, as Beanie loads it.
        let days = match organization.get("configuration_retention_days") {
            Some(Bson::Int32(n)) => i64::from(*n),
            Some(Bson::Int64(n)) => *n,
            _ => 365,
        };
        parts.push(format!("{days}-day retention"));
    }
    Ok((Status::Ok, parts.join(" · ")))
}

async fn mist(store: &Store, http: &reqwest::Client) -> Checked {
    let values = store
        .raw("organizations")
        .distinct("cloud_region", doc! {})
        .await
        .map_err(failure)?;
    let mut regions: Vec<MistCloudRegion> = values
        .into_iter()
        .filter_map(|value| bson::from_bson(value).ok())
        .collect();
    regions.sort_by_key(|region| region_name(*region));
    regions.dedup();
    if regions.is_empty() {
        return Ok((Status::Ok, "No organization configured".into()));
    }
    let reachable = futures_util::future::join_all(regions.iter().map(|region| async move {
        // Any HTTP answer proves the host is reachable; no credential is sent.
        let url = format!("{}/api/v1/const/countries", region_base_url(*region));
        matches!(
            tokio::time::timeout(PROBE_TIMEOUT, http.get(url).send()).await,
            Ok(Ok(_))
        )
    }))
    .await;
    let online: Vec<_> = regions
        .iter()
        .zip(&reachable)
        .filter(|(_, ok)| **ok)
        .collect();
    let offline: Vec<_> = regions
        .iter()
        .zip(&reachable)
        .filter(|(_, ok)| !**ok)
        .collect();
    let detail = online
        .iter()
        .map(|(region, _)| format!("{} reachable", region_name(**region)))
        .chain(
            offline
                .iter()
                .map(|(region, _)| format!("{} unreachable", region_name(**region))),
        )
        .collect::<Vec<_>>()
        .join(" · ");
    let status = if online.is_empty() {
        Status::Failed
    } else if !offline.is_empty() {
        Status::Degraded
    } else {
        Status::Ok
    };
    Ok((status, detail))
}

/// The region's stored spelling.
fn region_name(region: MistCloudRegion) -> String {
    match bson::to_bson(&region) {
        Ok(Bson::String(name)) => name,
        _ => format!("{region:?}"),
    }
}

/// `overall_status`: failed when a critical component failed, degraded when anything is not ok.
fn overall(components: &[Component]) -> Status {
    if components
        .iter()
        .any(|c| c.status == Status::Failed && CRITICAL.contains(&c.key))
    {
        Status::Failed
    } else if components.iter().any(|c| c.status != Status::Ok) {
        Status::Degraded
    } else {
        Status::Ok
    }
}

/// Python's `f"{n:,}"`.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `_human_bytes`: whole units of 1024, at most GB, rounded as `f"{value:.0f}"` rounds (half to even).
fn human_bytes(size: f64) -> String {
    let mut value = size;
    for unit in ["B", "KB", "MB", "GB"] {
        if value < 1024.0 || unit == "GB" {
            return format!("{} {unit}", value.round_ties_even());
        }
        value /= 1024.0;
    }
    unreachable!("GB ends the loop")
}

/// `GET /system/health`.
pub async fn system_health(
    State(state): State<AppState>,
    super::Authorized(_current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let http = reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .build()
        .unwrap_or_default();
    let api = async {
        Ok((
            Status::Ok,
            format!("Serving version {}", env!("CARGO_PKG_VERSION")),
        ))
    };
    let (api, database, queue, workers, storage, mist) = tokio::join!(
        guarded("api", "API", api),
        guarded("database", "MongoDB", database(store)),
        guarded("queue", "Job queue", queue(store)),
        guarded("workers", "Workers", workers(store)),
        guarded("storage", "Retention and storage", storage(store)),
        guarded("mist", "Mist reachability", mist(store, &http)),
    );
    let components = [api, database, queue, workers, storage, mist];
    Ok(Json(json!({
        "status": overall(&components).as_str(),
        "checked_at": iso(DateTime::now()),
        "components": components.iter().map(|c| json!({
            "key": c.key,
            "label": c.label,
            "status": c.status.as_str(),
            "detail": c.detail,
            "latency_ms": c.latency_ms.map(|ms| ms as u64),
        })).collect::<Vec<_>>(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_sizes_read_as_python_formats_them() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(human_bytes(0.0), "0 B");
        assert_eq!(human_bytes(1023.0), "1023 B");
        assert_eq!(human_bytes(1536.0), "2 KB");
        assert_eq!(human_bytes(2560.0), "2 KB");
        assert_eq!(human_bytes(5.0 * 1024.0 * 1024.0), "5 MB");
        assert_eq!(human_bytes(3.0 * 1024f64.powi(4)), "3072 GB");
    }

    #[test]
    fn only_a_critical_failure_fails_the_whole() {
        let row = |key, status| Component {
            key,
            label: "",
            status,
            detail: String::new(),
            latency_ms: None,
        };
        assert_eq!(
            overall(&[row("api", Status::Ok), row("mist", Status::Ok)]),
            Status::Ok
        );
        assert_eq!(
            overall(&[row("api", Status::Ok), row("mist", Status::Failed)]),
            Status::Degraded
        );
        assert_eq!(
            overall(&[row("database", Status::Failed), row("mist", Status::Ok)]),
            Status::Failed
        );
    }
}
