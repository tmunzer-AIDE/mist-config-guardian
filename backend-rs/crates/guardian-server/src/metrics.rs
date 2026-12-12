//! `GET /metrics`: Prometheus text exposition, for a scraper holding `METRICS_TOKEN`.
//!
//! Two sources:
//!
//! - **This process**: HTTP requests by method, route template and status class, with a latency histogram. Kept in
//!   memory, so each replica reports its own (Prometheus adds them up across pods).
//! - **The database**, read on each scrape: the job queue, webhook receipts, the newest backup and reconciliation of
//!   each organization, the webhook and the service token, ongoing impact, restores and changes. Every replica reports
//!   the same values, so aggregate these with `max` rather than `sum`.
//!
//! Without `METRICS_TOKEN` the route answers 404, as if it did not exist: the organization names in the labels are
//! not for anyone who can reach the service.

use crate::http::AppState;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// Upper bounds of the request latency histogram, in seconds.
const BUCKETS: [f64; 9] = [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Default, Clone)]
struct Series {
    count: u64,
    sum: f64,
    /// Requests at or under each bound of `BUCKETS`, cumulative.
    buckets: [u64; BUCKETS.len()],
}

type Key = (String, String, &'static str);

fn requests() -> &'static Mutex<HashMap<Key, Series>> {
    static REQUESTS: OnceLock<Mutex<HashMap<Key, Series>>> = OnceLock::new();
    REQUESTS.get_or_init(Default::default)
}

#[derive(Clone, Copy, Default)]
struct Usage {
    configuration: u64,
    impact: u64,
    checks: u64,
    seconds: f64,
}

fn usage() -> &'static Mutex<HashMap<ObjectId, Usage>> {
    static DATA: OnceLock<Mutex<HashMap<ObjectId, Usage>>> = OnceLock::new();
    DATA.get_or_init(Default::default)
}

pub(crate) fn mist_request(org: ObjectId, impact: bool) {
    let mut counters = usage().lock().unwrap_or_else(|e| e.into_inner());
    let item = counters.entry(org).or_default();
    if impact {
        item.impact += 1;
    } else {
        item.configuration += 1;
    }
}

pub(crate) fn evaluation(org: ObjectId, seconds: f64) {
    let mut counters = usage().lock().unwrap_or_else(|e| e.into_inner());
    let item = counters.entry(org).or_default();
    item.checks += 1;
    item.seconds += seconds;
}

fn status_class(status: StatusCode) -> &'static str {
    match status.as_u16() {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

/// Record one request against its route template (never the raw path, which would carry ids).
pub fn record(method: &str, route: &str, status: StatusCode, seconds: f64) {
    let mut map = requests().lock().unwrap_or_else(|p| p.into_inner());
    let series = map
        .entry((method.to_string(), route.to_string(), status_class(status)))
        .or_default();
    series.count += 1;
    series.sum += seconds;
    for (bound, count) in BUCKETS.iter().zip(series.buckets.iter_mut()) {
        if seconds <= *bound {
            *count += 1;
        }
    }
}

/// The route layer that times each matched API request.
pub async fn track(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_string(), |m| m.as_str().to_string());
    let method = request.method().as_str().to_string();
    let started = Instant::now();
    let response = next.run(request).await;
    record(
        &method,
        &route,
        response.status(),
        started.elapsed().as_secs_f64(),
    );
    response
}

/// A label value with `\`, `"` and new lines escaped.
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Metric families written in order, each with its HELP and TYPE once.
#[derive(Default)]
pub struct Exposition {
    text: String,
}

impl Exposition {
    pub fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.text, "# HELP {name} {help}");
        let _ = writeln!(self.text, "# TYPE {name} {kind}");
    }

    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        self.text.push_str(name);
        if !labels.is_empty() {
            self.text.push('{');
            for (i, (key, value)) in labels.iter().enumerate() {
                if i > 0 {
                    self.text.push(',');
                }
                let _ = write!(self.text, "{key}=\"{}\"", escape(value));
            }
            self.text.push('}');
        }
        if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e15 {
            let _ = writeln!(self.text, " {}", value as i64);
        } else {
            let _ = writeln!(self.text, " {value}");
        }
    }

    pub fn finish(self) -> String {
        self.text
    }
}

fn seconds(moment: DateTime) -> f64 {
    moment.timestamp_millis() as f64 / 1000.0
}

fn write_http(out: &mut Exposition) {
    let map = requests().lock().unwrap_or_else(|p| p.into_inner()).clone();
    let mut keys: Vec<&Key> = map.keys().collect();
    keys.sort();
    out.family(
        "guardian_http_requests_total",
        "counter",
        "API requests this process answered, by method, route template and status class.",
    );
    for key in &keys {
        let (method, route, class) = key;
        out.sample(
            "guardian_http_requests_total",
            &[("method", method), ("route", route), ("status", class)],
            map[*key].count as f64,
        );
    }
    out.family(
        "guardian_http_request_duration_seconds",
        "histogram",
        "API request latency in this process, by method and route template.",
    );
    let mut by_route: BTreeMap<(String, String), Series> = BTreeMap::new();
    for ((method, route, _), series) in &map {
        let merged = by_route.entry((method.clone(), route.clone())).or_default();
        merged.count += series.count;
        merged.sum += series.sum;
        for (total, count) in merged.buckets.iter_mut().zip(series.buckets) {
            *total += count;
        }
    }
    for ((method, route), series) in &by_route {
        for (bound, count) in BUCKETS.iter().zip(series.buckets) {
            let le = bound.to_string();
            out.sample(
                "guardian_http_request_duration_seconds_bucket",
                &[("method", method), ("route", route), ("le", &le)],
                count as f64,
            );
        }
        let labels = [
            ("method", method.as_str()),
            ("route", route.as_str()),
            ("le", "+Inf"),
        ];
        out.sample(
            "guardian_http_request_duration_seconds_bucket",
            &labels,
            series.count as f64,
        );
        let labels = [("method", method.as_str()), ("route", route.as_str())];
        out.sample(
            "guardian_http_request_duration_seconds_sum",
            &labels,
            series.sum,
        );
        out.sample(
            "guardian_http_request_duration_seconds_count",
            &labels,
            series.count as f64,
        );
    }
}

/// `{ (group key) : count }` of a collection, from one `$group`.
async fn counts(
    store: &Store,
    collection: &str,
    filter: Document,
    by: Document,
) -> mongodb::error::Result<Vec<Document>> {
    store
        .raw(collection)
        .aggregate(vec![
            doc! { "$match": filter },
            doc! { "$group": { "_id": by, "count": { "$sum": 1 } } },
            doc! { "$sort": { "_id": 1 } },
        ])
        .await?
        .try_collect()
        .await
}

fn count_of(row: &Document) -> f64 {
    row.get_i32("count")
        .map(f64::from)
        .or_else(|_| row.get_i64("count").map(|v| v as f64))
        .unwrap_or(0.0)
}

fn id_str<'a>(row: &'a Document, field: &str) -> &'a str {
    row.get_document("_id")
        .ok()
        .and_then(|id| id.get_str(field).ok())
        .unwrap_or("unknown")
}

fn id_org(row: &Document) -> Option<ObjectId> {
    row.get_document("_id")
        .ok()
        .and_then(|id| id.get_object_id("organization_id").ok())
}

/// Everything read from the database, written to `out`.
pub async fn write_database(
    store: &Store,
    out: &mut Exposition,
    now: DateTime,
) -> mongodb::error::Result<()> {
    // Jobs.
    let jobs = counts(
        store,
        guardian_jobs::queue::COLLECTION,
        doc! { "status": { "$in": ["queued", "running", "dead"] } },
        doc! { "kind": "$kind", "status": "$status" },
    )
    .await?;
    out.family(
        "guardian_jobs",
        "gauge",
        "Background jobs by kind and status (dead jobs are kept for a while).",
    );
    for row in &jobs {
        out.sample(
            "guardian_jobs",
            &[
                ("kind", id_str(row, "kind")),
                ("status", id_str(row, "status")),
            ],
            count_of(row),
        );
    }
    let oldest = store
        .raw(guardian_jobs::queue::COLLECTION)
        .find_one(doc! { "status": "queued", "run_at": { "$lte": now } })
        .sort(doc! { "run_at": 1 })
        .await?;
    out.family(
        "guardian_jobs_oldest_due_seconds",
        "gauge",
        "How long the oldest job that is due has waited to start; 0 when none waits.",
    );
    let waited = oldest
        .and_then(|d| d.get_datetime("run_at").ok().copied())
        .map_or(0.0, |at| (seconds(now) - seconds(at)).max(0.0));
    out.sample("guardian_jobs_oldest_due_seconds", &[], waited);

    // Organizations.
    let organizations: Vec<Organization> = store
        .collection::<Organization>()
        .find(doc! {})
        .await?
        .try_collect()
        .await?;
    let name = |id: Option<ObjectId>| -> String {
        id.and_then(|id| organizations.iter().find(|o| o.id == id))
            .map_or_else(|| "unknown".to_string(), |o| o.name.clone())
    };
    out.family(
        "guardian_mist_reads_total",
        "counter",
        "Mist configuration HTTP attempts and impact SLE reads on this worker.",
    );
    out.family(
        "guardian_evaluation_seconds_total",
        "counter",
        "Wall time spent checking site changes on this worker.",
    );
    out.family(
        "guardian_evaluations_total",
        "counter",
        "Site checks attempted on this worker.",
    );
    out.family(
        "guardian_records_created_24h",
        "gauge",
        "Records added over the last day, including recovered evaluations.",
    );
    let usage = usage().lock().unwrap_or_else(|e| e.into_inner()).clone();
    let cutoff = DateTime::from_millis(now.timestamp_millis() - 86_400_000);
    for o in &organizations {
        let id = o.id.to_hex();
        let data = usage.get(&o.id).copied().unwrap_or_default();
        let labels = [("organization_id", id.as_str())];
        out.sample("guardian_evaluation_seconds_total", &labels, data.seconds);
        out.sample("guardian_evaluations_total", &labels, data.checks as f64);
        for (kind, count) in [
            ("configuration", data.configuration),
            ("impact", data.impact),
        ] {
            out.sample(
                "guardian_mist_reads_total",
                &[labels[0], ("kind", kind)],
                count as f64,
            );
        }
    }
    // One indexed window per collection, independent of organization count.
    let ids: Vec<_> = organizations.iter().map(|o| o.id).collect();
    for (name, key) in [
        ("object_versions", "observed_at"),
        ("outage_evaluations", "created_at"),
        ("webhook_receipts", "created_at"),
    ] {
        let rows = counts(
            store,
            name,
            doc! {"organization_id":{"$in":ids.clone()},key:{"$gte":cutoff,"$lte":now}},
            doc! {"organization_id":"$organization_id"},
        )
        .await?;
        let by_org: HashMap<_, _> = rows
            .iter()
            .filter_map(|row| Some((id_org(row)?, count_of(row))))
            .collect();
        for org in &ids {
            out.sample(
                "guardian_records_created_24h",
                &[("organization_id", &org.to_hex()), ("collection", name)],
                by_org.get(org).copied().unwrap_or_default(),
            );
        }
    }
    out.family(
        "guardian_organization_info",
        "gauge",
        "One series per managed organization, with its status.",
    );
    for o in &organizations {
        out.sample(
            "guardian_organization_info",
            &[
                ("organization", &o.name),
                ("organization_id", &o.id.to_hex()),
                ("status", o.status.as_str()),
            ],
            1.0,
        );
    }
    out.family(
        "guardian_webhook_last_received_timestamp_seconds",
        "gauge",
        "When the organization's last Mist webhook event arrived.",
    );
    for o in &organizations {
        if let Some(at) = o.webhook_last_received_at {
            out.sample(
                "guardian_webhook_last_received_timestamp_seconds",
                &[("organization", &o.name)],
                seconds(at),
            );
        }
    }
    out.family(
        "guardian_webhook_signature_valid",
        "gauge",
        "1 when the organization's last webhook event had a valid signature, 0 when it did not.",
    );
    for o in &organizations {
        if let Some(valid) = o.webhook_last_signature_valid {
            out.sample(
                "guardian_webhook_signature_valid",
                &[("organization", &o.name)],
                f64::from(u8::from(valid)),
            );
        }
    }
    out.family(
        "guardian_service_token_ok",
        "gauge",
        "1 when the organization's service token passed its last check, 0 when it failed or was never checked.",
    );
    for o in &organizations {
        let ok = o.credential_verified_at.is_some()
            && o.credential_error.as_deref().is_none_or(str::is_empty);
        out.sample(
            "guardian_service_token_ok",
            &[("organization", &o.name)],
            f64::from(u8::from(ok)),
        );
    }

    // Snapshots: the newest finished one of each kind.
    let newest: Vec<Document> = store
        .raw("snapshot_manifests")
        .aggregate(vec![
            doc! { "$match": { "status": { "$in": ["completed", "partial", "failed"] } } },
            doc! { "$sort": { "created_at": -1 } },
            doc! { "$group": {
                "_id": { "organization_id": "$organization_id", "kind": "$kind" },
                "status": { "$first": "$status" },
                "finished": { "$first": { "$ifNull": ["$completed_at", "$created_at"] } },
                "created_versions": { "$first": "$created_versions" },
                "deleted_objects": { "$first": "$deleted_objects" },
            } },
            doc! { "$sort": { "_id": 1 } },
        ])
        .await?
        .try_collect()
        .await?;
    let number = |d: &Document, f: &str| {
        d.get_i32(f)
            .map(f64::from)
            .or_else(|_| d.get_i64(f).map(|v| v as f64))
            .unwrap_or(0.0)
    };
    out.family(
        "guardian_snapshot_last_finished_timestamp_seconds",
        "gauge",
        "When the organization's newest finished snapshot of each kind ended.",
    );
    for row in &newest {
        if let Ok(at) = row.get_datetime("finished") {
            out.sample(
                "guardian_snapshot_last_finished_timestamp_seconds",
                &[
                    ("organization", &name(id_org(row))),
                    ("kind", id_str(row, "kind")),
                ],
                seconds(*at),
            );
        }
    }
    out.family(
        "guardian_snapshot_last_status",
        "gauge",
        "1 for the status (completed, partial or failed) of the organization's newest finished snapshot of each kind.",
    );
    for row in &newest {
        out.sample(
            "guardian_snapshot_last_status",
            &[
                ("organization", &name(id_org(row))),
                ("kind", id_str(row, "kind")),
                ("status", row.get_str("status").unwrap_or("unknown")),
            ],
            1.0,
        );
    }
    out.family(
        "guardian_reconciliation_missed_changes",
        "gauge",
        "Versions created plus objects marked deleted in the latest reconciliation. This does not measure webhook delivery.",
    );
    for row in newest
        .iter()
        .filter(|r| id_str(r, "kind") == "reconciliation")
    {
        out.sample(
            "guardian_reconciliation_missed_changes",
            &[("organization", &name(id_org(row)))],
            number(row, "created_versions") + number(row, "deleted_objects"),
        );
    }

    // Webhook receipts.
    let receipts = counts(
        store,
        "webhook_receipts",
        doc! { "status": { "$ne": "processed" } },
        doc! { "status": "$status" },
    )
    .await?;
    out.family(
        "guardian_webhook_receipts_unprocessed",
        "gauge",
        "Webhook receipts not processed yet, by status (failed ones are retried).",
    );
    for row in &receipts {
        out.sample(
            "guardian_webhook_receipts_unprocessed",
            &[("status", id_str(row, "status"))],
            count_of(row),
        );
    }

    // Changes in the last day, and ongoing impact.
    let day_ago = DateTime::from_millis(now.timestamp_millis() - 24 * 3600 * 1000);
    let changes = counts(
        store,
        "audit_change_groups",
        doc! { "created_at": { "$gte": day_ago } },
        doc! { "organization_id": "$organization_id" },
    )
    .await?;
    out.family(
        "guardian_changes_last_24h",
        "gauge",
        "Configuration changes received in the last 24 hours.",
    );
    for o in &organizations {
        let count = changes
            .iter()
            .find(|r| id_org(r) == Some(o.id))
            .map_or(0.0, count_of);
        out.sample(
            "guardian_changes_last_24h",
            &[("organization", &o.name)],
            count,
        );
    }
    let now = DateTime::now();
    let freezes: Vec<Document> = store
        .raw("freeze_windows")
        .find(doc! { "starts_at": { "$lte": now }, "ends_at": { "$gt": now } })
        .projection(doc! { "organization_ids": 1 })
        .await?
        .try_collect()
        .await?;
    out.family(
        "guardian_change_freeze_active",
        "gauge",
        "1 while a change freeze covers the organization.",
    );
    for o in &organizations {
        let frozen = freezes.iter().any(|f| {
            f.get_array("organization_ids")
                .map_or(true, |ids| ids.is_empty() || ids.contains(&o.id.into()))
        });
        out.sample(
            "guardian_change_freeze_active",
            &[("organization", &o.name)],
            f64::from(u8::from(frozen)),
        );
    }
    let ongoing = counts(
        store,
        "outage_evaluations",
        doc! { "flagged": { "$type": "string" }, "recovered_at": null },
        doc! { "organization_id": "$organization_id", "grade": "$flagged",
            "unresolved": { "$and": [
                {"$eq": ["$status", "final"]},
                {"$or": [
                    {"$ne": [{"$ifNull":["$last_error",null]}, null]},
                    {"$not": [{"$in":["$verdict.grade",["likely","possibly"]]}]}
                ]}
            ]}
        },
    )
    .await?;
    out.family(
        "guardian_impact_ongoing",
        "gauge",
        "Changes at sites flagged by the outage detection that have not recovered, by grade (likely, possibly).",
    );
    out.family("guardian_impact_unresolved","gauge",
        "Site flags whose checks ended without conclusive evidence of recovery or continuing impact.");
    for row in &ongoing {
        let unresolved = row
            .get_document("_id")
            .ok()
            .and_then(|id| id.get_bool("unresolved").ok())
            .unwrap_or_default();
        out.sample(
            if unresolved {
                "guardian_impact_unresolved"
            } else {
                "guardian_impact_ongoing"
            },
            &[
                ("organization", &name(id_org(row))),
                ("grade", id_str(row, "grade")),
            ],
            count_of(row),
        );
    }

    // Restores.
    let restores = counts(
        store,
        "restore_operations",
        doc! {},
        doc! { "status": "$status" },
    )
    .await?;
    out.family(
        "guardian_restores",
        "gauge",
        "Restore operations by status.",
    );
    for row in &restores {
        out.sample(
            "guardian_restores",
            &[("status", id_str(row, "status"))],
            count_of(row),
        );
    }

    // Git mirrors.
    let mirrors: Vec<Document> = store
        .raw("git_mirrors")
        .find(doc! { "enabled": true })
        .await?
        .try_collect()
        .await?;
    out.family(
        "guardian_git_mirror_ok",
        "gauge",
        "1 when the last push to the organization's Git mirror succeeded, 0 when it failed or none has run yet.",
    );
    for mirror in &mirrors {
        let ok =
            mirror.get_datetime("last_success_at").is_ok() && mirror.get_str("last_error").is_err();
        out.sample(
            "guardian_git_mirror_ok",
            &[(
                "organization",
                &name(mirror.get_object_id("organization_id").ok()),
            )],
            f64::from(u8::from(ok)),
        );
    }
    out.family(
        "guardian_git_mirror_last_success_timestamp_seconds",
        "gauge",
        "When the Git mirror was last brought up to date.",
    );
    for mirror in &mirrors {
        if let Ok(at) = mirror.get_datetime("last_success_at") {
            out.sample(
                "guardian_git_mirror_last_success_timestamp_seconds",
                &[(
                    "organization",
                    &name(mirror.get_object_id("organization_id").ok()),
                )],
                seconds(*at),
            );
        }
    }

    // Configuration checks.
    let findings: Vec<Document> = store
        .raw("policy_findings")
        .find(doc! { "resolved_at": null, "accepted_at": null })
        .projection(doc! { "organization_id": 1, "rule_id": 1 })
        .await?
        .try_collect()
        .await?;
    let mut open: BTreeMap<(String, &'static str), f64> = BTreeMap::new();
    for finding in &findings {
        let Some(rule) = finding
            .get_str("rule_id")
            .ok()
            .and_then(guardian_core::policy::rule)
        else {
            continue;
        };
        let organization = name(finding.get_object_id("organization_id").ok());
        *open
            .entry((organization, rule.severity.as_str()))
            .or_default() += 1.0;
    }
    out.family(
        "guardian_config_findings",
        "gauge",
        "Open findings of the configuration checks, by severity (critical, warning, info); accepted ones are left out.",
    );
    for ((organization, severity), count) in &open {
        out.sample(
            "guardian_config_findings",
            &[("organization", organization), ("severity", severity)],
            *count,
        );
    }
    Ok(())
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|given| crate::api::tokens::same(given.trim(), token))
}

/// `GET /metrics`.
pub async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let token = &state.settings.metrics_token;
    if token.is_empty() {
        return crate::http::detail(StatusCode::NOT_FOUND, "Not Found");
    }
    if !authorized(&headers, token) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "A bearer token is required\n",
        )
            .into_response();
    }
    let mut out = Exposition::default();
    out.family("guardian_build_info", "gauge", "The running version.");
    out.sample(
        "guardian_build_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1.0,
    );
    write_http(&mut out);
    out.family(
        "guardian_database_up",
        "gauge",
        "1 when the database answered this scrape's reads.",
    );
    let up = match state.services.as_ref() {
        Some(services) => match write_database(&services.store, &mut out, DateTime::now()).await {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, "metrics: a database read failed");
                false
            }
        },
        None => false,
    };
    out.sample("guardian_database_up", &[], f64::from(u8::from(up)));
    (
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        out.finish(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_are_written_in_the_text_format() {
        let mut out = Exposition::default();
        out.family("x_total", "counter", "Things.");
        out.sample(
            "x_total",
            &[("organization", "Lab \"A\"\n"), ("k", "v")],
            3.0,
        );
        out.sample("x_total", &[], 0.25);
        assert_eq!(
            out.finish(),
            "# HELP x_total Things.\n# TYPE x_total counter\nx_total{organization=\"Lab \\\"A\\\"\\n\",k=\"v\"} 3\nx_total 0.25\n"
        );
    }

    #[test]
    fn requests_fill_the_histogram_cumulatively() {
        record("GET", "/test/{id}", StatusCode::OK, 0.07);
        record("GET", "/test/{id}", StatusCode::NOT_FOUND, 3.0);
        let mut out = Exposition::default();
        write_http(&mut out);
        let text = out.finish();
        assert!(
            text.contains(
                "guardian_http_requests_total{method=\"GET\",route=\"/test/{id}\",status=\"2xx\"} 1"
            ),
            "{text}"
        );
        assert!(text.contains(
            "guardian_http_requests_total{method=\"GET\",route=\"/test/{id}\",status=\"4xx\"} 1"
        ));
        assert!(text.contains("guardian_http_request_duration_seconds_bucket{method=\"GET\",route=\"/test/{id}\",le=\"0.05\"} 0"));
        assert!(text.contains("guardian_http_request_duration_seconds_bucket{method=\"GET\",route=\"/test/{id}\",le=\"0.1\"} 1"));
        assert!(text.contains("guardian_http_request_duration_seconds_bucket{method=\"GET\",route=\"/test/{id}\",le=\"5\"} 2"));
        assert!(text.contains("guardian_http_request_duration_seconds_bucket{method=\"GET\",route=\"/test/{id}\",le=\"+Inf\"} 2"));
        assert!(text.contains(
            "guardian_http_request_duration_seconds_count{method=\"GET\",route=\"/test/{id}\"} 2"
        ));
    }

    #[test]
    fn only_the_configured_token_is_accepted() {
        let mut headers = HeaderMap::new();
        assert!(!authorized(&headers, "s3cret-token"));
        headers.insert(header::AUTHORIZATION, "Bearer wrong".parse().unwrap());
        assert!(!authorized(&headers, "s3cret-token"));
        headers.insert(
            header::AUTHORIZATION,
            "Bearer s3cret-token".parse().unwrap(),
        );
        assert!(authorized(&headers, "s3cret-token"));
    }
}
