//! The Overview page's read model (`api/routes/overview.py`, `services/overview.py`): the badge counts from one
//! faceted aggregation, the newest change groups through the change list's summaries, and the operational sections
//! (safety net, pending approvals, failed restores) that only have a present.

use super::change_groups::summaries;
use super::point_in_time::{echo, now, window};
use super::user_admin::{query, regex_escape};
use super::validate::{Choice, Model, object_id};
use super::{ApiError, ApiResult, Viewer, iso, services};
use crate::http::AppState;
use crate::projection::excluded_expression;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::py_strip;
use guardian_store::documents::approval::RestoreApproval;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{RestoreMode, RestoreOperation, RestoreStatus};
use guardian_store::documents::snapshot::{SnapshotManifest, SnapshotStatus};
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use serde_json::{Value, json};

const RANGES: &[&str] = &["24h", "7d", "30d"];
const FEED_LIMIT: i64 = 50;
const APPROVAL_LIMIT: i64 = 10;
const FAILED_RESTORE_LIMIT: i64 = 10;
/// A safety-net row turns amber once what it watches is this many cadences behind.
const OVERDUE_FACTOR: i64 = 2;
/// Under this, the last webhook event reads as current; past it, the row says how long ago it was.
const WEBHOOK_RECENT_MINUTES: i64 = 15;
const MINUTES_PER_HOUR: i64 = 60;
const MINUTES_PER_DAY: i64 = 24 * MINUTES_PER_HOUR;
const MINUTES_PER_WEEK: i64 = 7 * MINUTES_PER_DAY;
/// As the Settings card counts a month; the overdue margin covers the longer ones.
const MINUTES_PER_MONTH: i64 = 30 * MINUTES_PER_DAY;
const MICROS_PER_MINUTE: i64 = 60_000_000;
const FAILED_RESTORES: [RestoreStatus; 2] =
    [RestoreStatus::Failed, RestoreStatus::CompensationAvailable];
/// A snapshot attempt that finished, however it finished: a failure is news, not something to skip.
const TERMINAL_SNAPSHOTS: [SnapshotStatus; 3] = [
    SnapshotStatus::Completed,
    SnapshotStatus::Partial,
    SnapshotStatus::Failed,
];

/// `require_organization`'s organization, or its 404.
async fn organization(store: &Store, id: ObjectId) -> ApiResult<Organization> {
    store
        .collection::<Organization>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found("Organization not found"))
}

/// `actor_pattern`: the viewer's address or its local part, anchored.
fn actor_pattern(email: &str) -> String {
    let address = py_strip(email).to_lowercase();
    let local = address.split('@').next().unwrap_or_default().to_string();
    format!("^({}|{})$", regex_escape(&address), regex_escape(&local))
}

/// The four windowed change-group counts, from one `$facet`.
struct GroupCounts {
    change_groups: i64,
    impacting: i64,
    mine: i64,
    unrecovered: i64,
}

fn window_criteria(organization_id: ObjectId, start: DateTime, end: DateTime) -> Document {
    doc! {
        "organization_id": organization_id,
        "occurred_at": { "$gte": start, "$lte": end },
        "changed_objects.0": { "$exists": true },
    }
}

async fn group_counts(
    store: &Store,
    organization_id: ObjectId,
    start: DateTime,
    end: DateTime,
    email: &str,
) -> ApiResult<GroupCounts> {
    let eligible = || doc! { "$not": [excluded_expression()] };
    let rows: Vec<Document> = store
        .raw(AuditChangeGroup::COLLECTION)
        .aggregate(vec![
            doc! { "$match": window_criteria(organization_id, start, end) },
            doc! { "$facet": {
                "change_groups": [{ "$count": "value" }],
                "impacting": [
                    { "$match": { "impact_severity": { "$in": ["warning", "critical"] }, "$expr": eligible() } },
                    { "$count": "value" },
                ],
                "mine": [
                    { "$match": { "actor": { "$regex": actor_pattern(email), "$options": "i" } } },
                    { "$count": "value" },
                ],
                "unrecovered": [
                    { "$match": { "recovery_state": "unrecovered", "$expr": eligible() } },
                    { "$count": "value" },
                ],
            } },
        ])
        .await?
        .try_collect()
        .await?;
    let row = rows.into_iter().next().unwrap_or_default();
    let value = |key: &str| -> i64 {
        row.get_array(key)
            .ok()
            .and_then(|bucket| bucket.first())
            .and_then(|first| first.as_document())
            .and_then(|first| match first.get("value") {
                Some(bson::Bson::Int32(count)) => Some(i64::from(*count)),
                Some(bson::Bson::Int64(count)) => Some(*count),
                _ => None,
            })
            .unwrap_or(0)
    };
    Ok(GroupCounts {
        change_groups: value("change_groups"),
        impacting: value("impacting"),
        mine: value("mine"),
        unrecovered: value("unrecovered"),
    })
}

fn statuses<T: Copy>(values: &[T], name: fn(T) -> &'static str) -> Vec<&'static str> {
    values.iter().map(|value| name(*value)).collect()
}

/// Failed restores still waiting for someone: an operator's dismissal takes one off the Overview.
fn failed_restores(organization_id: ObjectId) -> Document {
    doc! {
        "organization_id": organization_id,
        "status": { "$in": statuses(&FAILED_RESTORES, RestoreStatus::as_str) },
        "dismissed_at": null,
    }
}

/// This backend's own: change groups in the window of the same length just before `start`, for the trend.
async fn previous_change_groups(
    store: &Store,
    organization_id: ObjectId,
    start: DateTime,
    end: DateTime,
) -> ApiResult<u64> {
    let length = end.timestamp_millis() - start.timestamp_millis();
    let previous = DateTime::from_millis(start.timestamp_millis() - length);
    Ok(store
        .raw(AuditChangeGroup::COLLECTION)
        .count_documents(doc! {
            "organization_id": organization_id,
            "occurred_at": { "$gte": previous, "$lt": start },
            "changed_objects.0": { "$exists": true },
        })
        .await?)
}

/// `OverviewCountsResponse`. Impact and recovery are today's knowledge about a change, and approvals and failed
/// restores are live state: none of them is counted under a past instant.
async fn counts(
    store: &Store,
    organization_id: ObjectId,
    start: DateTime,
    end: DateTime,
    email: &str,
    historical: bool,
) -> ApiResult<Value> {
    let groups = group_counts(store, organization_id, start, end, email).await?;
    let previous = previous_change_groups(store, organization_id, start, end).await?;
    let (pending, failed) = if historical {
        (0, 0)
    } else {
        let pending = store
            .collection::<RestoreApproval>()
            .count_documents(doc! { "organization_id": organization_id, "status": "pending" })
            .await?;
        let failed = store
            .collection::<RestoreOperation>()
            .count_documents(failed_restores(organization_id))
            .await?;
        (pending, failed)
    };
    Ok(json!({
        "change_groups": groups.change_groups,
        "previous_change_groups": previous,
        "impacting": if historical { 0 } else { groups.impacting },
        "mine": groups.mine,
        "unrecovered": if historical { 0 } else { groups.unrecovered },
        "pending_approvals": pending,
        "failed_restores": failed,
        "impact_source": if historical { Value::Null } else { json!("legacy") },
    }))
}

/// `cron_cadence_minutes`: the longest a reconciliation schedule the app writes leaves between two runs.
fn cron_cadence_minutes(expression: &str) -> Option<i64> {
    let fields: Vec<&str> = expression.split_whitespace().collect();
    let [minute, hour, day_of_month, _month, day_of_week] = fields.as_slice() else {
        return None;
    };
    if *day_of_week != "*" {
        return Some(MINUTES_PER_WEEK);
    }
    if *day_of_month != "*" {
        return Some(MINUTES_PER_MONTH);
    }
    let step = |field: &str| -> Option<i64> {
        let digits = field.strip_prefix("*/")?;
        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse().ok())
            .flatten()
    };
    if let Some(minutes) = step(minute) {
        return Some(minutes);
    }
    if let Some(hours) = step(hour) {
        return Some(hours * MINUTES_PER_HOUR);
    }
    if *minute == "*" {
        return Some(1);
    }
    if *hour == "*" {
        return Some(MINUTES_PER_HOUR);
    }
    let entries: Vec<&str> = hour.split(',').collect();
    if !entries
        .iter()
        .all(|entry| !entry.is_empty() && entry.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(MINUTES_PER_DAY);
    }
    let mut hours: Vec<i64> = entries
        .iter()
        .filter_map(|entry| entry.parse().ok())
        .collect();
    hours.sort_unstable();
    hours.dedup();
    let next = hours.iter().skip(1).copied().chain([hours[0] + 24]);
    let gaps = hours
        .iter()
        .zip(next)
        .map(|(earlier, later)| later - earlier);
    gaps.max().map(|gap| gap * MINUTES_PER_HOUR)
}

/// `format_cadence`: `12H`, `1D`, `15M`.
fn format_cadence(minutes: i64) -> String {
    if minutes % MINUTES_PER_DAY == 0 {
        format!("{}D", minutes / MINUTES_PER_DAY)
    } else if minutes % MINUTES_PER_HOUR == 0 {
        format!("{}H", minutes / MINUTES_PER_HOUR)
    } else {
        format!("{minutes}M")
    }
}

/// `format_duration`: an elapsed interval as the design writes it (`5h 10m`).
fn format_duration(micros: i64) -> String {
    let minutes = micros.div_euclid(MICROS_PER_MINUTE).max(0);
    let (days, minutes) = (minutes / MINUTES_PER_DAY, minutes % MINUTES_PER_DAY);
    let (hours, minutes) = (minutes / MINUTES_PER_HOUR, minutes % MINUTES_PER_HOUR);
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

fn chrono_of(moment: DateTime) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(moment.timestamp_millis()).unwrap_or_default()
}

/// `format_clock`: `14:18Z`.
fn format_clock(moment: DateTime) -> String {
    chrono_of(moment).format("%H:%MZ").to_string()
}

/// `format_day`: `06 SEP`.
fn format_day(moment: DateTime) -> String {
    chrono_of(moment).format("%d %b").to_string().to_uppercase()
}

/// Microseconds from a stored instant to `now`.
fn since(now: i64, moment: DateTime) -> i64 {
    now - moment.timestamp_millis() * 1000
}

fn row(key: &str, label: impl Into<String>, status: &str, detail: impl Into<String>) -> Value {
    json!({ "key": key, "label": label.into(), "status": status, "detail": detail.into() })
}

fn snapshot_instant(snapshot: &SnapshotManifest) -> DateTime {
    snapshot
        .completed_at
        .or(snapshot.started_at)
        .unwrap_or(snapshot.created_at)
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// Only a completed run is a backup: a failed or partial one leaves the record incomplete however recent it is.
fn backup_row(snapshot: Option<&SnapshotManifest>, now: i64) -> Value {
    let Some(snapshot) = snapshot else {
        return row("backup", "No snapshot recorded", "warn", "—");
    };
    let captured = snapshot_instant(snapshot);
    match snapshot.status {
        SnapshotStatus::Failed => row(
            "backup",
            "Last backup failed",
            "warn",
            format_clock(captured),
        ),
        SnapshotStatus::Partial => {
            let errors = snapshot.errors.len();
            row(
                "backup",
                format!("Last backup incomplete · {errors} error{}", plural(errors)),
                "warn",
                format_clock(captured),
            )
        }
        _ => {
            let behind = since(now, captured);
            row(
                "backup",
                format!("Backup {} behind", format_duration(behind)),
                if behind <= MINUTES_PER_DAY * MICROS_PER_MINUTE {
                    "ok"
                } else {
                    "warn"
                },
                format_clock(captured),
            )
        }
    }
}

/// Mist sends an audit event only when someone changes the configuration, so a quiet organization goes hours
/// without one: time since the last event is not a fault. The webhook is judged by what the last reconciliation
/// found instead: a version it had to create, or an object it found gone, is a change the webhook did not bring.
fn webhook_row(
    organization: &Organization,
    reconciliation: Option<&SnapshotManifest>,
    now: i64,
) -> Value {
    if organization
        .encrypted_webhook_secret
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return row("webhook", "Webhook not configured", "warn", "—");
    }
    if organization.webhook_last_signature_valid == Some(false) {
        let detail = organization
            .webhook_last_received_at
            .map_or_else(|| "—".to_string(), format_clock);
        return row(
            "webhook",
            "Last webhook event had a bad signature",
            "warn",
            detail,
        );
    }
    let read = reconciliation.filter(|run| {
        matches!(
            run.status,
            SnapshotStatus::Completed | SnapshotStatus::Partial
        )
    });
    if let Some(run) = read {
        let missed = run.created_versions + run.deleted_objects;
        if missed > 0 {
            return row(
                "webhook",
                format!(
                    "Reconciliation found {missed} change{} the webhook missed",
                    plural(usize::try_from(missed).unwrap_or(usize::MAX))
                ),
                "warn",
                format_clock(snapshot_instant(run)),
            );
        }
    }
    let Some(received) = organization.webhook_last_received_at else {
        return row("webhook", "No webhook events received yet", "ok", "—");
    };
    let gap = since(now, received);
    let label = if gap >= WEBHOOK_RECENT_MINUTES * MICROS_PER_MINUTE {
        format!("Last webhook event {} ago", format_duration(gap))
    } else {
        "Webhook delivery current".to_string()
    };
    row("webhook", label, "ok", format_clock(received))
}

/// The cadence judged from the last completed reconciliation, or from `start` when none has completed: a failed
/// attempt must not reset the clock, and one that never ran must not read as on schedule forever.
fn reconciliation_row(
    organization: &Organization,
    reconciliation: Option<&SnapshotManifest>,
    start: DateTime,
    now: i64,
) -> Value {
    let minutes = cron_cadence_minutes(&organization.reconciliation_cron);
    let cadence = minutes.map_or_else(|| "—".to_string(), format_cadence);
    let completed = reconciliation.filter(|run| run.status == SnapshotStatus::Completed);
    let captured = completed.map_or(start, snapshot_instant);
    let overdue = minutes
        .is_some_and(|minutes| since(now, captured) > minutes * OVERDUE_FACTOR * MICROS_PER_MINUTE);
    let status = reconciliation.map(|run| run.status);
    let (label, state) = if status == Some(SnapshotStatus::Failed) {
        ("Last reconciliation failed", "warn")
    } else if status == Some(SnapshotStatus::Partial) {
        ("Last reconciliation incomplete", "warn")
    } else if overdue && completed.is_none() {
        ("Reconciliation never completed", "warn")
    } else if overdue {
        ("Reconciliation overdue", "warn")
    } else {
        ("Reconciliation on schedule", "ok")
    };
    row("reconciliation", label, state, cadence)
}

fn credential_row(organization: &Organization) -> Value {
    if organization
        .credential_error
        .as_deref()
        .is_some_and(|error| !error.is_empty())
    {
        return row("credential", "Token not verified", "crit", "—");
    }
    match organization.credential_verified_at {
        None => row("credential", "Token not verified", "warn", "—"),
        Some(verified) => row(
            "credential",
            "Service token verified",
            "ok",
            format_day(verified),
        ),
    }
}

/// `build_safety_net`.
pub(crate) fn safety_net(
    organization: &Organization,
    snapshot: Option<&SnapshotManifest>,
    reconciliation: Option<&SnapshotManifest>,
    now: i64,
) -> Vec<Value> {
    let mut items = vec![
        backup_row(snapshot, now),
        webhook_row(organization, reconciliation, now),
    ];
    if snapshot.is_some() {
        // With no reconciliation, the clock starts where the organization did: a manual snapshot is not one.
        let start = organization
            .initial_snapshot_completed_at
            .unwrap_or(organization.created_at);
        items.push(reconciliation_row(organization, reconciliation, start, now));
    }
    items.push(credential_row(organization));
    items
}

fn pending_approval(approval: &RestoreApproval) -> Value {
    let objects = approval.object_count;
    let deletes = approval.delete_count;
    let mut detail = format!("{objects} object{}", if objects == 1 { "" } else { "s" });
    if deletes != 0 {
        detail = format!(
            "{detail} · {deletes} deletion{}",
            if deletes == 1 { "" } else { "s" }
        );
    }
    json!({
        "id": approval.id.to_hex(),
        "restore_operation_id": approval.restore_operation_id.to_hex(),
        "title": if approval.summary.is_empty() { "Restore approval" } else { approval.summary.as_str() },
        "detail": detail,
        "requested_by_email": approval.requested_by_email,
        "requested_at": iso(approval.created_at),
    })
}

fn failed_restore(operation: &RestoreOperation) -> Value {
    let actions = operation.actions.len();
    let detail = match operation.failure_action_order {
        Some(order) if actions > 0 => format!("Failed at action {} of {actions}", order + 1),
        _ => format!("{actions} planned action{}", plural(actions)),
    };
    json!({
        "id": operation.id.to_hex(),
        "title": match operation.mode {
            RestoreMode::Exact => "Exact point-in-time restore",
            RestoreMode::NonDestructive => "Non-destructive restore",
        },
        "detail": detail,
        "failed_at": iso(operation.completed_at.unwrap_or(operation.updated_at)),
        "compensation_available": operation.status == RestoreStatus::CompensationAvailable,
    })
}

pub(crate) async fn latest_snapshot(
    store: &Store,
    organization_id: ObjectId,
    reconciliation: bool,
) -> ApiResult<Option<SnapshotManifest>> {
    let mut criteria = doc! {
        "organization_id": organization_id,
        "status": { "$in": statuses(&TERMINAL_SNAPSHOTS, SnapshotStatus::as_str) },
    };
    if reconciliation {
        criteria.insert("kind", "reconciliation");
    }
    Ok(store
        .collection::<SnapshotManifest>()
        .find_one(criteria)
        .sort(doc! { "created_at": -1 })
        .await?)
}

/// `GET /organizations/{organization_id}/overview`: the Overview read model, or only its badge counts.
pub async fn overview(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let range = model.defaulted_choice("range", RANGES, Choice::Literal);
    let counts_only = model.boolean("counts_only", false);
    let as_of = model.optional_moment("as_of");
    let services = services(&state)?;
    let store = &services.store;
    // `require_organization` is solved first: its path error leads, and its 404 comes before the query is read.
    let organization = match object_id("organization_id", &organization_id) {
        Ok(id) => {
            let organization = organization(store, id).await?;
            model.finish()?;
            organization
        }
        Err(error) => {
            let mut errors = vec![error];
            if let Err(ApiError::Validation(more)) = model.finish() {
                errors.extend(more);
            }
            return Err(ApiError::Validation(errors));
        }
    };
    let (Some(range), Some(counts_only), Some(as_of)) = (range, counts_only, as_of) else {
        unreachable!("a valid query yields its filters");
    };
    let organization_id = organization.id;
    let historical = as_of.is_some();
    let (start, end) = window(range.as_deref().unwrap_or("24h"), as_of)?;
    let (start_at, end_at) = (start.to_bson(), end.to_bson());
    let email = viewer.user.email.as_str();
    let counts = counts(store, organization_id, start_at, end_at, email, historical).await?;
    let mut response = json!({
        "generated_at": "",
        "range_start": echo(start)?,
        "range_end": echo(end)?,
        "counts": counts,
        "change_groups": [],
        "safety_net": [],
        "pending_approvals": [],
        "failed_restores": [],
        "latest_snapshot_at": null,
        "latest_snapshot_objects": null,
        "historical": historical,
        // Filled from the returned rows below; with Guardian off no row carries a projection and the card is left out.
        "guardian_feed_counts": null,
    });
    if !counts_only {
        let groups: Vec<AuditChangeGroup> = store
            .collection::<AuditChangeGroup>()
            .find(window_criteria(organization_id, start_at, end_at))
            .sort(doc! { "occurred_at": -1 })
            .limit(FEED_LIMIT)
            .await?
            .try_collect()
            .await?;
        let rows = summaries(
            store,
            organization_id,
            &groups,
            email,
            historical,
            state.settings.guardian_enabled,
        )
        .await?;
        if !historical {
            response["guardian_feed_counts"] = guardian_feed_counts(&rows);
        }
        response["change_groups"] = Value::Array(rows);
        // Change history has a past; approvals, failed restores and the safety net only have a present.
        if !historical {
            let approvals: Vec<RestoreApproval> = store
                .collection::<RestoreApproval>()
                .find(doc! { "organization_id": organization_id, "status": "pending" })
                .sort(doc! { "created_at": 1 })
                .limit(APPROVAL_LIMIT)
                .await?
                .try_collect()
                .await?;
            let failures: Vec<RestoreOperation> = store
                .collection::<RestoreOperation>()
                .find(failed_restores(organization_id))
                .sort(doc! { "updated_at": -1 })
                .limit(FAILED_RESTORE_LIMIT)
                .await?
                .try_collect()
                .await?;
            let snapshot = latest_snapshot(store, organization_id, false).await?;
            let reconciliation = latest_snapshot(store, organization_id, true).await?;
            let now = now().utc_micros;
            response["safety_net"] = Value::Array(safety_net(
                &organization,
                snapshot.as_ref(),
                reconciliation.as_ref(),
                now,
            ));
            response["pending_approvals"] = approvals.iter().map(pending_approval).collect();
            response["failed_restores"] = failures.iter().map(failed_restore).collect();
            response["latest_snapshot_at"] =
                json!(snapshot.as_ref().map(|s| iso(snapshot_instant(s))));
            response["latest_snapshot_objects"] =
                json!(snapshot.as_ref().map(|s| s.discovered_objects));
        }
    }
    response["generated_at"] = json!(echo(now())?);
    Ok(Json(response))
}

/// `guardian_feed_counts`: the returned rows bucketed by what Guardian recorded, each row exactly once: no root
/// (`not_recorded`), an unreadable projection (`unavailable`), a root with nothing published (`pending`), or the
/// published peak. When no row carries a projection at all there is nothing to summarize and the card is left out.
pub fn guardian_feed_counts(rows: &[Value]) -> Value {
    if rows.iter().all(|row| row["guardian"].is_null()) {
        return Value::Null;
    }
    let buckets = [
        "not_recorded",
        "unavailable",
        "pending",
        "none",
        "info",
        "warning",
        "critical",
    ];
    let mut counts = [0usize; 7];
    for row in rows {
        let guardian = &row["guardian"];
        let bucket = if guardian.is_null() {
            "not_recorded"
        } else if guardian["availability"] == "unavailable" {
            "unavailable"
        } else {
            guardian["result"]["peak"].as_str().unwrap_or("pending")
        };
        if let Some(index) = buckets.iter().position(|name| *name == bucket) {
            counts[index] += 1;
        }
    }
    let mut counted = serde_json::Map::new();
    counted.insert("scope".into(), json!("returned_feed"));
    counted.insert("total".into(), json!(rows.len()));
    for (name, count) in buckets.iter().zip(counts) {
        counted.insert((*name).into(), json!(count));
    }
    Value::Object(counted)
}

#[cfg(test)]
mod feed_tests {
    use super::guardian_feed_counts;
    use serde_json::{Value, json};

    #[test]
    fn each_row_falls_in_one_guardian_bucket() {
        let rows = vec![
            json!({ "guardian": null }),
            json!({ "guardian": { "availability": "unavailable", "status": null, "result": null } }),
            json!({ "guardian": { "availability": "projected", "status": "waiting", "result": null } }),
            json!({ "guardian": { "availability": "projected", "status": "done", "result": { "peak": "critical" } } }),
            json!({ "guardian": { "availability": "projected", "status": "done", "result": { "peak": "none" } } }),
        ];
        assert_eq!(
            guardian_feed_counts(&rows),
            json!({
                "scope": "returned_feed", "total": 5, "not_recorded": 1, "unavailable": 1, "pending": 1,
                "none": 1, "info": 0, "warning": 0, "critical": 1,
            })
        );
        let keys: Vec<String> = guardian_feed_counts(&rows)
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            keys,
            [
                "scope",
                "total",
                "not_recorded",
                "unavailable",
                "pending",
                "none",
                "info",
                "warning",
                "critical"
            ]
        );
        assert_eq!(
            guardian_feed_counts(&[json!({ "guardian": null })]),
            Value::Null
        );
        assert_eq!(guardian_feed_counts(&[]), Value::Null);
    }
}

#[cfg(test)]
mod tests {
    use super::{cron_cadence_minutes, format_cadence, format_clock, format_day, format_duration};

    #[test]
    fn cadences_are_read_as_the_settings_card_writes_them() {
        assert_eq!(cron_cadence_minutes("0 2 * * *"), Some(24 * 60));
        assert_eq!(cron_cadence_minutes("0 */6 * * *"), Some(6 * 60));
        assert_eq!(cron_cadence_minutes("*/15 * * * *"), Some(15));
        assert_eq!(cron_cadence_minutes("0 2,14 * * *"), Some(12 * 60));
        assert_eq!(cron_cadence_minutes("0 1,4 * * *"), Some(21 * 60));
        assert_eq!(cron_cadence_minutes("0 2 * * 1"), Some(7 * 24 * 60));
        assert_eq!(cron_cadence_minutes("0 2 1 * *"), Some(30 * 24 * 60));
        assert_eq!(cron_cadence_minutes("* 2 * * *"), Some(1));
        assert_eq!(cron_cadence_minutes("5 * * * *"), Some(60));
        assert_eq!(cron_cadence_minutes("0 2-4 * * *"), Some(24 * 60));
        assert_eq!(cron_cadence_minutes("0 2 * *"), None);
        assert_eq!(format_cadence(720), "12H");
        assert_eq!(format_cadence(1440), "1D");
        assert_eq!(format_cadence(15), "15M");
        assert_eq!(format_duration(-5), "0m");
        assert_eq!(format_duration((5 * 60 + 10) * 60_000_000), "5h 10m");
        assert_eq!(format_duration((26 * 60 + 10) * 60_000_000), "1d 2h");
        // 2026-09-06T14:18:59.999Z
        let moment = bson::DateTime::from_millis(1_788_704_339_999);
        assert_eq!(format_clock(moment), "14:18Z");
        assert_eq!(format_day(moment), "06 SEP");
    }
}
