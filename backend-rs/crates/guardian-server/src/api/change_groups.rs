//! The change list (`api/routes/change_groups.py`, `ChangeGroupService.list_groups`, `build_criteria`): one filtered,
//! newest-first page of change groups, each summarized from its stored projection and its monitoring sessions.
//!
//! Guardian summaries are read only when Guardian is enabled, which phase 7 ports; until then `guardian` is null,
//! as it is in Python with Guardian off (the default).

use super::user_admin::{query, regex_escape};
use super::validate::{Choice, Model, object_id};
use super::{ApiError, ApiResult, Viewer, services};
use crate::change_groups::summarize;
use crate::http::AppState;
use crate::projection::excluded_expression;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_store::documents::monitoring::MonitoringSession;
use guardian_store::documents::snapshot::LogicalObject;
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

const RANGES: &[&str] = &["24h", "7d", "30d"];
const SEVERITIES: &[&str] = &["any", "critical", "warning", "none"];
const HISTORICAL_SEVERITY: &str = "Impact severity cannot be filtered at a past point in time";

/// The fields of a monitoring session the list never reads, and the largest: device state snapshots, per-bucket SLE
/// trends and the AI assessment. Leaving them on the server keeps the read small on large organizations.
fn summary_projection() -> Document {
    doc! {
        "device_comparisons": 0,
        "baseline.trend": 0,
        "observations.trend": 0,
        "ai_assessment": 0,
    }
}

/// `ChangeGroupListFilters`.
struct Filters {
    range: String,
    severity: String,
    actor: Option<String>,
    q: Option<String>,
    skip: i64,
    limit: i64,
    as_of: Option<DateTime>,
}

fn filters(model: &mut Model<'_>) -> Option<Filters> {
    let range = model.defaulted_choice("range", RANGES, Choice::Literal);
    let severity = model.defaulted_choice("severity", SEVERITIES, Choice::Literal);
    let actor = model.optional_string("actor", 0, usize::MAX);
    let q = model.optional_string("q", 0, usize::MAX);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 100, 1, Some(500));
    let as_of = model.optional_datetime("as_of");
    Some(Filters {
        range: range?.unwrap_or_else(|| "24h".into()),
        severity: severity?.unwrap_or_else(|| "any".into()),
        actor: actor?,
        q: q?,
        skip: skip?,
        limit: limit?,
        as_of: as_of?,
    })
}

/// `resolve_window`: the range ending at the instant being viewed, or now.
fn window(range: &str, as_of: Option<DateTime>) -> (DateTime, DateTime) {
    let end = as_of.unwrap_or_else(DateTime::now);
    let hours = match range {
        "7d" => 7 * 24,
        "30d" => 30 * 24,
        _ => 24,
    };
    let start = DateTime::from_millis(end.timestamp_millis() - hours * 3_600_000);
    (start, end)
}

/// `build_criteria`: the organization-scoped query for one filtered page.
fn criteria(organization_id: ObjectId, filters: &Filters) -> Document {
    let (start, end) = window(&filters.range, filters.as_of);
    let mut criteria = doc! {
        "organization_id": organization_id,
        "occurred_at": { "$gte": start, "$lte": end },
        // `confirmed_changes`: a receipt alone is not a captured difference.
        "changed_objects.0": { "$exists": true },
    };
    // Impact severity holds today's verdict, so a past window cannot be filtered by it (the route refuses it).
    if filters.as_of.is_none() {
        match filters.severity.as_str() {
            "critical" | "warning" => {
                criteria.insert("impact_severity", filters.severity.as_str());
                criteria.insert("$expr", doc! { "$not": [excluded_expression()] });
            }
            "none" => {
                criteria.insert(
                    "$and",
                    vec![doc! { "$or": [
                        { "impact_severity": { "$in": ["none", "info"] } },
                        { "$expr": excluded_expression() },
                    ] }],
                );
            }
            _ => {}
        }
    }
    // One person: anchored, so "admin" does not also select "admin2".
    if let Some(actor) = filters.actor.as_deref().filter(|actor| !actor.is_empty()) {
        criteria.insert(
            "actor",
            doc! { "$regex": format!("^{}$", regex_escape(actor)), "$options": "i" },
        );
    }
    if let Some(text) = filters.q.as_deref().filter(|text| !text.is_empty()) {
        let pattern = regex_escape(text);
        let matches = |field: &str| doc! { field: { "$regex": &pattern, "$options": "i" } };
        let mut clauses = vec![
            matches("audit_id"),
            matches("actor"),
            matches("changed_objects.object_name"),
        ];
        // The summary narrates today's outcome, which a past view withholds; it cannot select rows there either.
        if filters.as_of.is_none() {
            clauses.push(matches("summary"));
        }
        criteria.insert("$or", clauses);
    }
    criteria
}

/// `site_names`: each site's stored name, by its Mist id; sites without a name are left out.
pub(super) async fn site_names(
    store: &Store,
    organization_id: ObjectId,
    site_ids: &[String],
) -> ApiResult<HashMap<String, String>> {
    if site_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sites: Vec<Document> = store
        .raw(LogicalObject::COLLECTION)
        .find(doc! {
            "organization_id": organization_id,
            "object_type": "sites",
            "current_mist_id": { "$in": site_ids },
        })
        .projection(doc! { "current_mist_id": 1, "name": 1 })
        .await?
        .try_collect()
        .await?;
    let mut names = HashMap::new();
    for site in &sites {
        if let (Ok(id), Ok(name)) = (site.get_str("current_mist_id"), site.get_str("name"))
            && !name.is_empty()
        {
            names.insert(id.to_string(), name.to_string());
        }
    }
    Ok(names)
}

/// `sessions_by_id`, without the fields a summary never reads.
async fn summary_sessions(
    store: &Store,
    organization_id: ObjectId,
    session_ids: Vec<ObjectId>,
) -> ApiResult<HashMap<ObjectId, MonitoringSession>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sessions: Vec<MonitoringSession> = store
        .collection::<MonitoringSession>()
        .find(doc! { "organization_id": organization_id, "_id": { "$in": session_ids } })
        .projection(summary_projection())
        .await?
        .try_collect()
        .await?;
    Ok(sessions.into_iter().map(|s| (s.id, s)).collect())
}

/// `GET /organizations/{organization_id}/change-groups`: change groups in the window, newest first.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let filters = filters(&mut model);
    let services = services(&state)?;
    let store = &services.store;
    // `require_organization` runs before the route's query is read: its 404 comes first, and its path error leads.
    let organization_id = match object_id("organization_id", &organization_id) {
        Ok(id) => {
            super::history::organization_exists(store, id).await?;
            model.finish()?;
            id
        }
        Err(error) => {
            let mut errors = vec![error];
            if let Err(ApiError::Validation(more)) = model.finish() {
                errors.extend(more);
            }
            return Err(ApiError::Validation(errors));
        }
    };
    let filters = filters.unwrap_or_else(|| unreachable!("a valid query yields its filters"));
    if filters.as_of.is_some() && filters.severity != "any" {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, HISTORICAL_SEVERITY));
    }
    let criteria = criteria(organization_id, &filters);
    let groups_collection = store.collection::<AuditChangeGroup>();
    let total = groups_collection.count_documents(criteria.clone()).await?;
    let groups: Vec<AuditChangeGroup> = groups_collection
        .find(criteria)
        .sort(doc! { "occurred_at": -1 })
        .skip(u64::try_from(filters.skip).unwrap_or(0))
        .limit(filters.limit)
        .await?
        .try_collect()
        .await?;
    let historical = filters.as_of.is_some();
    let email = viewer.user.email.as_str();
    let mut items = Vec::with_capacity(groups.len());
    if !groups.is_empty() {
        let site_ids: BTreeSet<String> = groups
            .iter()
            .flat_map(|group| group.affected_site_ids.iter().cloned())
            .collect();
        let site_ids: Vec<String> = site_ids.into_iter().collect();
        let names = site_names(store, organization_id, &site_ids).await?;
        let sessions = if historical {
            HashMap::new()
        } else {
            let ids = groups
                .iter()
                .flat_map(|group| group.monitoring_session_ids.iter().copied())
                .collect();
            summary_sessions(store, organization_id, ids).await?
        };
        for group in &groups {
            let own: Vec<MonitoringSession> = group
                .monitoring_session_ids
                .iter()
                .filter_map(|id| sessions.get(id).cloned())
                .collect();
            items.push(serde_json::to_value(summarize(
                group, &own, &names, email, historical,
            ))?);
        }
    }
    Ok(Json(json!({ "items": items, "total": total })))
}
