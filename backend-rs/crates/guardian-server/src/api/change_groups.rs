//! The change list and one change's detail (`api/routes/change_groups.py`, `ChangeGroupService.list_groups`,
//! `get_group`, `build_criteria`): one filtered, newest-first page of change groups, each summarized from its stored
//! projection and its monitoring sessions, and one group with its objects, devices, evidence and competing changes.
//!
//! Guardian summaries are read only when Guardian is enabled, which phase 7 ports; until then `guardian` is null,
//! as it is in Python with Guardian off (the default). One change's Guardian investigation and its runs are read
//! whatever the setting, as in Python (`crate::guardian_reads`).

use super::user_admin::{query, regex_escape};
use super::validate::{Choice, Model, object_id};
use super::{ApiError, ApiResult, Viewer, services};
use crate::change_groups::{summarize, validated_group};
use crate::device_impact::{impact_from_session, normalized_mac};
use crate::http::AppState;
use crate::projection::{excluded_expression, exclusion_reason};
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
const GROUP_NOT_FOUND: &str = "Change group not found";
const INVESTIGATION_NOT_FOUND: &str = "Guardian investigation not found";
const RUN_NOT_FOUND: &str = "Guardian run not found";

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
pub(crate) async fn site_names(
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

/// `ChangeGroupService.summarize`: each group's summary, with its site names and, outside a past view, its
/// monitoring sessions read in two batched queries and, while Guardian is on, each audit's Guardian summary.
pub(super) async fn summaries(
    store: &Store,
    organization_id: ObjectId,
    groups: &[AuditChangeGroup],
    email: &str,
    historical: bool,
    guardian_enabled: bool,
) -> ApiResult<Vec<Value>> {
    let mut items = Vec::with_capacity(groups.len());
    if groups.is_empty() {
        return Ok(items);
    }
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
    let mut rows = Vec::with_capacity(groups.len());
    for group in groups {
        let own: Vec<MonitoringSession> = group
            .monitoring_session_ids
            .iter()
            .filter_map(|id| sessions.get(id).cloned())
            .collect();
        rows.push(summarize(group, &own, &names, email, historical));
    }
    if !historical && guardian_enabled {
        let audit_ids: Vec<String> = groups.iter().map(|group| group.audit_id.clone()).collect();
        let guardian = guardian_summaries(store, organization_id, &audit_ids).await?;
        for row in &mut rows {
            if row.impact_validation != "excluded" {
                row.guardian = guardian.get(&row.audit_id).cloned();
            }
        }
    }
    for row in rows {
        items.push(serde_json::to_value(row)?);
    }
    Ok(items)
}

/// `PublishedGuardianReader.summaries` without device rows. A batch over the page limit is a bug, as in Python.
async fn guardian_summaries(
    store: &Store,
    organization_id: ObjectId,
    audit_ids: &[String],
) -> ApiResult<std::collections::BTreeMap<String, guardian_core::guardian::reads::Summary>> {
    crate::guardian_reads::summaries(store, organization_id, audit_ids, false)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))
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
    let items = summaries(
        store,
        organization_id,
        &groups,
        viewer.user.email.as_str(),
        historical,
        state.settings.guardian_enabled,
    )
    .await?;
    Ok(Json(json!({ "items": items, "total": total })))
}

/// The fields of a monitoring session the detail never reads: everything [`summary_projection`] leaves out except
/// the instant of each device state baseline, which dates the device's snapshot.
fn detail_projection() -> Document {
    let mut projection = doc! {
        "baseline.trend": 0,
        "observations.trend": 0,
        "ai_assessment": 0,
        "device_comparisons.followup": 0,
        "device_comparisons.latest": 0,
        "device_comparisons.findings": 0,
        "device_comparisons.current_findings": 0,
    };
    for field in [
        "device",
        "radios",
        "wlans",
        "clients",
        "ports",
        "bgp",
        "ospf",
        "tunnels",
        "vpn_peers",
        "available",
        "errors",
    ] {
        projection.insert(format!("device_comparisons.baseline.{field}"), 0);
    }
    projection
}

/// `sessions_by_id` as the detail reads it: in the order the database returns them, as Python keeps it.
async fn detail_sessions(
    store: &Store,
    organization_id: ObjectId,
    session_ids: &[ObjectId],
) -> ApiResult<Vec<MonitoringSession>> {
    if session_ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(store
        .collection::<MonitoringSession>()
        .find(doc! { "organization_id": organization_id, "_id": { "$in": session_ids } })
        .projection(detail_projection())
        .await?
        .try_collect()
        .await?)
}

/// `_monitoring_window`: from the first session's start (or the change itself) to the last session's end (or now).
fn monitoring_window(
    group: &AuditChangeGroup,
    sessions: &[MonitoringSession],
) -> (DateTime, DateTime) {
    let start = sessions
        .iter()
        .map(|s| {
            s.config_applied_at
                .or(s.monitoring_started_at)
                .unwrap_or(s.created_at)
        })
        .min()
        .unwrap_or_else(|| group.occurred_at.unwrap_or(group.created_at));
    let end = sessions
        .iter()
        .map(|s| {
            s.completed_at
                .or(s.monitoring_ends_at)
                .unwrap_or(s.updated_at)
        })
        .max()
        .unwrap_or_else(DateTime::now);
    (start, end)
}

/// `groups_touching_sites`: the other confirmed, eligible changes made to the same sites inside the window.
async fn competing_ids(
    store: &Store,
    organization_id: ObjectId,
    sites: &[String],
    (start, end): (DateTime, DateTime),
    audit_id: &str,
) -> ApiResult<Vec<String>> {
    if sites.is_empty() {
        return Ok(Vec::new());
    }
    let groups: Vec<Document> = store
        .raw(AuditChangeGroup::COLLECTION)
        .find(doc! {
            "organization_id": organization_id,
            "affected_site_ids": { "$in": sites },
            "audit_id": { "$ne": audit_id },
            "occurred_at": { "$gte": start, "$lte": end },
            "changed_objects.0": { "$exists": true },
            "$expr": { "$not": [excluded_expression()] },
        })
        .projection(doc! { "_id": 1 })
        .await?
        .try_collect()
        .await?;
    let mut ids: Vec<String> = groups
        .iter()
        .filter_map(|group| group.get_object_id("_id").ok())
        .map(|id| id.to_hex())
        .collect();
    ids.sort();
    Ok(ids)
}

/// `_site_impacts`: each known site with its monitored devices, read now, and the devices nothing monitored.
fn site_impacts(
    group: &AuditChangeGroup,
    sessions: &[MonitoringSession],
    sites: &[String],
    names: &HashMap<String, String>,
) -> Vec<Value> {
    let now = DateTime::now();
    sites
        .iter()
        .map(|site| {
            let devices: Vec<_> = sessions
                .iter()
                .filter(|session| &session.site_id == site)
                .map(|session| {
                    let snapshots: Vec<DateTime> = session
                        .device_comparisons
                        .iter()
                        .map(|comparison| comparison.baseline.captured_at)
                        .collect();
                    impact_from_session(session, &snapshots, now, false)
                })
                .collect();
            let monitored: BTreeSet<&str> = devices.iter().map(|d| d.device_id.as_str()).collect();
            let unmonitored: Vec<_> = group
                .affected_devices
                .iter()
                .filter(|device| {
                    &device.site_mist_id == site
                        && !monitored.contains(normalized_mac(&device.device_mac).as_str())
                })
                .collect();
            json!({
                "site_id": site,
                "site_name": names.get(site).unwrap_or(site),
                "devices": devices,
                "unmonitored_devices": unmonitored,
            })
        })
        .collect()
}

/// `ChangedObjectResponse`.
fn changed_object(item: &guardian_store::documents::webhook::ChangedObjectRef) -> Value {
    json!({
        "logical_object_id": item.logical_object_id.to_hex(),
        "object_type": item.object_type,
        "object_name": item.object_name,
        "scope": item.scope,
        "site_mist_id": item.site_mist_id,
        "event": item.event,
        "before_version_id": item.before_version_id.map(|id| id.to_hex()),
        "after_version_id": item.after_version_id.map(|id| id.to_hex()),
        "before_version": item.before_version,
        "after_version": item.after_version,
        "changed_fields": item.changed_fields,
    })
}

/// `GET /organizations/{organization_id}/change-groups/{change_group_id}`: one change group with its objects,
/// devices and evidence. Read with `as_of`, it withholds what the list withholds and the evidence and assessment
/// besides, and a group made after that instant is not found.
pub async fn detail(
    State(state): State<AppState>,
    Path((organization_id, change_group_id)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
    super::Authorized(viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let as_of = model.optional_datetime("as_of");
    let services = services(&state)?;
    let store = &services.store;
    // `require_organization` is solved first: its path error leads, and its 404 comes before the route's own
    // parameters are read.
    let organization = object_id("organization_id", &organization_id);
    if let Ok(id) = organization {
        super::history::organization_exists(store, id).await?;
    }
    let group_id = object_id("change_group_id", &change_group_id);
    let mut errors: Vec<Value> = organization.clone().err().into_iter().collect();
    errors.extend(group_id.clone().err());
    if let Err(ApiError::Validation(more)) = model.finish() {
        errors.extend(more);
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    let (Ok(organization_id), Ok(group_id), Some(as_of)) = (organization, group_id, as_of) else {
        unreachable!("a valid request yields its parameters");
    };
    let historical = as_of.is_some();
    let Some(group) = store
        .collection::<AuditChangeGroup>()
        .find_one(doc! { "_id": group_id, "organization_id": organization_id })
        .await?
    else {
        return Err(ApiError::not_found(GROUP_NOT_FOUND));
    };
    let excluded = exclusion_reason(&group.changed_objects, group.message.as_deref());
    if let Some(as_of) = as_of
        && group.occurred_at.unwrap_or(group.created_at) > as_of
    {
        // It had not happened at the instant being viewed, so there was nothing here to open.
        return Err(ApiError::not_found(GROUP_NOT_FOUND));
    }
    let sessions = if historical || excluded.is_some() {
        Vec::new()
    } else {
        detail_sessions(store, organization_id, &group.monitoring_session_ids).await?
    };
    let known_sites: BTreeSet<String> = group
        .affected_site_ids
        .iter()
        .cloned()
        .chain(
            group
                .changed_objects
                .iter()
                .filter_map(|item| item.site_mist_id.clone())
                .chain(
                    group
                        .affected_devices
                        .iter()
                        .map(|item| item.site_mist_id.clone()),
                )
                .filter(|site| !site.is_empty()),
        )
        .chain(sessions.iter().map(|session| session.site_id.clone()))
        .collect();
    let known_sites: Vec<String> = known_sites.into_iter().collect();
    let names = site_names(store, organization_id, &known_sites).await?;
    let (group, sessions) = validated_group(&group, &sessions, &names);
    let (start, mut end) = monitoring_window(&group, &sessions);
    let mut sites = group.affected_site_ids.clone();
    if let Some(as_of) = as_of {
        // Competing changes are those already made, looked for over the sites the audit itself named: the group's
        // own reach grows from sessions that arrived later.
        end = end.min(as_of);
        let named: BTreeSet<String> = group
            .changed_objects
            .iter()
            .filter_map(|item| item.site_mist_id.clone())
            .filter(|site| !site.is_empty())
            .collect();
        sites = named.into_iter().collect();
    }
    let competing = competing_ids(
        store,
        organization_id,
        &sites,
        (start, end),
        &group.audit_id,
    )
    .await?;
    let mut summary = summarize(
        &group,
        &sessions,
        &names,
        viewer.user.email.as_str(),
        historical,
    );
    if !historical && excluded.is_none() && state.settings.guardian_enabled {
        let audit_ids = [group.audit_id.clone()];
        summary.guardian = guardian_summaries(store, organization_id, &audit_ids)
            .await?
            .remove(&group.audit_id);
    }
    let withheld = historical || excluded.is_some();
    let mut detail = serde_json::to_value(summary)?;
    let fields = json!({
        "message": group.message,
        "method": group.method,
        "baseline_confidence": if historical { "none" } else { group.baseline_confidence.as_str() },
        "deterministic_assessment": if historical {
            None
        } else {
            excluded.clone().or_else(|| group.deterministic_assessment.clone())
        },
        "evidence": match (&excluded, historical) {
            (_, true) => json!([]),
            (Some(reason), false) => json!([{ "label": reason, "severity": "none" }]),
            (None, false) => json!(group.evidence),
        },
        "changed_objects": group.changed_objects.iter().map(changed_object).collect::<Vec<_>>(),
        "affected_devices": if withheld { json!([]) } else { json!(group.affected_devices) },
        "competing_change_group_ids": competing,
        "site_impacts": if withheld { Vec::new() } else { site_impacts(&group, &sessions, &known_sites, &names) },
        "missing_monitoring_sessions": if withheld {
            0
        } else {
            let found: BTreeSet<ObjectId> = sessions.iter().map(|s| s.id).collect();
            let wanted: BTreeSet<ObjectId> = group.monitoring_session_ids.iter().copied().collect();
            wanted.difference(&found).count()
        },
    });
    if let (Value::Object(detail), Value::Object(fields)) = (&mut detail, fields) {
        detail.extend(fields);
    }
    Ok(Json(detail))
}

/// The organization and the path's object ids, in FastAPI's order: `require_organization` is solved first, so its
/// path error leads and its 404 comes before the route's own path parameters are read.
async fn guardian_path(
    store: &Store,
    organization_id: &str,
    ids: &[(&str, &str)],
) -> ApiResult<(ObjectId, Vec<ObjectId>)> {
    let organization = object_id("organization_id", organization_id);
    if let Ok(id) = organization {
        super::history::organization_exists(store, id).await?;
    }
    let parsed: Vec<Result<ObjectId, Value>> = ids
        .iter()
        .map(|(name, text)| object_id(name, text))
        .collect();
    let mut errors: Vec<Value> = organization.clone().err().into_iter().collect();
    errors.extend(parsed.iter().filter_map(|id| id.clone().err()));
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    let Ok(organization_id) = organization else {
        unreachable!("a valid path yields its organization");
    };
    Ok((organization_id, parsed.into_iter().flatten().collect()))
}

/// `GET /organizations/{organization_id}/change-groups/{change_group_id}/guardian`: one audit's Guardian root, its
/// published runs with their rendered reports, and every attempt.
pub async fn guardian_investigation(
    State(state): State<AppState>,
    Path((organization_id, change_group_id)): Path<(String, String)>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let (organization_id, ids) = guardian_path(
        store,
        &organization_id,
        &[("change_group_id", &change_group_id)],
    )
    .await?;
    match crate::guardian_reads::investigation(store, organization_id, ids[0]).await? {
        Some(investigation) => Ok(Json(serde_json::to_value(investigation)?)),
        None => Err(ApiError::not_found(INVESTIGATION_NOT_FOUND)),
    }
}

/// `GET /organizations/{organization_id}/change-groups/{change_group_id}/guardian/runs/{run_id}`: one full run,
/// published or not, through the change group whose investigation owns it.
pub async fn guardian_run(
    State(state): State<AppState>,
    Path((organization_id, change_group_id, run_id)): Path<(String, String, String)>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let (organization_id, ids) = guardian_path(
        store,
        &organization_id,
        &[("change_group_id", &change_group_id), ("run_id", &run_id)],
    )
    .await?;
    match crate::guardian_reads::run(store, organization_id, ids[0], ids[1]).await? {
        Some(run) => Ok(Json(serde_json::to_value(run)?)),
        None => Err(ApiError::not_found(RUN_NOT_FOUND)),
    }
}
