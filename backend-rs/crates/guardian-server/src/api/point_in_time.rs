//! Point-in-time navigation (`api/routes/point_in_time.py`, `services/point_in_time.py`): the change markers on the
//! shell's time bar, whether a request browses the past, and the configuration reconstructed at an instant from the
//! immutable version history. Nothing here writes: a historical read is a read.

use super::history::{organization_exists, version_response};
use super::user_admin::query;
use super::validate::{Choice, Model, PyMoment, object_id};
use super::{ApiError, ApiResult, Viewer, iso, services};
use crate::change_groups::build_title;
use crate::http::AppState;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use futures_util::TryStreamExt;
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use serde_json::{Value, json};

/// The request header that puts the whole shell at a past instant.
const AS_OF_HEADER: &str = "X-Config-Guardian-As-Of";
const MARKER_LIMIT: i64 = 200;
/// A reconstruction covers a whole organization's configuration; the cap keeps a pathological archive from turning
/// one request into an unbounded scan.
const SCOPE_LIMIT: i64 = 10_000;
const RANGES: &[&str] = &["24h", "7d", "30d"];
const NOT_AT_INSTANT: &str = "Object did not exist at the requested instant";

/// The `X-Config-Guardian-As-Of` header as FastAPI hands it to Pydantic: its first value, decoded as Latin-1.
fn header_fields(headers: &HeaderMap) -> Value {
    let mut fields = serde_json::Map::new();
    if let Some(value) = headers.get(AS_OF_HEADER) {
        let text: String = value
            .as_bytes()
            .iter()
            .map(|&byte| char::from(byte))
            .collect();
        fields.insert(AS_OF_HEADER.into(), Value::String(text));
    }
    Value::Object(fields)
}

fn errors_of(model: Model<'_>) -> Vec<Value> {
    match model.finish() {
        Err(ApiError::Validation(errors)) => errors,
        _ => Vec::new(),
    }
}

/// `require_organization` is solved before the endpoint's own parameters: its path error leads the list, and its
/// 404 comes before the others are reported.
async fn organization(store: &Store, text: &str, rest: Vec<Value>) -> ApiResult<ObjectId> {
    match object_id("organization_id", text) {
        Ok(id) => {
            organization_exists(store, id).await?;
            if rest.is_empty() {
                Ok(id)
            } else {
                Err(ApiError::Validation(rest))
            }
        }
        Err(error) => {
            let mut errors = vec![error];
            errors.extend(rest);
            Err(ApiError::Validation(errors))
        }
    }
}

/// `utc_now()`: aware, in UTC, to the microsecond.
pub(super) fn now() -> PyMoment {
    PyMoment {
        utc_micros: chrono::Utc::now().timestamp_micros(),
        offset_seconds: Some(0),
    }
}

/// A datetime echoed in a response, written as Pydantic writes it.
pub(super) fn echo(moment: PyMoment) -> ApiResult<String> {
    moment
        .iso()
        .ok_or_else(|| ApiError::from(anyhow::anyhow!("datetime out of range")))
}

/// `resolve_window`: the range ending at the as-of instant, or now. A start before year 1 is Python's
/// `OverflowError`, an unhandled 500.
pub(super) fn window(range: &str, as_of: Option<PyMoment>) -> ApiResult<(PyMoment, PyMoment)> {
    let hours = match range {
        "7d" => 7 * 24,
        "30d" => 30 * 24,
        _ => 24,
    };
    let end = as_of.unwrap_or_else(now);
    let start = end
        .minus_hours(hours)
        .ok_or_else(|| ApiError::from(anyhow::anyhow!("date value out of range")))?;
    Ok((start, end))
}

/// `GET /organizations/{organization_id}/point-in-time/markers`: the newest confirmed change groups inside the
/// window, oldest first. Drawn on a past window, a marker hides today's verdict on the change.
pub async fn markers(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut query_model = Model::at("query", &parameters);
    let range = query_model.defaulted_choice("range", RANGES, Choice::Literal);
    let header = header_fields(&headers);
    let mut header_model = Model::at("header", &header);
    let as_of = header_model.optional_moment(AS_OF_HEADER);
    let mut rest = errors_of(query_model);
    rest.extend(errors_of(header_model));
    let services = services(&state)?;
    let store = &services.store;
    let organization_id = organization(store, &organization_id, rest).await?;
    let (Some(range), Some(as_of)) = (range, as_of) else {
        unreachable!("valid parameters yield their values");
    };
    let (start, end) = window(range.as_deref().unwrap_or("24h"), as_of)?;
    let mut groups: Vec<AuditChangeGroup> = store
        .collection::<AuditChangeGroup>()
        .find(doc! {
            "organization_id": organization_id,
            "changed_objects.0": { "$exists": true },
            "occurred_at": { "$gte": start.to_bson(), "$lte": end.to_bson() },
        })
        .sort(doc! { "occurred_at": -1 })
        .projection(doc! {
            "organization_id":1, "audit_id":1, "occurred_at":1, "created_at":1,
            "impact_severity":1, "changed_objects":1, "message":1
        })
        .limit(MARKER_LIMIT)
        .await?
        .try_collect()
        .await?;
    // A window with more groups than the limit keeps its newest: those are the ones a time bar must not lose.
    groups.reverse();
    let historical = as_of.is_some();
    let items: Vec<Value> = groups
        .iter()
        .map(|group| {
            json!({
                "at": iso(group.occurred_at.unwrap_or(group.created_at)),
                "severity": if historical { "none" } else { group.impact_severity.as_str() },
                "impact_known": !historical,
                "change_group_id": group.id.to_hex(),
                "label": build_title(&group.changed_objects, group.message.as_deref()),
            })
        })
        .collect();
    Ok(Json(json!({
        "items": items,
        "range_start": echo(start)?,
        "range_end": echo(end)?,
    })))
}

/// `GET /organizations/{organization_id}/point-in-time/mode`: whether this request browses a past instant.
pub async fn mode(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    headers: HeaderMap,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let header = header_fields(&headers);
    let mut header_model = Model::at("header", &header);
    let as_of = header_model.optional_moment(AS_OF_HEADER);
    let rest = errors_of(header_model);
    let services = services(&state)?;
    organization(&services.store, &organization_id, rest).await?;
    let Some(as_of) = as_of else {
        unreachable!("a valid header yields its value");
    };
    Ok(Json(json!({
        "historical": as_of.is_some(),
        "as_of": as_of.map(echo).transpose()?,
    })))
}

/// One object's newest live version at an instant, from the `$group` of `versions_at`.
struct Reconstructed {
    logical_object_id: ObjectId,
    version_id: ObjectId,
    version: i64,
}

fn reconstructed(row: &Document) -> ApiResult<Reconstructed> {
    let integer = |value: Option<&Bson>| match value {
        Some(Bson::Int32(number)) => Some(i64::from(*number)),
        Some(Bson::Int64(number)) => Some(*number),
        _ => None,
    };
    let malformed = || ApiError::from(anyhow::anyhow!("malformed reconstructed version"));
    Ok(Reconstructed {
        logical_object_id: row.get_object_id("_id").map_err(|_| malformed())?,
        version_id: row.get_object_id("version_id").map_err(|_| malformed())?,
        version: integer(row.get("version")).ok_or_else(malformed)?,
    })
}

/// `versions_at`: the newest version of each object observed at or before the instant, tombstones dropped.
async fn versions_at(
    store: &Store,
    organization_id: ObjectId,
    logical_object_ids: Vec<ObjectId>,
    at: bson::DateTime,
) -> ApiResult<Vec<Reconstructed>> {
    if logical_object_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<Document> = store
        .raw(ObjectVersion::COLLECTION)
        .aggregate(vec![
            doc! { "$match": {
                "organization_id": organization_id,
                "logical_object_id": { "$in": logical_object_ids },
                "observed_at": { "$lte": at },
            } },
            doc! { "$sort": { "logical_object_id": 1, "version": -1 } },
            doc! { "$group": {
                "_id": "$logical_object_id",
                "version_id": { "$first": "$_id" },
                "version": { "$first": "$version" },
                "is_deleted": { "$first": "$is_deleted" },
            } },
            doc! { "$match": { "is_deleted": false } },
        ])
        .await?
        .try_collect()
        .await?;
    rows.iter().map(reconstructed).collect()
}

/// `GET /organizations/{organization_id}/point-in-time/state`: an organization or one site as it existed at an
/// instant. An object deleted after the instant is part of it, flagged with the deletion state it carries today.
pub async fn state_at(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut query_model = Model::at("query", &parameters);
    let at = query_model.moment("at");
    let scope = query_model.defaulted_choice("scope", &["org", "site"], Choice::Literal);
    let site_id = query_model.optional_string("site_id", 0, usize::MAX);
    let rest = errors_of(query_model);
    let services = services(&state)?;
    let store = &services.store;
    let organization_id = organization(store, &organization_id, rest).await?;
    let (Some(at), Some(scope), Some(site_id)) = (at, scope, site_id) else {
        unreachable!("valid parameters yield their values");
    };
    let scope = scope.unwrap_or_else(|| "org".into());
    let site_id = site_id.filter(|site_id| !site_id.is_empty());
    if scope == "site" && site_id.is_none() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "site_id is required when scope is site",
        ));
    }
    let mut criteria = doc! { "organization_id": organization_id };
    if scope == "site"
        && let Some(site_id) = &site_id
    {
        criteria.insert("site_mist_id", site_id);
    }
    let objects: Vec<LogicalObject> = store
        .collection::<LogicalObject>()
        .find(criteria)
        .sort(doc! { "object_type": 1, "name": 1 })
        .limit(SCOPE_LIMIT)
        .await?
        .try_collect()
        .await?;
    let by_id: std::collections::HashMap<ObjectId, &LogicalObject> = objects
        .iter()
        .map(|logical| (logical.id, logical))
        .collect();
    let ids: Vec<ObjectId> = objects.iter().map(|logical| logical.id).collect();
    let versions = versions_at(store, organization_id, ids, at.to_bson()).await?;
    let mut items: Vec<(String, String, String, Value)> = versions
        .iter()
        .filter_map(|version| {
            let logical = by_id.get(&version.logical_object_id)?;
            let id = version.logical_object_id.to_hex();
            Some((
                logical.object_type.clone(),
                logical.name.clone(),
                id.clone(),
                json!({
                    "logical_object_id": id,
                    "object_type": logical.object_type,
                    "name": logical.name,
                    "version_id": version.version_id.to_hex(),
                    "version": version.version,
                    // The object existed at the instant; the flag says whether it has been deleted since.
                    "is_deleted": logical.is_deleted,
                }),
            ))
        })
        .collect();
    items.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    let objects: Vec<Value> = items.into_iter().map(|item| item.3).collect();
    Ok(Json(json!({
        "as_of": echo(at)?,
        "scope": scope,
        "object_count": objects.len(),
        "objects": objects,
    })))
}

/// `GET /organizations/{organization_id}/point-in-time/objects/{logical_object_id}`: one object's configuration at
/// `at`, else at the as-of instant, else now. A tombstone did not exist, as `/state` leaves it out.
pub async fn object_at(
    State(state): State<AppState>,
    Path((organization_id, logical_object_id)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut query_model = Model::at("query", &parameters);
    let at = query_model.optional_moment("at");
    let header = header_fields(&headers);
    let mut header_model = Model::at("header", &header);
    let as_of = header_model.optional_moment(AS_OF_HEADER);
    let logical_object_id = object_id("logical_object_id", &logical_object_id);
    let mut rest = Vec::new();
    if let Err(error) = &logical_object_id {
        rest.push(error.clone());
    }
    rest.extend(errors_of(query_model));
    rest.extend(errors_of(header_model));
    let services = services(&state)?;
    let store = &services.store;
    let organization_id = organization(store, &organization_id, rest).await?;
    let (Ok(logical_object_id), Some(at), Some(as_of)) = (logical_object_id, at, as_of) else {
        unreachable!("valid parameters yield their values");
    };
    let instant = at.or(as_of).unwrap_or_else(now);
    let logical = store
        .collection::<LogicalObject>()
        .find_one(doc! { "_id": logical_object_id, "organization_id": organization_id })
        .await?;
    if logical.is_none() {
        return Err(ApiError::not_found(NOT_AT_INSTANT));
    }
    let version = store
        .collection::<ObjectVersion>()
        .find_one(doc! {
            "organization_id": organization_id,
            "logical_object_id": logical_object_id,
            "observed_at": { "$lte": instant.to_bson() },
        })
        .sort(doc! { "version": -1 })
        .await?;
    match version {
        Some(version) if !version.is_deleted => Ok(Json(version_response(&version))),
        _ => Err(ApiError::not_found(NOT_AT_INSTANT)),
    }
}
