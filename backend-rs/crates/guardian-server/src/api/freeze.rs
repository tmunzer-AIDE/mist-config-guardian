//! This backend's own: the change freeze windows (`crate::freeze`). Administrators declare them; everyone reads the
//! ones that cover an organization.

use super::configuration::{administrator, refused};
use super::validate::parse_body;
use super::{Administrator, ApiError, ApiResult, Viewer, iso, services};
use crate::freeze::{Phase, changes_filter, phase};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt;
use guardian_store::Store;
use guardian_store::documents::freeze::FreezeWindow;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::webhook::AuditChangeGroup;
use serde_json::{Map, Value, json};

const NOT_FOUND: &str = "Freeze not found";
const ORGANIZATION_NOT_FOUND: &str = "Organization not found";
const MAX_WINDOWS: u64 = 200;
const MAX_NAME: usize = 80;
const MAX_NOTE: usize = 500;
const MAX_DAYS: i64 = 366;
/// How long an ended freeze stays in an organization's list.
const RECENT_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// How many changes were made inside a freeze, in every organization it covers or in one of them.
async fn changes(
    store: &Store,
    window: &FreezeWindow,
    organization: Option<ObjectId>,
    now: DateTime,
) -> ApiResult<u64> {
    if phase(window, now) == Phase::Scheduled {
        return Ok(0);
    }
    let mut filter = changes_filter(window);
    if let Some(id) = organization {
        filter.insert("organization_id", id);
    }
    Ok(store
        .collection::<AuditChangeGroup>()
        .count_documents(filter)
        .await?)
}

fn window_response(window: &FreezeWindow, changes: u64, now: DateTime) -> Value {
    json!({
        "id": window.id.to_hex(),
        "name": window.name,
        "note": window.note,
        "starts_at": iso(window.starts_at),
        "ends_at": iso(window.ends_at),
        "organization_ids": window.organization_ids.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
        "phase": phase(window, now).as_str(),
        "changes": changes,
        "created_at": iso(window.created_at),
        "updated_at": iso(window.updated_at),
    })
}

fn path_id(text: &str) -> ApiResult<ObjectId> {
    ObjectId::parse_str(text).map_err(|_| ApiError::not_found(NOT_FOUND))
}

/// A request body's fields, every one optional so the same reader serves create and update.
struct Draft {
    name: Option<String>,
    note: Option<String>,
    starts_at: Option<DateTime>,
    ends_at: Option<DateTime>,
    organization_ids: Option<Vec<ObjectId>>,
}

fn text(body: &Map<String, Value>, name: &str, max: usize) -> ApiResult<Option<String>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().chars().count() <= max => Ok(Some(s.trim().to_string())),
        Some(Value::String(_)) => Err(refused(&format!("{name} is too long"))),
        Some(_) => Err(refused(&format!("{name} must be a string"))),
    }
}

fn moment(body: &Map<String, Value>, name: &str) -> ApiResult<Option<DateTime>> {
    let invalid = || {
        refused(&format!(
            "{name} must be a date and time with its offset, such as 2026-12-24T18:00:00Z"
        ))
    };
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => chrono::DateTime::parse_from_rfc3339(s.trim())
            .map(|at| Some(DateTime::from_millis(at.timestamp_millis())))
            .map_err(|_| invalid()),
        Some(_) => Err(invalid()),
    }
}

fn read_draft(body: &super::validate::Body) -> ApiResult<Draft> {
    let super::validate::Body::Json(Value::Object(body)) = body else {
        return Err(refused("The body must be a JSON object"));
    };
    let organization_ids = match body.get("organization_ids") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let mut ids: Vec<ObjectId> = Vec::new();
            for item in items {
                let id = item
                    .as_str()
                    .and_then(|s| ObjectId::parse_str(s).ok())
                    .ok_or_else(|| {
                        refused("organization_ids must be a list of organization ids")
                    })?;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            Some(ids)
        }
        Some(_) => {
            return Err(refused(
                "organization_ids must be a list of organization ids",
            ));
        }
    };
    Ok(Draft {
        name: text(body, "name", MAX_NAME)?,
        note: text(body, "note", MAX_NOTE)?,
        starts_at: moment(body, "starts_at")?,
        ends_at: moment(body, "ends_at")?,
        organization_ids,
    })
}

/// Take the draft's fields into the window and check the result.
async fn apply(state: &AppState, window: &mut FreezeWindow, draft: Draft) -> ApiResult<()> {
    if let Some(name) = draft.name {
        window.name = name;
    }
    if let Some(note) = draft.note {
        window.note = note;
    }
    if let Some(at) = draft.starts_at {
        window.starts_at = at;
    }
    if let Some(at) = draft.ends_at {
        window.ends_at = at;
    }
    if let Some(ids) = draft.organization_ids {
        if !ids.is_empty() {
            let known = services(state)?
                .store
                .collection::<Organization>()
                .count_documents(doc! { "_id": { "$in": ids.clone() } })
                .await?;
            if usize::try_from(known).unwrap_or(0) != ids.len() {
                return Err(refused(
                    "An organization in organization_ids does not exist",
                ));
            }
        }
        window.organization_ids = ids;
    }
    if window.name.is_empty() {
        return Err(refused("name is required"));
    }
    let length = window.ends_at.timestamp_millis() - window.starts_at.timestamp_millis();
    if length <= 0 {
        return Err(refused("The freeze must end after it starts"));
    }
    if length > MAX_DAYS * 24 * 60 * 60 * 1000 {
        return Err(refused("A freeze can last a year at most"));
    }
    Ok(())
}

async fn responses(
    store: &Store,
    windows: &[FreezeWindow],
    organization: Option<ObjectId>,
) -> ApiResult<Vec<Value>> {
    let now = DateTime::now();
    let mut items = Vec::with_capacity(windows.len());
    for window in windows {
        items.push(window_response(
            window,
            changes(store, window, organization, now).await?,
            now,
        ));
    }
    Ok(items)
}

/// `GET /settings/freeze-windows`: every freeze, the latest start first.
pub async fn list(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let windows: Vec<FreezeWindow> = store
        .collection::<FreezeWindow>()
        .find(doc! {})
        .sort(doc! { "starts_at": -1 })
        .await?
        .try_collect()
        .await?;
    Ok(Json(
        json!({ "items": responses(store, &windows, None).await? }),
    ))
}

/// `POST /settings/freeze-windows`. A freeze declared after its start is watched from now on: what changed before
/// it was declared is not announced.
pub async fn create(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let draft = read_draft(&body)?;
    let (Some(starts_at), Some(ends_at)) = (draft.starts_at, draft.ends_at) else {
        return Err(refused("starts_at and ends_at are required"));
    };
    let store = &services(&state)?.store;
    if store
        .collection::<FreezeWindow>()
        .count_documents(doc! {})
        .await?
        >= MAX_WINDOWS
    {
        return Err(refused(
            "At most 200 freezes can be kept; delete old ones first",
        ));
    }
    let now = DateTime::now();
    if ends_at <= now {
        return Err(refused("The freeze must end in the future"));
    }
    let mut window = FreezeWindow {
        id: ObjectId::new(),
        name: String::new(),
        note: String::new(),
        starts_at,
        ends_at,
        organization_ids: Vec::new(),
        checked_through: (starts_at < now).then_some(now),
        pending: Vec::new(),
        created_by: Some(current.user.id),
        created_at: now,
        updated_at: now,
    };
    apply(&state, &mut window, draft).await?;
    store
        .collection::<FreezeWindow>()
        .insert_one(&window)
        .await?;
    tracing::info!(freeze = %window.id, by = %current.user.id, "freeze declared");
    let changes = changes(store, &window, None, now).await?;
    Ok((
        StatusCode::CREATED,
        Json(window_response(&window, changes, now)),
    ))
}

/// `PUT /settings/freeze-windows/{window_id}`: change what the body names. Ending a freeze early is setting its
/// `ends_at`.
pub async fn update(
    State(state): State<AppState>,
    Path(window_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let id = path_id(&window_id)?;
    let draft = read_draft(&body)?;
    let store = &services(&state)?.store;
    let mut window = store
        .collection::<FreezeWindow>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found(NOT_FOUND))?;
    apply(&state, &mut window, draft).await?;
    let now = DateTime::now();
    window.updated_at = now;
    store
        .collection::<FreezeWindow>()
        .update_one(
            doc! { "_id": id },
            doc! { "$set": {
                "name": &window.name,
                "note": &window.note,
                "starts_at": window.starts_at,
                "ends_at": window.ends_at,
                "organization_ids": window.organization_ids.clone(),
                "updated_at": now,
            } },
        )
        .await?;
    tracing::info!(freeze = %window.id, by = %current.user.id, "freeze changed");
    let changes = changes(store, &window, None, now).await?;
    Ok(Json(window_response(&window, changes, now)))
}

/// `DELETE /settings/freeze-windows/{window_id}`.
pub async fn delete(
    State(state): State<AppState>,
    Path(window_id): Path<String>,
    super::Authorized(current): Administrator,
) -> ApiResult<StatusCode> {
    let id = path_id(&window_id)?;
    let deleted = services(&state)?
        .store
        .collection::<FreezeWindow>()
        .delete_one(doc! { "_id": id })
        .await?;
    if deleted.deleted_count == 0 {
        return Err(ApiError::not_found(NOT_FOUND));
    }
    tracing::info!(freeze = %id, by = %current.user.id, "freeze deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /organizations/{organization_id}/freeze-windows`: the freezes that cover the organization and are
/// scheduled, running, or ended in the last 30 days, the earliest start first, each with the changes made inside it
/// in this organization.
pub async fn of_organization(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let id = ObjectId::parse_str(&organization_id)
        .map_err(|_| ApiError::not_found(ORGANIZATION_NOT_FOUND))?;
    store
        .collection::<Organization>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found(ORGANIZATION_NOT_FOUND))?;
    let recent = DateTime::from_millis(DateTime::now().timestamp_millis() - RECENT_MS);
    let windows: Vec<FreezeWindow> = store
        .collection::<FreezeWindow>()
        .find(doc! {
            "ends_at": { "$gt": recent },
            "$or": [{ "organization_ids": { "$size": 0 } }, { "organization_ids": id }],
        })
        .sort(doc! { "starts_at": 1 })
        .await?
        .try_collect()
        .await?;
    Ok(Json(
        json!({ "items": responses(store, &windows, Some(id)).await? }),
    ))
}
