//! The in-application notification feed (`api/routes/notifications.py`, `services/notifications.py`): listing,
//! the unread count, and read receipts.
//!
//! A notification without a `user_id` is organization-wide and seen by every member; one with a `user_id` is
//! that member's alone. Read state is kept per member, so one person opening an alert does not clear it for the
//! rest.

use super::user_admin::query;
use super::validate::{Model, object_id};
use super::{ApiError, ApiResult, Viewer, iso, iso_opt, services};
use crate::http::AppState;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_store::Store;
use guardian_store::documents::notification::Notification;
use serde_json::{Value, json};

const ORGANIZATION_NOT_FOUND: &str = "Organization not found";
const NOT_FOUND: &str = "Notification not found";

/// `visibility_criteria`: what one member may read, and of that what they have not acknowledged.
pub(super) fn visibility(
    organization_id: ObjectId,
    user_id: ObjectId,
    unread_only: bool,
) -> Document {
    let mut criteria = doc! {
        "organization_id": organization_id,
        "user_id": { "$in": [Bson::Null, user_id] },
    };
    if unread_only {
        criteria.insert("read_by.user_id", doc! { "$ne": user_id });
    }
    criteria
}

/// `require_organization`: the path's organization, or a 404. An id that does not parse is a validation error,
/// reported with the route's own errors.
async fn organization(store: &Store, id: &str) -> ApiResult<Result<ObjectId, Value>> {
    let id = match object_id("organization_id", id) {
        Ok(id) => id,
        Err(error) => return Ok(Err(error)),
    };
    let found = store
        .raw("organizations")
        .find_one(doc! { "_id": id })
        .projection(doc! { "_id": 1 })
        .await?;
    match found {
        Some(_) => Ok(Ok(id)),
        None => Err(ApiError::not_found(ORGANIZATION_NOT_FOUND)),
    }
}

/// Errors from a dependency's path parameter first, then the route's own.
fn refuse(mut errors: Vec<Value>, route: ApiResult<()>) -> ApiResult<()> {
    match route {
        Err(ApiError::Validation(more)) => errors.extend(more),
        Err(other) => return Err(other),
        Ok(()) => {}
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::Validation(errors))
    }
}

/// `NotificationResponse`, read state as this viewer sees it.
fn response(notification: &Notification, viewer: ObjectId) -> Value {
    let read_at = notification
        .read_by
        .iter()
        .find(|receipt| receipt.user_id == viewer)
        .map(|receipt| receipt.read_at);
    json!({
        "id": notification.id.to_hex(),
        "kind": notification.kind.as_str(),
        "severity": notification.severity.as_str(),
        "title": notification.title,
        "body": notification.body,
        "target": notification.target.as_str(),
        "target_params": notification.target_params,
        "mandatory": notification.mandatory,
        "read": read_at.is_some(),
        "read_at": iso_opt(read_at),
        "created_at": iso(notification.created_at),
    })
}

async fn count(store: &Store, criteria: Document) -> ApiResult<u64> {
    Ok(store
        .collection::<Notification>()
        .count_documents(criteria)
        .await?)
}

/// Record this member's receipt on every matching notification, returning how many changed. The criteria leave
/// out what they already read, so nobody is recorded twice.
async fn mark(store: &Store, criteria: Document, user_id: ObjectId) -> ApiResult<u64> {
    let now = DateTime::now();
    let result = store
        .collection::<Notification>()
        .update_many(
            criteria,
            doc! {
                "$push": { "read_by": { "user_id": user_id, "read_at": now } },
                "$set": { "updated_at": now },
            },
        )
        .await?;
    Ok(result.modified_count)
}

/// `GET /organizations/{organization_id}/notifications`: newest first, with the total and the unread count.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let unread_only = model.boolean("unread_only", false);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 50, 1, Some(200));
    let path_errors = organization.clone().err().into_iter().collect();
    refuse(path_errors, model.finish())?;
    let (Ok(organization_id), Some(unread_only), Some(skip), Some(limit)) =
        (organization, unread_only, skip, limit)
    else {
        unreachable!("a valid request yields its parameters");
    };
    let viewer = current.user.id;
    let criteria = visibility(organization_id, viewer, unread_only);
    let total = count(store, criteria.clone()).await?;
    let items: Vec<Notification> = store
        .collection::<Notification>()
        .find(criteria)
        .sort(doc! { "created_at": -1 })
        .skip(skip as u64)
        .limit(limit)
        .await?
        .try_collect()
        .await?;
    let unread = count(store, visibility(organization_id, viewer, true)).await?;
    Ok(Json(json!({
        "items": items.iter().map(|item| response(item, viewer)).collect::<Vec<_>>(),
        "total": total,
        "unread": unread,
    })))
}

/// `GET /organizations/{organization_id}/notifications/unread-count`: the badge count.
pub async fn unread_count(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization_id = organization(store, &organization_id)
        .await?
        .map_err(|error| ApiError::Validation(vec![error]))?;
    let unread = count(store, visibility(organization_id, current.user.id, true)).await?;
    Ok(Json(json!({ "unread": unread })))
}

/// `POST /organizations/{organization_id}/notifications/read-all`: acknowledge everything this member can see.
pub async fn read_all(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization_id = organization(store, &organization_id)
        .await?
        .map_err(|error| ApiError::Validation(vec![error]))?;
    let viewer = current.user.id;
    let updated = mark(store, visibility(organization_id, viewer, true), viewer).await?;
    Ok(Json(json!({ "updated": updated })))
}

/// `POST /organizations/{organization_id}/notifications/{notification_id}/read`: acknowledge one, which is a 404
/// only when this member cannot see it at all.
pub async fn read_one(
    State(state): State<AppState>,
    Path((organization_id, notification_id)): Path<(String, String)>,
    super::Authorized(current): Viewer,
) -> ApiResult<Response> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let notification = object_id("notification_id", &notification_id);
    let mut errors: Vec<Value> = organization.clone().err().into_iter().collect();
    errors.extend(notification.clone().err());
    refuse(errors, Ok(()))?;
    let (Ok(organization_id), Ok(notification_id)) = (organization, notification) else {
        unreachable!("a valid request yields its parameters");
    };
    let viewer = current.user.id;
    let mut unread = visibility(organization_id, viewer, true);
    unread.insert("_id", notification_id);
    if mark(store, unread, viewer).await? > 0 {
        return Ok(no_content());
    }
    let mut visible = visibility(organization_id, viewer, false);
    visible.insert("_id", notification_id);
    if count(store, visible).await? == 0 {
        return Err(ApiError::not_found(NOT_FOUND));
    }
    Ok(no_content())
}

/// FastAPI's empty 204, which still names JSON as its content type.
fn no_content() -> Response {
    (
        StatusCode::NO_CONTENT,
        [(header::CONTENT_TYPE, "application/json")],
    )
        .into_response()
}
