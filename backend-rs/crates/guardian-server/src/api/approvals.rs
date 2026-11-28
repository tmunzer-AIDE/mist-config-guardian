//! Two-person restore approvals (`api/routes/approvals.py`): ask a second administrator to review one restore plan,
//! the queue newest first, and the decision.
//!
//! Every route takes `organization_id` itself and through `require_organization`, so FastAPI validates it twice: an
//! invalid one is reported twice, the dependency's first. The dependency is solved before the role check, so a
//! missing organization is a 404 even for a role that may not use the route.

use super::user_admin::query;
use super::validate::{Choice, Model, object_id, parse_body};
use super::{Administrator, ApiError, ApiResult, Operator, Viewer, iso, iso_opt, services};
use crate::approvals::{APPROVAL_NOT_FOUND, ApprovalError, Approvals, Member};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bson::doc;
use guardian_store::Store;
use guardian_store::documents::approval::{ApprovalStatus, RestoreApproval};
use guardian_store::documents::organization::Organization;
use serde_json::{Value, json};

/// `ApprovalStatus`, in its declaration order.
const STATUSES: &[&str] = &["pending", "approved", "rejected", "expired", "invalidated"];
const RESTORE_NOT_FOUND: &str = "Restore not found";
const MAX_REASON: usize = 1000;

/// `ApprovalResponse`.
pub(super) fn response(approval: &RestoreApproval) -> Value {
    json!({
        "id": approval.id.to_hex(),
        "restore_operation_id": approval.restore_operation_id.to_hex(),
        "status": approval.status.as_str(),
        "triggered_rules": approval.triggered_rules.iter().map(|rule| json!({
            "rule": rule.rule.as_str(),
            "detail": rule.detail,
        })).collect::<Vec<_>>(),
        "requested_by_email": approval.requested_by_email,
        "decided_by_email": approval.decided_by_email,
        "decided_at": iso_opt(approval.decided_at),
        "decision_reason": approval.decision_reason,
        "expires_at": iso(approval.expires_at),
        "plan_hash": approval.plan_hash,
        "summary": approval.summary,
        "object_count": approval.object_count,
        "delete_count": approval.delete_count,
        "created_at": iso(approval.created_at),
    })
}

/// `require_organization` after its `require_viewer`: the organization when its id is valid, 404 when it is
/// missing, and the path error (reported by the dependency and the endpoint both) when it is not an id.
pub(super) async fn organization(
    store: &Store,
    text: &str,
) -> ApiResult<Result<Organization, Value>> {
    match object_id("organization_id", text) {
        Ok(id) => match store
            .collection::<Organization>()
            .find_one(doc! { "_id": id })
            .await?
        {
            Some(organization) => Ok(Ok(organization)),
            None => Err(ApiError::not_found(super::history::ORGANIZATION_NOT_FOUND)),
        },
        Err(error) => Ok(Err(error)),
    }
}

/// The organization path error twice, then the endpoint's other errors, or the organization when there are none.
pub(super) fn settle(
    organization: Result<Organization, Value>,
    rest: Vec<Value>,
) -> ApiResult<Organization> {
    match organization {
        Ok(organization) if rest.is_empty() => Ok(organization),
        Ok(_) => Err(ApiError::Validation(rest)),
        Err(error) => {
            let mut errors = vec![error.clone(), error];
            errors.extend(rest);
            Err(ApiError::Validation(errors))
        }
    }
}

pub(super) fn errors_of(model: Model<'_>) -> Vec<Value> {
    match model.finish() {
        Err(ApiError::Validation(errors)) => errors,
        _ => Vec::new(),
    }
}

pub(super) fn refused(error: ApprovalError) -> ApiError {
    match error {
        ApprovalError::SelfApproval => ApiError::conflict(error.to_string()),
        ApprovalError::Refused(detail) if detail == APPROVAL_NOT_FOUND => {
            ApiError::not_found(APPROVAL_NOT_FOUND)
        }
        ApprovalError::Refused(detail) => ApiError::conflict(detail),
        ApprovalError::Store(error) => ApiError::from(error),
    }
}

/// `POST /organizations/{organization_id}/approvals`: open, or return, the approval bound to one restore plan.
pub async fn request(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    Viewer::from_request_parts(&mut parts, &state).await?;
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let super::Authorized(operator) = Operator::from_request_parts(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let operation_id = model.object_id("restore_operation_id");
    let organization = settle(organization, errors_of(model))?;
    let Some(operation_id) = operation_id else {
        unreachable!("a valid body yields its plan");
    };
    let approvals = Approvals::new(store);
    let Some(operation) = approvals
        .load_plan(organization.id, operation_id)
        .await
        .map_err(refused)?
    else {
        return Err(ApiError::not_found(RESTORE_NOT_FOUND));
    };
    let requester = Member {
        id: operator.user.id,
        email: &operator.user.email,
    };
    let approval = approvals
        .request(&organization, &operation, &requester)
        .await
        .map_err(refused)?;
    Ok((StatusCode::CREATED, Json(response(&approval))).into_response())
}

/// `GET /organizations/{organization_id}/approvals`: the queue newest first, optionally one status.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let status = model.optional_choice("status", STATUSES, Choice::Enum);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 25, 1, Some(100));
    let organization = settle(organization, errors_of(model))?;
    let (Some(status), Some(skip), Some(limit)) = (status, skip, limit) else {
        unreachable!("a valid query yields its parameters");
    };
    let status = status.map(|name| status_of(&name));
    let (items, total) = Approvals::new(store)
        .list(
            organization.id,
            status,
            u64::try_from(skip).unwrap_or(0),
            limit,
        )
        .await
        .map_err(refused)?;
    Ok(Json(json!({
        "items": items.iter().map(response).collect::<Vec<_>>(),
        "total": total,
    })))
}

fn status_of(name: &str) -> ApprovalStatus {
    match name {
        "approved" => ApprovalStatus::Approved,
        "rejected" => ApprovalStatus::Rejected,
        "expired" => ApprovalStatus::Expired,
        "invalidated" => ApprovalStatus::Invalidated,
        _ => ApprovalStatus::Pending,
    }
}

/// `GET /organizations/{organization_id}/approvals/{approval_id}`: one request, its status brought up to date.
pub async fn detail(
    State(state): State<AppState>,
    Path((organization_id, approval_id)): Path<(String, String)>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let approval_id = object_id("approval_id", &approval_id);
    let organization = settle(
        organization,
        approval_id.clone().err().into_iter().collect(),
    )?;
    let Ok(approval_id) = approval_id else {
        unreachable!("a valid path yields its approval");
    };
    match Approvals::new(store)
        .get(organization.id, approval_id)
        .await
        .map_err(refused)?
    {
        Some(approval) => Ok(Json(response(&approval))),
        None => Err(ApiError::not_found(APPROVAL_NOT_FOUND)),
    }
}

/// `POST /organizations/{organization_id}/approvals/{approval_id}/approve`.
pub async fn approve(
    state: State<AppState>,
    path: Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    decide(state, path, parts, body, true).await
}

/// `POST /organizations/{organization_id}/approvals/{approval_id}/reject`.
pub async fn reject(
    state: State<AppState>,
    path: Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    decide(state, path, parts, body, false).await
}

/// `_decide`: one administrator's decision, recorded once and never by the requester.
async fn decide(
    State(state): State<AppState>,
    Path((organization_id, approval_id)): Path<(String, String)>,
    mut parts: Parts,
    body: Bytes,
    approved: bool,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    Viewer::from_request_parts(&mut parts, &state).await?;
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let super::Authorized(administrator) =
        Administrator::from_request_parts(&mut parts, &state).await?;
    let approval_id = object_id("approval_id", &approval_id);
    let mut model = Model::body(&body);
    let reason = model.optional_string("reason", 0, MAX_REASON);
    let mut rest: Vec<Value> = approval_id.clone().err().into_iter().collect();
    rest.extend(errors_of(model));
    let organization = settle(organization, rest)?;
    let (Ok(approval_id), Some(reason)) = (approval_id, reason) else {
        unreachable!("a valid request yields its decision");
    };
    let decider = Member {
        id: administrator.user.id,
        email: &administrator.user.email,
    };
    let approval = Approvals::new(store)
        .decide(organization.id, approval_id, &decider, approved, reason)
        .await
        .map_err(refused)?;
    Ok(Json(response(&approval)))
}
