//! Preparing and executing a restore (`api/routes/restores.py`): `POST .../restores/{operation_id}/prepare` backs up
//! live state with the administrator's own Mist identity, or the organization's stored token when it can write and
//! no credential is given, and returns a new plan for review, never queueing writes;
//! `POST .../restores/{operation_id}/execute` queues that prepared plan with the session its backup retained.
//!
//! The dependencies are solved in FastAPI's order: sign-in, the organization (404 before any role check), the
//! administrator check, the fresh second factor, then the path and body errors.

use super::approvals::{errors_of, organization, settle};
use super::mist_identity::{MistError, MistLogin, login_retained};
use super::restores::operation_response;
use super::throttle::Throttle;
use super::validate::{Body, Model, object_id, parse_body};
use super::{Administrator, ApiError, ApiResult, Authorized, Viewer, services};
use crate::approvals::{APPROVAL_NOT_CARRIED, ApprovalError, Approvals, Carry};
use crate::http::AppState;
use crate::restore_authorization::{AuthError, Authorization, assert_plan_current};
use crate::restore_compensation::{Compensation, CompensationError, NO_COMPENSATION};
use crate::restore_executor::EXECUTE_JOB;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bson::doc;
use bson::oid::ObjectId;
use guardian_core::canonical::HashKey;
use guardian_jobs::queue::NewJob;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{RestoreOperation, RestoreOperationStateRecord};
use serde_json::{Value, json};

const RESTORE_NOT_FOUND: &str = "Restore not found";

/// What an administrator supplies to prepare a plan (`RestoreExecuteRequest`): an API token or a Mist sign-in, or,
/// on purpose unlike Python, neither, to write with the organization's stored service token.
enum Credential {
    Token(String),
    Stored,
    Login {
        email: String,
        password: String,
        two_factor: Option<String>,
    },
}

fn credential(model: &mut Model<'_>) -> Option<Credential> {
    let token = model.optional_secret("administrator_token", 1, 2048);
    let login = match model.optional_nested("mist_login", "MistLoginCredentials") {
        Some(Some(mut nested)) => {
            let email = nested.email("email");
            let password = nested.secret("password", 1, 1024);
            let two_factor = nested.optional_secret("two_factor", 1, 64);
            model.absorb(nested);
            match (email, password, two_factor) {
                (Some(email), Some(password), Some(two_factor)) => Some(Some(Credential::Login {
                    email,
                    password,
                    two_factor,
                })),
                _ => None,
            }
        }
        Some(None) => Some(None),
        None => None,
    };
    // Pydantic runs the model validator only once every field is valid, which is when both are read.
    let (token, login) = (token?, login?);
    if token.is_some() && login.is_some() {
        model.model_error("Supply exactly one of administrator_token or mist_login");
        return None;
    }
    if token
        .as_deref()
        .is_some_and(|token| token.starts_with("mist-session:"))
    {
        model.model_error("Supply an API token, not an encoded session");
        return None;
    }
    Some(
        token
            .map(Credential::Token)
            .or(login)
            .unwrap_or(Credential::Stored),
    )
}

/// The caller after sign-in, the organization lookup, the administrator check and the fresh second factor.
async fn administrator(
    state: &AppState,
    parts: &mut Parts,
    organization_id: &str,
) -> ApiResult<(Result<Organization, Value>, ObjectId)> {
    Viewer::from_request_parts(parts, state).await?;
    let services = services(state)?;
    let organization = organization(&services.store, organization_id).await?;
    let Authorized(current) = Administrator::from_request_parts(parts, state).await?;
    super::mfa::require_fresh(&current, &state.settings, &services.store)?;
    Ok((organization, current.user.id))
}

async fn load(
    state: &AppState,
    organization: &Organization,
    operation_id: ObjectId,
) -> ApiResult<RestoreOperation> {
    services(state)?
        .store
        .collection::<RestoreOperation>()
        .find_one(doc! { "_id": operation_id, "organization_id": organization.id })
        .await?
        .ok_or_else(|| ApiError::not_found(RESTORE_NOT_FOUND))
}

fn authorization<'a>(
    state: &'a AppState,
    services: &'a crate::http::Services,
    hash: &'a HashKey,
) -> Authorization<'a> {
    Authorization {
        store: &services.store,
        vault: &services.vault,
        hash,
        mist: &services.mist,
        ttl_minutes: state.settings.delegated_credential_ttl_minutes,
    }
}

fn mfa_required(message: &str) -> ApiError {
    ApiError::Detail {
        status: StatusCode::CONFLICT,
        detail: json!({ "code": "mist_mfa_required", "message": message }),
        headers: Vec::new(),
    }
}

fn refused(error: AuthError) -> ApiError {
    match error {
        AuthError::Conflict(detail) => ApiError::conflict(detail),
        AuthError::Mist(MistError::MfaRequired(message)) => mfa_required(&message),
        AuthError::Mist(MistError::Verification(message)) | AuthError::Refused(message) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
        }
        AuthError::Read(error) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, error.message),
        AuthError::Store(error) => ApiError::Internal(error),
    }
}

/// `POST /organizations/{organization_id}/restores/{operation_id}/prepare`: back up live state with this
/// administrator's identity and return a new plan for review.
pub async fn prepare(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body: Body = parse_body(&parts.headers, &body)?;
    let (organization, requested_by) = administrator(&state, &mut parts, &organization_id).await?;
    let operation_id = object_id("operation_id", &operation_id);
    let mut model = Model::body(&body);
    let credential = credential(&mut model);
    let mut errors: Vec<Value> = operation_id.clone().err().into_iter().collect();
    errors.extend(errors_of(model));
    let organization = settle(organization, errors)?;
    let (Ok(operation_id), Some(credential)) = (operation_id, credential) else {
        unreachable!("a valid request yields its plan and credential");
    };
    let draft = load(&state, &organization, operation_id).await?;
    let services = services(&state)?;
    let store = &services.store;
    let compensation = store
        .collection::<RestoreOperationStateRecord>()
        .find_one(doc! { "organization_id": organization.id, "operation_id": draft.id })
        .await?
        .is_some_and(|record| record.compensates_operation_id.is_some());
    if compensation {
        return Err(ApiError::conflict(
            "Compensation must use its original safety backup",
        ));
    }
    let hash = HashKey::derive(&state.settings.credential_encryption_key);
    let authorization = authorization(&state, &services, &hash);
    let preparable = authorization
        .check_preparable(&draft)
        .await
        .map_err(refused)?;
    let credential = signed_in(&state, &services, &organization, credential).await?;
    let plan = authorization
        .prepare(
            &organization,
            &draft,
            &preparable,
            requested_by,
            &credential,
        )
        .await
        .map_err(refused)?;
    carry_approval(store, &draft, &plan).await;
    let plan = store
        .collection::<RestoreOperation>()
        .find_one(doc! { "_id": plan.id })
        .await?
        .unwrap_or(plan);
    Ok((
        StatusCode::CREATED,
        Json(operation_response(store, &organization, &plan).await?),
    )
        .into_response())
}

/// `_carry_approval`: move the draft's approval to the plan that retired it, or say on the plan why it did not
/// follow. A failure here never fails the request: the prepared plan and its session already exist.
async fn carry_approval(
    store: &guardian_store::Store,
    draft: &RestoreOperation,
    plan: &RestoreOperation,
) {
    let carried = async {
        let stored = store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": draft.id, "organization_id": draft.organization_id })
            .await?;
        let Some(stored) = stored.filter(|stored| stored.superseded_by == Some(plan.id)) else {
            tracing::info!(operation = %draft.id, prepared = %plan.id, "restore_approval_carry_skipped");
            return Ok(());
        };
        let outcome = Approvals::new(store)
            .carry_to_prepared(&stored, plan)
            .await
            .map_err(|error| match error {
                ApprovalError::Store(error) => error,
                other => anyhow::anyhow!("{other}"),
            })?;
        if outcome == Carry::NotCarried {
            store
                .collection::<RestoreOperation>()
                .update_one(
                    doc! { "_id": plan.id },
                    doc! { "$push": { "warnings": APPROVAL_NOT_CARRIED } },
                )
                .await?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if let Err(error) = carried {
        let error_type = if error.downcast_ref::<mongodb::error::Error>().is_some() {
            "PyMongoError"
        } else {
            "Exception"
        };
        tracing::warn!(operation = %plan.id, error_type, "restore_approval_carry_failed");
    }
}

/// `POST /organizations/{organization_id}/restores/{operation_id}/execute`: queue a prepared plan with the session
/// its fresh backup retained. There is no credential to supply.
pub async fn execute(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
) -> ApiResult<Response> {
    let (organization, requester) = administrator(&state, &mut parts, &organization_id).await?;
    let operation_id = object_id("operation_id", &operation_id);
    let organization = settle(
        organization,
        operation_id.clone().err().into_iter().collect(),
    )?;
    let Ok(operation_id) = operation_id else {
        unreachable!("a valid path yields its plan");
    };
    let operation = load(&state, &organization, operation_id).await?;
    if operation.baseline_snapshot_id.is_none() {
        return Err(ApiError::conflict(
            "Prepare a fresh backup of this plan before executing it",
        ));
    }
    if operation.requested_by != requester {
        return Err(ApiError::forbidden(
            "Only the administrator who prepared this plan can use its session",
        ));
    }
    let services = services(&state)?;
    let store = &services.store;
    reviewed_and_approved(store, &organization, &operation).await?;
    let hash = HashKey::derive(&state.settings.credential_encryption_key);
    let authorization = authorization(&state, &services, &hash);
    authorization
        .check_authorizable(&operation)
        .await
        .map_err(refused)?;
    let credential = authorization
        .prepared_credential(&operation)
        .map_err(refused)?;
    reserve_and_queue(
        &services,
        &authorization,
        &organization,
        &operation,
        &credential,
        true,
    )
    .await
}

/// A Mist sign-in turned into the session credential it keeps, throttled per account as a password sign-in is; an
/// API token as given; the stored service token when none was given, refused unless it can write.
async fn signed_in(
    state: &AppState,
    services: &crate::http::Services,
    organization: &Organization,
    credential: Credential,
) -> ApiResult<String> {
    let (email, password, two_factor) = match credential {
        Credential::Token(token) => return Ok(token),
        Credential::Stored => return stored_write_token(services, organization).await,
        Credential::Login {
            email,
            password,
            two_factor,
        } => (email, password, two_factor),
    };
    let throttle = Throttle::new(&services.store, &state.settings);
    let account = throttle.account(&email);
    throttle.reserve(std::slice::from_ref(&account)).await?;
    let login = MistLogin {
        email: &email,
        password: &password,
        two_factor: two_factor.as_deref(),
    };
    let (session, _identity) = login_retained(&login, organization.cloud_region, &services.mist)
        .await
        .map_err(|error| refused(AuthError::Mist(error)))?;
    throttle.succeeded(&[account]).await?;
    Ok(session)
}

/// The organization's stored service token, for a restore given no credential. It must still reach this
/// organization with a role that can write; a read-only token asks for the administrator's own credential.
async fn stored_write_token(
    services: &crate::http::Services,
    organization: &Organization,
) -> ApiResult<String> {
    let mut organization = organization.clone();
    let token = super::organizations::stored_token(services, &mut organization)
        .await?
        .map_err(|error| refused(AuthError::Mist(error)))?;
    let writable = super::mist_identity::verify_write_token(
        &token,
        &organization.mist_org_id,
        organization.cloud_region,
        &services.mist,
    )
    .await;
    match writable {
        Ok(_) => Ok(token),
        Err(MistError::Verification(message))
            if message == super::mist_identity::WRITE_ACCESS_REQUIRED =>
        {
            Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                STORED_TOKEN_READ_ONLY,
            ))
        }
        Err(error) => Err(refused(AuthError::Mist(error))),
    }
}

/// The refusal of a restore given no credential while the stored service token is read-only.
pub const STORED_TOKEN_READ_ONLY: &str =
    "The stored service token is read-only: supply administrator_token or mist_login";

/// `_assert_plan_current` then `_assert_approved`: both refusals are 409s.
async fn reviewed_and_approved(
    store: &guardian_store::Store,
    organization: &Organization,
    operation: &RestoreOperation,
) -> ApiResult<()> {
    assert_plan_current(store, operation)
        .await
        .map_err(|error| match error {
            AuthError::Refused(detail) => ApiError::conflict(detail),
            other => refused(other),
        })?;
    Approvals::new(store)
        .assert_execution_allowed(organization, operation)
        .await
        .map_err(|error| match error {
            ApprovalError::Store(error) => ApiError::Internal(error),
            other => ApiError::conflict(other.to_string()),
        })?;
    Ok(())
}

/// `_authorize_and_queue` once the plan's checks passed: reserve it with the credential and hand it to the worker,
/// releasing the reservation when the queue refuses it.
async fn reserve_and_queue(
    services: &crate::http::Services,
    authorization: &Authorization<'_>,
    organization: &Organization,
    operation: &RestoreOperation,
    credential: &str,
    prepared: bool,
) -> ApiResult<Response> {
    let task_id = uuid::Uuid::new_v4().to_string();
    let reserved = authorization
        .reserve(organization, operation, credential, &task_id, prepared)
        .await
        .map_err(refused)?;
    let job = NewJob::new(
        EXECUTE_JOB,
        doc! { "operation_id": reserved.id.to_hex(), "task_id": &task_id },
    )
    .key(format!("restore:{task_id}"))
    .max_attempts(1);
    if services.queue.enqueue(job).await.is_err() {
        authorization.release(reserved.id, &task_id).await?;
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Restore worker queue is unavailable",
        ));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(operation_response(&services.store, organization, &reserved).await?),
    )
        .into_response())
}

/// `POST /organizations/{organization_id}/restores/{operation_id}/compensation`: plan the reversal of every action a
/// failed restore applied. Administrators only; no second factor, since nothing is written yet.
pub async fn create_compensation(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
) -> ApiResult<Response> {
    Viewer::from_request_parts(&mut parts, &state).await?;
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let Authorized(current) = Administrator::from_request_parts(&mut parts, &state).await?;
    let operation_id = object_id("operation_id", &operation_id);
    let organization = settle(
        organization,
        operation_id.clone().err().into_iter().collect(),
    )?;
    let Ok(operation_id) = operation_id else {
        unreachable!("a valid path yields its restore");
    };
    let operation = load(&state, &organization, operation_id).await?;
    let plan = Compensation {
        store,
        vault: &services.vault,
    }
    .create_plan(&operation, current.user.id)
    .await
    .map_err(|error| match error {
        CompensationError::Refused(detail) => ApiError::conflict(detail),
        CompensationError::Store(error) => ApiError::Internal(error),
    })?;
    Ok((
        StatusCode::CREATED,
        Json(operation_response(store, &organization, &plan).await?),
    )
        .into_response())
}

/// `POST /organizations/{organization_id}/restores/{operation_id}/compensation/execute`: verify a fresh Mist
/// administrator and queue the compensating plan. It writes with a delegated identity as a restore does, or the
/// stored service token when it can write and no credential is given, and clears the same approval policy.
pub async fn execute_compensation(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body: Body = parse_body(&parts.headers, &body)?;
    let (organization, _administrator) =
        administrator(&state, &mut parts, &organization_id).await?;
    let operation_id = object_id("operation_id", &operation_id);
    let mut model = Model::body(&body);
    let credential = credential(&mut model);
    let mut errors: Vec<Value> = operation_id.clone().err().into_iter().collect();
    errors.extend(errors_of(model));
    let organization = settle(organization, errors)?;
    let (Ok(operation_id), Some(credential)) = (operation_id, credential) else {
        unreachable!("a valid request yields its restore and credential");
    };
    let operation = load(&state, &organization, operation_id).await?;
    let services = services(&state)?;
    let store = &services.store;
    let plan = Compensation {
        store,
        vault: &services.vault,
    }
    .compensation_for(&operation)
    .await?
    .ok_or_else(|| ApiError::conflict(NO_COMPENSATION))?;
    reviewed_and_approved(store, &organization, &plan).await?;
    let hash = HashKey::derive(&state.settings.credential_encryption_key);
    let authorization = authorization(&state, &services, &hash);
    authorization
        .check_authorizable(&plan)
        .await
        .map_err(refused)?;
    let credential = signed_in(&state, &services, &organization, credential).await?;
    reserve_and_queue(
        &services,
        &authorization,
        &organization,
        &plan,
        &credential,
        false,
    )
    .await
}
