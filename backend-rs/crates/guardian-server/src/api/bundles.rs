//! The dependency-aware restore's routes (`src/bundle.rs`), which have no Python counterpart: a preview of what
//! restoring one object at one instant takes with it, and the plan built from it, stored as a restore operation the
//! approval and execution routes take as they take Python's.
//!
//! They keep the order the other restore routes take: the body, sign-in, the organization (404 before the operator
//! check), the operator check, then the validation errors.

use super::approvals::{errors_of, organization, settle};
use super::restores::operation_response;
use super::validate::{Model, parse_body};
use super::{ApiError, ApiResult, Authorized, Operator, Viewer, services};
use crate::approvals::{evaluate_policy, plan_hash};
use crate::bundle::{Bundle, BundleError, BundleRequest, Plan, Selection, build};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bson::DateTime;
use bson::oid::ObjectId;
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreMode, RestoreOperation, RestoreOperationStateRecord, RestoreStatus,
};
use serde_json::{Value, json};
use std::collections::HashSet;

pub const TARGET_NOT_FOUND: &str = "Restore target not found";
/// The most objects one selection may tick or untick.
const MAX_SELECTION: usize = 500;

struct Asked {
    organization: Organization,
    operator: ObjectId,
    request: BundleRequest,
    selection: Selection,
}

async fn asked(
    state: &AppState,
    parts: &mut Parts,
    organization_id: &str,
    body: &Bytes,
) -> ApiResult<Asked> {
    let body = parse_body(&parts.headers, body)?;
    Viewer::from_request_parts(parts, state).await?;
    let store = &services(state)?.store;
    let organization = organization(store, organization_id).await?;
    let Authorized(operator) = Operator::from_request_parts(parts, state).await?;
    let mut model = Model::body(&body);
    let target = model.object_id("logical_object_id");
    let at = model.optional_datetime("at");
    let include = model.object_ids("include", MAX_SELECTION);
    let exclude = model.object_ids("exclude", MAX_SELECTION);
    let organization = settle(organization, errors_of(model))?;
    let (Some(target), Some(at), Some(include), Some(exclude)) = (target, at, include, exclude)
    else {
        unreachable!("a valid body yields its request");
    };
    Ok(Asked {
        organization,
        operator: operator.user.id,
        request: BundleRequest {
            logical_object_id: target,
            at,
        },
        selection: Selection {
            include: include.into_iter().collect::<HashSet<_>>(),
            exclude: exclude.into_iter().collect::<HashSet<_>>(),
        },
    })
}

fn refused(error: BundleError) -> ApiError {
    match error {
        BundleError::NotFound => ApiError::not_found(TARGET_NOT_FOUND),
        BundleError::Invalid(detail) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, detail),
        BundleError::Store(error) => {
            ApiError::from(anyhow::anyhow!("{}: {}", error.kind, error.message))
        }
    }
}

async fn planned(
    store: &Store,
    vault: &guardian_core::vault::Vault,
    asked: &Asked,
) -> ApiResult<(Bundle, Plan)> {
    let bundle = build(store, asked.organization.id, &asked.request)
        .await
        .map_err(refused)?;
    let mut plan = bundle.plan(&asked.selection, vault).map_err(refused)?;
    let triggered = evaluate_policy(
        &asked.organization.approval_policy,
        &plan.actions,
        RestoreMode::NonDestructive,
    );
    if !triggered.is_empty() {
        let rules: Vec<&str> = triggered.iter().map(|rule| rule.detail.as_str()).collect();
        plan.warnings.push(format!(
            "Approval by a second administrator is required before execution: {}",
            rules.join(", ")
        ));
    }
    Ok((bundle, plan))
}

/// `POST /organizations/{organization_id}/restores/bundles/preview`: what restoring one object at one instant
/// takes with it, group by group, and the actions a selection would plan. Nothing is stored.
pub async fn preview(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let asked = asked(&state, &mut parts, &organization_id, &body).await?;
    let services = services(&state)?;
    let (bundle, plan) = planned(&services.store, &services.vault, &asked).await?;
    let approval_required = !evaluate_policy(
        &asked.organization.approval_policy,
        &plan.actions,
        RestoreMode::NonDestructive,
    )
    .is_empty();
    let mut view = bundle.view(&asked.selection);
    view["actions"] = plan
        .actions
        .iter()
        .map(super::restores::action_response)
        .collect();
    view["warnings"] = json!(plan.warnings);
    view["preflight_errors"] = json!(plan.preflight_errors);
    view["approval_required"] = json!(approval_required);
    Ok(Json(view))
}

/// `POST /organizations/{organization_id}/restores/bundles`: the plan for one selection, stored as a planned restore
/// operation with the bundle it came from.
pub async fn create(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let asked = asked(&state, &mut parts, &organization_id, &body).await?;
    let services = services(&state)?;
    let store = &services.store;
    let (bundle, plan) = planned(store, &services.vault, &asked).await?;
    let triggered = evaluate_policy(
        &asked.organization.approval_policy,
        &plan.actions,
        RestoreMode::NonDestructive,
    );
    let now = DateTime::now();
    let target_version = bundle
        .item(bundle.target)
        .map(|item| item.source.id)
        .into_iter()
        .collect();
    let operation = RestoreOperation {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        organization_id: asked.organization.id,
        requested_by: asked.operator,
        mode: RestoreMode::NonDestructive,
        include_dependencies: true,
        requested_version_ids: target_version,
        baseline_snapshot_id: None,
        superseded_by: None,
        target_at: bundle.instant,
        status: RestoreStatus::Planned,
        actions: plan.actions,
        warnings: plan.warnings,
        preflight_errors: plan.preflight_errors,
        credential_actor: None,
        encrypted_delegated_credential: None,
        delegated_credential_expires_at: None,
        started_at: None,
        completed_at: None,
        failure_action_order: None,
        task_id: None,
    };
    store
        .collection::<RestoreOperation>()
        .insert_one(&operation)
        .await?;
    let record = RestoreOperationStateRecord {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        organization_id: asked.organization.id,
        operation_id: operation.id,
        plan_hash: plan_hash(&operation.actions)?,
        triggered_rules: triggered
            .iter()
            .map(bson::to_document)
            .collect::<Result<_, _>>()?,
        safety_snapshot: Vec::new(),
        verification: None,
        compensates_operation_id: None,
        compensation_operation_id: None,
        bundle: Some(bundle.record(asked.request.at, &asked.selection)),
    };
    store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(&record)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(operation_response(store, &asked.organization, &operation).await?),
    )
        .into_response())
}

/// `GET .../restores/bundles`: Python reads `bundles` as an operation id, and so does this.
pub async fn named_detail(
    state: State<AppState>,
    Path(organization_id): Path<String>,
    parts: Parts,
) -> ApiResult<Json<Value>> {
    super::restores::detail(state, Path((organization_id, "bundles".to_string())), parts).await
}
