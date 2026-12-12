//! Restore reads (`api/routes/restores.py`, `schemas/restore.py`, `services/restore_targets.py`): the objects a
//! restore can write back with their filter facets, the operations newest first, one operation with its live
//! per-action progress, and the post-restore verification it recorded.
//!
//! Every route takes `organization_id` itself and through `require_organization`, so an invalid one is reported
//! twice, and the organization is looked up before the operator check, as in `api::approvals`.

use super::approvals::{errors_of, organization, refused, response as approval_response, settle};
use super::user_admin::{query, regex_escape};
use super::validate::{Choice, Model, object_id};
use super::{ApiError, ApiResult, Authorized, Operator, Viewer, iso, iso_opt, services};
use crate::approvals::{Approvals, evaluate_policy};
use crate::http::AppState;
use axum::Json;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use futures_util::TryStreamExt as _;
use guardian_core::capture::{bson_to_json, py_strip};
use guardian_core::secrets::redact_configuration;
use guardian_store::Store;
use guardian_store::StoredDocument;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreAction, RestoreOperation, RestoreOperationStateRecord, RestoreStatus,
};
use guardian_store::documents::snapshot::LogicalObject;
use serde_json::{Value, json};

const RESTORE_NOT_FOUND: &str = "Restore not found";
/// `TargetScope`.
const SCOPES: &[&str] = &["all", "org", "site"];

/// The operator check, after `require_organization` has signed the caller in and found the organization.
async fn operator(parts: &mut Parts, state: &AppState) -> ApiResult<()> {
    Operator::from_request_parts(parts, state).await?;
    Ok(())
}

/// `require_organization`'s sign-in, its organization lookup, then the operator check.
async fn signed_in(
    parts: &mut Parts,
    state: &AppState,
    store: &Store,
    organization_id: &str,
) -> ApiResult<Result<Organization, Value>> {
    Viewer::from_request_parts(parts, state).await?;
    let organization = organization(store, organization_id).await?;
    operator(parts, state).await?;
    Ok(organization)
}

// ------------------------------------------------------------------------------------------------- targets

/// `GET /organizations/{organization_id}/restores/targets`: one page of restorable objects with the facet counts
/// the filters render.
pub async fn targets(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    mut parts: Parts,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = signed_in(&mut parts, &state, store, &organization_id).await?;
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let scope = model.defaulted_choice("scope", SCOPES, Choice::Literal);
    let site_id = model.optional_string("site_id", 0, usize::MAX);
    let object_type = model.optional_string("object_type", 0, usize::MAX);
    let q = model.optional_string("q", 0, usize::MAX);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 50, 1, Some(200));
    let organization = settle(organization, errors_of(model))?;
    let (Some(scope), Some(site_id), Some(object_type), Some(q), Some(skip), Some(limit)) =
        (scope, site_id, object_type, q, skip, limit)
    else {
        unreachable!("a valid query yields its filters");
    };
    let target_query = TargetQuery {
        organization_id: organization.id,
        scope: scope.unwrap_or_else(|| "all".to_string()),
        site_id,
        object_type,
        q,
        skip,
        limit,
    };
    let rows: Vec<Document> = store
        .raw(LogicalObject::COLLECTION)
        .aggregate(pipeline(&target_query))
        .await?
        .try_collect()
        .await?;
    let result = rows.into_iter().next().unwrap_or_default();
    let branch = |name: &str| -> Vec<Document> {
        result
            .get_array(name)
            .map(|rows| {
                rows.iter()
                    .filter_map(|row| row.as_document().cloned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let total = branch("total")
        .first()
        .and_then(|row| integer(row.get("value")))
        .unwrap_or(0);
    Ok(Json(json!({
        "items": branch("page").iter().map(target).collect::<ApiResult<Vec<_>>>()?,
        "total": total,
        "types": branch("types").iter().map(|row| json!({
            "type": text(row.get("_id")),
            "count": integer(row.get("count")).unwrap_or(0),
        })).collect::<Vec<_>>(),
        "sites": branch("sites").iter().map(|row| json!({
            "id": text(row.get("_id")),
            "name": text(row.get("name")),
        })).collect::<Vec<_>>(),
    })))
}

/// `RestoreTargetQuery`.
struct TargetQuery {
    organization_id: ObjectId,
    scope: String,
    site_id: Option<String>,
    object_type: Option<String>,
    q: Option<String>,
    skip: i64,
    limit: i64,
}

fn integer(value: Option<&Bson>) -> Option<i64> {
    match value? {
        Bson::Int32(n) => Some(i64::from(*n)),
        Bson::Int64(n) => Some(*n),
        // `int()` of a stored float truncates it.
        #[allow(clippy::cast_possible_truncation)]
        Bson::Double(n) => Some(*n as i64),
        _ => None,
    }
}

fn text(value: Option<&Bson>) -> Value {
    match value {
        Some(Bson::String(text)) => Value::String(text.clone()),
        Some(Bson::ObjectId(id)) => Value::String(id.to_hex()),
        _ => Value::Null,
    }
}

/// `_target`: one page row as `RestoreTargetResponse`.
fn target(row: &Document) -> ApiResult<Value> {
    let newest = row
        .get_document("newest")
        .map_err(|error| ApiError::Internal(error.into()))?;
    let observed_at = newest
        .get_datetime("observed_at")
        .map_err(|error| ApiError::Internal(error.into()))?;
    Ok(json!({
        "logical_object_id": text(row.get("_id")),
        "version_id": text(newest.get("_id")),
        "name": text(row.get("name")),
        "object_type": text(row.get("object_type")),
        "scope": text(row.get("scope")),
        "site_mist_id": text(row.get("site_mist_id")),
        "site_name": text(row.get("site_name")),
        "version": integer(newest.get("version")),
        "observed_at": iso(*observed_at),
    }))
}

/// `_pipeline`: the one aggregation that answers a target page. The page, its unpaged total and both facet rows
/// are branches of one `$facet`; each facet row honours every filter but the one it drives.
fn pipeline(query: &TargetQuery) -> Vec<Document> {
    let organization_id = query.organization_id;
    let mut stages = vec![
        doc! { "$match": { "organization_id": organization_id } },
        // The newest version that is not a deletion is what a restore would write back; an object with none is
        // not a target, which the `$unwind` drops.
        doc! { "$lookup": {
            "from": "object_versions",
            "let": { "logical_id": "$_id" },
            "pipeline": [
                { "$match": {
                    "organization_id": organization_id,
                    "is_deleted": false,
                    "$expr": { "$eq": ["$logical_object_id", "$$logical_id"] },
                } },
                { "$sort": { "version": -1 } },
                { "$limit": 1 },
                { "$project": { "version": 1, "observed_at": 1 } },
            ],
            "as": "newest",
        } },
        doc! { "$unwind": "$newest" },
        // A site-scoped object shows the name of its site, itself a logical object.
        doc! { "$lookup": {
            "from": "logical_objects",
            "let": { "site_id": "$site_mist_id" },
            "pipeline": [
                { "$match": {
                    "organization_id": organization_id,
                    "object_type": "sites",
                    "is_deleted": false,
                    "$expr": { "$eq": ["$current_mist_id", "$$site_id"] },
                } },
                { "$limit": 1 },
                { "$project": { "name": 1 } },
            ],
            "as": "site",
        } },
        doc! { "$addFields": {
            "site_name": { "$first": "$site.name" },
            "sort_name": { "$toLower": "$name" },
        } },
    ];
    let mut common = Document::new();
    if query.scope != "all" {
        common.insert("scope", query.scope.as_str());
    }
    let needle = py_strip(query.q.as_deref().unwrap_or_default());
    if !needle.is_empty() {
        let pattern = regex_escape(needle);
        common.insert(
            "$or",
            vec![
                doc! { "name": { "$regex": &pattern, "$options": "i" } },
                doc! { "object_type": { "$regex": &pattern, "$options": "i" } },
            ],
        );
    }
    if !common.is_empty() {
        stages.push(doc! { "$match": common });
    }
    let mut site_match = Document::new();
    if let Some(site_id) = query.site_id.as_deref().filter(|id| !id.is_empty()) {
        site_match.insert("site_mist_id", site_id);
    }
    let mut type_match = Document::new();
    if let Some(object_type) = query.object_type.as_deref().filter(|t| !t.is_empty()) {
        type_match.insert("object_type", object_type);
    }
    let mut both = site_match.clone();
    both.extend(type_match.clone());
    let matching = |criteria: &Document| -> Vec<Document> {
        if criteria.is_empty() {
            Vec::new()
        } else {
            vec![doc! { "$match": criteria.clone() }]
        }
    };
    let mut page = matching(&both);
    page.extend([
        doc! { "$sort": { "object_type": 1, "sort_name": 1, "_id": 1 } },
        doc! { "$skip": query.skip },
        doc! { "$limit": query.limit },
    ]);
    let mut total = matching(&both);
    total.push(doc! { "$count": "value" });
    let mut types = matching(&site_match);
    types.extend([
        doc! { "$group": { "_id": "$object_type", "count": { "$sum": 1 } } },
        doc! { "$sort": { "count": -1, "_id": 1 } },
    ]);
    let mut sites = matching(&type_match);
    sites.extend([
        doc! { "$match": { "site_mist_id": { "$ne": Bson::Null } } },
        doc! { "$group": { "_id": "$site_mist_id", "name": { "$first": "$site_name" } } },
        // A site whose own object is gone is still named by the objects in it, by its Mist identifier.
        doc! { "$addFields": { "name": { "$ifNull": ["$name", "$_id"] } } },
        doc! { "$addFields": { "sort_name": { "$toLower": "$name" } } },
        doc! { "$sort": { "sort_name": 1, "_id": 1 } },
    ]);
    stages.push(doc! { "$facet": {
        "page": page,
        "total": total,
        "types": types,
        "sites": sites,
    } });
    stages
}

// ---------------------------------------------------------------------------------------------- operations

/// `RestoreActionResponse.from_model`: one planned action with its protected fields redacted.
pub(super) fn action_response(action: &RestoreAction) -> Value {
    json!({
        "logical_object_id": action.logical_object_id.to_hex(),
        "source_version_id": action.source_version_id.to_hex(),
        "baseline_version_id": action.baseline_version_id.map(|id| id.to_hex()),
        "order": action.order,
        "action": action.action.as_str(),
        "scope": action.scope.as_str(),
        "object_type": action.object_type,
        "object_name": action.object_name,
        "current_mist_id": action.current_mist_id,
        "site_mist_id": action.site_mist_id,
        "configuration": Value::Object(bson_to_json(&redact_configuration(&action.protected_configuration))),
        "depends_on": action.depends_on.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
        "reason": action.reason.as_str(),
        "status": action.status.as_str(),
        "resulting_mist_id": action.resulting_mist_id,
        "error": action.error,
        "outcome_unknown": action.outcome_unknown,
    })
}

/// `_operation_response`: one operation with its approval, whether policy needs one, and whether its writes can
/// be compensated. No credential material.
pub(super) async fn operation_response(
    store: &Store,
    organization: &Organization,
    operation: &RestoreOperation,
) -> ApiResult<Value> {
    let approval = Approvals::new(store)
        .for_operation(operation)
        .await
        .map_err(refused)?;
    let approval_required = !evaluate_policy(
        &organization.approval_policy,
        &operation.actions,
        operation.mode,
    )
    .is_empty();
    let mut response = json!({
        "id": operation.id.to_hex(),
        "mode": operation.mode.as_str(),
        "include_dependencies": operation.include_dependencies,
        "requested_version_ids": operation.requested_version_ids.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
        "baseline_snapshot_id": operation.baseline_snapshot_id.map(|id| id.to_hex()),
        "prepared_until": iso_opt(operation.baseline_snapshot_id.and(operation.delegated_credential_expires_at)),
        "superseded_by": operation.superseded_by.map(|id| id.to_hex()),
        "target_at": iso(operation.target_at),
        "status": operation.status.as_str(),
        "actions": operation.actions.iter().map(action_response).collect::<Vec<_>>(),
        "warnings": operation.warnings,
        "preflight_errors": operation.preflight_errors,
        "credential_actor": operation.credential_actor,
        "started_at": iso_opt(operation.started_at),
        "completed_at": iso_opt(operation.completed_at),
        "created_at": iso(operation.created_at),
        "task_id": operation.task_id,
        "failure_action_order": operation.failure_action_order,
        "approval": approval.as_ref().map(approval_response),
        "approval_required": approval_required,
        "compensation_available": operation.status == RestoreStatus::CompensationAvailable,
    });
    // This backend's own: an operator took this failed restore off the Overview. Python's operations never are.
    if let Some(dismissed_at) = operation.dismissed_at {
        response["dismissed_at"] = json!(iso(dismissed_at));
        response["dismissed_by"] = json!(operation.dismissed_by.map(|id| id.to_hex()));
    }
    // This backend's own: a dependency-aware plan shows the bundle it came from. Python's plans have none.
    if let Some(bundle) = store
        .collection::<RestoreOperationStateRecord>()
        .find_one(
            doc! { "organization_id": operation.organization_id, "operation_id": operation.id },
        )
        .await?
        .and_then(|state| state.bundle)
    {
        response["bundle"] = json!({
            "logical_object_id": bundle.logical_object_id.to_hex(),
            "at": iso_opt(bundle.at),
            "instant": iso(bundle.instant),
            "include": bundle.include.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "exclude": bundle.exclude.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
            "items": bundle.items.iter().map(|item| Value::Object(bson_to_json(item))).collect::<Vec<_>>(),
            "notes": bundle.notes,
        });
    }
    Ok(response)
}

/// `_load`: one operation of this organization, or 404.
async fn load(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
) -> ApiResult<RestoreOperation> {
    store
        .collection::<RestoreOperation>()
        .find_one(doc! { "_id": operation_id, "organization_id": organization_id })
        .await?
        .ok_or_else(|| ApiError::not_found(RESTORE_NOT_FOUND))
}

/// The organization and one operation id from the path, their errors in FastAPI's order.
async fn one(
    state: &AppState,
    parts: &mut Parts,
    organization_id: &str,
    operation_id: &str,
) -> ApiResult<(Organization, ObjectId)> {
    let services = services(state)?;
    let organization = signed_in(parts, state, &services.store, organization_id).await?;
    let operation_id = object_id("operation_id", operation_id);
    let organization = settle(
        organization,
        operation_id.clone().err().into_iter().collect(),
    )?;
    let Ok(operation_id) = operation_id else {
        unreachable!("a valid path yields its operation");
    };
    Ok((organization, operation_id))
}

/// `GET /organizations/{organization_id}/restores`: restore operations newest first.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    mut parts: Parts,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = signed_in(&mut parts, &state, store, &organization_id).await?;
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 25, 1, Some(100));
    let organization = settle(organization, errors_of(model))?;
    let (Some(skip), Some(limit)) = (skip, limit) else {
        unreachable!("a valid query yields its page");
    };
    let criteria = doc! { "organization_id": organization.id };
    let collection = store.collection::<RestoreOperation>();
    let total = collection.count_documents(criteria.clone()).await?;
    let operations: Vec<RestoreOperation> = collection
        .find(criteria)
        .sort(doc! { "created_at": -1 })
        .skip(u64::try_from(skip).unwrap_or(0))
        .limit(limit)
        .await?
        .try_collect()
        .await?;
    let mut items = Vec::with_capacity(operations.len());
    for operation in &operations {
        items.push(operation_response(store, &organization, operation).await?);
    }
    Ok(Json(json!({ "items": items, "total": total })))
}

/// `GET /organizations/{organization_id}/restores/{operation_id}`: one operation, with live per-action progress.
pub async fn detail(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
) -> ApiResult<Json<Value>> {
    let (organization, operation_id) =
        one(&state, &mut parts, &organization_id, &operation_id).await?;
    let store = &services(&state)?.store;
    let operation = load(store, organization.id, operation_id).await?;
    Ok(Json(
        operation_response(store, &organization, &operation).await?,
    ))
}

/// The restore statuses the Overview lists as failed, and so the ones an operator can dismiss.
const DISMISSABLE: [RestoreStatus; 2] =
    [RestoreStatus::Failed, RestoreStatus::CompensationAvailable];
const NOT_DISMISSABLE: &str = "Only a failed restore can be dismissed";

/// This backend's own: `POST /organizations/{organization_id}/restores/{operation_id}/dismissal` takes a failed
/// restore off the Overview's attention list. The operation itself is kept as it was; dismissing twice keeps the
/// first record.
pub async fn dismiss(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
) -> ApiResult<Json<Value>> {
    let (organization, operation_id) =
        one(&state, &mut parts, &organization_id, &operation_id).await?;
    let Authorized(current) = Operator::from_request_parts(&mut parts, &state).await?;
    let store = &services(&state)?.store;
    let operation = load(store, organization.id, operation_id).await?;
    if !DISMISSABLE.contains(&operation.status) {
        return Err(ApiError::conflict(NOT_DISMISSABLE));
    }
    if operation.dismissed_at.is_none() {
        store
            .collection::<RestoreOperation>()
            .update_one(
                doc! { "_id": operation.id, "organization_id": organization.id, "dismissed_at": null },
                doc! { "$set": { "dismissed_at": bson::DateTime::now(), "dismissed_by": current.user.id } },
            )
            .await?;
        super::diagnostics::record(store, organization.id, doc! {"overview":1_i64}).await;
    }
    let operation = load(store, organization.id, operation_id).await?;
    Ok(Json(
        operation_response(store, &organization, &operation).await?,
    ))
}

/// This backend's own: `DELETE /organizations/{organization_id}/restores/{operation_id}/dismissal` puts a dismissed
/// restore back on the Overview.
pub async fn undismiss(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
) -> ApiResult<Json<Value>> {
    let (organization, operation_id) =
        one(&state, &mut parts, &organization_id, &operation_id).await?;
    let store = &services(&state)?.store;
    let operation = load(store, organization.id, operation_id).await?;
    store
        .collection::<RestoreOperation>()
        .update_one(
            doc! { "_id": operation.id, "organization_id": organization.id },
            doc! { "$unset": { "dismissed_at": "", "dismissed_by": "" } },
        )
        .await?;
    super::diagnostics::record(store, organization.id, doc! {"overview":1_i64}).await;
    let operation = load(store, organization.id, operation_id).await?;
    Ok(Json(
        operation_response(store, &organization, &operation).await?,
    ))
}

/// `GET /organizations/{organization_id}/restores/{operation_id}/verification`: the post-restore checks recorded
/// for one operation, or an unverified placeholder before it ran.
pub async fn verification(
    State(state): State<AppState>,
    Path((organization_id, operation_id)): Path<(String, String)>,
    mut parts: Parts,
) -> ApiResult<Json<Value>> {
    let (organization, operation_id) =
        one(&state, &mut parts, &organization_id, &operation_id).await?;
    let store = &services(&state)?.store;
    let operation = load(store, organization.id, operation_id).await?;
    let state = store
        .collection::<RestoreOperationStateRecord>()
        .find_one(
            doc! { "organization_id": operation.organization_id, "operation_id": operation.id },
        )
        .await?;
    let Some(result) = state.and_then(|state| state.verification) else {
        return Ok(Json(json!({
            "verified": false,
            "checks": [{
                "label": "Post-restore verification",
                "status": "skipped",
                "detail": "This restore has not been executed yet",
            }],
            "post_snapshot_id": null,
            "monitoring_session_ids": [],
        })));
    };
    Ok(Json(verification_response(&result)?))
}

/// `VerificationStatus`.
const VERIFICATION_STATUSES: &[&str] = &["ok", "failed", "skipped"];

/// `RestoreVerificationResponse.from_result` of a stored `RestoreVerificationResult`, with its defaults.
fn verification_response(result: &Document) -> ApiResult<Value> {
    let invalid = || ApiError::Internal(anyhow::anyhow!("stored restore verification is invalid"));
    let verified = match result.get("verified") {
        None => false,
        Some(Bson::Boolean(verified)) => *verified,
        Some(_) => return Err(invalid()),
    };
    let mut checks = Vec::new();
    for check in result
        .get_array("checks")
        .map(|checks| checks.as_slice())
        .unwrap_or_default()
    {
        let check = check.as_document().ok_or_else(invalid)?;
        let label = check.get_str("label").map_err(|_| invalid())?;
        let status = check
            .get_str("status")
            .ok()
            .filter(|status| VERIFICATION_STATUSES.contains(status))
            .ok_or_else(invalid)?;
        let detail = match check.get("detail") {
            None | Some(Bson::Null) => Value::Null,
            Some(Bson::String(detail)) => Value::String(detail.clone()),
            Some(_) => return Err(invalid()),
        };
        checks.push(json!({ "label": label, "status": status, "detail": detail }));
    }
    let post_snapshot_id = match result.get("post_snapshot_id") {
        None | Some(Bson::Null) => Value::Null,
        Some(Bson::String(id)) => Value::String(id.clone()),
        Some(_) => return Err(invalid()),
    };
    let monitoring_session_ids = result
        .get_array("monitoring_session_ids")
        .map(|ids| {
            ids.iter()
                .map(|id| id.as_str().map(str::to_string).ok_or_else(invalid))
                .collect::<ApiResult<Vec<_>>>()
        })
        .unwrap_or_else(|_| Ok(Vec::new()))?;
    Ok(json!({
        "verified": verified,
        "checks": checks,
        "post_snapshot_id": post_snapshot_id,
        "monitoring_session_ids": monitoring_session_ids,
    }))
}
