//! Configuration snapshots (`api/routes/snapshots.py`): queue a snapshot unless one is already in progress, and the
//! snapshot history newest first.

use super::history::organization_exists;
use super::user_admin::query;
use super::validate::{Choice, Model, object_id, parse_body};
use super::{ApiError, ApiResult, Operator, Viewer, iso, iso_opt, services};
use crate::http::AppState;
use crate::snapshots::{COLLECT_JOB, new_manifest, open_manifest};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt;
use guardian_jobs::{Enqueued, NewJob};
use guardian_store::documents::snapshot::{
    SnapshotError, SnapshotKind, SnapshotManifest, SnapshotStatus,
};
use serde_json::{Value, json};

/// `SnapshotKind`, in its declaration order.
const KINDS: &[&str] = &["initial", "reconciliation", "manual"];
const QUEUE_UNAVAILABLE: &str = "Snapshot worker queue is unavailable";

/// The path error, then the request's own errors, as FastAPI collects them for the endpoint.
fn refuse(path: Result<ObjectId, Value>, rest: ApiResult<()>) -> ApiResult<ObjectId> {
    let mut errors: Vec<Value> = Vec::new();
    let id = match path {
        Ok(id) => Some(id),
        Err(error) => {
            errors.push(error);
            None
        }
    };
    match rest {
        Err(ApiError::Validation(more)) => errors.extend(more),
        Err(other) => return Err(other),
        Ok(()) => {}
    }
    match id {
        Some(id) if errors.is_empty() => Ok(id),
        _ => Err(ApiError::Validation(errors)),
    }
}

fn kind_of(name: &str) -> SnapshotKind {
    match name {
        "initial" => SnapshotKind::Initial,
        "reconciliation" => SnapshotKind::Reconciliation,
        _ => SnapshotKind::Manual,
    }
}

/// `POST /organizations/{organization_id}/snapshots`: 202 with the queued job, unless a snapshot is in progress.
pub async fn trigger(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    // The body is decoded before the dependencies run, as FastAPI does.
    let body = parse_body(&parts.headers, &body)?;
    Operator::from_request_parts(&mut parts, &state).await?;
    let path = object_id("organization_id", &organization_id);
    let mut model = Model::body(&body);
    let kind = model.defaulted_choice("kind", KINDS, Choice::Enum);
    let organization_id = refuse(path, model.finish())?;
    let Some(kind) = kind else {
        unreachable!("a valid body yields its kind");
    };
    let kind = kind_of(kind.as_deref().unwrap_or("manual"));
    let services = services(&state)?;
    let store = &services.store;
    organization_exists(store, organization_id).await?;
    let mut manifest = new_manifest(organization_id, kind);
    if !open_manifest(store, &manifest).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "A snapshot is already in progress",
        ));
    }
    let job = NewJob::new(
        COLLECT_JOB,
        doc! {
            "organization_id": organization_id,
            "kind": kind.as_str(),
            "manifest_id": manifest.id,
        },
    )
    .key(format!("snapshot:{}", manifest.id))
    .max_attempts(1);
    let task_id = match services.queue.enqueue(job).await {
        Ok(Enqueued::Created(id)) => id.to_hex(),
        Ok(Enqueued::Duplicate) => manifest.id.to_hex(),
        Err(error) => {
            // A manifest nobody will run must not hold the organization's slot.
            tracing::error!(%error, organization = %organization_id, "unable to queue a snapshot");
            let at = DateTime::now();
            manifest.status = SnapshotStatus::Failed;
            manifest.active = false;
            manifest.completed_at = Some(at);
            manifest.updated_at = at;
            manifest.errors = vec![SnapshotError {
                object_type: "task".into(),
                scope_id: None,
                message: QUEUE_UNAVAILABLE.into(),
                retryable: true,
            }];
            store
                .collection::<SnapshotManifest>()
                .replace_one(doc! { "_id": manifest.id }, &manifest)
                .await?;
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                QUEUE_UNAVAILABLE,
            ));
        }
    };
    Ok((StatusCode::ACCEPTED, Json(json!({ "task_id": task_id }))).into_response())
}

/// `SnapshotManifestResponse`.
fn manifest_response(manifest: &SnapshotManifest) -> ApiResult<Value> {
    let mut response = json!({
        "id": manifest.id.to_hex(),
        "kind": manifest.kind.as_str(),
        "status": manifest.status.as_str(),
        "started_at": iso_opt(manifest.started_at),
        "completed_at": iso_opt(manifest.completed_at),
        "discovered_objects": manifest.discovered_objects,
        "created_versions": manifest.created_versions,
        "unchanged_objects": manifest.unchanged_objects,
        "deleted_objects": manifest.deleted_objects,
        "errors": serde_json::to_value(&manifest.errors)?,
        "created_at": iso(manifest.created_at),
    });
    // Python's response has no such field, so it appears only once there is something to say (`SIDE_CONTENT`).
    if !manifest.side_content_errors.is_empty() {
        response["side_content_errors"] = serde_json::to_value(&manifest.side_content_errors)?;
    }
    Ok(response)
}

/// `GET /organizations/{organization_id}/snapshots`: the snapshot history newest first.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 25, 1, Some(200));
    let organization_id = refuse(
        object_id("organization_id", &organization_id),
        model.finish(),
    )?;
    let (Some(skip), Some(limit)) = (skip, limit) else {
        unreachable!("a valid query yields its parameters");
    };
    let services = services(&state)?;
    let store = &services.store;
    organization_exists(store, organization_id).await?;
    let manifests = store.collection::<SnapshotManifest>();
    let criteria = doc! { "organization_id": organization_id };
    let total = manifests.count_documents(criteria.clone()).await?;
    let page: Vec<SnapshotManifest> = manifests
        .find(criteria)
        .sort(doc! { "created_at": -1 })
        .skip(u64::try_from(skip).unwrap_or(0))
        .limit(limit)
        .await?
        .try_collect()
        .await?;
    let items = page
        .iter()
        .map(manifest_response)
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(json!({ "items": items, "total": total })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_content_errors_appear_only_when_there_are_some() {
        let mut manifest = new_manifest(ObjectId::new(), SnapshotKind::Manual);
        let response = manifest_response(&manifest).unwrap();
        assert!(response.get("side_content_errors").is_none(), "{response}");
        manifest.side_content_errors = vec![SnapshotError {
            object_type: "maps".into(),
            scope_id: Some("site".into()),
            message: "The image of Floor 1 was not backed up: the address answered 404".into(),
            retryable: true,
        }];
        let response = manifest_response(&manifest).unwrap();
        assert_eq!(
            response["side_content_errors"],
            json!([{
                "object_type": "maps", "scope_id": "site", "retryable": true,
                "message": "The image of Floor 1 was not backed up: the address answered 404",
            }])
        );
    }
}
