//! Structured configuration comparison (`api/routes/diff.py`): the diff between two versions of an organization,
//! the two redacted documents side by side, and the diff or a JSON Patch as a download.

use super::user_admin::query;
use super::validate::{Choice, Model};
use super::{ApiError, ApiResult, Viewer, iso, services};
use crate::http::AppState;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use bson::doc;
use bson::oid::ObjectId;
use guardian_core::capture::bson_to_json;
use guardian_core::diffing::{
    ConfigurationDiff, MAX_ENTRIES, build_json_patch, count_document_lines, diff_configurations,
    redact_document,
};
use guardian_store::Store;
use guardian_store::documents::snapshot::ObjectVersion;
use serde_json::{Value, json};

const VERSION_NOT_FOUND: &str = "Version not found for this organization";
const JSON_PATCH_MEDIA_TYPE: &str = "application/json-patch+json";

/// `DiffVersionRef`.
fn version_ref(version: &ObjectVersion) -> Value {
    json!({
        "id": version.id.to_hex(),
        "logical_object_id": version.logical_object_id.to_hex(),
        "version": version.version,
        "event": version.event.as_str(),
        "observed_at": iso(version.observed_at),
        "actor": version.actor,
        "is_deleted": version.is_deleted,
    })
}

/// `ConfigurationDiff` with both sides named.
fn diff_response(diff: &ConfigurationDiff, before: &ObjectVersion, after: &ObjectVersion) -> Value {
    let mut body = serde_json::to_value(diff).unwrap_or_default();
    body["from_version"] = version_ref(before);
    body["to_version"] = version_ref(after);
    body
}

/// `load_version_pair`: both versions, each only when it belongs to the organization.
pub(super) async fn version_pair(
    store: &Store,
    organization_id: ObjectId,
    from_version_id: ObjectId,
    to_version_id: ObjectId,
) -> ApiResult<(ObjectVersion, ObjectVersion)> {
    let versions = store.collection::<ObjectVersion>();
    let load =
        |id: ObjectId| versions.find_one(doc! { "_id": id, "organization_id": organization_id });
    let before = load(from_version_id).await?;
    let after = load(to_version_id).await?;
    match (before, after) {
        (Some(before), Some(after)) => Ok((before, after)),
        _ => Err(ApiError::not_found(VERSION_NOT_FOUND)),
    }
}

/// The version ids every comparison names, and the organization, validated together as FastAPI does.
struct Pair {
    organization_id: ObjectId,
    from_version_id: ObjectId,
    to_version_id: ObjectId,
}

fn pair(
    organization_id: &str,
    model: &mut Model<'_>,
) -> (Result<ObjectId, Value>, Option<ObjectId>, Option<ObjectId>) {
    let organization = super::validate::object_id("organization_id", organization_id);
    let from = model.object_id("from_version_id");
    let to = model.object_id("to_version_id");
    (organization, from, to)
}

/// The route's checks in FastAPI's order. `require_organization` declares the path parameter too: when it is
/// valid, the organization's 404 comes before any query error; when it is not, FastAPI reports it twice, once for
/// the dependency and once for the route, with the query errors after it.
async fn validated(
    store: &Store,
    organization: Result<ObjectId, Value>,
    from: Option<ObjectId>,
    to: Option<ObjectId>,
    model: Model<'_>,
) -> ApiResult<Pair> {
    let mut errors = Vec::new();
    match &organization {
        Ok(id) => super::history::organization_exists(store, *id).await?,
        Err(error) => {
            errors.push(error.clone());
            errors.push(error.clone());
        }
    }
    if let Err(ApiError::Validation(more)) = model.finish() {
        errors.extend(more);
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    match (organization, from, to) {
        (Ok(organization_id), Some(from_version_id), Some(to_version_id)) => Ok(Pair {
            organization_id,
            from_version_id,
            to_version_id,
        }),
        _ => unreachable!("a valid query names both versions"),
    }
}

/// `DiffQuery.section_keys`: the comma-separated section filter, stripped, empty parts dropped.
fn section_keys(sections: Option<String>) -> Option<Vec<String>> {
    sections.map(|text| {
        text.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    })
}

/// `GET /organizations/{organization_id}/diff`: the deterministic, secret-safe diff between two versions.
pub async fn compare(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let (organization_id, from, to) = pair(&organization_id, &mut model);
    let sections = model.optional_string("sections", 0, 1024);
    let include_entries = model.boolean("include_entries", true);
    let services = services(&state)?;
    let store = &services.store;
    let pair = validated(store, organization_id, from, to, model).await?;
    let (before, after) = version_pair(
        store,
        pair.organization_id,
        pair.from_version_id,
        pair.to_version_id,
    )
    .await?;
    let sections = section_keys(sections.flatten());
    let diff = diff_configurations(
        &before.configuration,
        &after.configuration,
        include_entries.unwrap_or(true),
        sections.as_deref(),
        MAX_ENTRIES,
    );
    Ok(Json(diff_response(&diff, &before, &after)))
}

/// `GET /organizations/{organization_id}/diff/raw`: both redacted documents for the side-by-side view.
pub async fn raw(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let (organization_id, from, to) = pair(&organization_id, &mut model);
    let services = services(&state)?;
    let store = &services.store;
    let pair = validated(store, organization_id, from, to, model).await?;
    let (before, after) = version_pair(
        store,
        pair.organization_id,
        pair.from_version_id,
        pair.to_version_id,
    )
    .await?;
    Ok(Json(json!({
        "before": Value::Object(bson_to_json(&redact_document(&before.configuration))),
        "after": Value::Object(bson_to_json(&redact_document(&after.configuration))),
        "line_count": count_document_lines(&[&before.configuration, &after.configuration]),
        "from_version": version_ref(&before),
        "to_version": version_ref(&after),
    })))
}

/// `GET /organizations/{organization_id}/diff/export`: the structured diff or an RFC 6902 JSON Patch, as a file.
pub async fn export(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Response> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let (organization_id, from, to) = pair(&organization_id, &mut model);
    let format = model.defaulted_choice("format", &["json", "patch"], Choice::Literal);
    let services = services(&state)?;
    let store = &services.store;
    let pair = validated(store, organization_id, from, to, model).await?;
    let (before, after) = version_pair(
        store,
        pair.organization_id,
        pair.from_version_id,
        pair.to_version_id,
    )
    .await?;
    let stem = format!(
        "diff-{}-{}",
        pair.from_version_id.to_hex(),
        pair.to_version_id.to_hex()
    );
    if format.flatten().as_deref() == Some("patch") {
        let patch = build_json_patch(&before.configuration, &after.configuration);
        let body = serde_json::to_string_pretty(&patch).unwrap_or_default();
        return Ok(download(
            body,
            &format!("{stem}.patch.json"),
            JSON_PATCH_MEDIA_TYPE,
        ));
    }
    let diff = diff_configurations(
        &before.configuration,
        &after.configuration,
        true,
        None,
        MAX_ENTRIES,
    );
    let body =
        serde_json::to_string_pretty(&diff_response(&diff, &before, &after)).unwrap_or_default();
    Ok(download(body, &format!("{stem}.json"), "application/json"))
}

fn download(body: String, filename: &str, media_type: &'static str) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}
