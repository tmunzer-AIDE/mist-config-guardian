//! This backend's own: the access tokens administrators create for the read-only MCP endpoint (`crate::mcp`).
//! A token is shown once, when it is created; only its digest is stored.

use super::configuration::{administrator, refused};
use super::tokens::{digest, token_urlsafe};
use super::validate::parse_body;
use super::{Administrator, ApiError, ApiResult, iso, iso_opt, services};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt;
use guardian_store::documents::api_token::ApiToken;
use guardian_store::documents::organization::Organization;
use serde_json::{Value, json};

const MAX_TOKENS: u64 = 50;
const MAX_NAME: usize = 80;
const MAX_DAYS: i64 = 3650;
/// What every token starts with, so that one found in a log or a repository is recognizable.
pub const PREFIX: &str = "mcg_";
const NOT_FOUND: &str = "Access token not found";

fn token_response(token: &ApiToken) -> Value {
    json!({
        "id": token.id.to_hex(),
        "name": token.name,
        "last_four": token.last_four,
        "organization_ids": token.organization_ids.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
        "created_by": token.created_by.to_hex(),
        "expires_at": iso_opt(token.expires_at),
        "last_used_at": iso_opt(token.last_used_at),
        "created_at": iso(token.created_at),
    })
}

/// `GET /settings/mcp-tokens`: every token, newest first, and where the endpoint is.
pub async fn list(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let tokens: Vec<ApiToken> = services(&state)?
        .store
        .collection::<ApiToken>()
        .find(doc! {})
        .sort(doc! { "created_at": -1, "_id": -1 })
        .await?
        .try_collect()
        .await?;
    Ok(Json(json!({
        "items": tokens.iter().map(token_response).collect::<Vec<_>>(),
        "endpoint": state.settings.public_base_url().map(|base| format!("{base}/mcp")),
    })))
}

/// `POST /settings/mcp-tokens`: create a token. The answer is the only place the token itself appears.
pub async fn create(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let super::validate::Body::Json(Value::Object(body)) = &body else {
        return Err(refused("The body must be a JSON object"));
    };
    let name = match body.get("name") {
        Some(Value::String(name)) => name.trim().to_string(),
        _ => return Err(refused("name is required")),
    };
    if name.is_empty() || name.chars().count() > MAX_NAME {
        return Err(refused("name must be 1 to 80 characters"));
    }
    let organization_ids = match body.get("organization_ids") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().and_then(|s| ObjectId::parse_str(s).ok()))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| refused("organization_ids must be a list of organization ids"))?,
        Some(_) => {
            return Err(refused(
                "organization_ids must be a list of organization ids",
            ));
        }
    };
    let expires_at = match body.get("expires_in_days") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_i64() {
            Some(days) if (1..=MAX_DAYS).contains(&days) => Some(DateTime::from_millis(
                DateTime::now().timestamp_millis() + days * 86_400_000,
            )),
            _ => return Err(refused("expires_in_days must be between 1 and 3650")),
        },
    };
    let store = &services(&state)?.store;
    if !organization_ids.is_empty() {
        let known = store
            .collection::<Organization>()
            .count_documents(doc! { "_id": { "$in": organization_ids.clone() } })
            .await?;
        let mut distinct = organization_ids.clone();
        distinct.sort();
        distinct.dedup();
        if usize::try_from(known).unwrap_or(0) != distinct.len() {
            return Err(refused(
                "An organization in organization_ids does not exist",
            ));
        }
    }
    if store
        .collection::<ApiToken>()
        .count_documents(doc! {})
        .await?
        >= MAX_TOKENS
    {
        return Err(refused("At most 50 access tokens can exist"));
    }
    let secret = format!("{PREFIX}{}", token_urlsafe(32));
    let now = DateTime::now();
    let token = ApiToken {
        id: ObjectId::new(),
        name,
        token_hash: digest(&secret),
        last_four: secret[secret.len() - 4..].to_string(),
        organization_ids,
        created_by: current.user.id,
        expires_at,
        last_used_at: None,
        created_at: now,
        updated_at: now,
    };
    store.collection::<ApiToken>().insert_one(&token).await?;
    tracing::info!(token = %token.id, by = %current.user.id, "MCP access token created");
    let mut response = token_response(&token);
    response["token"] = json!(secret);
    Ok((StatusCode::CREATED, Json(response)))
}

/// `DELETE /settings/mcp-tokens/{token_id}`: revoke a token at once.
pub async fn delete(
    State(state): State<AppState>,
    Path(token_id): Path<String>,
    super::Authorized(current): Administrator,
) -> ApiResult<StatusCode> {
    let id = ObjectId::parse_str(&token_id).map_err(|_| ApiError::not_found(NOT_FOUND))?;
    let deleted = services(&state)?
        .store
        .collection::<ApiToken>()
        .delete_one(doc! { "_id": id })
        .await?;
    if deleted.deleted_count == 0 {
        return Err(ApiError::not_found(NOT_FOUND));
    }
    tracing::info!(token = %id, by = %current.user.id, "MCP access token revoked");
    Ok(StatusCode::NO_CONTENT)
}
