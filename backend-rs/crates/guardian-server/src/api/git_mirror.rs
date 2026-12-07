//! This backend's own: each organization's Git mirror (`crate::git_mirror`), set up by administrators. The token is
//! sealed and never returned.

use super::configuration::{administrator, refused, seal};
use super::validate::parse_body;
use super::{Administrator, ApiError, ApiResult, iso_opt, services};
use crate::alerts::check_url;
use crate::git_mirror::{self, TOKEN_CONTEXT};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt;
use guardian_store::documents::git_mirror::{GitMirror, GitMirrorFile};
use guardian_store::documents::organization::Organization;
use serde_json::{Map, Value, json};

const NOT_FOUND: &str = "Organization not found";
const MAX_TOKEN: usize = 2000;

fn mirror_response(organization: &Organization, mirror: Option<&GitMirror>) -> Value {
    let Some(mirror) = mirror else {
        return json!({
            "organization_id": organization.id.to_hex(),
            "organization_name": organization.name,
            "configured": false,
        });
    };
    json!({
        "organization_id": organization.id.to_hex(),
        "organization_name": organization.name,
        "configured": true,
        "enabled": mirror.enabled,
        "url": mirror.url,
        "branch": mirror.branch,
        "username": mirror.username,
        "token_set": true,
        "last_commit": mirror.last_commit,
        "last_sync_at": iso_opt(mirror.last_sync_at),
        "last_success_at": iso_opt(mirror.last_success_at),
        "last_error": mirror.last_error,
        "commits_pushed": mirror.commits_pushed,
        "files": mirror.files,
    })
}

async fn organization(state: &AppState, id: &str) -> ApiResult<Organization> {
    let id = ObjectId::parse_str(id).map_err(|_| ApiError::not_found(NOT_FOUND))?;
    services(state)?
        .store
        .collection::<Organization>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found(NOT_FOUND))
}

/// `GET /settings/git-mirrors`: every organization with its mirror, if it has one.
pub async fn list(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let organizations: Vec<Organization> = store
        .collection::<Organization>()
        .find(doc! {})
        .sort(doc! { "name": 1 })
        .await?
        .try_collect()
        .await?;
    let mirrors: Vec<GitMirror> = store
        .collection::<GitMirror>()
        .find(doc! {})
        .await?
        .try_collect()
        .await?;
    let items: Vec<Value> = organizations
        .iter()
        .map(|o| mirror_response(o, mirrors.iter().find(|m| m.organization_id == o.id)))
        .collect();
    Ok(Json(json!({ "items": items })))
}

fn text(body: &Map<String, Value>, name: &str, max: usize) -> ApiResult<Option<String>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.chars().count() <= max => Ok(Some(s.trim().to_string())),
        Some(Value::String(_)) => Err(refused(&format!("{name} is too long"))),
        Some(_) => Err(refused(&format!("{name} must be a string"))),
    }
}

/// Whether a branch name is one Git accepts and a ref line cannot be broken with.
fn valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 200
        && !branch.starts_with(['-', '/', '.'])
        && !branch.ends_with(['/', '.'])
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

/// `PUT /organizations/{organization_id}/git-mirror`: set the mirror up, or change it. A blank token keeps the
/// stored one. Pointing it at another repository or branch makes the next push a full one.
pub async fn update(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let organization = organization(&state, &organization_id).await?;
    let super::validate::Body::Json(Value::Object(body)) = &body else {
        return Err(refused("The body must be a JSON object"));
    };
    let services = services(&state)?;
    let mirrors = services.store.collection::<GitMirror>();
    let existing = mirrors
        .find_one(doc! { "organization_id": organization.id })
        .await?;

    let url = match text(body, "url", 500)? {
        Some(url) if !url.is_empty() => {
            check_url(&url, state.settings.environment).map_err(|why| refused(&why))?;
            url.trim_end_matches('/').to_string()
        }
        _ => match &existing {
            Some(mirror) => mirror.url.clone(),
            None => return Err(refused("The repository URL is required")),
        },
    };
    let branch = match text(body, "branch", 200)? {
        Some(branch) if !branch.is_empty() => branch,
        _ => existing
            .as_ref()
            .map_or_else(|| "main".to_string(), |m| m.branch.clone()),
    };
    if !valid_branch(&branch) {
        return Err(refused("The branch name is not a valid Git branch name"));
    }
    let username = match text(body, "username", 200)? {
        Some(username) if !username.is_empty() => username,
        _ => existing
            .as_ref()
            .map_or_else(|| "git".to_string(), |m| m.username.clone()),
    };
    let encrypted_token = match text(body, "token", MAX_TOKEN)? {
        Some(token) if !token.is_empty() => seal(&services.vault, &token, TOKEN_CONTEXT)?,
        _ => match &existing {
            Some(mirror) => mirror.encrypted_token.clone(),
            None => return Err(refused("The access token is required")),
        },
    };
    let enabled = match body.get("enabled") {
        None | Some(Value::Null) => existing.as_ref().is_none_or(|m| m.enabled),
        Some(Value::Bool(enabled)) => *enabled,
        Some(_) => return Err(refused("enabled must be true or false")),
    };
    // Two mirrors on one branch would each remove the other's files.
    let clash = mirrors
        .count_documents(doc! {
            "organization_id": { "$ne": organization.id }, "url": &url, "branch": &branch,
        })
        .await?;
    if clash > 0 {
        return Err(refused(
            "Another organization already mirrors to this branch of this repository: use another branch",
        ));
    }

    let now = DateTime::now();
    let mirror = match existing {
        Some(mut mirror) => {
            let moved = mirror.url != url || mirror.branch != branch;
            mirror.url = url;
            mirror.branch = branch;
            mirror.username = username;
            mirror.encrypted_token = encrypted_token;
            mirror.enabled = enabled;
            mirror.updated_at = now;
            if moved {
                mirror.last_commit = None;
                mirror.last_error = None;
                mirror.last_success_at = None;
            }
            mirrors
                .replace_one(doc! { "_id": mirror.id }, &mirror)
                .await?;
            mirror
        }
        None => {
            let mirror = GitMirror {
                id: ObjectId::new(),
                organization_id: organization.id,
                enabled,
                url,
                branch,
                username,
                encrypted_token,
                last_commit: None,
                last_sync_at: None,
                last_success_at: None,
                last_error: None,
                commits_pushed: 0,
                files: 0,
                lease_until: None,
                created_by: Some(current.user.id),
                created_at: now,
                updated_at: now,
            };
            mirrors.insert_one(&mirror).await?;
            mirror
        }
    };
    tracing::info!(organization = %organization.id, by = %current.user.id, "git mirror saved");
    Ok(Json(mirror_response(&organization, Some(&mirror))))
}

/// `DELETE /organizations/{organization_id}/git-mirror`: stop mirroring. The repository is left as it is.
pub async fn delete(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<StatusCode> {
    let organization = organization(&state, &organization_id).await?;
    let store = &services(&state)?.store;
    let deleted = store
        .collection::<GitMirror>()
        .delete_one(doc! { "organization_id": organization.id })
        .await?;
    if deleted.deleted_count == 0 {
        return Err(ApiError::not_found(
            "No Git mirror is set up for this organization",
        ));
    }
    store
        .collection::<GitMirrorFile>()
        .delete_many(doc! { "organization_id": organization.id })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /organizations/{organization_id}/git-mirror/sync`: push now, and say what happened.
pub async fn sync(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let organization = organization(&state, &organization_id).await?;
    let services = services(&state)?;
    let result = git_mirror::sync(&services.store, &services.vault, organization.id).await;
    let mirror = services
        .store
        .collection::<GitMirror>()
        .find_one(doc! { "organization_id": organization.id })
        .await?;
    let mut response = mirror_response(&organization, mirror.as_ref());
    match result {
        Ok(outcome) => {
            response["ok"] = json!(true);
            response["pushed_commits"] = json!(outcome.commits);
            response["full"] = json!(outcome.full);
            response["detail"] = json!(match outcome.commits {
                0 => "The mirror is already up to date.".to_string(),
                1 => format!("Pushed 1 commit; the mirror holds {} files.", outcome.files),
                n => format!(
                    "Pushed {n} commits; the mirror holds {} files.",
                    outcome.files
                ),
            });
        }
        Err(detail) => {
            response["ok"] = json!(false);
            response["detail"] = json!(detail);
        }
    }
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use super::valid_branch;

    #[test]
    fn branch_names_are_gits_and_cannot_break_a_ref_line() {
        for good in ["main", "guardian/lab", "backup-2026", "a.b_c"] {
            assert!(valid_branch(good), "{good}");
        }
        for bad in [
            "", "-x", "/x", "x/", "a..b", "a//b", "x.lock", "a b", "a\nb", "a\0b", "x.", ".x",
            "a@{b", "é",
        ] {
            assert!(!valid_branch(bad), "{bad:?}");
        }
    }
}
