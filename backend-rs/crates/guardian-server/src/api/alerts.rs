//! This backend's own: the alert channels administrators manage, a test send, and each channel's recent
//! deliveries. Sending itself is `crate::alerts`.

use super::configuration::{administrator, refused, seal};
use super::validate::parse_body;
use super::{Administrator, ApiError, ApiResult, iso, iso_opt, services};
use crate::alerts::{self, AlertMessage, SECRET_CONTEXT, Sender, URL_CONTEXT, check_url};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt;
use guardian_store::documents::alert::{
    AlertChannel, AlertChannelKind, AlertDelivery, AlertMinimumSeverity,
};
use guardian_store::documents::organization::Organization;
use serde_json::{Map, Value, json};

const MAX_CHANNELS: u64 = 50;
const MAX_RECIPIENTS: usize = 20;
const DELIVERY_LIMIT: i64 = 50;
/// The kinds a channel may filter on, as the notification feed tags them.
pub const KINDS: &[&str] = &[
    "impact",
    "policy",
    "freeze",
    "restore",
    "approval",
    "webhook",
    "snapshot",
    "reconciliation",
    "credential",
    "critical",
];

fn channel_response(channel: &AlertChannel) -> Value {
    json!({
        "id": channel.id.to_hex(),
        "name": channel.name,
        "kind": channel.kind.as_str(),
        "enabled": channel.enabled,
        "recipients": channel.recipients,
        "url_host": channel.url_host,
        "url_set": channel.encrypted_url.is_some(),
        "signing_secret_set": channel.encrypted_signing_secret.is_some(),
        "minimum_severity": channel.minimum_severity.as_str(),
        "kinds": channel.kinds,
        "organization_ids": channel.organization_ids.iter().map(|id| id.to_hex()).collect::<Vec<_>>(),
        "last_delivery_at": iso_opt(channel.last_delivery_at),
        "last_delivery_ok": channel.last_delivery_ok,
        "last_delivery_detail": channel.last_delivery_detail,
        "created_at": iso(channel.created_at),
        "updated_at": iso(channel.updated_at),
    })
}

fn path_id(text: &str) -> ApiResult<ObjectId> {
    ObjectId::parse_str(text).map_err(|_| ApiError::not_found("Alert channel not found"))
}

/// A request body's fields, every one optional so the same reader serves create and update.
struct Draft {
    name: Option<String>,
    kind: Option<AlertChannelKind>,
    enabled: Option<bool>,
    recipients: Option<Vec<String>>,
    url: Option<String>,
    signing_secret: Option<String>,
    clear_signing_secret: bool,
    minimum_severity: Option<AlertMinimumSeverity>,
    kinds: Option<Vec<String>>,
    organization_ids: Option<Vec<ObjectId>>,
}

fn strings(body: &Map<String, Value>, name: &str) -> ApiResult<Option<Vec<String>>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(|s| s.trim().to_string())
                    .ok_or_else(|| refused(&format!("{name} must be a list of strings")))
            })
            .collect::<ApiResult<Vec<_>>>()
            .map(|v| Some(v.into_iter().filter(|s| !s.is_empty()).collect())),
        Some(_) => Err(refused(&format!("{name} must be a list of strings"))),
    }
}

fn text(body: &Map<String, Value>, name: &str, max: usize) -> ApiResult<Option<String>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.chars().count() <= max => Ok(Some(s.trim().to_string())),
        Some(Value::String(_)) => Err(refused(&format!("{name} is too long"))),
        Some(_) => Err(refused(&format!("{name} must be a string"))),
    }
}

fn read_draft(body: &super::validate::Body) -> ApiResult<Draft> {
    let super::validate::Body::Json(Value::Object(body)) = body else {
        return Err(refused("The body must be a JSON object"));
    };
    let kind = match text(body, "kind", 20)?.as_deref() {
        None => None,
        Some("email") => Some(AlertChannelKind::Email),
        Some("slack") => Some(AlertChannelKind::Slack),
        Some("teams") => Some(AlertChannelKind::Teams),
        Some("webhook") => Some(AlertChannelKind::Webhook),
        Some(_) => return Err(refused("kind must be email, slack, teams or webhook")),
    };
    let minimum_severity = match text(body, "minimum_severity", 10)?.as_deref() {
        None => None,
        Some("info") => Some(AlertMinimumSeverity::Info),
        Some("warn") => Some(AlertMinimumSeverity::Warning),
        Some("crit") => Some(AlertMinimumSeverity::Critical),
        Some(_) => return Err(refused("minimum_severity must be info, warn or crit")),
    };
    let flag = |name: &str| -> ApiResult<Option<bool>> {
        match body.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(refused(&format!("{name} must be true or false"))),
        }
    };
    let kinds = strings(body, "kinds")?;
    if let Some(kinds) = &kinds
        && let Some(unknown) = kinds.iter().find(|k| !KINDS.contains(&k.as_str()))
    {
        return Err(refused(&format!("Unknown notification kind: {unknown}")));
    }
    let organization_ids = strings(body, "organization_ids")?
        .map(|ids| {
            ids.iter()
                .map(|id| {
                    ObjectId::parse_str(id)
                        .map_err(|_| refused("organization_ids must be organization ids"))
                })
                .collect::<ApiResult<Vec<_>>>()
        })
        .transpose()?;
    let recipients = strings(body, "recipients")?;
    if let Some(recipients) = &recipients {
        if recipients.len() > MAX_RECIPIENTS {
            return Err(refused("An email channel takes at most 20 recipients"));
        }
        if let Some(bad) = recipients
            .iter()
            .find(|r| r.parse::<lettre::Address>().is_err())
        {
            return Err(refused(&format!("Not a valid email address: {bad}")));
        }
    }
    Ok(Draft {
        name: text(body, "name", 80)?,
        kind,
        enabled: flag("enabled")?,
        recipients,
        url: text(body, "url", 2048)?.filter(|s| !s.is_empty()),
        signing_secret: text(body, "signing_secret", 256)?.filter(|s| !s.is_empty()),
        clear_signing_secret: flag("clear_signing_secret")?.unwrap_or(false),
        minimum_severity,
        kinds,
        organization_ids,
    })
}

/// Apply `draft` to `channel`, sealing what it carries, and refuse a channel that could not deliver.
fn apply(state: &AppState, channel: &mut AlertChannel, draft: Draft) -> ApiResult<()> {
    let services = services(state)?;
    if let Some(name) = draft.name {
        channel.name = name;
    }
    if let Some(kind) = draft.kind {
        channel.kind = kind;
    }
    if let Some(enabled) = draft.enabled {
        channel.enabled = enabled;
    }
    if let Some(recipients) = draft.recipients {
        channel.recipients = recipients;
    }
    if let Some(minimum) = draft.minimum_severity {
        channel.minimum_severity = minimum;
    }
    if let Some(kinds) = draft.kinds {
        channel.kinds = kinds;
    }
    if let Some(ids) = draft.organization_ids {
        channel.organization_ids = ids;
    }
    if let Some(url) = draft.url {
        let parsed = check_url(&url, state.settings.environment).map_err(|m| refused(&m))?;
        channel.url_host = parsed.host_str().unwrap_or_default().to_string();
        channel.encrypted_url = Some(seal(&services.vault, parsed.as_str(), URL_CONTEXT)?);
    }
    if let Some(secret) = draft.signing_secret {
        channel.encrypted_signing_secret = Some(seal(&services.vault, &secret, SECRET_CONTEXT)?);
    } else if draft.clear_signing_secret {
        channel.encrypted_signing_secret = None;
    }
    if channel.name.is_empty() {
        return Err(refused("A channel needs a name"));
    }
    match channel.kind {
        AlertChannelKind::Email => {
            if channel.recipients.is_empty() {
                return Err(refused("An email channel needs at least one recipient"));
            }
            channel.encrypted_url = None;
            channel.url_host = String::new();
            channel.encrypted_signing_secret = None;
        }
        kind => {
            if channel.encrypted_url.is_none() {
                return Err(refused("This channel needs its webhook URL"));
            }
            channel.recipients.clear();
            if kind != AlertChannelKind::Webhook {
                channel.encrypted_signing_secret = None;
            }
        }
    }
    Ok(())
}

async fn check_organizations(state: &AppState, ids: &[ObjectId]) -> ApiResult<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let known = services(state)?
        .store
        .collection::<Organization>()
        .count_documents(doc! { "_id": { "$in": ids.to_vec() } })
        .await?;
    if usize::try_from(known).unwrap_or(0) != ids.len() {
        return Err(refused(
            "An organization in organization_ids does not exist",
        ));
    }
    Ok(())
}

/// `GET /settings/alert-channels`: every channel, oldest first, and the kinds a channel may filter on.
pub async fn list(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let channels: Vec<AlertChannel> = services(&state)?
        .store
        .collection::<AlertChannel>()
        .find(doc! {})
        .sort(doc! { "created_at": 1 })
        .await?
        .try_collect()
        .await?;
    Ok(Json(json!({
        "items": channels.iter().map(channel_response).collect::<Vec<_>>(),
        "kinds": KINDS,
        "email_enabled": super::mail::credentials(&services(&state)?.store, &state.settings, &services(&state)?.vault)
            .await?
            .is_ok_and(|c| c.is_some()),
        "links_enabled": state.settings.public_base_url().is_some(),
    })))
}

/// `POST /settings/alert-channels`.
pub async fn create(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let draft = read_draft(&body)?;
    if draft.kind.is_none() {
        return Err(refused("kind is required"));
    }
    if let Some(ids) = &draft.organization_ids {
        check_organizations(&state, ids).await?;
    }
    let store = &services(&state)?.store;
    if store
        .collection::<AlertChannel>()
        .count_documents(doc! {})
        .await?
        >= MAX_CHANNELS
    {
        return Err(refused("At most 50 alert channels can be set up"));
    }
    let now = DateTime::now();
    let mut channel = AlertChannel {
        id: ObjectId::new(),
        name: String::new(),
        kind: AlertChannelKind::Email,
        enabled: true,
        recipients: Vec::new(),
        encrypted_url: None,
        url_host: String::new(),
        encrypted_signing_secret: None,
        minimum_severity: AlertMinimumSeverity::Warning,
        kinds: Vec::new(),
        organization_ids: Vec::new(),
        created_by: Some(current.user.id),
        last_delivery_at: None,
        last_delivery_ok: None,
        last_delivery_detail: None,
        created_at: now,
        updated_at: now,
    };
    apply(&state, &mut channel, draft)?;
    store
        .collection::<AlertChannel>()
        .insert_one(&channel)
        .await?;
    tracing::info!(channel = %channel.id, kind = channel.kind.as_str(), by = %current.user.id, "alert channel created");
    Ok((StatusCode::CREATED, Json(channel_response(&channel))))
}

async fn find(state: &AppState, id: ObjectId) -> ApiResult<AlertChannel> {
    services(state)?
        .store
        .collection::<AlertChannel>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found("Alert channel not found"))
}

/// `PUT /settings/alert-channels/{channel_id}`: change what the body names; a blank URL or secret keeps the stored
/// one.
pub async fn update(
    State(state): State<AppState>,
    Path(channel_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let id = path_id(&channel_id)?;
    let draft = read_draft(&body)?;
    if let Some(ids) = &draft.organization_ids {
        check_organizations(&state, ids).await?;
    }
    let mut channel = find(&state, id).await?;
    apply(&state, &mut channel, draft)?;
    channel.updated_at = DateTime::now();
    services(&state)?
        .store
        .collection::<AlertChannel>()
        .replace_one(doc! { "_id": id }, &channel)
        .await?;
    Ok(Json(channel_response(&channel)))
}

/// `DELETE /settings/alert-channels/{channel_id}`: the channel goes; its queued deliveries fail when they run.
pub async fn delete(
    State(state): State<AppState>,
    Path(channel_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<StatusCode> {
    let id = path_id(&channel_id)?;
    let deleted = services(&state)?
        .store
        .collection::<AlertChannel>()
        .delete_one(doc! { "_id": id })
        .await?;
    if deleted.deleted_count == 0 {
        return Err(ApiError::not_found("Alert channel not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /settings/alert-channels/{channel_id}/test`: send a test message now, and record the outcome.
pub async fn test(
    State(state): State<AppState>,
    Path(channel_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&channel_id)?;
    let channel = find(&state, id).await?;
    let services = services(&state)?;
    let sender = Sender {
        store: services.store.clone(),
        vault: services.vault.clone(),
        settings: state.settings.clone(),
    };
    let base_url = state.settings.public_base_url();
    let result = sender
        .send(&channel, &AlertMessage::test(base_url.as_deref()))
        .await;
    let checked_at = DateTime::now();
    let detail = result.as_ref().err().map(|e| e.detail().to_string());
    services
        .store
        .collection::<AlertChannel>()
        .update_one(
            doc! { "_id": id },
            doc! { "$set": {
                "last_delivery_at": checked_at,
                "last_delivery_ok": result.is_ok(),
                "last_delivery_detail": detail.clone(),
            } },
        )
        .await?;
    Ok(Json(json!({
        "ok": result.is_ok(),
        "detail": detail.unwrap_or_default(),
        "checked_at": iso(checked_at),
    })))
}

/// `GET /settings/alert-channels/{channel_id}/deliveries`: the newest 50, with what each one sent.
pub async fn deliveries(
    State(state): State<AppState>,
    Path(channel_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&channel_id)?;
    find(&state, id).await?;
    let store = &services(&state)?.store;
    let rows: Vec<AlertDelivery> = store
        .collection::<AlertDelivery>()
        .find(doc! { "channel_id": id })
        .sort(doc! { "created_at": -1 })
        .limit(DELIVERY_LIMIT)
        .await?
        .try_collect()
        .await?;
    let ids: Vec<ObjectId> = rows.iter().map(|d| d.notification_id).collect();
    let notifications: Vec<guardian_store::documents::notification::Notification> = store
        .collection()
        .find(doc! { "_id": { "$in": ids } })
        .await?
        .try_collect()
        .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|delivery| {
            let notification = notifications
                .iter()
                .find(|n| n.id == delivery.notification_id);
            json!({
                "id": delivery.id.to_hex(),
                "status": delivery.status.as_str(),
                "attempts": delivery.attempts,
                "last_error": delivery.last_error,
                "created_at": iso(delivery.created_at),
                "sent_at": iso_opt(delivery.sent_at),
                "title": notification.map(|n| n.title.clone()),
                "severity": notification.map(|n| n.severity.as_str()),
                "kind": notification.map(|n| n.kind.as_str()),
                "link": notification.map(|n| alerts::app_path(n.target, n.target_params.iter())),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}
