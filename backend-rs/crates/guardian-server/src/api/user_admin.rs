//! User administration (`api/routes/users.py`, `services/users.py`): listing, invitations and their delivery,
//! role and name changes, deactivation and activation, and accepting an invitation.
//!
//! Every write names its fields, as `write_user_fields` does, and the last-administrator rules count again after
//! a removal lands, so two administrators removing each other at once both stay.

use super::mail::{self, SendOutcome, Status};
use super::sessions::SessionService;
use super::throttle::Throttle;
use super::validate::{Choice, Model, object_id, parse_body};
use super::{
    Administrator, ApiError, ApiResult, Authenticated, iso, iso_opt, services, tokens, users,
};
use crate::http::{AppState, Services};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_store::Store;
use guardian_store::documents::user::{User, UserPreferences, UserRole, UserStatus};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;

const INVITATION_LIFETIME_DAYS: i64 = 7;
const INVITATION_TOKEN_BYTES: usize = 32;
const ROLES: &[&str] = &["viewer", "operator", "administrator"];
const STATUSES: &[&str] = &["invited", "active", "deactivated"];
const NOT_FOUND: &str = "User not found";
const INVITATION_INVALID: &str = "This invitation is invalid or has expired";
const OWN_ACCESS: &str = "You cannot remove your own administrator access";
const LAST_ADMINISTRATOR: &str = "At least one active administrator must remain";
const EMAIL_TAKEN: &str = "A user with this email already exists";
/// The longest server text that reaches an administrator, after the transport's own bound.
const MAX_DELIVERY_DETAIL: usize = 200;

fn role(text: &str) -> UserRole {
    serde_json::from_value(json!(text)).unwrap_or_default()
}

/// `UserSummaryResponse`: the administrative view, without password or invitation digests.
pub fn summary(user: &User) -> Value {
    json!({
        "id": user.id.to_hex(),
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role.as_str(),
        "status": user.status.as_str(),
        "is_active": user.is_active,
        "mfa_enabled": user.totp.is_some(),
        "invitation_expires_at": iso_opt(user.invitation_expires_at),
        "invitation_revoked_at": iso_opt(user.invitation_revoked_at),
        "last_login_at": iso_opt(user.last_login_at),
        "created_at": iso(user.created_at),
    })
}

fn days_from_now(days: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() + days * 86_400_000)
}

/// The signed-in administrator behind a request whose body has been read.
async fn administrator(parts: &mut Parts, state: &AppState) -> ApiResult<Authenticated> {
    Ok(Administrator::from_request_parts(parts, state).await?.0)
}

fn path_id(text: &str) -> Result<ObjectId, Value> {
    object_id("user_id", text)
}

async fn require_user(store: &Store, id: ObjectId) -> ApiResult<User> {
    users::get(store, id)
        .await?
        .ok_or_else(|| ApiError::not_found(NOT_FOUND))
}

async fn active_administrators(store: &Store, except: Option<ObjectId>) -> ApiResult<u64> {
    let mut filter = doc! { "role": "administrator", "is_active": true };
    if let Some(id) = except {
        filter.insert("_id", doc! { "$ne": id });
    }
    Ok(store.collection::<User>().count_documents(filter).await?)
}

/// `_guard_administrator_removal`: refuse a change that strips the deployment of its administrators.
async fn guard_removal(store: &Store, user: &User, actor: &User) -> ApiResult<()> {
    if user.role != UserRole::Administrator {
        return Ok(());
    }
    if user.id == actor.id {
        return Err(ApiError::conflict(OWN_ACCESS));
    }
    if active_administrators(store, Some(user.id)).await? == 0 {
        return Err(ApiError::conflict(LAST_ADMINISTRATOR));
    }
    Ok(())
}

/// `_keep_an_administrator`: undo a removal that left nobody, where nothing has changed it since, and refuse.
async fn keep_an_administrator(
    store: &Store,
    user: &mut User,
    written: Document,
    previous: Document,
) -> ApiResult<()> {
    if active_administrators(store, None).await? > 0 {
        return Ok(());
    }
    users::write_fields_if(store, user, written, previous).await?;
    Err(ApiError::conflict(LAST_ADMINISTRATOR))
}

/// The query string as Starlette reads it: the last value of a repeated name wins.
pub(super) fn query(raw: Option<&str>) -> Value {
    let mut map = Map::new();
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        map.insert(key.into_owned(), Value::String(value.into_owned()));
    }
    Value::Object(map)
}

/// `re.escape` for MongoDB's PCRE: every ASCII character but letters, digits and `_` taken literally.
pub(super) fn regex_escape(term: &str) -> String {
    let mut out = String::new();
    for c in term.chars() {
        if c.is_ascii() && !c.is_ascii_alphanumeric() && c != '_' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `GET /users`: local users by role, status and a search term, sorted by email.
pub async fn list_users(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let role = model.optional_choice("role", ROLES, Choice::Enum);
    let account_status = model.optional_choice("status", STATUSES, Choice::Enum);
    let q = model.optional_string("q", 0, 120);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 50, 1, Some(200));
    model.finish()?;
    let mut criteria = Document::new();
    if let Some(role) = role.flatten() {
        criteria.insert("role", role);
    }
    if let Some(account_status) = account_status.flatten() {
        criteria.insert("status", account_status);
    }
    let term = q.flatten().unwrap_or_default().trim().to_string();
    if !term.is_empty() {
        let pattern = regex_escape(&term);
        criteria.insert(
            "$or",
            vec![
                doc! { "email": { "$regex": &pattern, "$options": "i" } },
                doc! { "display_name": { "$regex": &pattern, "$options": "i" } },
            ],
        );
    }
    let services = services(&state)?;
    let collection = services.store.collection::<User>();
    let total = collection.count_documents(criteria.clone()).await?;
    let found: Vec<User> = {
        use futures_util::TryStreamExt;
        collection
            .find(criteria)
            .sort(doc! { "email": 1 })
            .skip(skip.unwrap_or_default() as u64)
            .limit(limit.unwrap_or(50))
            .await?
            .try_collect()
            .await?
    };
    Ok(Json(json!({
        "items": found.iter().map(summary).collect::<Vec<_>>(),
        "total": total,
    })))
}

/// `_safe_detail`: the server's own text, bounded, and without the token it may have echoed back.
fn safe_detail(detail: &str, token: &str) -> String {
    detail
        .replace(token, "[redacted]")
        .chars()
        .take(MAX_DELIVERY_DETAIL)
        .collect()
}

/// `_deliver`: send the invitation, and withhold the token only once the server accepted the message.
async fn deliver(
    state: &AppState,
    services: &Services,
    user: &User,
    token: &str,
    inviter: &str,
) -> ApiResult<Value> {
    let sender = mail::sender(&services.store, &state.settings, &services.vault).await?;
    let link = state
        .settings
        .public_base_url()
        .map(|base| mail::activation_url(&base, token));
    let mut delivery = "not_configured";
    let mut detail: Option<String> = None;
    match (&sender, &link) {
        (Some(credentials), Some(link)) => {
            let message = mail::invitation_message(
                &state.settings.app_name,
                Some(inviter),
                link,
                INVITATION_LIFETIME_DAYS,
            );
            let SendOutcome {
                status,
                detail: said,
            } = mail::send(
                credentials,
                &user.email,
                &message.subject,
                &message.text,
                &message.html,
            )
            .await;
            delivery = status.as_str();
            detail = (!said.is_empty()).then(|| safe_detail(&said, token));
            if status == Status::Sent {
                tracing::info!(email = %user.email, delivery, "invitation");
                return Ok(json!({
                    "user": summary(user),
                    "invitation_expires_at": iso_opt(user.invitation_expires_at),
                    "delivery": delivery,
                    "invitation_token": null,
                    "invitation_url": null,
                    "delivery_detail": detail,
                }));
            }
        }
        (Some(_), None) => {
            detail = Some(
                "No activation link could be built: the application has no resolvable public base URL. Set \
                 PUBLIC_BASE_URL, or configure exactly one CORS origin."
                    .into(),
            );
        }
        _ => {}
    }
    tracing::info!(email = %user.email, delivery, "invitation");
    Ok(json!({
        "user": summary(user),
        "invitation_expires_at": iso_opt(user.invitation_expires_at),
        "delivery": delivery,
        "invitation_token": token,
        "invitation_url": link,
        "delivery_detail": detail,
    }))
}

/// `POST /users`: create an inactive account and try to mail its activation link.
pub async fn invite_user(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let email = model.email("email");
    let display_name = model.string("display_name", 1, 120);
    let role = model.defaulted_choice("role", ROLES, Choice::Enum);
    model.finish()?;
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    throttle
        .reserve(&[throttle.invitation_sender(current.user.id)])
        .await?;
    let email = email.unwrap_or_default().to_lowercase().trim().to_string();
    let collection = services.store.collection::<User>();
    if collection
        .find_one(doc! { "email": &email })
        .await?
        .is_some()
    {
        return Err(ApiError::conflict(EMAIL_TAKEN));
    }
    let token = tokens::token_urlsafe(INVITATION_TOKEN_BYTES);
    let unusable = tokens::token_urlsafe(32);
    let password_hash = super::passwords::blocking(move || super::passwords::hash(&unusable)).await;
    let now = DateTime::now();
    let user = User {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        email,
        display_name: display_name.unwrap_or_default().trim().to_string(),
        password_hash,
        role: role.flatten().map(|r| self::role(&r)).unwrap_or_default(),
        is_active: false,
        status: UserStatus::Invited,
        preferences: UserPreferences::default(),
        totp: None,
        totp_last_used_step: None,
        pending_email_change: None,
        invited_by: Some(current.user.id),
        invitation_token_hash: Some(tokens::digest(&token)),
        invitation_expires_at: Some(days_from_now(INVITATION_LIFETIME_DAYS)),
        invitation_revoked_at: None,
        password_changed_at: None,
        last_login_at: None,
    };
    match collection.insert_one(&user).await {
        Ok(_) => {}
        Err(e) if super::auth::is_duplicate(&e) => return Err(ApiError::conflict(EMAIL_TAKEN)),
        Err(e) => return Err(e.into()),
    }
    let response = deliver(&state, &services, &user, &token, &current.user.display_name).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// `POST /users/{user_id}/resend-invitation`: a fresh token for a pending invitation, or a revoked one reopened.
pub async fn resend_invitation(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    super::Authorized(current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&user_id).map_err(|e| ApiError::Validation(vec![e]))?;
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    // Both scopes before the token rotates: a refusal leaves the token in flight valid.
    throttle
        .reserve(&[
            throttle.invitation_sender(current.user.id),
            throttle.invitation_target(id),
        ])
        .await?;
    let mut user = require_user(&services.store, id).await?;
    let revoked_at = user.invitation_revoked_at;
    if user.status != UserStatus::Invited && revoked_at.is_none() {
        return Err(ApiError::conflict(
            "This account has already accepted its invitation",
        ));
    }
    let token = tokens::token_urlsafe(INVITATION_TOKEN_BYTES);
    let mut changes = doc! {
        "invitation_token_hash": tokens::digest(&token),
        "invitation_expires_at": days_from_now(INVITATION_LIFETIME_DAYS),
    };
    if user.status == UserStatus::Invited {
        users::write_fields(&services.store, &mut user, changes).await?;
    } else {
        // Reopened only while it is still the revocation this request read.
        changes.extend(doc! {
            "status": "invited",
            "is_active": false,
            "invitation_revoked_at": Bson::Null,
        });
        let condition =
            doc! { "invitation_revoked_at": revoked_at.map_or(Bson::Null, Bson::DateTime) };
        if !users::write_fields_if(&services.store, &mut user, condition, changes).await? {
            return Err(ApiError::conflict(
                "This account changed while its invitation was being sent; reload it and try again",
            ));
        }
    }
    let response = deliver(&state, &services, &user, &token, &current.user.display_name).await?;
    Ok(Json(response))
}

/// `PATCH /users/{user_id}`: a display name or role, within the last-administrator rules.
pub async fn update_user(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let current = administrator(&mut parts, &state).await?;
    let id = path_id(&user_id);
    let mut model = Model::body(&body);
    let display_name = model.optional_string("display_name", 1, 120);
    let new_role = model.optional_choice("role", ROLES, Choice::Enum);
    let fields = model.finish();
    let id = match (id, fields) {
        (Ok(id), Ok(())) => id,
        (id, fields) => {
            let mut errors = Vec::new();
            if let Err(e) = id {
                errors.push(e);
            }
            match fields {
                Err(ApiError::Validation(more)) => errors.extend(more),
                Err(other) => return Err(other),
                Ok(()) => {}
            }
            return Err(ApiError::Validation(errors));
        }
    };
    let services = services(&state)?;
    let store = &services.store;
    let mut user = require_user(store, id).await?;
    let previous_role = user.role;
    let mut changes = Document::new();
    if let Some(new_role) = new_role.flatten().map(|r| role(&r))
        && new_role != user.role
    {
        guard_removal(store, &user, &current.user).await?;
        changes.insert("role", new_role.as_str());
    }
    if let Some(name) = display_name.flatten()
        && !name.trim().is_empty()
    {
        changes.insert("display_name", name.trim());
    }
    if !changes.is_empty() {
        users::write_fields(store, &mut user, changes).await?;
    }
    if previous_role == UserRole::Administrator && user.role != UserRole::Administrator {
        let written = doc! { "role": user.role.as_str() };
        keep_an_administrator(store, &mut user, written, doc! { "role": "administrator" }).await?;
    }
    Ok(Json(summary(&user)))
}

/// `POST /users/{user_id}/deactivate`: disable an account, sign it out everywhere and remove its passkeys. For a
/// pending invitation this revokes it.
pub async fn deactivate_user(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    super::Authorized(current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&user_id).map_err(|e| ApiError::Validation(vec![e]))?;
    let services = services(&state)?;
    let store = &services.store;
    let mut user = require_user(store, id).await?;
    if user.status == UserStatus::Invited {
        // `is_active` is named too: an acceptance that landed after this read has set it.
        users::write_fields(
            store,
            &mut user,
            doc! {
                "is_active": false,
                "status": "deactivated",
                "invitation_token_hash": Bson::Null,
                "invitation_expires_at": Bson::Null,
                "invitation_revoked_at": DateTime::now(),
            },
        )
        .await?;
    } else if user.is_active {
        guard_removal(store, &user, &current.user).await?;
        let previous_status = user.status;
        users::write_fields(
            store,
            &mut user,
            doc! { "is_active": false, "status": "deactivated" },
        )
        .await?;
        if user.role == UserRole::Administrator {
            keep_an_administrator(
                store,
                &mut user,
                doc! { "is_active": false, "status": "deactivated" },
                doc! { "is_active": true, "status": previous_status.as_str() },
            )
            .await?;
        }
    }
    SessionService::new(store, &state.settings)
        .revoke_all(user.id, None)
        .await?;
    store
        .raw("webauthn_credentials")
        .delete_many(doc! { "user_id": user.id })
        .await?;
    Ok(Json(summary(&user)))
}

/// `POST /users/{user_id}/activate`: re-enable a deactivated account that once chose a password.
pub async fn activate_user(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&user_id).map_err(|e| ApiError::Validation(vec![e]))?;
    let services = services(&state)?;
    let mut user = require_user(&services.store, id).await?;
    if user.status == UserStatus::Invited {
        return Err(ApiError::conflict(
            "This account has not accepted its invitation yet",
        ));
    }
    if user.invitation_revoked_at.is_some() {
        return Err(ApiError::conflict(
            "This invitation was revoked before it was accepted; send a new invitation instead",
        ));
    }
    users::write_fields(
        &services.store,
        &mut user,
        doc! { "is_active": true, "status": "active" },
    )
    .await?;
    Ok(Json(summary(&user)))
}

/// `POST /users/accept-invitation`: activate an invited account with the password its owner chose. The token is
/// the credential; nobody is signed in.
pub async fn accept_invitation(
    State(state): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut model = Model::body(&body);
    let token = model.string("token", 1, 512);
    let password = model.secret("password", 12, 1024);
    let display_name = model.optional_string("display_name", 1, 120);
    model.finish()?;
    let services = services(&state)?;
    let store = &services.store;
    let digest = tokens::digest(&token.unwrap_or_default());
    let invalid = || ApiError::new(StatusCode::BAD_REQUEST, INVITATION_INVALID);
    let Some(mut user) = store
        .collection::<User>()
        .find_one(doc! { "invitation_token_hash": &digest })
        .await?
    else {
        return Err(invalid());
    };
    let matches = user
        .invitation_token_hash
        .as_deref()
        .is_some_and(|stored| bool::from(stored.as_bytes().ct_eq(digest.as_bytes())));
    let live = user
        .invitation_expires_at
        .is_some_and(|expires_at| expires_at > DateTime::now());
    if !matches || user.status != UserStatus::Invited || !live {
        return Err(invalid());
    }
    let password = password.unwrap_or_default();
    let password_hash = super::passwords::blocking(move || super::passwords::hash(&password)).await;
    let mut changes = doc! {
        "invitation_token_hash": Bson::Null,
        "invitation_expires_at": Bson::Null,
        "is_active": true,
        "status": "active",
        "password_hash": password_hash,
        "password_changed_at": DateTime::now(),
    };
    // Only a name its owner chose: an administrator's rename in between is not undone.
    if let Some(chosen) = display_name.flatten()
        && !chosen.trim().is_empty()
    {
        changes.insert("display_name", chosen.trim());
    }
    // Only while the invitation is still the one presented: a revocation in between wins.
    if !users::write_fields_if(
        store,
        &mut user,
        doc! { "invitation_token_hash": &digest },
        changes,
    )
    .await?
    {
        return Err(invalid());
    }
    Ok(Json(users::response(&user, 0)))
}
