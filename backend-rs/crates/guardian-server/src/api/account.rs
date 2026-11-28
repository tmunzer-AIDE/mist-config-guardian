//! The signed-in account (`api/routes/account.py`): its profile, email address, password and sessions, and its
//! authenticator, recovery codes and step-up.
//!
//! Each route reads its body first only far enough to refuse malformed JSON, then authenticates, then validates
//! the body, as FastAPI orders a body against a route's dependencies.

use super::mfa::{ConfirmError, INVALID_CODE, MfaService, NOT_ENROLLED};
use super::sessions::SessionService;
use super::throttle::Throttle;
use super::validate::{Body, Choice, Model, object_id, parse_body};
use super::{
    ApiError, ApiResult, Authenticated, Viewer, client_host, iso, iso_opt, services, tokens, users,
};
use crate::config::Environment;
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use guardian_store::Store;
use guardian_store::documents::session::UserSession;
use guardian_store::documents::user::User;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

pub const WRONG_PASSWORD: &str = "The password you entered is incorrect";

/// `ProfileResponse`: the parts of an account its owner may edit.
pub fn profile(user: &User) -> Value {
    let pending = user.pending_email_change.as_ref();
    json!({
        "id": user.id.to_hex(),
        "email": user.email,
        "display_name": user.display_name,
        "preferences": {
            "timezone": user.preferences.timezone,
            "clock": user.preferences.clock.as_str(),
            "landing_page": user.preferences.landing_page.as_str(),
        },
        "pending_email": pending.map(|p| p.new_email.clone()),
        "pending_email_expires_at": iso_opt(pending.map(|p| p.expires_at)),
        "password_changed_at": iso_opt(user.password_changed_at),
    })
}

/// `RecoveryCodesResponse`.
fn recovery_codes(codes: Vec<String>) -> Json<Value> {
    Json(json!({ "recovery_codes": codes, "generated_at": iso(DateTime::now()) }))
}

/// The signed-in viewer behind a request whose body has been read.
async fn viewer(parts: &mut Parts, state: &AppState) -> ApiResult<Authenticated> {
    Ok(Viewer::from_request_parts(parts, state).await?.0)
}

/// `PasswordConfirmationRequest`.
fn password(body: &Body) -> ApiResult<String> {
    let mut model = Model::body(body);
    let password = model.secret("password", 1, 1024);
    model.finish()?;
    Ok(password.unwrap_or_default())
}

/// A `code` field of a request model.
fn code(body: &Body, max: usize) -> ApiResult<String> {
    let mut model = Model::body(body);
    let code = model.string("code", 1, max);
    model.finish()?;
    Ok(code.unwrap_or_default())
}

/// `confirm_password`: a re-entered password, a wrong one counted against the account as a sign-in failure.
pub async fn confirm_password(
    throttle: &Throttle<'_>,
    user: &User,
    password: String,
) -> ApiResult<()> {
    let scope = throttle.user(user.id);
    throttle.reserve(std::slice::from_ref(&scope)).await?;
    let stored = user.password_hash.clone();
    if !super::passwords::blocking(move || super::passwords::verify(&password, &stored)).await {
        return Err(ApiError::forbidden(WRONG_PASSWORD));
    }
    throttle.succeeded(&[scope]).await
}

/// `GET /account/profile`.
pub async fn get_profile(super::Authorized(current): Viewer) -> Json<Value> {
    Json(profile(&current.user))
}

/// `POST /account/totp/enroll`: start enrollment, after the password, and show its secret once.
pub async fn enroll_totp(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let current = viewer(&mut parts, &state).await?;
    let password = password(&body)?;
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    confirm_password(&throttle, &current.user, password).await?;
    let mfa = MfaService::new(&services.store, &state.settings, &services.vault);
    let started = mfa.begin_enrollment(&current.user).await?;
    Ok(Json(json!({
        "secret": started.secret,
        "otpauth_uri": started.otpauth_uri,
        "issuer": state.settings.totp_issuer,
        "qr_svg": started.qr_svg,
    })))
}

/// `POST /account/totp/confirm`: finish enrollment with a code and show the recovery codes once.
pub async fn confirm_totp(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let code = code(&body, 16)?;
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    let scope = throttle.user(current.user.id);
    throttle.reserve(std::slice::from_ref(&scope)).await?;
    let mfa = MfaService::new(&services.store, &state.settings, &services.vault);
    let codes = match mfa.confirm_enrollment(&mut current.user, &code).await? {
        Ok(codes) => codes,
        Err(ConfirmError::AlreadyEnrolled) => {
            return Err(ApiError::conflict(super::mfa::ALREADY_ENROLLED));
        }
        Err(ConfirmError::PendingExpired) => {
            return Err(ApiError::conflict(
                "Start enrollment again; the pending setup expired",
            ));
        }
        Err(ConfirmError::InvalidCode) => {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, INVALID_CODE));
        }
        Err(ConfirmError::Unreadable) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "The stored authenticator secret could not be read",
            ));
        }
    };
    throttle.succeeded(&[scope]).await?;
    Ok(recovery_codes(codes))
}

/// `POST /account/mfa/step-up`: renew this browser session's step-up with a code.
pub async fn step_up(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let code = code(&body, 32)?;
    let Some(mut session) = current.session.take() else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "This request has no browser session to confirm",
        ));
    };
    if current.user.totp.is_none() {
        return Err(ApiError::conflict(NOT_ENROLLED));
    }
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    let address = throttle.address(&client_host(&parts.extensions));
    let scope = throttle.second_factor(current.user.id);
    throttle.reserve(&[address.clone(), scope.clone()]).await?;
    let mfa = MfaService::new(&services.store, &state.settings, &services.vault);
    if !mfa.verify_second_factor(&mut current.user, &code).await? {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, INVALID_CODE));
    }
    throttle.succeeded(&[scope]).await?;
    // A confirmed code gives back the shared address's reservation rather than clearing it.
    throttle.release(&[address]).await?;
    SessionService::new(&services.store, &state.settings)
        .mark_mfa_verified(&mut session)
        .await?;
    let verified_at = session.mfa_verified_at.unwrap_or_else(DateTime::now);
    let expires_at = DateTime::from_millis(
        verified_at.timestamp_millis()
            + i64::from(state.settings.mfa_step_up_window_minutes) * 60_000,
    );
    Ok(Json(json!({
        "verified_at": iso(verified_at),
        "expires_at": iso(expires_at),
    })))
}

/// `DELETE /account/totp`: remove the authenticator after a fresh step-up and the password.
pub async fn disable_totp(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let services = services(&state)?;
    super::mfa::require_fresh(&current, &state.settings, &services.store)?;
    let password = password(&body)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    let scope = throttle.user(current.user.id);
    throttle.reserve(std::slice::from_ref(&scope)).await?;
    let mfa = MfaService::new(&services.store, &state.settings, &services.vault);
    mfa.disable(&mut current.user, password).await?;
    throttle.succeeded(&[scope]).await?;
    Ok(Json(profile(&current.user)))
}

/// `POST /account/totp/recovery-codes`: replace the recovery codes after a fresh step-up and the password.
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let services = services(&state)?;
    super::mfa::require_fresh(&current, &state.settings, &services.store)?;
    let password = password(&body)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    let scope = throttle.user(current.user.id);
    throttle.reserve(std::slice::from_ref(&scope)).await?;
    let mfa = MfaService::new(&services.store, &state.settings, &services.vault);
    let codes = mfa
        .regenerate_recovery_codes(&mut current.user, password)
        .await?;
    throttle.succeeded(&[scope]).await?;
    Ok(recovery_codes(codes))
}

// ------------------------------------------------------------------ self-service (2.4)

/// The time zone names `zoneinfo.available_timezones()` gives the Python backend, from the `tzdata` package its lock
/// file pins (`tools/export_timezones.py`; CI checks the file against it).
static TIMEZONES: &str = include_str!("../../data/timezones.txt");

fn known_timezone(name: &str) -> bool {
    TIMEZONES.lines().any(|zone| zone == name)
}

const EMAIL_CHANGE_LIFETIME_HOURS: i64 = 24;
const EMAIL_TAKEN: &str = "A user with this email already exists";
const EMAIL_LINK_INVALID: &str = "This confirmation link is invalid or has expired";

fn bad_request(message: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

/// Whether another account already uses an address.
async fn email_taken(store: &Store, email: &str) -> ApiResult<bool> {
    Ok(store
        .collection::<User>()
        .find_one(doc! { "email": email })
        .await?
        .is_some())
}

/// A wrong password, counted against the account by the reservation the caller already made.
async fn require_password(user: &User, password: String) -> ApiResult<()> {
    let stored = user.password_hash.clone();
    if super::passwords::blocking(move || super::passwords::verify(&password, &stored)).await {
        Ok(())
    } else {
        Err(ApiError::forbidden(WRONG_PASSWORD))
    }
}

/// `PATCH /account/profile`: display name, time zone, clock format and landing page.
pub async fn update_profile(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let display_name = model.optional_string("display_name", 1, 120);
    let timezone = model.optional_string("timezone", 1, 64);
    if let Some(Some(zone)) = &timezone
        && !known_timezone(zone)
    {
        model.value_error(
            "timezone",
            &format!("Unknown time zone: {zone}"),
            json!(zone),
        );
    }
    let clock = model.optional_choice("clock", &["24h", "12h"], Choice::Literal);
    let landing_page = model.optional_choice(
        "landing_page",
        &["overview", "changes", "history", "restore", "impact"],
        Choice::Enum,
    );
    model.finish()?;
    let user = &mut current.user;
    let display_name = display_name
        .flatten()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| user.display_name.clone());
    let preferences = doc! {
        "timezone": timezone.flatten().unwrap_or_else(|| user.preferences.timezone.clone()),
        "clock": clock.flatten().unwrap_or_else(|| user.preferences.clock.as_str().to_string()),
        "landing_page": landing_page
            .flatten()
            .unwrap_or_else(|| user.preferences.landing_page.as_str().to_string()),
    };
    let services = services(&state)?;
    users::write_fields(
        &services.store,
        user,
        doc! { "display_name": display_name, "preferences": preferences },
    )
    .await?;
    Ok(Json(profile(user)))
}

/// `POST /account/email-change`: record a pending change and, outside production, hand back its token.
///
/// There is no mail transport for this: the response says `delivery: "not_implemented"`, as Python's does.
pub async fn request_email_change(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let new_email = model.email("new_email");
    let password = model.secret("password", 1, 1024);
    model.finish()?;
    let (new_email, password) = (new_email.unwrap_or_default(), password.unwrap_or_default());
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    let scope = throttle.user(current.user.id);
    throttle.reserve(std::slice::from_ref(&scope)).await?;
    require_password(&current.user, password).await?;
    let normalized = new_email.to_lowercase().trim().to_string();
    if normalized == current.user.email.to_lowercase() {
        return Err(bad_request("That is already your email address"));
    }
    if email_taken(&services.store, &normalized).await? {
        return Err(ApiError::conflict(EMAIL_TAKEN));
    }
    let token = tokens::token_urlsafe(32);
    let now = DateTime::now();
    let expires_at =
        DateTime::from_millis(now.timestamp_millis() + EMAIL_CHANGE_LIFETIME_HOURS * 3_600_000);
    users::write_fields(
        &services.store,
        &mut current.user,
        doc! { "pending_email_change": {
            "new_email": &normalized,
            "token_hash": tokens::digest(&token),
            "requested_at": now,
            "expires_at": expires_at,
        } },
    )
    .await?;
    throttle.succeeded(&[scope]).await?;
    let production = state.settings.environment == Environment::Production;
    Ok(Json(json!({
        "pending_email": normalized,
        "expires_at": iso(expires_at),
        "confirmation_token": (!production).then_some(token),
        "delivery": "not_implemented",
    })))
}

/// `POST /account/email-change/confirm`: apply the pending change its token names.
pub async fn confirm_email_change(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let token = model.string("token", 1, 512);
    model.finish()?;
    let token = token.unwrap_or_default();
    let Some(pending) = current.user.pending_email_change.clone() else {
        return Err(bad_request(EMAIL_LINK_INVALID));
    };
    let presented = tokens::digest(&token);
    if !bool::from(pending.token_hash.as_bytes().ct_eq(presented.as_bytes())) {
        return Err(bad_request(EMAIL_LINK_INVALID));
    }
    if pending.expires_at <= DateTime::now() {
        return Err(bad_request(EMAIL_LINK_INVALID));
    }
    let services = services(&state)?;
    if email_taken(&services.store, &pending.new_email.to_lowercase()).await? {
        return Err(ApiError::conflict(EMAIL_TAKEN));
    }
    users::write_fields(
        &services.store,
        &mut current.user,
        doc! { "email": &pending.new_email, "pending_email_change": Bson::Null },
    )
    .await?;
    Ok(Json(profile(&current.user)))
}

/// `DELETE /account/email-change`: withdraw the pending change.
pub async fn cancel_email_change(
    State(state): State<AppState>,
    super::Authorized(mut current): Viewer,
) -> ApiResult<Json<Value>> {
    if current.user.pending_email_change.is_none() {
        return Err(bad_request("No email change is pending"));
    }
    let services = services(&state)?;
    users::write_fields(
        &services.store,
        &mut current.user,
        doc! { "pending_email_change": Bson::Null },
    )
    .await?;
    Ok(Json(profile(&current.user)))
}

/// `POST /account/password`: replace the password after a fresh step-up, and sign every other session out.
pub async fn change_password(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let mut current = viewer(&mut parts, &state).await?;
    let services = services(&state)?;
    super::mfa::require_fresh(&current, &state.settings, &services.store)?;
    let mut model = Model::body(&body);
    let current_password = model.secret("current_password", 1, 1024);
    let new_password = model.secret("new_password", 12, 1024);
    model.finish()?;
    let throttle = Throttle::new(&services.store, &state.settings);
    let scope = throttle.user(current.user.id);
    throttle.reserve(std::slice::from_ref(&scope)).await?;
    require_password(&current.user, current_password.unwrap_or_default()).await?;
    let new_password = new_password.unwrap_or_default();
    let hashed = super::passwords::blocking(move || super::passwords::hash(&new_password)).await;
    let changed_at = DateTime::now();
    users::write_fields(
        &services.store,
        &mut current.user,
        doc! { "password_hash": hashed, "password_changed_at": changed_at },
    )
    .await?;
    throttle.succeeded(&[scope]).await?;
    let revoked = SessionService::new(&services.store, &state.settings)
        .revoke_all(current.user.id, current.session.as_ref().map(|s| s.id))
        .await?;
    Ok(Json(json!({
        "password_changed_at": iso(current.user.password_changed_at.unwrap_or(changed_at)),
        "revoked_sessions": revoked,
    })))
}

/// `SessionResponse`: a live session without its token digests.
fn session_response(session: &UserSession, current: Option<ObjectId>) -> Value {
    json!({
        "id": session.id.to_hex(),
        "label": session.label,
        "ip_address": session.ip_address,
        "location": session.location,
        "created_at": iso(session.created_at),
        "last_seen_at": iso(session.last_seen_at),
        "expires_at": iso(session.expires_at),
        "mfa_verified_at": iso_opt(session.mfa_verified_at),
        "current": Some(session.id) == current,
    })
}

/// `GET /account/sessions`: every live session of the signed-in user, most recently seen first.
pub async fn list_sessions(
    State(state): State<AppState>,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let current_id = current.session.as_ref().map(|s| s.id);
    let items: Vec<Value> = SessionService::new(&services.store, &state.settings)
        .list_for_user(current.user.id)
        .await?
        .iter()
        .map(|session| session_response(session, current_id))
        .collect();
    let total = items.len();
    Ok(Json(json!({ "items": items, "total": total })))
}

/// `POST /account/sessions/revoke-others`: sign out every session but this one.
pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let revoked = SessionService::new(&services.store, &state.settings)
        .revoke_all(current.user.id, current.session.as_ref().map(|s| s.id))
        .await?;
    Ok(Json(json!({ "revoked_sessions": revoked })))
}

/// `DELETE /account/sessions/{session_id}`: sign out one of the user's own sessions.
pub async fn revoke_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let id = object_id("session_id", &session_id).map_err(|e| ApiError::Validation(vec![e]))?;
    let services = services(&state)?;
    let revoked = SessionService::new(&services.store, &state.settings)
        .revoke(current.user.id, id)
        .await?;
    if !revoked {
        return Err(ApiError::not_found("Session not found"));
    }
    Ok(Json(json!({ "revoked_sessions": 1 })))
}
