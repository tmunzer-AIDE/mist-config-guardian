//! The signed-in account (`api/routes/account.py`): its profile and its authenticator, recovery codes and step-up.
//!
//! Each route reads its body first only far enough to refuse malformed JSON, then authenticates, then validates
//! the body, as FastAPI orders a body against a route's dependencies.

use super::mfa::{ConfirmError, INVALID_CODE, MfaService, NOT_ENROLLED};
use super::sessions::SessionService;
use super::throttle::Throttle;
use super::validate::{Body, Model, parse_body};
use super::{ApiError, ApiResult, Authenticated, Viewer, client_host, iso, iso_opt, services};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::DateTime;
use guardian_store::documents::user::User;
use serde_json::{Value, json};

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
