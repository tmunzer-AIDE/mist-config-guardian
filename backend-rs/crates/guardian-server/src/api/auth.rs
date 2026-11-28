//! Sign-in (`api/routes/auth.py`): the first administrator, password sign-in into a cookie session or a second-factor
//! challenge, sign-out, and the signed-in account.

use super::passwords;
use super::sessions::{SessionService, user_agent};
use super::throttle::Throttle;
use super::tokens::{self, token_urlsafe};
use super::validate::{Model, error, parse_body};
use super::{ApiError, ApiResult, Authenticated, client_host, client_ip, services, users};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_store::documents::user::{User, UserPreferences, UserRole, UserStatus};
use serde_json::{Value, json};

const INVALID_CREDENTIALS: &str = "Invalid email or password";
pub const MFA_CHALLENGE_AUDIENCE: &str = "mfa-challenge";
pub const MFA_CHALLENGE_LIFETIME_MINUTES: i64 = 5;

/// `GET /auth/bootstrap`: whether the first administrator can still be created.
pub async fn bootstrap_state(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let available = users::count(&services.store).await? == 0
        && !state.settings.bootstrap_admin_token.is_empty();
    Ok(Json(json!({ "available": available })))
}

/// `POST /auth/bootstrap`: create the first local administrator, once.
pub async fn bootstrap(
    State(state): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    let mut model = Model::body(&body);
    let email = model.email("email");
    let display_name = model.string("display_name", 1, 120);
    let password = model.secret("password", 12, 1024);
    let token = model.secret("bootstrap_token", 0, usize::MAX);
    model.finish()?;
    let (Some(email), Some(display_name), Some(password), Some(token)) =
        (email, display_name, password, token)
    else {
        unreachable!("a valid model has every field")
    };

    let services = services(&state)?;
    if users::count(&services.store).await? > 0 {
        return Err(ApiError::conflict(
            "Administrator bootstrap is already complete",
        ));
    }
    let expected = &state.settings.bootstrap_admin_token;
    if expected.is_empty() {
        return Err(ApiError::conflict(
            "Administrator bootstrap is disabled until BOOTSTRAP_ADMIN_TOKEN is configured",
        ));
    }
    if !tokens::same(&token, expected) {
        return Err(ApiError::forbidden("Invalid bootstrap token"));
    }
    let password_hash = passwords::blocking(move || passwords::hash(&password)).await;
    let now = DateTime::now();
    let user = User {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        email: email.to_lowercase(),
        display_name: display_name.trim().to_string(),
        password_hash,
        role: UserRole::Administrator,
        is_active: true,
        status: UserStatus::Active,
        preferences: UserPreferences::default(),
        totp: None,
        totp_last_used_step: None,
        pending_email_change: None,
        invited_by: None,
        invitation_token_hash: None,
        invitation_expires_at: None,
        invitation_revoked_at: None,
        password_changed_at: None,
        last_login_at: None,
    };
    match services.store.collection::<User>().insert_one(&user).await {
        Ok(_) => {}
        Err(e) if is_duplicate(&e) => {
            return Err(ApiError::conflict("A user with this email already exists"));
        }
        Err(e) => return Err(e.into()),
    }
    Ok((StatusCode::CREATED, Json(users::response(&user, 0))).into_response())
}

/// A unique-index violation.
pub fn is_duplicate(error: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    match error.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(e)) => e.code == 11000,
        ErrorKind::InsertMany(e) => e
            .write_errors
            .as_ref()
            .is_some_and(|errors| errors.iter().any(|e| e.code == 11000)),
        ErrorKind::Command(e) => e.code == 11000,
        _ => false,
    }
}

/// `OAuth2PasswordRequestForm`: the username and password of a form-encoded body.
fn password_form(parts: &Parts, body: &Bytes) -> ApiResult<(String, String)> {
    let is_form = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        });
    let fields: Vec<(String, String)> = if is_form {
        form_urlencoded::parse(body).into_owned().collect()
    } else {
        Vec::new()
    };
    // FastAPI reads the last value of a repeated field, and an empty value as none.
    let get = |name: &str| {
        fields
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };
    let mut errors = Vec::new();
    if let Some(grant) = get("grant_type")
        && grant != "password"
    {
        errors.push(error(
            "string_pattern_mismatch",
            json!(["body", "grant_type"]),
            "String should match pattern '^password$'",
            json!(grant),
            Some(json!({ "pattern": "^password$" })),
        ));
    }
    let username = get("username");
    let password = get("password");
    for (name, value) in [("username", &username), ("password", &password)] {
        if value.is_none() {
            errors.push(error(
                "missing",
                json!(["body", name]),
                "Field required",
                Value::Null,
                None,
            ));
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    Ok((username.unwrap_or_default(), password.unwrap_or_default()))
}

/// `POST /auth/login`: password sign-in.
pub async fn login(
    State(state): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let (username, password) = password_form(&parts, &body)?;
    let services = services(&state)?;
    let store = &services.store;
    let throttle = Throttle::new(store, &state.settings);
    let account = throttle.account(&username);
    let address = throttle.address(&client_host(&parts.extensions));
    throttle
        .reserve(&[account.clone(), address.clone()])
        .await?;
    let Some(user) = authenticate(store, &username, password).await? else {
        return Err(ApiError::unauthorized(INVALID_CREDENTIALS));
    };
    throttle.succeeded(&[account]).await?;
    throttle.release(&[address]).await?;
    if user.totp.is_some() {
        return Ok(Json(challenge_response(&state, store, &user).await?).into_response());
    }
    complete_sign_in(&state, &parts, user, false).await
}

/// An active account whose password matches; unknown addresses pay for one verification too.
pub async fn authenticate(
    store: &guardian_store::Store,
    email: &str,
    password: String,
) -> ApiResult<Option<User>> {
    let user = store
        .collection::<User>()
        .find_one(doc! { "email": email.to_lowercase(), "is_active": true })
        .await?;
    let Some(user) = user else {
        passwords::blocking(move || passwords::verify_decoy(&password)).await;
        return Ok(None);
    };
    let stored = user.password_hash.clone();
    let matches = passwords::blocking(move || passwords::verify(&password, &stored)).await;
    Ok(matches.then_some(user))
}

/// The `mfa_required` answer: a signed token naming a stored, single-use challenge.
pub async fn challenge_response(
    state: &AppState,
    store: &guardian_store::Store,
    user: &User,
) -> ApiResult<Value> {
    let token = issue_login_challenge(state, store, user).await?;
    Ok(json!({
        "mfa_required": true,
        "challenge_token": token,
        "methods": ["totp", "recovery_code"],
    }))
}

/// `MfaService.issue_login_challenge`.
pub async fn issue_login_challenge(
    state: &AppState,
    store: &guardian_store::Store,
    user: &User,
) -> ApiResult<String> {
    let identity = user.id.to_hex();
    let handle = token_urlsafe(24);
    let now = DateTime::now();
    store
        .raw("login_challenges")
        .insert_one(doc! {
            "_id": ObjectId::new(),
            "created_at": now,
            "updated_at": now,
            "handle": &handle,
            "user_id": &identity,
            "attempts": 0,
            "expires_at": DateTime::from_millis(now.timestamp_millis() + MFA_CHALLENGE_LIFETIME_MINUTES * 60_000),
        })
        .await?;
    Ok(tokens::encode(
        &tokens::claims(
            &identity,
            MFA_CHALLENGE_AUDIENCE,
            MFA_CHALLENGE_LIFETIME_MINUTES * 60,
            Some(&handle),
        ),
        &state.settings.secret_key,
    ))
}

/// Start a session, stamp the sign-in, and answer with the account and the session cookies.
pub async fn complete_sign_in(
    state: &AppState,
    parts: &Parts,
    mut user: User,
    mfa_verified: bool,
) -> ApiResult<Response> {
    let services = services(state)?;
    let store = &services.store;
    let sessions = SessionService::new(store, &state.settings);
    let (_session, cookies) = sessions
        .start(
            &user,
            user_agent(&parts.headers),
            client_ip(&parts.extensions),
            mfa_verified,
        )
        .await?;
    users::record_login(store, &mut user).await?;
    let count = users::passkey_count(store, user.id).await?;
    let mut response =
        Json(json!({ "mfa_required": false, "user": users::response(&user, count) }))
            .into_response();
    append_cookies(&mut response, cookies);
    Ok(response)
}

pub fn append_cookies(response: &mut Response, cookies: Vec<HeaderValue>) {
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

/// `POST /auth/logout`: end the current session, whether or not there is one, and clear its cookies.
pub async fn logout(State(state): State<AppState>, parts: Parts) -> ApiResult<Response> {
    let services = services(&state)?;
    let sessions = SessionService::new(&services.store, &state.settings);
    match sessions.resolve(&parts.method, &parts.headers).await? {
        Err(refusal) => return Err(ApiError::forbidden(refusal)),
        Ok(Some((user, session))) => {
            sessions.revoke(user.id, session.id).await?;
        }
        Ok(None) => {}
    }
    let mut response = Json(json!({ "signed_out": true })).into_response();
    append_cookies(&mut response, sessions.clear());
    Ok(response)
}

/// `GET /auth/me`: the signed-in account.
pub async fn me(State(state): State<AppState>, current: Authenticated) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let count = users::passkey_count(&services.store, current.user.id).await?;
    Ok(Json(users::response(&current.user, count)))
}

/// `POST /auth/login/mfa`: complete a sign-in with an authenticator code or a single-use recovery code.
///
/// The challenge is spent by the sign-in it completes and dies after a few wrong codes.
pub async fn login_mfa(
    State(state): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    let mut model = Model::body(&body);
    let challenge_token = model.string("challenge_token", 1, 4096);
    let code = model.string("code", 1, 64);
    model.finish()?;
    let (Some(challenge_token), Some(code)) = (challenge_token, code) else {
        unreachable!("a valid model has every field")
    };
    let services = services(&state)?;
    let store = &services.store;
    let rejected = || ApiError::unauthorized(super::mfa::INVALID_CODE);
    let mfa = super::mfa::MfaService::new(store, &state.settings, &services.vault);
    let challenge = mfa
        .resolve_login_challenge(&challenge_token)
        .ok_or_else(rejected)?;
    let throttle = Throttle::new(store, &state.settings);
    let address = throttle.address(&client_host(&parts.extensions));
    let second_factor = throttle.second_factor(challenge.user_id);
    throttle
        .reserve(&[address.clone(), second_factor.clone()])
        .await?;
    if !mfa.record_login_attempt(&challenge.handle).await? {
        return Err(rejected());
    }
    let Some(mut user) = users::get(store, challenge.user_id)
        .await?
        .filter(|u| u.is_active)
    else {
        return Err(rejected());
    };
    if !mfa.verify_second_factor(&mut user, &code).await? {
        return Err(rejected());
    }
    // Retired before the session exists, and by one request only.
    if !mfa.consume_login_challenge(&challenge.handle).await? {
        return Err(rejected());
    }
    throttle.succeeded(&[second_factor]).await?;
    throttle.release(&[address]).await?;
    complete_sign_in(&state, &parts, user, true).await
}

/// `POST /auth/login/mist`: sign in with a Mist account, which must belong to an active account with the same email.
/// Throttled like a password sign-in; a Mist account that still owes a second factor is a 409.
pub async fn mist_login(
    State(state): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    let mut model = Model::body(&body);
    let email = model.email("email");
    let password = model.secret("password", 1, 1024);
    let two_factor = model.optional_secret("two_factor", 1, 64);
    let region = model.required_choice(
        "region",
        super::organizations::REGIONS,
        super::validate::Choice::Enum,
    );
    model.finish()?;
    let (Some(email), Some(password), Some(two_factor), Some(region)) =
        (email, password, two_factor, region)
    else {
        unreachable!("a valid model yields its fields");
    };
    let services = services(&state)?;
    let store = &services.store;
    let throttle = Throttle::new(store, &state.settings);
    let account = throttle.account(&email);
    let address = throttle.address(&client_host(&parts.extensions));
    throttle
        .reserve(&[account.clone(), address.clone()])
        .await?;
    let credentials = super::mist_identity::MistLogin {
        email: &email,
        password: &password,
        two_factor: two_factor.as_deref(),
    };
    let identity = match super::mist_identity::login(
        &credentials,
        super::organizations::region(&region),
        &services.mist,
    )
    .await
    {
        Ok(identity) => identity,
        Err(super::mist_identity::MistError::MfaRequired(message)) => {
            return Err(ApiError::Detail {
                status: StatusCode::CONFLICT,
                detail: json!({ "code": "mist_mfa_required", "message": message }),
                headers: Vec::new(),
            });
        }
        Err(super::mist_identity::MistError::Verification(message)) => {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, message));
        }
    };
    let mist_email = guardian_core::capture::py_str(&identity["email"]).to_lowercase();
    let user = store
        .collection::<User>()
        .find_one(doc! { "email": mist_email, "is_active": true, "status": "active" })
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "Mist sign-in requires an active application account with the same email",
            )
        })?;
    throttle.succeeded(&[account]).await?;
    throttle.release(&[address]).await?;
    if user.totp.is_some() {
        return Ok(Json(challenge_response(&state, store, &user).await?).into_response());
    }
    complete_sign_in(&state, &parts, user, false).await
}
