//! Passkeys (`services/passkeys.py`, `security/webauthn.py` and their routes): registration behind the password and a
//! fresh step-up, passwordless sign-in, and the account's list of passkeys.
//!
//! Every ceremony's challenge is held in `webauthn_challenges` under a random handle, taken exactly once; the client
//! sees the handle only inside a short-lived signed token.

use super::account::confirm_password;
use super::auth::{challenge_response, complete_sign_in};
use super::throttle::Throttle;
use super::validate::{Body, Model, parse_body};
use super::webauthn::{self, RelyingParty};
use super::{
    ApiError, ApiResult, Authenticated, Viewer, client_host, iso, iso_opt, services, tokens,
};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_store::Store;
use guardian_store::documents::challenge::{ChallengePurpose, WebAuthnChallenge};
use guardian_store::documents::user::{DeviceKind, User, WebAuthnCredential};
use serde_json::{Value, json};

pub const PASSKEY_CHALLENGE_AUDIENCE: &str = "webauthn-challenge";
const PASSKEY_CHALLENGE_LIFETIME_MINUTES: i64 = 5;
const DEFAULT_PASSKEY_NAME: &str = "Passkey";
const CHALLENGE_UNUSABLE: &str = "The security key challenge expired or was already used";
const INVALID_CHALLENGE: &str = "This challenge is invalid or has expired";
const REGISTRATION_FAILED: &str = "The security key registration could not be verified";
const NOT_VERIFIED: &str = "That passkey could not be verified";
const NOT_FOUND: &str = "Passkey not found";

fn relying_party(state: &AppState) -> RelyingParty<'_> {
    RelyingParty {
        id: &state.settings.webauthn_rp_id,
        name: &state.settings.webauthn_rp_name,
        origin: &state.settings.webauthn_origin,
    }
}

/// `PasskeyResponse`: one registered passkey without its key material.
pub fn response(credential: &WebAuthnCredential) -> Value {
    json!({
        "id": credential.id.to_hex(),
        "name": credential.name,
        "device_kind": credential.device_kind.as_str(),
        "transports": credential.transports,
        "backed_up": credential.backed_up,
        "created_at": iso(credential.created_at),
        "last_used_at": iso_opt(credential.last_used_at),
    })
}

/// `DatabaseWebAuthnChallengeStore.issue`: store a challenge and return the handle given to the client.
async fn issue(
    store: &Store,
    challenge: &[u8],
    purpose: ChallengePurpose,
    user_id: Option<String>,
) -> ApiResult<String> {
    let handle = tokens::token_urlsafe(32);
    let now = DateTime::now();
    store
        .collection::<WebAuthnChallenge>()
        .insert_one(WebAuthnChallenge {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            handle: handle.clone(),
            challenge: URL_SAFE.encode(challenge),
            purpose,
            user_id,
            expires_at: DateTime::from_millis(
                now.timestamp_millis() + webauthn::CHALLENGE_TTL_SECONDS * 1000,
            ),
        })
        .await?;
    Ok(handle)
}

/// Why a ceremony's challenge could not be used.
enum ChallengeError {
    /// The token itself is invalid.
    Token,
    /// The stored challenge is missing, spent, expired, or for another ceremony.
    Unusable,
}

/// `take`: read and delete in one operation, then check it applies.
async fn take(
    store: &Store,
    state: &AppState,
    token: &str,
    purpose: ChallengePurpose,
    user_id: Option<&str>,
) -> ApiResult<Result<Vec<u8>, ChallengeError>> {
    let Some(handle) = tokens::decode(
        token,
        &state.settings.secret_key,
        PASSKEY_CHALLENGE_AUDIENCE,
    )
    .ok()
    .and_then(|claims| {
        claims
            .get("sub")?
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }) else {
        return Ok(Err(ChallengeError::Token));
    };
    let Some(record) = store
        .collection::<WebAuthnChallenge>()
        .find_one_and_delete(doc! { "handle": &handle })
        .await?
    else {
        return Ok(Err(ChallengeError::Unusable));
    };
    if record.purpose != purpose
        || record.user_id.as_deref() != user_id
        || record.expires_at.timestamp_millis() <= DateTime::now().timestamp_millis()
    {
        return Ok(Err(ChallengeError::Unusable));
    }
    Ok(URL_SAFE
        .decode(record.challenge.as_bytes())
        .map_err(|_| ChallengeError::Unusable))
}

fn challenge_token(state: &AppState, handle: &str) -> String {
    tokens::encode(
        &tokens::claims(
            handle,
            PASSKEY_CHALLENGE_AUDIENCE,
            PASSKEY_CHALLENGE_LIFETIME_MINUTES * 60,
            None,
        ),
        &state.settings.secret_key,
    )
}

async fn list_for_user(store: &Store, user_id: ObjectId) -> ApiResult<Vec<WebAuthnCredential>> {
    let mut cursor = store
        .collection::<WebAuthnCredential>()
        .find(doc! { "user_id": user_id })
        .sort(doc! { "created_at": -1 })
        .await?;
    let mut found = Vec::new();
    while cursor.advance().await? {
        found.push(cursor.deserialize_current()?);
    }
    Ok(found)
}

/// `POST /auth/passkey/options`: start a passwordless sign-in. Starting one is itself counted against the address.
pub async fn authentication_options(
    State(state): State<AppState>,
    parts: Parts,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let throttle = Throttle::new(&services.store, &state.settings);
    throttle
        .reserve(&[throttle.ceremony(&client_host(&parts.extensions))])
        .await?;
    let (options, challenge) = webauthn::authentication_options(&relying_party(&state));
    let handle = issue(
        &services.store,
        &challenge,
        ChallengePurpose::Authentication,
        None,
    )
    .await?;
    Ok(Json(
        json!({ "challenge_token": challenge_token(&state, &handle), "options": options }),
    ))
}

/// `PasskeyAuthenticationRequest` and `PasskeyRegistrationRequest` share these fields.
fn ceremony_body(body: &Body, with_name: bool) -> ApiResult<(String, Value, Option<String>)> {
    let mut model = Model::body(body);
    let token = model.string("challenge_token", 1, 4096);
    let credential = model.object("credential");
    let name = if with_name {
        model.optional_string("name", 1, 80)
    } else {
        Some(None)
    };
    model.finish()?;
    Ok((
        token.unwrap_or_default(),
        Value::Object(credential.unwrap_or_default()),
        name.flatten(),
    ))
}

/// `POST /auth/passkey/verify`: complete a passwordless sign-in.
///
/// A user-verified assertion counts as both factors; one that is not proves possession of the device alone, so an
/// account with an authenticator is challenged for its code.
pub async fn verify_authentication(
    State(state): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    let (token, credential, _) = ceremony_body(&body, false)?;
    let services = services(&state)?;
    let store = &services.store;
    let throttle = Throttle::new(store, &state.settings);
    let address = throttle.address(&client_host(&parts.extensions));
    throttle.reserve(std::slice::from_ref(&address)).await?;
    let rejected = || ApiError::unauthorized(NOT_VERIFIED);
    let Ok(challenge) = take(
        store,
        &state,
        &token,
        ChallengePurpose::Authentication,
        None,
    )
    .await?
    else {
        return Err(rejected());
    };
    let Some(credential_id) = credential
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(rejected());
    };
    let Some(mut record) = store
        .collection::<WebAuthnCredential>()
        .find_one(doc! { "credential_id": credential_id })
        .await?
    else {
        return Err(rejected());
    };
    let Ok(asserted) = webauthn::verify_authentication(
        &relying_party(&state),
        &credential,
        &challenge,
        &record.public_key,
        record.sign_count,
    ) else {
        return Err(rejected());
    };
    let Some(user) = super::users::get(store, record.user_id)
        .await?
        .filter(|u| u.is_active)
    else {
        return Err(rejected());
    };
    let now = DateTime::now();
    record.sign_count = i64::from(asserted.new_sign_count);
    record.last_used_at = Some(now);
    record.updated_at = now;
    store
        .collection::<WebAuthnCredential>()
        .replace_one(doc! { "_id": record.id }, &record)
        .await?;
    throttle.release(&[address]).await?;
    if !asserted.user_verified && user.totp.is_some() {
        return Ok(Json(challenge_response(&state, store, &user).await?).into_response());
    }
    complete_sign_in(&state, &parts, user, asserted.user_verified).await
}

async fn viewer(parts: &mut Parts, state: &AppState) -> ApiResult<Authenticated> {
    Ok(Viewer::from_request_parts(parts, state).await?.0)
}

/// `GET /account/passkeys`: the signed-in user's passkeys, newest first.
pub async fn list(
    State(state): State<AppState>,
    super::Authorized(current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let items: Vec<Value> = list_for_user(&services.store, current.user.id)
        .await?
        .iter()
        .map(response)
        .collect();
    let total = items.len();
    Ok(Json(json!({ "items": items, "total": total })))
}

fn password(body: &Body) -> ApiResult<String> {
    let mut model = Model::body(body);
    let password = model.secret("password", 1, 1024);
    model.finish()?;
    Ok(password.unwrap_or_default())
}

/// `POST /account/passkeys/options`: registration options, after the password and, with an authenticator, a fresh
/// step-up.
pub async fn registration_options(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let current = viewer(&mut parts, &state).await?;
    let services = services(&state)?;
    super::mfa::require_fresh(&current, &state.settings, &services.store)?;
    let password = password(&body)?;
    let store = &services.store;
    confirm_password(
        &Throttle::new(store, &state.settings),
        &current.user,
        password,
    )
    .await?;
    let user = &current.user;
    let existing: Vec<String> = list_for_user(store, user.id)
        .await?
        .into_iter()
        .map(|c| c.credential_id)
        .collect();
    let (options, challenge) = webauthn::registration_options(
        &relying_party(&state),
        &user.id.to_hex(),
        &user.email,
        &user.display_name,
        &existing,
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.0))?;
    let handle = issue(
        store,
        &challenge,
        ChallengePurpose::Registration,
        Some(user.id.to_hex()),
    )
    .await?;
    Ok(Json(
        json!({ "challenge_token": challenge_token(&state, &handle), "options": options }),
    ))
}

fn transports(credential: &Value) -> Vec<String> {
    credential
        .get("response")
        .and_then(|r| r.get("transports"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `POST /account/passkeys`: verify an attestation and store the passkey.
pub async fn register(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    let current = viewer(&mut parts, &state).await?;
    let (token, credential, name) = ceremony_body(&body, true)?;
    let services = services(&state)?;
    let store = &services.store;
    let user = &current.user;
    let bad_request = |message: &str| ApiError::new(StatusCode::BAD_REQUEST, message);
    let challenge = match take(
        store,
        &state,
        &token,
        ChallengePurpose::Registration,
        Some(&user.id.to_hex()),
    )
    .await?
    {
        Ok(challenge) => challenge,
        Err(ChallengeError::Token) => return Err(bad_request(INVALID_CHALLENGE)),
        Err(ChallengeError::Unusable) => return Err(bad_request(CHALLENGE_UNUSABLE)),
    };
    let registered = webauthn::verify_registration(&relying_party(&state), &credential, &challenge)
        .map_err(|_| bad_request(REGISTRATION_FAILED))?;
    let now = DateTime::now();
    let trimmed = name.as_deref().unwrap_or("").trim();
    let record = WebAuthnCredential {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        user_id: user.id,
        credential_id: webauthn::encode(&registered.credential_id),
        public_key: webauthn::encode(&registered.public_key),
        sign_count: i64::from(registered.sign_count),
        name: if trimmed.is_empty() {
            DEFAULT_PASSKEY_NAME.to_string()
        } else {
            trimmed.to_string()
        },
        transports: transports(&credential),
        device_kind: if credential
            .get("authenticatorAttachment")
            .and_then(Value::as_str)
            == Some("cross-platform")
        {
            DeviceKind::SecurityKey
        } else {
            DeviceKind::Platform
        },
        backed_up: registered.backed_up,
        last_used_at: None,
    };
    store
        .collection::<WebAuthnCredential>()
        .insert_one(&record)
        .await?;
    Ok((StatusCode::CREATED, Json(response(&record))).into_response())
}

/// A path's passkey id, refused as Pydantic refuses a malformed `PydanticObjectId`.
fn passkey_id(text: &str) -> Result<ObjectId, Value> {
    ObjectId::parse_str(text).map_err(|_| {
        super::validate::error(
            "value_error",
            json!(["path", "credential_id"]),
            "Value error, Id must be of type PydanticObjectId",
            json!(text),
            Some(json!({ "error": {} })),
        )
    })
}

/// Errors of the path and of the body, reported together as FastAPI reports them.
fn path_and_body(
    path: Result<ObjectId, Value>,
    body: ApiResult<String>,
) -> ApiResult<(ObjectId, String)> {
    match (path, body) {
        (Ok(id), Ok(value)) => Ok((id, value)),
        (path, body) => {
            let mut errors = Vec::new();
            if let Err(e) = path {
                errors.push(e);
            }
            match body {
                Err(ApiError::Validation(body_errors)) => errors.extend(body_errors),
                Err(other) => return Err(other),
                Ok(_) => {}
            }
            Err(ApiError::Validation(errors))
        }
    }
}

async fn own(store: &Store, user: &User, id: ObjectId) -> ApiResult<WebAuthnCredential> {
    store
        .collection::<WebAuthnCredential>()
        .find_one(doc! { "_id": id, "user_id": user.id })
        .await?
        .ok_or_else(|| ApiError::not_found(NOT_FOUND))
}

/// `PATCH /account/passkeys/{credential_id}`: rename one of the user's passkeys.
pub async fn rename(
    State(state): State<AppState>,
    axum::extract::Path(credential_id): axum::extract::Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let current = viewer(&mut parts, &state).await?;
    let name = {
        let mut model = Model::body(&body);
        let name = model.string("name", 1, 80);
        model.finish().map(|()| name.unwrap_or_default())
    };
    let (id, name) = path_and_body(passkey_id(&credential_id), name)?;
    let services = services(&state)?;
    let mut record = own(&services.store, &current.user, id).await?;
    let trimmed = name.trim();
    record.name = if trimmed.is_empty() {
        DEFAULT_PASSKEY_NAME.to_string()
    } else {
        trimmed.to_string()
    };
    record.updated_at = DateTime::now();
    services
        .store
        .collection::<WebAuthnCredential>()
        .replace_one(doc! { "_id": record.id }, &record)
        .await?;
    Ok(Json(response(&record)))
}

/// `DELETE /account/passkeys/{credential_id}`: remove one of the user's passkeys after the password.
pub async fn delete(
    State(state): State<AppState>,
    axum::extract::Path(credential_id): axum::extract::Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    let current = viewer(&mut parts, &state).await?;
    let (id, password) = path_and_body(passkey_id(&credential_id), password(&body))?;
    let services = services(&state)?;
    let store = &services.store;
    confirm_password(
        &Throttle::new(store, &state.settings),
        &current.user,
        password,
    )
    .await?;
    let record = own(store, &current.user, id).await?;
    store
        .collection::<WebAuthnCredential>()
        .delete_one(doc! { "_id": record.id })
        .await?;
    // FastAPI keeps the route's JSON content type on an empty 204.
    Ok((
        StatusCode::NO_CONTENT,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
    )
        .into_response())
}
