//! The ported HTTP API (`api/`): errors in FastAPI's shapes, the signed-in user, the role checks, and the middleware
//! every route sits behind.
//!
//! Each route answers what the Python route answers on the same data, compared request by request by the API test
//! against recordings of the Python backend (`tools/gen_api.py`).

pub mod account;
pub mod ai;
pub mod alerts;
pub mod approvals;
pub mod auth;
pub mod bundles;
pub mod change_groups;
pub mod configuration;
pub mod cors;
pub mod diagnostics;
pub mod diff;
pub mod freeze;
pub mod git_mirror;
pub mod health;
pub mod history;
pub mod live;
pub mod mail;
pub mod mcp_tokens;
pub mod mfa;
pub mod mist_identity;
pub mod notifications;
pub mod organizations;
pub mod outages;
pub mod overview;
pub mod passkeys;
pub mod passwords;
pub mod point_in_time;
pub mod policy;
pub mod restore_execution;
pub mod restores;
pub mod search;
pub mod sessions;
pub mod snapshots;
pub mod throttle;
pub mod tokens;
pub mod totp;
pub mod user_admin;
pub mod users;
pub mod validate;
pub mod webauthn;

use crate::http::{AppState, Services};
use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bson::DateTime;
use guardian_store::documents::session::UserSession;
use guardian_store::documents::user::{User, UserRole};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;

/// An error answered in FastAPI's shapes.
#[derive(Debug)]
pub enum ApiError {
    /// `HTTPException(status, detail=message, headers=...)`.
    Detail {
        status: StatusCode,
        detail: Value,
        headers: Vec<(HeaderName, String)>,
    },
    /// `RequestValidationError`: 422 with Pydantic's error list.
    Validation(Vec<Value>),
    /// An unhandled failure: 500, as Starlette answers it.
    Internal(anyhow::Error),
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self::Detail {
            status,
            detail: Value::String(message.into()),
            headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: HeaderName, value: impl Into<String>) -> Self {
        if let Self::Detail { headers, .. } = &mut self {
            headers.push((name, value.into()));
        }
        self
    }

    /// 401 with the `WWW-Authenticate: Bearer` challenge.
    pub fn unauthorized(message: &str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message).with_header(header::WWW_AUTHENTICATE, "Bearer")
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(error: E) -> Self {
        Self::Internal(error.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Detail {
                status,
                detail,
                headers,
            } => {
                let mut response = (status, Json(json!({ "detail": detail }))).into_response();
                for (name, value) in headers {
                    if let Ok(value) = HeaderValue::from_str(&value) {
                        response.headers_mut().insert(name, value);
                    }
                }
                response
            }
            Self::Validation(errors) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "detail": errors })),
            )
                .into_response(),
            Self::Internal(error) => {
                tracing::error!(error = format!("{error:#}"), "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    "Internal Server Error",
                )
                    .into_response()
            }
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// The services a data route needs, or 503 when the process was started without a database.
pub fn services(state: &AppState) -> ApiResult<Arc<Services>> {
    state
        .services
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Database is not ready"))
}

/// Pydantic's JSON form of an aware UTC datetime: microseconds only when there are any, then `Z`.
pub fn iso(moment: DateTime) -> String {
    let millis = moment.timestamp_millis();
    let chrono = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(millis)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MIN_UTC);
    if chrono.timestamp_subsec_micros() == 0 {
        chrono.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        chrono.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
    }
}

/// [`iso`] for an optional datetime, `null` when absent.
pub fn iso_opt(moment: Option<DateTime>) -> Value {
    moment.map_or(Value::Null, |m| Value::String(iso(m)))
}

/// `request.client.host`: the client's address (behind a trusted proxy, the one it forwarded), or `"unknown"`
/// without one.
pub fn client_host(parts_extensions: &axum::http::Extensions) -> String {
    client_ip(parts_extensions).unwrap_or_else(|| "unknown".to_string())
}

/// `request.client.host` when there is a client, `None` otherwise (what sessions record).
pub fn client_ip(extensions: &axum::http::Extensions) -> Option<String> {
    match extensions.get::<crate::forwarded::ClientHost>() {
        Some(crate::forwarded::ClientHost(host)) => host.clone(),
        None => extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_string()),
    }
}

/// The request's cookies, as Starlette's parser reads the `Cookie` header.
pub fn cookies(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for chunk in text.split(';') {
            let (name, value) = match chunk.split_once('=') {
                Some((n, v)) => (n.trim(), v.trim()),
                None => ("", chunk.trim()),
            };
            if name.is_empty() && value.is_empty() {
                continue;
            }
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value);
            out.push((name.to_string(), value.to_string()));
        }
    }
    out
}

/// The last value of a named cookie, as a dict built from the header keeps it.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    cookies(headers)
        .into_iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v)
        .next_back()
}

/// A request header as text.
pub fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// The signed-in user, and the browser session they signed in with when it was a cookie.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub user: User,
    pub session: Option<UserSession>,
}

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = ApiError;

    /// `get_current_user`: a live cookie session first, then a bearer access token.
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        if let Some(found) = parts.extensions.get::<Authenticated>() {
            return Ok(found.clone());
        }
        let services = services(state)?;
        let settings = &state.settings;
        let sessions = sessions::SessionService::new(&services.store, settings);
        let resolved = match sessions.resolve(&parts.method, &parts.headers).await? {
            Ok(found) => found,
            Err(csrf) => return Err(ApiError::forbidden(csrf)),
        };
        let authenticated = match resolved {
            Some((user, session)) => Authenticated {
                user,
                session: Some(session),
            },
            None => {
                let unauthorized = || ApiError::unauthorized("Invalid or expired credentials");
                let token = bearer(&parts.headers).ok_or_else(unauthorized)?;
                let claims = tokens::decode(&token, &settings.secret_key, tokens::ISSUER)
                    .map_err(|_| unauthorized())?;
                let subject = claims
                    .get("sub")
                    .and_then(Value::as_str)
                    .and_then(|s| bson::oid::ObjectId::parse_str(s).ok())
                    .ok_or_else(unauthorized)?;
                let user = users::get(&services.store, subject)
                    .await?
                    .filter(|u| u.is_active)
                    .ok_or_else(unauthorized)?;
                Authenticated {
                    user,
                    session: None,
                }
            }
        };
        parts.extensions.insert(authenticated.clone());
        Ok(authenticated)
    }
}

/// `OAuth2PasswordBearer(auto_error=False)`: the credentials of an `Authorization: Bearer` header.
pub fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, credentials) = value.split_once(' ').unwrap_or((value, ""));
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| credentials.to_string())
}

fn rank(role: UserRole) -> u8 {
    match role {
        UserRole::Viewer => 0,
        UserRole::Operator => 1,
        UserRole::Administrator => 2,
    }
}

/// A signed-in user holding at least the role `MIN` ranks (0 viewer, 1 operator, 2 administrator).
pub struct Authorized<const MIN: u8>(pub Authenticated);

pub type Viewer = Authorized<0>;
pub type Operator = Authorized<1>;
pub type Administrator = Authorized<2>;

impl<const MIN: u8> FromRequestParts<AppState> for Authorized<MIN> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        let authenticated = Authenticated::from_request_parts(parts, state).await?;
        if rank(authenticated.user.role) < MIN {
            let name = ["Viewer", "Operator", "Administrator"][usize::from(MIN)];
            return Err(ApiError::forbidden(format!("{name} role required")));
        }
        Ok(Self(authenticated))
    }
}

/// `HistoricalContextGuard`: refuse a change to organization state while the client browses the past.
pub async fn historical_guard(
    axum::extract::State(prefix): axum::extract::State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    let unsafe_method = matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if unsafe_method
        && guards(&prefix, request.uri().path())
        && request
            .headers()
            .get_all("x-config-guardian-as-of")
            .iter()
            .any(|v| !v.as_bytes().trim_ascii().is_empty())
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "detail": "Write operations are disabled while viewing a historical point in time"
            })),
        )
            .into_response();
    }
    next.run(request).await
}

fn guards(prefix: &str, path: &str) -> bool {
    let organizations = format!("{}/organizations", prefix.trim_end_matches('/'));
    if path != organizations && !path.starts_with(&format!("{organizations}/")) {
        return false;
    }
    let rest = path[organizations.len()..].trim_matches('/');
    rest.split('/').nth(1) != Some("notifications")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetimes_serialize_as_pydantic_does() {
        assert_eq!(
            iso(DateTime::from_millis(1_764_336_011_123)),
            "2025-11-28T13:20:11.123000Z"
        );
        assert_eq!(
            iso(DateTime::from_millis(1_764_336_011_000)),
            "2025-11-28T13:20:11Z"
        );
    }

    #[test]
    fn the_guard_covers_organization_state_but_not_notifications() {
        assert!(guards("/api/v1", "/api/v1/organizations"));
        assert!(guards("/api/v1", "/api/v1/organizations/x/snapshots"));
        assert!(!guards(
            "/api/v1",
            "/api/v1/organizations/x/notifications/read-all"
        ));
        assert!(!guards("/api/v1", "/api/v1/organizationsx"));
        assert!(!guards("/api/v1", "/api/v1/auth/logout"));
    }

    #[test]
    fn cookies_parse_as_starlette_does() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "a=1; cg_session=\"abc\"; b; a=2".parse().unwrap(),
        );
        assert_eq!(cookie(&headers, "cg_session").as_deref(), Some("abc"));
        assert_eq!(cookie(&headers, "a").as_deref(), Some("2"));
        assert_eq!(cookie(&headers, "missing"), None);
    }
}
