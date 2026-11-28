//! Cross-origin requests, answered as Starlette's `CORSMiddleware` answers them with the Python backend's options:
//! the configured origins, credentials allowed, every method and every header.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

const METHODS: &[&str] = &["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"];
const ALLOW_METHODS: &str = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT";

/// The configured origins.
pub type Origins = Arc<Vec<String>>;

pub async fn cors(State(origins): State<Origins>, request: Request, next: Next) -> Response {
    let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return next.run(request).await;
    };
    let allowed = origins.contains(&origin);
    let requested_method = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if request.method() == Method::OPTIONS
        && let Some(requested_method) = requested_method
    {
        return preflight(&request, &origin, allowed, &requested_method);
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    if allowed && let Ok(value) = HeaderValue::from_str(&origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        add_vary_origin(headers);
    }
    response
}

fn preflight(request: &Request, origin: &str, allowed: bool, method: &str) -> Response {
    let mut failures = Vec::new();
    let mut response = Response::builder()
        .header(header::VARY, "Origin")
        .header(header::ACCESS_CONTROL_ALLOW_METHODS, ALLOW_METHODS)
        .header(header::ACCESS_CONTROL_MAX_AGE, "600")
        .header(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    if allowed {
        response = response.header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    } else {
        failures.push("origin");
    }
    if !METHODS.contains(&method) {
        failures.push("method");
    }
    if let Some(requested) = request
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
    {
        response = response.header(header::ACCESS_CONTROL_ALLOW_HEADERS, requested.clone());
    }
    let (status, body) = if failures.is_empty() {
        (StatusCode::OK, "OK".to_string())
    } else {
        (
            StatusCode::BAD_REQUEST,
            format!("Disallowed CORS {}", failures.join(", ")),
        )
    };
    response
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn add_vary_origin(headers: &mut axum::http::HeaderMap) {
    let existing = headers
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let value = match existing {
        Some(vary) if !vary.is_empty() => format!("{vary}, Origin"),
        _ => "Origin".to_string(),
    };
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(header::VARY, value);
    }
}
