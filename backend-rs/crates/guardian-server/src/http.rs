//! The HTTP side: the API routes ported so far, the web application files, and compression.

use crate::config::Settings;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

/// State shared by the handlers.
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    /// Set once the database is connected and its indexes are in place, as Python's `database.ready`.
    pub ready: Arc<AtomicBool>,
    /// The database, the vault and the job queue; absent only in tests of routes that need none of them.
    pub services: Option<Arc<Services>>,
}

/// What the routes that touch data share.
pub struct Services {
    pub store: guardian_store::Store,
    pub vault: guardian_core::vault::Vault,
    pub queue: guardian_jobs::JobQueue,
    /// Where requests to Mist go.
    pub mist: crate::mist::MistEndpoint,
    /// Recent AI summaries of comparisons, as Python keeps them in its process.
    pub ai_summaries: crate::ai_assist::SummaryCache,
}

/// The whole application: API under the configured prefix, then the web application, compressed.
pub fn router(state: AppState) -> Router {
    let prefix = state
        .settings
        .api_v1_prefix
        .trim_end_matches('/')
        .to_string();
    use crate::api::{
        account, ai, alerts, approvals, auth, bundles, change_groups, configuration, diff, freeze,
        git_mirror, health, history, mcp_tokens, notifications, organizations, outages, overview,
        passkeys, point_in_time, policy, restore_execution, restores, search, snapshots,
        user_admin,
    };
    let api = Router::new()
        .route("/organizations/{organization_id}/workspace", get(crate::api::live::current))
        .route("/organizations/{organization_id}/diagnostics", get(crate::api::diagnostics::read))
        .route("/organizations/{organization_id}/diagnostics/restore-check", post(crate::api::diagnostics::check))
        .route("/organizations/{organization_id}/diagnostics/audits/{audit_id}", get(crate::api::diagnostics::audit))
        .route("/live", get(crate::api::live::connect))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route(
            "/webhooks/mist/{organization_id}",
            post(crate::webhooks::receive),
        )
        .route(
            "/auth/bootstrap",
            get(auth::bootstrap_state).post(auth::bootstrap),
        )
        .route("/auth/login", post(auth::login))
        .route("/auth/login/mfa", post(auth::login_mfa))
        .route("/auth/login/mist", post(auth::mist_login))
        .route(
            "/organizations",
            get(organizations::list).post(organizations::create),
        )
        .route(
            "/organizations/{organization_id}",
            get(organizations::get).patch(organizations::update),
        )
        .route(
            "/organizations/{organization_id}/service-token",
            put(organizations::replace_service_token),
        )
        .route(
            "/organizations/{organization_id}/verify",
            post(organizations::verify),
        )
        .route(
            "/organizations/{organization_id}/webhook-secret/rotate",
            post(organizations::rotate_webhook_secret),
        )
        .route(
            "/auth/passkey/options",
            post(passkeys::authentication_options),
        )
        .route(
            "/auth/passkey/verify",
            post(passkeys::verify_authentication),
        )
        .route(
            "/account/passkeys",
            get(passkeys::list).post(passkeys::register),
        )
        .route(
            "/account/passkeys/options",
            post(passkeys::registration_options),
        )
        .route(
            "/account/passkeys/{credential_id}",
            patch(passkeys::rename).delete(passkeys::delete),
        )
        .route(
            "/account/profile",
            get(account::get_profile).patch(account::update_profile),
        )
        .route(
            "/account/email-change",
            post(account::request_email_change).delete(account::cancel_email_change),
        )
        .route(
            "/account/email-change/confirm",
            post(account::confirm_email_change),
        )
        .route("/account/password", post(account::change_password))
        .route(
            "/users",
            get(user_admin::list_users).post(user_admin::invite_user),
        )
        .route(
            "/users/accept-invitation",
            post(user_admin::accept_invitation),
        )
        .route("/users/{user_id}", patch(user_admin::update_user))
        .route(
            "/users/{user_id}/resend-invitation",
            post(user_admin::resend_invitation),
        )
        .route(
            "/users/{user_id}/deactivate",
            post(user_admin::deactivate_user),
        )
        .route("/users/{user_id}/activate", post(user_admin::activate_user))
        .route(
            "/ai/settings",
            get(ai::get_settings).put(ai::update_settings),
        )
        .route("/ai/status", get(ai::get_status))
        .route("/ai/settings/test", post(ai::test_connection))
        .route(
            "/ai/models",
            get(ai::list_models).post(ai::list_draft_models),
        )
        .route("/ai/diff-summary", post(ai::diff_summary))
        .route("/ai/diff-followup", post(ai::diff_followup))
        .route(
            "/settings/impact-ai",
            get(configuration::get_impact_ai).put(configuration::update_impact_ai),
        )
        .route(
            "/settings/smtp",
            get(configuration::get_smtp).put(configuration::update_smtp),
        )
        .route("/settings/smtp/test", post(configuration::test_smtp))
        .route(
            "/settings/alert-channels",
            get(alerts::list).post(alerts::create),
        )
        .route(
            "/settings/alert-channels/{channel_id}",
            put(alerts::update).delete(alerts::delete),
        )
        .route(
            "/settings/alert-channels/{channel_id}/test",
            post(alerts::test),
        )
        .route(
            "/settings/alert-channels/{channel_id}/deliveries",
            get(alerts::deliveries),
        )
        .route(
            "/settings/freeze-windows",
            get(freeze::list).post(freeze::create),
        )
        .route(
            "/settings/freeze-windows/{window_id}",
            put(freeze::update).delete(freeze::delete),
        )
        .route(
            "/organizations/{organization_id}/freeze-windows",
            get(freeze::of_organization),
        )
        .route("/settings/git-mirrors", get(git_mirror::list))
        .route(
            "/organizations/{organization_id}/git-mirror",
            put(git_mirror::update).delete(git_mirror::delete),
        )
        .route(
            "/organizations/{organization_id}/git-mirror/sync",
            post(git_mirror::sync),
        )
        .route(
            "/settings/mcp-tokens",
            get(mcp_tokens::list).post(mcp_tokens::create),
        )
        .route(
            "/settings/mcp-tokens/{token_id}",
            delete(mcp_tokens::delete),
        )
        .route(
            "/organizations/{organization_id}/notifications",
            get(notifications::list),
        )
        .route(
            "/organizations/{organization_id}/notifications/unread-count",
            get(notifications::unread_count),
        )
        .route(
            "/organizations/{organization_id}/notifications/read-all",
            post(notifications::read_all),
        )
        .route(
            "/organizations/{organization_id}/notifications/{notification_id}/read",
            post(notifications::read_one),
        )
        .route(
            "/organizations/{organization_id}/change-groups",
            get(change_groups::list),
        )
        .route(
            "/organizations/{organization_id}/change-groups/{change_group_id}",
            get(change_groups::detail),
        )
        .route(
            "/organizations/{organization_id}/change-groups/{change_group_id}/guardian",
            get(change_groups::guardian_investigation),
        )
        .route(
            "/organizations/{organization_id}/change-groups/{change_group_id}/guardian/runs/{run_id}",
            get(change_groups::guardian_run),
        )
        .route(
            "/organizations/{organization_id}/outages",
            get(outages::list),
        )
        .route(
            "/organizations/{organization_id}/outages/{change_group_id}",
            get(outages::detail),
        )
        .route(
            "/organizations/{organization_id}/outages/{change_group_id}/feedback",
            put(outages::give_feedback).delete(outages::withdraw_feedback),
        )
        .route(
            "/organizations/{organization_id}/policy",
            get(policy::read),
        )
        .route(
            "/organizations/{organization_id}/policy/evaluate",
            post(policy::evaluate),
        )
        .route(
            "/organizations/{organization_id}/policy/rules/{rule_id}",
            put(policy::set_rule),
        )
        .route(
            "/organizations/{organization_id}/policy/findings/{finding_id}/acceptance",
            put(policy::accept).delete(policy::reopen),
        )
        .route(
            "/organizations/{organization_id}/search",
            get(search::search),
        )
        .route(
            "/organizations/{organization_id}/overview",
            get(overview::overview),
        )
        .route(
            "/organizations/{organization_id}/snapshots",
            get(snapshots::list).post(snapshots::trigger),
        )
        .route(
            "/organizations/{organization_id}/approvals",
            get(approvals::list).post(approvals::request),
        )
        .route(
            "/organizations/{organization_id}/approvals/{approval_id}",
            get(approvals::detail),
        )
        .route(
            "/organizations/{organization_id}/approvals/{approval_id}/approve",
            post(approvals::approve),
        )
        .route(
            "/organizations/{organization_id}/approvals/{approval_id}/reject",
            post(approvals::reject),
        )
        .route(
            "/organizations/{organization_id}/restores",
            get(restores::list),
        )
        .route(
            "/organizations/{organization_id}/restores/targets",
            get(restores::targets),
        )
        .route(
            "/organizations/{organization_id}/restores/bundles",
            post(bundles::create).get(bundles::named_detail),
        )
        .route(
            "/organizations/{organization_id}/restores/bundles/preview",
            post(bundles::preview),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}",
            get(restores::detail),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}/dismissal",
            post(restores::dismiss).delete(restores::undismiss),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}/verification",
            get(restores::verification),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}/execute",
            post(restore_execution::execute),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}/prepare",
            post(restore_execution::prepare),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}/compensation",
            post(restore_execution::create_compensation),
        )
        .route(
            "/organizations/{organization_id}/restores/{operation_id}/compensation/execute",
            post(restore_execution::execute_compensation),
        )
        .route(
            "/organizations/{organization_id}/point-in-time/markers",
            get(point_in_time::markers),
        )
        .route(
            "/organizations/{organization_id}/point-in-time/mode",
            get(point_in_time::mode),
        )
        .route(
            "/organizations/{organization_id}/point-in-time/state",
            get(point_in_time::state_at),
        )
        .route(
            "/organizations/{organization_id}/point-in-time/objects/{logical_object_id}",
            get(point_in_time::object_at),
        )
        .route("/organizations/{organization_id}/diff", get(diff::compare))
        .route("/organizations/{organization_id}/diff/raw", get(diff::raw))
        .route(
            "/organizations/{organization_id}/diff/export",
            get(diff::export),
        )
        .route(
            "/organizations/{organization_id}/objects",
            get(history::list),
        )
        .route(
            "/organizations/{organization_id}/objects/facets",
            get(history::facets),
        )
        .route(
            "/organizations/{organization_id}/objects/{logical_object_id}",
            get(history::get),
        )
        .route(
            "/organizations/{organization_id}/objects/{logical_object_id}/versions",
            get(history::versions),
        )
        .route("/system/health", get(health::system_health))
        .route("/account/sessions", get(account::list_sessions))
        .route(
            "/account/sessions/revoke-others",
            post(account::revoke_other_sessions),
        )
        .route(
            "/account/sessions/{session_id}",
            delete(account::revoke_session),
        )
        .route("/account/totp/enroll", post(account::enroll_totp))
        .route("/account/totp/confirm", post(account::confirm_totp))
        .route("/account/mfa/step-up", post(account::step_up))
        .route("/account/totp", delete(account::disable_totp))
        .route(
            "/account/totp/recovery-codes",
            post(account::regenerate_recovery_codes),
        )
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .route_layer(axum::middleware::from_fn(crate::metrics::track))
        .with_state(state.clone());
    let mcp = crate::mcp::McpState::new(state.clone(), api.clone());
    let mut app = Router::new().nest(&prefix, api);
    if let Some(dir) = &state.settings.static_dir {
        // Like the nginx front end: a file if it exists, otherwise the application shell for client-side routes.
        let index = dir.join("index.html");
        app = app.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
    } else {
        app = app.fallback(not_found);
    }
    let origins: crate::api::cors::Origins = Arc::new(state.settings.cors_origins.clone());
    let guarded: Arc<str> = Arc::from(state.settings.api_v1_prefix.as_str());
    // Innermost first: the historical-write guard answers before routing, CORS wraps everything as Starlette's
    // middleware does, and compression sees the final response.
    // `Router::layer` wraps each route inside the point where axum adds `Allow`, so the rewrite wraps the router
    // as a whole.
    let app = tower::Layer::layer(&axum::middleware::map_response(first_allowed_method), app);
    Router::new()
        .route("/metrics", get(crate::metrics::metrics))
        .with_state(state.clone())
        .merge(
            Router::new()
                .route(
                    "/mcp",
                    post(crate::mcp::endpoint)
                        .get(crate::mcp::not_allowed)
                        .delete(crate::mcp::not_allowed),
                )
                .with_state(mcp),
        )
        .fallback_service(app)
        .layer(axum::middleware::from_fn_with_state(
            guarded,
            crate::api::historical_guard,
        ))
        .layer(axum::middleware::from_fn_with_state(
            origins,
            crate::api::cors::cors,
        ))
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(crate::forwarded::Trusted::parse(
                &state.settings.forwarded_allow_ips,
            )),
            crate::forwarded::client_address,
        ))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
}

/// Starlette answers a wrong method with the methods of the first route declared for the path, and FastAPI's routes
/// do not add `HEAD`; routes here are declared in Python's order, so that is the first method axum lists.
async fn first_allowed_method(mut response: Response) -> Response {
    if response.status() == StatusCode::METHOD_NOT_ALLOWED
        && let Some(first) = response
            .headers()
            .get(header::ALLOW)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').map(str::trim).find(|m| *m != "HEAD"))
            .map(str::to_string)
        && let Ok(value) = axum::http::HeaderValue::from_str(&first)
    {
        response.headers_mut().insert(header::ALLOW, value);
    }
    response
}

async fn method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "detail": "Method Not Allowed" })),
    )
        .into_response()
}

/// `GET /api/v1/health`: process liveness, no dependency calls.
async fn health(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(
        json!({ "status": "ok", "name": state.settings.app_name, "version": env!("CARGO_PKG_VERSION") }),
    )
}

/// `GET /api/v1/ready`: 503 until the database is initialized.
async fn ready(State(state): State<AppState>) -> Response {
    if state.ready.load(Ordering::Acquire) {
        Json(json!({ "status": "ready" })).into_response()
    } else {
        detail(StatusCode::SERVICE_UNAVAILABLE, "Database is not ready")
    }
}

async fn not_found() -> Response {
    detail(StatusCode::NOT_FOUND, "Not Found")
}

/// An error body in FastAPI's shape, `{"detail": "..."}`.
pub fn detail(status: StatusCode, message: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "detail": message })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app(ready: bool, static_dir: Option<std::path::PathBuf>) -> Router {
        let mut settings = Settings::from_lookup(|_| None).unwrap();
        settings.static_dir = static_dir;
        router(AppState {
            settings: Arc::new(settings),
            ready: Arc::new(AtomicBool::new(ready)),
            services: None,
        })
    }

    async fn get(app: Router, path: &str, gzip: bool) -> (StatusCode, Option<String>, Vec<u8>) {
        let mut request = Request::get(path);
        if gzip {
            request = request.header("accept-encoding", "gzip");
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let encoding = response
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, encoding, body)
    }

    #[tokio::test]
    async fn health_and_readiness_match_the_python_responses() {
        let (status, _, body) = get(app(false, None), "/api/v1/health", false).await;
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (status, body["status"].as_str(), body["name"].as_str()),
            (StatusCode::OK, Some("ok"), Some("Mist Config Guardian"))
        );
        let (status, _, body) = get(app(false, None), "/api/v1/ready", false).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                br#"{"detail":"Database is not ready"}"#.to_vec()
            )
        );
        let (status, _, body) = get(app(true, None), "/api/v1/ready", false).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, br#"{"status":"ready"}"#.to_vec())
        );
        let (status, _, body) = get(app(true, None), "/api/v1/nope", false).await;
        assert_eq!(
            (status, body),
            (StatusCode::NOT_FOUND, br#"{"detail":"Not Found"}"#.to_vec())
        );
    }

    #[tokio::test]
    async fn serves_the_web_application_with_client_side_routes_and_compression() {
        let dir = std::env::temp_dir().join(format!("guardian-static-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "<html>shell</html>").unwrap();
        std::fs::write(dir.join("main.js"), "console.log('x');".repeat(200)).unwrap();
        let (status, _, body) = get(app(true, Some(dir.clone())), "/changes/123", false).await;
        assert_eq!(
            (status, body),
            (StatusCode::OK, b"<html>shell</html>".to_vec())
        );
        let (status, encoding, body) = get(app(true, Some(dir.clone())), "/main.js", true).await;
        assert_eq!(
            (status, encoding.as_deref()),
            (StatusCode::OK, Some("gzip"))
        );
        assert!(body.len() < 3400 / 4, "compressed {} bytes", body.len());
        let (status, _, _) = get(app(true, Some(dir.clone())), "/api/v1/nope", false).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "API paths never fall through to the shell"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
