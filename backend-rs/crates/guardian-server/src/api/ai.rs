//! AI assistance (`api/routes/ai.py`): read and save the provider, check it and list its models, and the summary
//! of a comparison and the answers to questions about it.
//!
//! A test of the saved provider is recorded on the settings document with what its structured-output probe proved;
//! a test of a draft is recorded nowhere but the request audit, because a draft is not saved. Every outbound
//! request gets its own audit row.

use super::configuration::{administrator, get_or_create, last_four, seal, write_fields};
use super::validate::{Body, Model, parse_body};
use super::{Administrator, ApiError, ApiResult, Viewer, iso, iso_opt, services};
use crate::ai_assist::{self, AssistError, Subject};
use crate::ai_settings::{
    self, ConfigurationError, Draft, capability_detail, check_provider, draft_runtime,
    names_saved_provider, probe_structured_output, structured_output_mode,
};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::FromRequestParts;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::{Bson, DateTime, Document};
use guardian_core::ai_evidence::DISCLAIMER;
use guardian_core::capture::py_strip;
use guardian_core::diffing::{MAX_ENTRIES, diff_configurations};
use guardian_core::vault::AI_PROVIDER_KEY_CONTEXT;
use guardian_store::documents::application::ApplicationConfiguration;
use serde_json::{Value, json};

/// A stored setting that cannot be used: 409, as the test and model routes answer it.
fn conflict(error: ConfigurationError) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, error.0)
}

/// `AiSettingsResponse`: the key reduced to whether it is set and its last four characters, and the structured
/// output record reduced to its mode, whether it still fits, and when it was proved.
fn settings_response(configuration: &ApplicationConfiguration) -> Value {
    let structured_output = configuration
        .impact_ai_structured_output
        .as_ref()
        .map(|record| {
            json!({
                "mode": record.mode.as_str(),
                "matches_fingerprint": structured_output_mode(configuration).is_some(),
                "tested_at": iso(record.tested_at),
            })
        });
    json!({
        "enabled": configuration.impact_ai_enabled,
        "base_url": configuration.impact_ai_base_url,
        "model": configuration.impact_ai_model,
        "api_key_set": configuration.encrypted_impact_ai_api_key.is_some(),
        "api_key_last_four": configuration.impact_ai_api_key_last_four,
        "max_response_tokens": configuration.impact_ai_max_response_tokens,
        "automatic_summaries": configuration.impact_ai_automatic_summaries,
        "decision_enabled": configuration.impact_ai_decision_enabled,
        "decision_url": configuration.impact_ai_decision_url,
        "last_test_at": iso_opt(configuration.impact_ai_last_test_at),
        "last_test_ok": configuration.impact_ai_last_test_ok,
        "last_test_detail": configuration.impact_ai_last_test_detail,
        "structured_output": structured_output,
    })
}

/// `_check_header_safe`: printable ASCII only, so the key can be sent in a header as typed.
fn header_safe(model: &mut Model, api_key: Option<&String>) -> bool {
    if let Some(key) = api_key
        && !key.chars().all(|c| (' '..='~').contains(&c))
    {
        model.model_error("The API key must contain only printable ASCII characters");
        return false;
    }
    true
}

/// A key of only whitespace counts as none.
fn blank_to_none(api_key: Option<String>) -> Option<String> {
    api_key.filter(|key| !py_strip(key).is_empty())
}

fn web_url(base_url: &str) -> bool {
    base_url.starts_with("http://") || base_url.starts_with("https://")
}

/// `AiSettingsUpdate`, its model validator included.
struct SettingsUpdate {
    enabled: bool,
    base_url: String,
    model: String,
    api_key: Option<String>,
    clear_api_key: bool,
    max_response_tokens: i64,
    automatic_summaries: bool,
    decision_enabled: bool,
    decision_url: String,
}

fn settings_update(model: &mut Model) -> Option<SettingsUpdate> {
    let enabled = model.boolean("enabled", false);
    let base_url = model.defaulted_string("base_url", "", 0, 2048);
    let ai_model = model.defaulted_string("model", "", 0, 255);
    let api_key = model.optional_secret("api_key", 0, 4096);
    let clear_api_key = model.boolean("clear_api_key", false);
    let max_response_tokens = model.integer("max_response_tokens", 1500, 256, 32_000);
    let automatic_summaries = model.boolean("automatic_summaries", false);
    let decision_enabled = model.boolean("decision_enabled", false);
    let decision_url = model.defaulted_string("decision_url", "", 0, 2048);
    if !model.fields_valid() {
        return None;
    }
    let update = SettingsUpdate {
        enabled: enabled?,
        base_url: py_strip(&base_url?).trim_end_matches('/').to_string(),
        model: py_strip(&ai_model?).to_string(),
        api_key: blank_to_none(api_key?),
        clear_api_key: clear_api_key?,
        max_response_tokens: max_response_tokens?,
        automatic_summaries: automatic_summaries?,
        decision_enabled: decision_enabled?,
        decision_url: py_strip(&decision_url?).trim_end_matches('/').to_string(),
    };
    if update.enabled && (update.base_url.is_empty() || update.model.is_empty()) {
        model.model_error("AI base URL and model are required when AI assistance is enabled");
        return None;
    }
    if !update.base_url.is_empty() && !web_url(&update.base_url) {
        model.model_error("AI base URL must use HTTP or HTTPS");
        return None;
    }
    if !update.decision_url.is_empty() && !web_url(&update.decision_url) {
        model.model_error("Decision model URL must use HTTP or HTTPS");
        return None;
    }
    if update.decision_enabled && update.decision_url.is_empty() && update.base_url.is_empty() {
        model.model_error("The decision model needs a URL or the AI base URL");
        return None;
    }
    if update.api_key.is_some() && update.clear_api_key {
        model.model_error("An API key cannot be replaced and cleared in the same request");
        return None;
    }
    header_safe(model, update.api_key.as_ref()).then_some(update)
}

/// `AiProviderDraft`, its model validator included: an endpoint is required, a model is not, so that models can
/// be listed before one is chosen.
fn draft(model: &mut Model) -> Option<Draft> {
    let base_url = model.string("base_url", 0, 2048);
    let ai_model = model.defaulted_string("model", "", 0, 255);
    let api_key = model.optional_secret("api_key", 0, 4096);
    if !model.fields_valid() {
        return None;
    }
    let draft = Draft {
        base_url: py_strip(&base_url?).trim_end_matches('/').to_string(),
        model: py_strip(&ai_model?).to_string(),
        api_key: api_key?,
    };
    if !web_url(&draft.base_url) {
        model.model_error("AI base URL must use HTTP or HTTPS");
        return None;
    }
    let draft = Draft {
        api_key: blank_to_none(draft.api_key),
        ..draft
    };
    header_safe(model, draft.api_key.as_ref()).then_some(draft)
}

/// A request body that must be a draft.
fn required_draft(body: &Body) -> ApiResult<Draft> {
    let mut model = Model::body(body);
    let draft = draft(&mut model);
    model.finish()?;
    Ok(draft.expect("a valid model yields its fields"))
}

/// `GET /ai/settings`.
pub async fn get_settings(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    Ok(Json(settings_response(
        &get_or_create(&services.store).await?,
    )))
}

/// `GET /ai/status`: whether AI assistance and automatic summaries are on, for every role, and nothing about the
/// provider.
pub async fn get_status(
    State(state): State<AppState>,
    super::Authorized(_current): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let configuration = get_or_create(&services.store).await?;
    Ok(Json(json!({
        "enabled": configuration.impact_ai_enabled,
        "automatic_summaries": configuration.impact_ai_automatic_summaries,
    })))
}

/// `PUT /ai/settings`: save the provider, keeping the stored key when none is sent.
pub async fn update_settings(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let update = settings_update(&mut model);
    model.finish()?;
    let update = update.expect("a valid model yields its fields");
    let services = services(&state)?;
    let store = &services.store;
    let mut configuration = get_or_create(store).await?;
    let mut fields = Document::new();
    if let Some(key) = &update.api_key {
        fields.insert(
            "encrypted_impact_ai_api_key",
            seal(&services.vault, key, AI_PROVIDER_KEY_CONTEXT)?,
        );
        fields.insert("impact_ai_api_key_last_four", last_four(key));
    } else if update.clear_api_key {
        fields.insert("encrypted_impact_ai_api_key", Bson::Null);
        fields.insert("impact_ai_api_key_last_four", Bson::Null);
    }
    fields.insert("impact_ai_enabled", update.enabled);
    fields.insert("impact_ai_base_url", update.base_url);
    fields.insert("impact_ai_model", update.model);
    fields.insert("impact_ai_max_response_tokens", update.max_response_tokens);
    fields.insert("impact_ai_automatic_summaries", update.automatic_summaries);
    fields.insert("impact_ai_decision_enabled", update.decision_enabled);
    fields.insert("impact_ai_decision_url", update.decision_url);
    write_fields(store, &mut configuration, fields).await?;
    Ok(Json(settings_response(&configuration)))
}

/// `POST /ai/settings/test`: check a draft, or check the saved provider and its structured output and record both.
pub async fn test_connection(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let requested = match &body {
        Body::Missing | Body::Json(Value::Null) => None,
        body => Some(required_draft(body)?),
    };
    let services = services(&state)?;
    let store = &services.store;
    let mut configuration = get_or_create(store).await?;
    // The settings page always sends its form, so an unedited one is how the saved provider is tested, and that
    // test probes and records exactly as a request without a body does.
    let draft = requested.filter(|d| !names_saved_provider(&configuration, d));
    let runtime = match &draft {
        Some(draft) => draft_runtime(&configuration, &services.vault, draft),
        None => ai_settings::runtime(&configuration, &state.settings, &services.vault, true),
    }
    .map_err(conflict)?;
    let provider = runtime.provider(&state.settings);
    let mut audits = Vec::new();
    let (ok, mut detail) = check_provider(&provider, &runtime, &mut audits).await;
    let mut probed = None;
    if ok && !runtime.model.is_empty() && draft.is_none() {
        // A draft is not saved, so a record for it could never be matched to a saved provider.
        probed = Some(probe_structured_output(&provider, &runtime, &mut audits).await);
    }
    if let Some(capability) = &probed {
        detail = format!("{detail} {}", capability_detail(capability.as_ref()));
    }
    let checked_at = DateTime::now();
    if draft.is_none() {
        let mut fields = Document::new();
        fields.insert("impact_ai_last_test_at", checked_at);
        fields.insert("impact_ai_last_test_ok", ok);
        fields.insert("impact_ai_last_test_detail", &detail);
        if let Some(capability) = &probed {
            // The probe is the authoritative record: when neither format validates, nothing is kept.
            let record = match capability {
                Some(capability) => Bson::Document(bson::to_document(capability)?),
                None => Bson::Null,
            };
            fields.insert("impact_ai_structured_output", record);
        }
        write_fields(store, &mut configuration, fields).await?;
    }
    for audit in audits {
        ai_settings::record(store, audit).await?;
    }
    Ok(Json(json!({
        "ok": ok,
        "detail": detail,
        "checked_at": iso(checked_at),
    })))
}

/// The models a runtime's provider advertises, as `AiModelListResponse`.
async fn models_of(state: &AppState, runtime: &ai_settings::Runtime) -> ApiResult<Json<Value>> {
    let models = runtime
        .provider(&state.settings)
        .list_models()
        .await
        .map_err(|error| ApiError::new(StatusCode::BAD_GATEWAY, error.0))?;
    let items: Vec<Value> = models
        .into_iter()
        .map(|model| {
            json!({
                "id": model.id,
                "owned_by": model.owned_by,
                "context_window": model.context_window,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

/// `GET /ai/models`: the models the saved provider advertises; no model needs to be chosen yet.
pub async fn list_models(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let configuration = get_or_create(&services.store).await?;
    let runtime = ai_settings::runtime(&configuration, &state.settings, &services.vault, false)
        .map_err(conflict)?;
    models_of(&state, &runtime).await
}

/// `POST /ai/models`: the models a draft provider advertises, before anything is saved.
pub async fn list_draft_models(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let draft = required_draft(&body)?;
    let services = services(&state)?;
    let configuration = get_or_create(&services.store).await?;
    let runtime = draft_runtime(&configuration, &services.vault, &draft).map_err(conflict)?;
    models_of(&state, &runtime).await
}

/// `QUESTION_MAX_LENGTH`.
const QUESTION_MAX_LENGTH: usize = 500;

/// 409 when assistance is unavailable; 502 when the evidence is refused or the provider fails.
fn assist_error(error: AssistError) -> ApiError {
    match error {
        AssistError::Unavailable(message) => ApiError::new(StatusCode::CONFLICT, message),
        AssistError::Evidence(message) | AssistError::Provider(message) => {
            ApiError::new(StatusCode::BAD_GATEWAY, message)
        }
    }
}

/// The comparison a request names (`DiffSummaryRequest` and `DiffFollowupRequest`), its two versions loaded and
/// compared as the diff page shows them.
async fn compared(
    state: &AppState,
    subject: Subject,
) -> ApiResult<guardian_core::diffing::ConfigurationDiff> {
    let services = services(state)?;
    let (before, after) = super::diff::version_pair(
        &services.store,
        subject.organization_id,
        subject.from_version_id,
        subject.to_version_id,
    )
    .await?;
    Ok(diff_configurations(
        &before.configuration,
        &after.configuration,
        true,
        None,
        MAX_ENTRIES,
    ))
}

/// The body's comparison and the viewer who asks, validated in FastAPI's order: the JSON first, then the viewer,
/// then the fields.
async fn subject_of<T>(
    state: &AppState,
    parts: &mut Parts,
    body: &Bytes,
    extra: impl FnOnce(&mut Model) -> Option<T>,
) -> ApiResult<(Subject, T)> {
    let body = parse_body(&parts.headers, body)?;
    let super::Authorized(viewer) = Viewer::from_request_parts(parts, state).await?;
    let mut model = Model::body(&body);
    let organization_id = model.object_id("organization_id");
    let from_version_id = model.object_id("from_version_id");
    let to_version_id = model.object_id("to_version_id");
    let extra = extra(&mut model);
    model.finish()?;
    let (Some(organization_id), Some(from_version_id), Some(to_version_id), Some(extra)) =
        (organization_id, from_version_id, to_version_id, extra)
    else {
        unreachable!("a valid model yields its fields")
    };
    let subject = Subject {
        organization_id,
        from_version_id,
        to_version_id,
        user_id: Some(viewer.user.id),
    };
    Ok((subject, extra))
}

fn context<'a>(state: &'a AppState, services: &'a crate::http::Services) -> ai_assist::Context<'a> {
    ai_assist::Context {
        store: &services.store,
        vault: &services.vault,
        settings: &state.settings,
        cache: &services.ai_summaries,
    }
}

/// `POST /ai/diff-summary`: a summary of one comparison from its redacted evidence, reused for fifteen minutes.
pub async fn diff_summary(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let (subject, regenerate) = subject_of(&state, &mut parts, &body, |model| {
        model.boolean("regenerate", false)
    })
    .await?;
    let diff = compared(&state, subject).await?;
    let services = services(&state)?;
    let summary = ai_assist::summarize(&context(&state, &services), &diff, &subject, regenerate)
        .await?
        .map_err(assist_error)?;
    Ok(Json(json!({
        "summary": summary.summary,
        "model": summary.model,
        "generated_at": iso(summary.generated_at),
        "cards": summary.cards,
        "duration_ms": summary.duration_ms,
        "cached": summary.cached,
        "disclaimer": DISCLAIMER,
    })))
}

/// `POST /ai/diff-followup`: one question answered against one fixed comparison.
pub async fn diff_followup(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let (subject, question) = subject_of(&state, &mut parts, &body, |model| {
        model.string("question", 3, QUESTION_MAX_LENGTH)
    })
    .await?;
    let diff = compared(&state, subject).await?;
    let services = services(&state)?;
    let answer = ai_assist::answer(&context(&state, &services), &diff, &subject, &question)
        .await?
        .map_err(assist_error)?;
    Ok(Json(json!({
        "question": answer.question,
        "answer": answer.answer,
        "model": answer.model,
        "generated_at": iso(answer.generated_at),
        "duration_ms": answer.duration_ms,
        "disclaimer": DISCLAIMER,
    })))
}
