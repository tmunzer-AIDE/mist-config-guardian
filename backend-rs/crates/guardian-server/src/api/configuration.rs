//! Administrator-managed application settings (`api/routes/application_configuration.py`,
//! `services/application_configuration.py`): the AI impact provider, the mail server, and its connection test.
//!
//! Every write names its fields, as `_write_fields` does: the SMTP probe can take seconds, and a change made
//! meanwhile to another setting is not this request's to revert.

use super::mail::{self, SMTP_PASSWORD_CONTEXT, Undecryptable, is_loopback_host};
use super::validate::{Choice, Model, parse_body};
use super::{Administrator, ApiError, ApiResult, Authenticated, iso, iso_opt, services};
use crate::capture::is_duplicate_key;
use crate::config::{Environment, Settings};
use crate::http::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::capture::py_strip;
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::application::{
    ApplicationConfiguration, ConfigurationKey, SmtpSecurity,
};
use serde_json::{Value, json};

const IMPACT_AI_KEY_CONTEXT: &str = "impact-ai-api-key";
const SECURITIES: &[&str] = &["starttls", "tls", "none"];

pub(crate) async fn administrator(parts: &mut Parts, state: &AppState) -> ApiResult<Authenticated> {
    Ok(Administrator::from_request_parts(parts, state).await?.0)
}

/// `ApplicationConfigurationError`: a 422 whose detail is the message.
pub(crate) fn refused(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
}

/// `_get_or_create`: the singleton, inserted with every default when there is none yet.
pub(crate) async fn get_or_create(store: &Store) -> ApiResult<ApplicationConfiguration> {
    let collection = store.collection::<ApplicationConfiguration>();
    if let Some(found) = collection.find_one(doc! { "key": "global" }).await? {
        return Ok(found);
    }
    let now = DateTime::now();
    let configuration = ApplicationConfiguration {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        key: ConfigurationKey::Global,
        impact_ai_enabled: false,
        impact_ai_base_url: String::new(),
        impact_ai_model: String::new(),
        encrypted_impact_ai_api_key: None,
        impact_ai_api_key_last_four: None,
        impact_ai_max_response_tokens: 1500,
        impact_ai_automatic_summaries: false,
        impact_ai_last_test_at: None,
        impact_ai_last_test_ok: None,
        impact_ai_last_test_detail: None,
        impact_ai_structured_output: None,
        impact_ai_decision_enabled: false,
        impact_ai_decision_url: String::new(),
        smtp_enabled: false,
        smtp_host: String::new(),
        smtp_port: 587,
        smtp_security: SmtpSecurity::StartTls,
        smtp_username: String::new(),
        encrypted_smtp_password: None,
        smtp_password_last_four: None,
        smtp_from_address: String::new(),
        smtp_from_name: String::new(),
        smtp_last_test_at: None,
        smtp_last_test_ok: None,
        smtp_last_test_detail: None,
    };
    match collection.insert_one(&configuration).await {
        Ok(_) => Ok(configuration),
        Err(error) if is_duplicate_key(&error) => collection
            .find_one(doc! { "key": "global" })
            .await?
            .ok_or_else(|| error.into()),
        Err(error) => Err(error.into()),
    }
}

/// `_write_fields`: a targeted `$set` with `updated_at`, mirrored onto the copy in hand.
pub(crate) async fn write_fields(
    store: &Store,
    configuration: &mut ApplicationConfiguration,
    fields: Document,
) -> ApiResult<()> {
    let now = DateTime::now();
    let mut set = doc! { "updated_at": now };
    set.extend(fields.clone());
    store
        .collection::<ApplicationConfiguration>()
        .update_one(doc! { "_id": configuration.id }, doc! { "$set": set })
        .await?;
    let mut stored = bson::to_document(&*configuration)?;
    stored.extend(fields);
    stored.insert("updated_at", Bson::DateTime(now));
    *configuration = bson::from_document(stored)?;
    Ok(())
}

/// The last four characters of a secret, padded with `*` when it is shorter.
pub(crate) fn last_four(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(4)..].iter().collect();
    format!("{}{tail}", "*".repeat(4 - tail.chars().count()))
}

pub(crate) fn seal(vault: &Vault, secret: &str, context: &str) -> ApiResult<String> {
    vault
        .encrypt_for_context(secret, context)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"))
}

/// `ImpactAiSettingsResponse`.
fn impact_ai_response(configuration: &ApplicationConfiguration) -> Value {
    json!({
        "enabled": configuration.impact_ai_enabled,
        "base_url": configuration.impact_ai_base_url,
        "model": configuration.impact_ai_model,
        "api_key_set": configuration.encrypted_impact_ai_api_key.is_some(),
        "api_key_last_four": configuration.impact_ai_api_key_last_four,
    })
}

/// `SmtpSettingsResponse`: the password reduced to whether it is set and its last four characters.
fn smtp_response(configuration: &ApplicationConfiguration) -> Value {
    json!({
        "enabled": configuration.smtp_enabled,
        "host": configuration.smtp_host,
        "port": configuration.smtp_port,
        "security": configuration.smtp_security.as_str(),
        "username": configuration.smtp_username,
        "password_set": configuration.encrypted_smtp_password.is_some(),
        "password_last_four": configuration.smtp_password_last_four,
        "from_address": configuration.smtp_from_address,
        "from_name": configuration.smtp_from_name,
        "last_test_at": iso_opt(configuration.smtp_last_test_at),
        "last_test_ok": configuration.smtp_last_test_ok,
        "last_test_detail": configuration.smtp_last_test_detail,
    })
}

/// `GET /settings/impact-ai`.
pub async fn get_impact_ai(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    Ok(Json(impact_ai_response(
        &get_or_create(&services.store).await?,
    )))
}

/// `ImpactAiSettingsUpdate`, its model validator included.
struct ImpactAiUpdate {
    enabled: bool,
    base_url: String,
    model: String,
    api_key: Option<String>,
    clear_api_key: bool,
}

fn impact_ai_update(model: &mut Model) -> Option<ImpactAiUpdate> {
    let enabled = model.boolean("enabled", false);
    let base_url = model.defaulted_string("base_url", "", 0, 2048);
    let ai_model = model.defaulted_string("model", "", 0, 255);
    let api_key = model.optional_secret("api_key", 1, 4096);
    let clear_api_key = model.boolean("clear_api_key", false);
    if !model.fields_valid() {
        return None;
    }
    let update = ImpactAiUpdate {
        enabled: enabled?,
        base_url: py_strip(&base_url?).trim_end_matches('/').to_string(),
        model: py_strip(&ai_model?).to_string(),
        api_key: api_key?,
        clear_api_key: clear_api_key?,
    };
    if update.enabled && (update.base_url.is_empty() || update.model.is_empty()) {
        model.model_error("AI base URL and model are required when AI assessment is enabled");
        return None;
    }
    if !update.base_url.is_empty()
        && !(update.base_url.starts_with("http://") || update.base_url.starts_with("https://"))
    {
        model.model_error("AI base URL must use HTTP or HTTPS");
        return None;
    }
    if update.api_key.is_some() && update.clear_api_key {
        model.model_error("An API key cannot be replaced and cleared in the same request");
        return None;
    }
    // `_check_header_safe`: printable ASCII only, so the key can be sent in a header as typed.
    if let Some(key) = &update.api_key
        && !key.chars().all(|c| (' '..='~').contains(&c))
    {
        model.model_error("The API key must contain only printable ASCII characters");
        return None;
    }
    Some(update)
}

/// `PUT /settings/impact-ai`: store the provider, and replace or clear its key.
pub async fn update_impact_ai(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let update = impact_ai_update(&mut model);
    model.finish()?;
    let update = update.expect("a valid model yields its fields");
    let services = services(&state)?;
    let store = &services.store;
    let mut configuration = get_or_create(store).await?;
    let mut fields = Document::new();
    let mut sealed = configuration.encrypted_impact_ai_api_key.is_some();
    if let Some(key) = &update.api_key {
        fields.insert(
            "encrypted_impact_ai_api_key",
            seal(&services.vault, key, IMPACT_AI_KEY_CONTEXT)?,
        );
        fields.insert("impact_ai_api_key_last_four", last_four(key));
        sealed = true;
    } else if update.clear_api_key {
        fields.insert("encrypted_impact_ai_api_key", Bson::Null);
        fields.insert("impact_ai_api_key_last_four", Bson::Null);
        sealed = false;
    }
    if update.enabled && !sealed {
        return Err(refused(
            "An AI provider API key is required before AI assessment can be enabled",
        ));
    }
    fields.insert("impact_ai_enabled", update.enabled);
    fields.insert("impact_ai_base_url", update.base_url);
    fields.insert("impact_ai_model", update.model);
    write_fields(store, &mut configuration, fields).await?;
    Ok(Json(impact_ai_response(&configuration)))
}

/// `GET /settings/smtp`.
pub async fn get_smtp(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    Ok(Json(smtp_response(&get_or_create(&services.store).await?)))
}

/// `SmtpSettingsUpdate`.
struct SmtpUpdate {
    enabled: bool,
    host: String,
    port: i64,
    security: String,
    username: String,
    password: Option<String>,
    clear_password: bool,
    from_address: String,
    from_name: String,
}

fn smtp_update(model: &mut Model) -> Option<SmtpUpdate> {
    let enabled = model.boolean("enabled", false);
    let host = model.defaulted_string("host", "", 0, 255);
    let port = model.integer("port", 587, 1, 65535);
    let security = model.defaulted_choice("security", SECURITIES, Choice::Literal);
    let username = model.defaulted_string("username", "", 0, 255);
    let password = model.optional_secret("password", 0, 1024);
    let clear_password = model.boolean("clear_password", false);
    let from_address = model.defaulted_string("from_address", "", 0, 320);
    let from_name = model.defaulted_string("from_name", "", 0, 120);
    Some(SmtpUpdate {
        enabled: enabled?,
        host: host?,
        port: port?,
        security: security?.unwrap_or_else(|| "starttls".into()),
        username: username?,
        password: password?,
        clear_password: clear_password?,
        from_address: from_address?,
        from_name: from_name?,
    })
}

/// `_validate_smtp`: refuse an enabled configuration that cannot deliver safely.
fn validate_smtp(update: &SmtpUpdate, settings: &Settings) -> ApiResult<()> {
    if py_strip(&update.host).is_empty() {
        return Err(refused("An SMTP host is required to enable email"));
    }
    if py_strip(&update.from_address).is_empty() {
        return Err(refused("A from address is required to enable email"));
    }
    if settings.public_base_url().is_none() {
        return Err(refused(
            "PUBLIC_BASE_URL must be set before enabling email: the application cannot tell which of its \
             origins invitation links should use",
        ));
    }
    if update.security == "none" {
        if !py_strip(&update.username).is_empty() {
            return Err(refused(
                "An unencrypted connection cannot carry a username and password",
            ));
        }
        if settings.environment == Environment::Production
            && !is_loopback_host(py_strip(&update.host))
        {
            return Err(refused(
                "An unencrypted connection is only allowed in production to a literal loopback address such \
                 as 127.0.0.1 or ::1",
            ));
        }
    }
    Ok(())
}

/// `PUT /settings/smtp`: store the mail settings, refusing what cannot deliver safely. A blank password leaves
/// the stored one alone.
pub async fn update_smtp(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let update = smtp_update(&mut model);
    model.finish()?;
    let update = update.expect("a valid model yields its fields");
    // Refused before the singleton is read, so a refusal creates nothing.
    if update.enabled {
        validate_smtp(&update, &state.settings)?;
    }
    let services = services(&state)?;
    let store = &services.store;
    let mut configuration = get_or_create(store).await?;
    let mut sealed: Bson = configuration.encrypted_smtp_password.clone().into();
    let mut four: Bson = configuration.smtp_password_last_four.clone().into();
    match update.password.as_deref() {
        Some(password) if !password.is_empty() => {
            sealed = seal(&services.vault, password, SMTP_PASSWORD_CONTEXT)?.into();
            four = last_four(password).into();
        }
        _ if update.clear_password => {
            sealed = Bson::Null;
            four = Bson::Null;
        }
        _ => {}
    }
    let fields = doc! {
        "smtp_enabled": update.enabled,
        "smtp_host": py_strip(&update.host),
        // Bounded to 1..=65535, so stored as the 32-bit integer PyMongo writes.
        "smtp_port": update.port as i32,
        "smtp_security": &update.security,
        "smtp_username": py_strip(&update.username),
        "encrypted_smtp_password": sealed,
        "smtp_password_last_four": four,
        "smtp_from_address": py_strip(&update.from_address),
        "smtp_from_name": py_strip(&update.from_name),
    };
    write_fields(store, &mut configuration, fields).await?;
    Ok(Json(smtp_response(&configuration)))
}

/// `POST /settings/smtp/test`: probe the stored server without sending anything, and record the outcome.
pub async fn test_smtp(
    State(state): State<AppState>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let mut configuration = get_or_create(store).await?;
    let (ok, detail) = match mail::credentials(store, &state.settings, &services.vault).await? {
        Err(Undecryptable) => (
            false,
            "The stored password could not be decrypted. Enter it again and save.".to_string(),
        ),
        Ok(None) => (false, "Email is not enabled.".to_string()),
        Ok(Some(credentials)) => mail::probe(&credentials).await,
    };
    let checked_at = DateTime::now();
    write_fields(
        store,
        &mut configuration,
        doc! {
            "smtp_last_test_at": checked_at,
            "smtp_last_test_ok": ok,
            "smtp_last_test_detail": &detail,
        },
    )
    .await?;
    Ok(Json(json!({
        "ok": ok,
        "detail": detail,
        "checked_at": iso(checked_at),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_four_characters_are_padded_when_the_secret_is_shorter() {
        assert_eq!(last_four("hunter2"), "ter2");
        assert_eq!(last_four("ab"), "**ab");
        assert_eq!(last_four("päss"), "päss");
    }
}
