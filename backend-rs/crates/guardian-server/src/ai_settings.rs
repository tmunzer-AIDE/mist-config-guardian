//! The AI provider settings every AI feature runs on (`services/application_configuration.py`, its AI half): the
//! decrypted runtime, the setup-time connection check and structured-output probe, and the request audit.
//!
//! The stored fields keep their Python names (`impact_ai_*`) because both backends read the same document. A key is
//! sealed under `ai-provider-key`; one saved by the older impact-assessment settings, under `impact-ai-api-key`,
//! still opens.

use crate::ai_provider::{Completion, Message, Provider, ResponseFormat};
use crate::config::Settings;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_core::agent_schema::{
    ACTION_SCHEMA, ACTION_SCHEMA_NAME, ACTION_SCHEMA_STRICT, ACTION_SCHEMA_VERSION,
    PROBE_INSTRUCTION, capability_fingerprint, probe_request, validates_as_action,
};
use guardian_core::vault::{AI_PROVIDER_KEY_CONTEXT, Vault};
use guardian_store::Store;
use guardian_store::documents::application::{
    AiPurpose, AiRequestAudit, ApplicationConfiguration, StructuredOutputCapability,
    StructuredOutputMode,
};
use std::time::Instant;

/// The context of a key saved through the older `PUT /settings/impact-ai`.
pub const IMPACT_AI_KEY_CONTEXT: &str = "impact-ai-api-key";
/// `_PROBE_MAX_TOKENS`: the probe asks for one small action.
const PROBE_MAX_TOKENS: i64 = 400;

/// `ApplicationConfigurationError`: stored settings that cannot be used, with a message safe to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigurationError(pub String);

/// `AiRuntimeConfiguration`: the decrypted provider every AI feature uses.
#[derive(Clone, PartialEq, Eq)]
pub struct Runtime {
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    pub max_response_tokens: i64,
    pub automatic_summaries: bool,
    /// The mode the setup-time probe proved for exactly this provider, model and action schema; `None` means the
    /// Guardian agent is skipped rather than guessing.
    pub structured_output: Option<StructuredOutputMode>,
    /// The decision server's base URL when the second opinion is enabled; `None` when it is off.
    pub decision_base_url: Option<String>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    /// `_build_provider`.
    pub fn provider(&self, settings: &Settings) -> Provider {
        Provider::new(
            &self.base_url,
            &self.model,
            &self.api_key,
            settings.ai_request_timeout,
            self.max_response_tokens,
        )
    }

    /// The decision server, on the provider's model and key, when the second opinion is enabled.
    pub fn decision_provider(&self, settings: &Settings) -> Option<Provider> {
        let base_url = self.decision_base_url.as_deref()?;
        Some(Provider::new(
            base_url,
            &self.model,
            &self.api_key,
            settings.ai_request_timeout,
            self.max_response_tokens,
        ))
    }
}

/// The decision server's base URL: the configured one, else the provider's, without a trailing `/decision`.
pub fn decision_base_url(configuration: &ApplicationConfiguration) -> String {
    let configured = configuration
        .impact_ai_decision_url
        .trim()
        .trim_end_matches('/');
    let base = if configured.is_empty() {
        configuration
            .impact_ai_base_url
            .trim()
            .trim_end_matches('/')
    } else {
        configured
    };
    base.strip_suffix("/decision").unwrap_or(base).to_string()
}

/// `AiProviderDraft`, validated: unsaved settings to probe without changing the saved provider.
#[derive(Clone)]
pub struct Draft {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
}

/// `_decrypt_api_key`: the stored key, under either context, or empty when there is none.
pub fn decrypt_api_key(
    vault: &Vault,
    configuration: &ApplicationConfiguration,
) -> Result<String, ConfigurationError> {
    let Some(sealed) = configuration
        .encrypted_impact_ai_api_key
        .as_deref()
        .filter(|s| !s.is_empty())
    else {
        return Ok(String::new());
    };
    [AI_PROVIDER_KEY_CONTEXT, IMPACT_AI_KEY_CONTEXT]
        .into_iter()
        .find_map(|context| vault.decrypt_for_context(sealed, context).ok())
        .ok_or_else(|| {
            ConfigurationError("The stored AI provider API key could not be decrypted".into())
        })
}

/// `structured_output_mode`: the proved mode, but only while the record still fits this provider, model and schema.
pub fn structured_output_mode(
    configuration: &ApplicationConfiguration,
) -> Option<StructuredOutputMode> {
    let record = configuration.impact_ai_structured_output.as_ref()?;
    if record.schema_version != ACTION_SCHEMA_VERSION {
        return None;
    }
    let current = capability_fingerprint(
        &configuration.impact_ai_base_url,
        &configuration.impact_ai_model,
        &record.schema_version,
    );
    (record.fingerprint == current).then_some(record.mode)
}

/// `_runtime`: the saved provider, which needs an endpoint and, unless only models are listed, a model.
pub fn runtime(
    configuration: &ApplicationConfiguration,
    settings: &Settings,
    vault: &Vault,
    require_model: bool,
) -> Result<Runtime, ConfigurationError> {
    if configuration.impact_ai_base_url.is_empty() {
        return Err(ConfigurationError(
            "The AI provider base URL has not been configured".into(),
        ));
    }
    if require_model && configuration.impact_ai_model.is_empty() {
        return Err(ConfigurationError(
            "The AI provider model has not been configured".into(),
        ));
    }
    Ok(Runtime {
        base_url: configuration.impact_ai_base_url.clone(),
        model: configuration.impact_ai_model.clone(),
        api_key: decrypt_api_key(vault, configuration)?,
        max_response_tokens: match configuration.impact_ai_max_response_tokens {
            0 => settings.ai_max_response_tokens,
            tokens => tokens,
        },
        automatic_summaries: configuration.impact_ai_automatic_summaries,
        structured_output: structured_output_mode(configuration),
        decision_base_url: configuration
            .impact_ai_decision_enabled
            .then(|| decision_base_url(configuration)),
    })
}

/// `_draft_runtime`. A draft's endpoint never receives the saved key unless it is the saved endpoint: moving a
/// credential to another server takes the authenticated save.
pub fn draft_runtime(
    configuration: &ApplicationConfiguration,
    vault: &Vault,
    draft: &Draft,
) -> Result<Runtime, ConfigurationError> {
    let api_key = match &draft.api_key {
        Some(key) => key.clone(),
        None if draft.base_url == configuration.impact_ai_base_url.trim_end_matches('/') => {
            decrypt_api_key(vault, configuration)?
        }
        None => String::new(),
    };
    Ok(Runtime {
        base_url: draft.base_url.clone(),
        model: draft.model.clone(),
        api_key,
        max_response_tokens: configuration.impact_ai_max_response_tokens,
        automatic_summaries: false,
        structured_output: None,
        decision_base_url: None,
    })
}

/// `_names_saved_provider`: a draft that is the saved provider unchanged (its endpoint and model, no key of its
/// own), which is how the settings page tests the saved provider.
pub fn names_saved_provider(configuration: &ApplicationConfiguration, draft: &Draft) -> bool {
    draft.api_key.is_none()
        && !draft.model.is_empty()
        && draft.model == configuration.impact_ai_model
        && draft.base_url == configuration.impact_ai_base_url.trim_end_matches('/')
}

/// `ai_runtime`: the saved provider when AI is enabled, for the features that call it.
pub async fn enabled_runtime(
    store: &Store,
    settings: &Settings,
    vault: &Vault,
) -> anyhow::Result<Result<Option<Runtime>, ConfigurationError>> {
    let configuration = store
        .collection::<ApplicationConfiguration>()
        .find_one(doc! { "key": "global" })
        .await?;
    Ok(match configuration {
        Some(configuration) if configuration.impact_ai_enabled => {
            runtime(&configuration, settings, vault, true).map(Some)
        }
        _ => Ok(None),
    })
}

/// `AiRequestRecord`: one outbound provider request. Prompt text is never part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub purpose: AiPurpose,
    pub base_url: String,
    pub model: String,
    pub duration_ms: i64,
    pub succeeded: bool,
    pub organization_id: Option<ObjectId>,
    pub user_id: Option<ObjectId>,
    pub subject_id: Option<String>,
    pub request_tokens: Option<i64>,
    pub response_tokens: Option<i64>,
    pub error: Option<String>,
}

impl AuditRecord {
    /// `_audit`: one row for one request, with its own duration and outcome.
    pub fn of(
        purpose: AiPurpose,
        runtime: &Runtime,
        started: Instant,
        error: Option<String>,
        completion: Option<&Completion>,
    ) -> Self {
        Self {
            purpose,
            base_url: runtime.base_url.clone(),
            model: runtime.model.clone(),
            duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
            succeeded: error.is_none(),
            organization_id: None,
            user_id: None,
            subject_id: None,
            request_tokens: completion.and_then(|c| c.request_tokens),
            response_tokens: completion.and_then(|c| c.response_tokens),
            error,
        }
    }
}

/// `AiAuditRecorder.record`: append the audit row.
pub async fn record(store: &Store, record: AuditRecord) -> anyhow::Result<()> {
    let now = DateTime::now();
    store
        .collection::<AiRequestAudit>()
        .insert_one(AiRequestAudit {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            purpose: record.purpose,
            organization_id: record.organization_id,
            user_id: record.user_id,
            subject_id: record.subject_id,
            base_url: record.base_url,
            model: record.model,
            request_tokens: record.request_tokens,
            response_tokens: record.response_tokens,
            duration_ms: Some(record.duration_ms),
            succeeded: record.succeeded,
            error: record.error,
            redaction_applied: true,
        })
        .await?;
    Ok(())
}

/// `_check_provider`: one request, the completion that proves the model, or the model list when none is chosen.
pub async fn check_provider(
    provider: &Provider,
    runtime: &Runtime,
    audits: &mut Vec<AuditRecord>,
) -> (bool, String) {
    let started = Instant::now();
    let (ok, detail) = if runtime.model.is_empty() {
        match provider.list_models().await {
            Ok(_) => (
                true,
                "Connected. Select a model, then test again to verify completions.".to_string(),
            ),
            Err(error) => (false, error.0),
        }
    } else {
        provider.test_connection().await
    };
    audits.push(AuditRecord::of(
        AiPurpose::ConnectionTest,
        runtime,
        started,
        (!ok).then(|| detail.clone()),
        None,
    ));
    (ok, detail)
}

/// `_probe_structured_output`: ask for Guardian's action schema, then its plain JSON form, and keep the first mode
/// whose answer validates against the schema. Each probe is one request with its own audit row.
pub async fn probe_structured_output(
    provider: &Provider,
    runtime: &Runtime,
    audits: &mut Vec<AuditRecord>,
) -> Option<StructuredOutputCapability> {
    let messages = [
        Message::new("system", PROBE_INSTRUCTION),
        Message::new("user", probe_request()),
    ];
    let formats = [
        (
            StructuredOutputMode::JsonSchema,
            ResponseFormat::JsonSchema {
                name: ACTION_SCHEMA_NAME.into(),
                schema: serde_json::from_str(ACTION_SCHEMA).expect("the action schema is JSON"),
                strict: ACTION_SCHEMA_STRICT,
            },
        ),
        (StructuredOutputMode::JsonObject, ResponseFormat::JsonObject),
    ];
    for (mode, format) in formats {
        let started = Instant::now();
        let completion = match provider
            .complete(&messages, Some(PROBE_MAX_TOKENS), &format)
            .await
        {
            Ok(completion) => completion,
            Err(error) => {
                audits.push(AuditRecord::of(
                    AiPurpose::CapabilityProbe,
                    runtime,
                    started,
                    Some(error.0),
                    None,
                ));
                continue;
            }
        };
        let honored = validates_as_action(&completion.content);
        audits.push(AuditRecord::of(
            AiPurpose::CapabilityProbe,
            runtime,
            started,
            (!honored).then(|| {
                format!(
                    "The provider did not return a valid {} action.",
                    mode.as_str()
                )
            }),
            Some(&completion),
        ));
        if honored {
            return Some(StructuredOutputCapability {
                mode,
                fingerprint: capability_fingerprint(
                    &runtime.base_url,
                    &runtime.model,
                    ACTION_SCHEMA_VERSION,
                ),
                schema_version: ACTION_SCHEMA_VERSION.into(),
                tested_at: DateTime::now(),
            });
        }
    }
    None
}

/// `_capability_detail`.
pub fn capability_detail(capability: Option<&StructuredOutputCapability>) -> String {
    match capability {
        None => "Structured output is unavailable; the Guardian agent will be skipped.".into(),
        Some(capability) => format!("Structured output: {}.", capability.mode.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::Document;

    fn configured(record: Document) -> ApplicationConfiguration {
        bson::from_document(doc! {
            "_id": ObjectId::new(),
            "impact_ai_base_url": "http://ai.test/v1",
            "impact_ai_model": "gpt-test",
            "impact_ai_structured_output": record,
        })
        .unwrap()
    }

    fn record(version: &str, base_url: &str) -> Document {
        doc! {
            "mode": "json_object",
            "fingerprint": capability_fingerprint(base_url, "gpt-test", version),
            "schema_version": version,
            "tested_at": DateTime::now(),
        }
    }

    #[test]
    fn the_decision_server_is_the_provider_unless_one_is_configured() {
        let mut configuration = configured(record(ACTION_SCHEMA_VERSION, "http://ai.test/v1"));
        assert_eq!(decision_base_url(&configuration), "http://ai.test/v1");
        for configured in [
            "http://oracle.test:8000/v1",
            "http://oracle.test:8000/v1/",
            "http://oracle.test:8000/v1/decision",
            " http://oracle.test:8000/v1/decision/ ",
        ] {
            configuration.impact_ai_decision_url = configured.into();
            assert_eq!(
                decision_base_url(&configuration),
                "http://oracle.test:8000/v1"
            );
        }
        let settings = Settings::from_lookup(|_| None).unwrap();
        let vault = Vault::new(&settings.credential_encryption_key);
        let off = runtime(&configuration, &settings, &vault, true).unwrap();
        assert_eq!(off.decision_base_url, None);
        assert!(off.decision_provider(&settings).is_none());
        configuration.impact_ai_decision_enabled = true;
        let on = runtime(&configuration, &settings, &vault, true).unwrap();
        assert_eq!(
            on.decision_base_url.as_deref(),
            Some("http://oracle.test:8000/v1")
        );
        assert!(on.decision_provider(&settings).is_some());
    }

    #[test]
    fn a_record_proved_for_another_schema_or_endpoint_no_longer_applies() {
        let current = configured(record(ACTION_SCHEMA_VERSION, "http://ai.test/v1/"));
        assert_eq!(
            structured_output_mode(&current),
            Some(StructuredOutputMode::JsonObject)
        );
        // Its fingerprint fits the version it names, but that version is not this schema's.
        assert_eq!(
            structured_output_mode(&configured(record("1", "http://ai.test/v1"))),
            None
        );
        assert_eq!(
            structured_output_mode(&configured(record(
                ACTION_SCHEMA_VERSION,
                "http://other.test/v1"
            ))),
            None
        );
    }
}
