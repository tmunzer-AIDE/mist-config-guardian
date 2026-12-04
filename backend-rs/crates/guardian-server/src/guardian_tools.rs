//! `GuardianTools` (`services/guardian.py`): one attempt's external collaborators, built per attempt.
//!
//! Nothing that fails here fails the attempt. A token that cannot be read leaves no transport, so every rule read
//! fails as its own gap; unreadable provider settings, a missing runtime, endpoint or proved capability, or an MCP
//! endpoint or provider that cannot be opened skip the agent with the reason, and the rule plug-ins still run.

use crate::ai_provider::{Message, Provider, ResponseFormat};
use crate::ai_settings::enabled_runtime;
use crate::capture::service_token;
use crate::config::Settings;
use crate::mist::region_base_url;
use crate::mist_mcp::{GuardianMcpTransport, MistMcpClient};
use crate::mist_rules::MistRuleTransport;
use guardian_core::agent_schema::{ACTION_SCHEMA, ACTION_SCHEMA_NAME, ACTION_SCHEMA_STRICT};
use guardian_core::guardian::agent::{ModelClient, ModelError, NO_RUNTIME, availability};
use guardian_core::guardian::attempt::AttemptTools;
use guardian_core::guardian::contracts::MAX_REASON_CHARS;
use guardian_core::guardian::payloads::redact_text;
use guardian_core::guardian::reader::{BoxFuture, CALL_TIMEOUT_CEILING, MAX_TRANSPORT_BYTES};
use guardian_core::guardian::second_opinion::DecisionClient;
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::application::StructuredOutputMode;
use guardian_store::documents::organization::Organization;
use std::time::Duration;

pub const TOKEN_UNAVAILABLE: &str = "The organization's service token could not be read: {detail}";
pub const SETTINGS_UNAVAILABLE: &str = "The AI provider settings could not be read: {detail}";
pub const AGENT_UNAVAILABLE: &str =
    "The Mist MCP endpoint or the AI provider could not be opened: {detail}";

/// `_unavailable`: a collaborator the attempt could not build, as the agent's skip reason, never quoting a secret.
pub fn unavailable(reason: &str, detail: &str, secrets: &[String]) -> String {
    redact_text(
        &reason.replace("{detail}", detail),
        secrets,
        MAX_REASON_CHARS,
    )
}

/// `GuardianModelClient`: one turn of the agent conversation, in the structured-output mode the probe proved.
pub struct GuardianModelClient {
    provider: Provider,
    format: ResponseFormat,
}

impl GuardianModelClient {
    pub fn new(provider: Provider, mode: StructuredOutputMode) -> Self {
        let format = match mode {
            StructuredOutputMode::JsonSchema => ResponseFormat::JsonSchema {
                name: ACTION_SCHEMA_NAME.into(),
                schema: serde_json::from_str(ACTION_SCHEMA).expect("the action schema is JSON"),
                strict: ACTION_SCHEMA_STRICT,
            },
            _ => ResponseFormat::JsonObject,
        };
        Self { provider, format }
    }
}

impl ModelClient for GuardianModelClient {
    fn complete<'a>(
        &'a self,
        system: &'a str,
        user: &'a str,
    ) -> BoxFuture<'a, Result<String, ModelError>> {
        Box::pin(async move {
            let messages = [Message::new("system", system), Message::new("user", user)];
            self.provider
                .complete(&messages, None, &self.format)
                .await
                .map(|completion| completion.content)
                .map_err(|error| ModelError(error.0))
        })
    }
}

/// `DecisionClient` on the decision server: one request per second opinion.
pub struct GuardianDecisionClient {
    provider: Provider,
}

impl GuardianDecisionClient {
    pub fn new(provider: Provider) -> Self {
        Self { provider }
    }
}

impl DecisionClient for GuardianDecisionClient {
    fn decide<'a>(
        &'a self,
        request: &'a serde_json::Value,
        timeout: f64,
    ) -> BoxFuture<'a, Result<serde_json::Value, ModelError>> {
        Box::pin(async move {
            self.provider
                .decide(request, Duration::from_secs_f64(timeout.max(0.0)))
                .await
                .map_err(|error| ModelError(error.0))
        })
    }
}

/// The host of a region's API, which the MCP endpoint is told to read from.
fn cloud_host(organization: &Organization) -> String {
    let base = region_base_url(organization.cloud_region);
    reqwest::Url::parse(base)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default()
}

/// Build one attempt's tools. `rule_base_url` replaces the region host for the rule reads, for tests.
pub async fn guardian_tools(
    store: &Store,
    settings: &Settings,
    vault: &Vault,
    organization: Option<&Organization>,
    rule_base_url: Option<&str>,
) -> AttemptTools<'static> {
    let Some(organization) = organization else {
        return AttemptTools::none(NO_RUNTIME);
    };
    let token = match service_token(store, vault, organization).await {
        Ok(token) => token,
        Err(error) => {
            let detail = if error.message.is_empty() {
                error.kind.to_string()
            } else {
                error.message.clone()
            };
            return AttemptTools::none(unavailable(TOKEN_UNAVAILABLE, &detail, &[]));
        }
    };
    let rule = MistRuleTransport::new(&token, organization.cloud_region, rule_base_url);
    let mut tools = AttemptTools {
        rule_transport: Some(Box::new(rule)),
        secrets: vec![token.clone()],
        ..AttemptTools::default()
    };
    let runtime = match enabled_runtime(store, settings, vault).await {
        Ok(Ok(runtime)) => runtime,
        Ok(Err(error)) => {
            tools.skip_reason = Some(unavailable(SETTINGS_UNAVAILABLE, &error.0, &tools.secrets));
            return tools;
        }
        Err(error) => {
            tools.skip_reason = Some(unavailable(
                SETTINGS_UNAVAILABLE,
                &error.to_string(),
                &tools.secrets,
            ));
            return tools;
        }
    };
    let reason = availability(
        runtime.is_some(),
        !settings.mist_mcp_url.is_empty(),
        runtime
            .as_ref()
            .is_some_and(|runtime| runtime.structured_output.is_some()),
    );
    let (Some(runtime), None) = (runtime, reason) else {
        // The default deployment: no AI runtime, so rule plug-ins alone. The token is still what a reader scrubs.
        tools.skip_reason = reason.map(str::to_string);
        return tools;
    };
    tools.secrets.push(runtime.api_key.clone());
    let opened = tokio::time::timeout(
        Duration::from_secs_f64(CALL_TIMEOUT_CEILING),
        MistMcpClient::connect(
            &settings.mist_mcp_url,
            &token,
            &cloud_host(organization),
            MAX_TRANSPORT_BYTES,
        ),
    )
    .await;
    let client = match opened {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => {
            tools.skip_reason = Some(unavailable(AGENT_UNAVAILABLE, error.code, &tools.secrets));
            return tools;
        }
        Err(_) => {
            tools.skip_reason = Some(unavailable(
                AGENT_UNAVAILABLE,
                "TimeoutError",
                &tools.secrets,
            ));
            return tools;
        }
    };
    let mode = runtime
        .structured_output
        .expect("availability checked the capability");
    tools.mcp_transport = Some(Box::new(GuardianMcpTransport::new(client)));
    tools.model_client = Some(Box::new(GuardianModelClient::new(
        runtime.provider(settings),
        mode,
    )));
    tools.decision_client = runtime
        .decision_provider(settings)
        .map(|provider| Box::new(GuardianDecisionClient::new(provider)) as Box<dyn DecisionClient>);
    tools
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unavailable_reason_never_quotes_a_secret() {
        let reason = unavailable(
            TOKEN_UNAVAILABLE,
            "bad token s3cr3t-value\nnext",
            &["s3cr3t-value".into()],
        );
        assert!(!reason.contains("s3cr3t-value"), "{reason}");
        assert!(!reason.contains('\n'));
        assert!(
            reason.starts_with("The organization's service token could not be read: bad token")
        );
    }
}
