//! `models/application_configuration.py`.

use crate::common::{StoredDocument, index, now, py_int, py_int_opt};
use crate::str_enum;
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Structured output mode a provider proved it supports.
    StructuredOutputMode { JsonSchema = "json_schema", JsonObject = "json_object" }
);
str_enum!(
    /// SMTP transport security.
    SmtpSecurity { StartTls = "starttls", Tls = "tls", None = "none" }
);
str_enum!(
    /// What an outbound AI request was for.
    AiPurpose {
        ImpactAssessment = "impact_assessment", DiffSummary = "diff_summary", DiffFollowup = "diff_followup",
        ConnectionTest = "connection_test", CapabilityProbe = "capability_probe",
    }
);
str_enum!(
    /// The singleton key.
    ConfigurationKey { Global = "global" }
);

/// What the setup-time probe proved this provider can produce.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuredOutputCapability {
    pub mode: StructuredOutputMode,
    pub fingerprint: String,
    pub schema_version: String,
    pub tested_at: DateTime,
}

/// Singleton configuration managed by local administrators.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationConfiguration {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    #[serde(default = "global")]
    pub key: ConfigurationKey,
    #[serde(default)]
    pub impact_ai_enabled: bool,
    #[serde(default)]
    pub impact_ai_base_url: String,
    #[serde(default)]
    pub impact_ai_model: String,
    pub encrypted_impact_ai_api_key: Option<String>,
    pub impact_ai_api_key_last_four: Option<String>,
    #[serde(default = "tokens", serialize_with = "py_int")]
    pub impact_ai_max_response_tokens: i64,
    #[serde(default)]
    pub impact_ai_automatic_summaries: bool,
    pub impact_ai_last_test_at: Option<DateTime>,
    pub impact_ai_last_test_ok: Option<bool>,
    pub impact_ai_last_test_detail: Option<String>,
    pub impact_ai_structured_output: Option<StructuredOutputCapability>,
    /// Ask the decision model (a JEV-style `/decision` endpoint) for a second opinion on each Guardian report.
    #[serde(default)]
    pub impact_ai_decision_enabled: bool,
    /// The decision server's base URL; empty means the AI provider's own base URL.
    #[serde(default)]
    pub impact_ai_decision_url: String,
    #[serde(default)]
    pub smtp_enabled: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "port", serialize_with = "py_int")]
    pub smtp_port: i64,
    #[serde(default = "starttls")]
    pub smtp_security: SmtpSecurity,
    #[serde(default)]
    pub smtp_username: String,
    pub encrypted_smtp_password: Option<String>,
    pub smtp_password_last_four: Option<String>,
    #[serde(default)]
    pub smtp_from_address: String,
    #[serde(default)]
    pub smtp_from_name: String,
    pub smtp_last_test_at: Option<DateTime>,
    pub smtp_last_test_ok: Option<bool>,
    pub smtp_last_test_detail: Option<String>,
}

fn global() -> ConfigurationKey {
    ConfigurationKey::Global
}
fn tokens() -> i64 {
    1500
}
fn port() -> i64 {
    587
}
fn starttls() -> SmtpSecurity {
    SmtpSecurity::StartTls
}

impl StoredDocument for ApplicationConfiguration {
    const COLLECTION: &'static str = "application_configuration";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("key", 1)], Some("application_configuration_key_unique"))
                .unique()
                .build(),
        ]
    }
}

/// Append-only record of every outbound AI provider request. Prompts are never stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiRequestAudit {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub purpose: AiPurpose,
    pub organization_id: Option<ObjectId>,
    pub user_id: Option<ObjectId>,
    pub subject_id: Option<String>,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default, serialize_with = "py_int_opt")]
    pub request_tokens: Option<i64>,
    #[serde(default, serialize_with = "py_int_opt")]
    pub response_tokens: Option<i64>,
    #[serde(default, serialize_with = "py_int_opt")]
    pub duration_ms: Option<i64>,
    #[serde(default)]
    pub succeeded: bool,
    pub error: Option<String>,
    #[serde(default = "crate::common::yes")]
    pub redaction_applied: bool,
}

impl StoredDocument for AiRequestAudit {
    const COLLECTION: &'static str = "ai_request_audits";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("created_at", -1)], None).build(),
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
        ]
    }
}
