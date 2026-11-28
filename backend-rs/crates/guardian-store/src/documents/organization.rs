//! `models/organization.py`.

use crate::common::{StoredDocument, index, now, py_int};
use crate::documents::approval::ApprovalPolicy;
use crate::str_enum;
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Organization onboarding state.
    OrganizationStatus { Pending = "pending", Verified = "verified", Error = "error", Disabled = "disabled" }
);

/// Supported Mist API cloud regions. `global` and `europe`, written before the list grew, read as their successors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MistCloudRegion {
    #[serde(rename = "global_01", alias = "global")]
    Global01,
    #[serde(rename = "global_02")]
    Global02,
    #[serde(rename = "global_03")]
    Global03,
    #[serde(rename = "global_04")]
    Global04,
    #[serde(rename = "global_05")]
    Global05,
    #[serde(rename = "emea_01", alias = "europe")]
    Emea01,
    #[serde(rename = "emea_02")]
    Emea02,
    #[serde(rename = "emea_03")]
    Emea03,
    #[serde(rename = "emea_04")]
    Emea04,
    #[serde(rename = "apac_01")]
    Apac01,
    #[serde(rename = "apac_02")]
    Apac02,
    #[serde(rename = "apac_03")]
    Apac03,
}

impl Default for MistCloudRegion {
    fn default() -> Self {
        Self::Global01
    }
}

impl Default for OrganizationStatus {
    fn default() -> Self {
        Self::Pending
    }
}

/// A managed Mist organization and its encrypted read-only credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub mist_org_id: String,
    pub name: String,
    #[serde(default)]
    pub cloud_region: MistCloudRegion,
    #[serde(default)]
    pub status: OrganizationStatus,
    pub encrypted_service_token: String,
    pub service_token_last_four: String,
    #[serde(default = "one", serialize_with = "py_int")]
    pub credential_key_version: i64,
    pub credential_verified_at: Option<DateTime>,
    pub credential_error: Option<String>,
    #[serde(default)]
    pub discovered_privileges: Vec<String>,
    pub encrypted_webhook_secret: Option<String>,
    pub webhook_secret_last_four: Option<String>,
    pub webhook_secret_rotated_at: Option<DateTime>,
    pub webhook_last_received_at: Option<DateTime>,
    pub webhook_last_signature_valid: Option<bool>,
    pub initial_snapshot_completed_at: Option<DateTime>,
    #[serde(default = "default_cron")]
    pub reconciliation_cron: String,
    #[serde(default = "days_365", serialize_with = "py_int")]
    pub configuration_retention_days: i64,
    #[serde(default = "days_90", serialize_with = "py_int")]
    pub monitoring_retention_days: i64,
    #[serde(default)]
    pub approval_policy: ApprovalPolicy,
}

fn one() -> i64 {
    1
}
fn days_365() -> i64 {
    365
}
fn days_90() -> i64 {
    90
}
fn default_cron() -> String {
    "0 2 * * *".into()
}

impl StoredDocument for Organization {
    const COLLECTION: &'static str = "organizations";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("mist_org_id", 1)], Some("organization_mist_id_unique")).unique().build(),
            index(&[("status", 1)], None).build(),
            index(&[("name", 1)], None).build(),
        ]
    }
}
