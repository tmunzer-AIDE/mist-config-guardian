//! `models/session.py`.

use crate::common::{StoredDocument, index, now};
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

/// One authenticated session bound to the SHA-256 of an opaque cookie value.
///
/// Python declares `created_at` twice (from the base model and on the class); it is stored once, after `updated_at`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSession {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub user_id: ObjectId,
    pub token_hash: String,
    pub csrf_hash: String,
    #[serde(default)]
    pub label: String,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub location: Option<String>,
    #[serde(default = "now")]
    pub last_seen_at: DateTime,
    pub expires_at: DateTime,
    pub revoked_at: Option<DateTime>,
    pub mfa_verified_at: Option<DateTime>,
}

impl StoredDocument for UserSession {
    const COLLECTION: &'static str = "user_sessions";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("token_hash", 1)], Some("user_session_token_unique"))
                .unique()
                .build(),
            index(&[("user_id", 1), ("last_seen_at", -1)], None).build(),
            index(&[("expires_at", 1)], Some("user_session_ttl"))
                .ttl(0)
                .build(),
        ]
    }
}
