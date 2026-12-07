//! Access tokens for the read-only MCP endpoint: what an AI client presents in place of a browser session. Python
//! had none, so the collection is this backend's own.

use crate::common::{StoredDocument, index, now};
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

/// One token an administrator created. Only its digest is kept; the token itself is shown once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiToken {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    /// SHA-256 hex digest of the token.
    pub token_hash: String,
    /// The token's last four characters, to tell tokens apart.
    pub last_four: String,
    /// Organizations the token may read; empty reads every organization.
    #[serde(default)]
    pub organization_ids: Vec<ObjectId>,
    /// The administrator who created it. The token stops working when that account is deactivated.
    pub created_by: ObjectId,
    pub expires_at: Option<DateTime>,
    pub last_used_at: Option<DateTime>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for ApiToken {
    const COLLECTION: &'static str = "api_tokens";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("token_hash", 1)], Some("api_token_hash_unique"))
                .unique()
                .build(),
        ]
    }
}
