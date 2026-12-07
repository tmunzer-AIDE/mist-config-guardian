//! Configuration checks: what the built-in rules (`guardian_core::policy`) found in each organization, and each
//! organization's choices about them. Python had none, so both collections are this backend's own.

use crate::common::{StoredDocument, index, now};
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

/// One rule's finding on one object. It is kept after it is resolved; one that comes back is reopened as new,
/// without the acceptance it had.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyFinding {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub rule_id: String,
    pub logical_object_id: ObjectId,
    /// What the rule said of the object, as last read.
    pub detail: String,
    /// The object's version in which the finding was first seen, and the one last read.
    pub first_version: i64,
    pub version: i64,
    /// Who made the version in which it was first seen, as Mist names them.
    pub actor: Option<String>,
    /// Seen by the organization's first evaluation: part of where it started, never announced.
    #[serde(default)]
    pub baseline: bool,
    pub first_seen_at: DateTime,
    pub last_seen_at: DateTime,
    /// Set when the object no longer has the finding, was deleted, or the rule was switched off.
    pub resolved_at: Option<DateTime>,
    /// Someone decided to live with it: it is listed apart and not announced again.
    pub accepted_at: Option<DateTime>,
    pub accepted_by: Option<ObjectId>,
    pub accepted_note: Option<String>,
}

impl StoredDocument for PolicyFinding {
    const COLLECTION: &'static str = "policy_findings";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("rule_id", 1),
                    ("logical_object_id", 1),
                ],
                Some("policy_finding_unique"),
            )
            .unique()
            .build(),
            index(&[("organization_id", 1), ("resolved_at", 1)], None).build(),
        ]
    }
}

/// One organization's choices and where its evaluation stands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyState {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    /// Rules switched off for this organization.
    #[serde(default)]
    pub disabled_rules: Vec<String>,
    /// The newest stored version the last evaluation saw, and the catalog it ran with: with both unchanged, an
    /// evaluation has nothing new to read.
    pub last_version_id: Option<ObjectId>,
    #[serde(default)]
    pub catalog_version: i64,
    pub evaluated_at: Option<DateTime>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for PolicyState {
    const COLLECTION: &'static str = "policy_states";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("organization_id", 1)],
                Some("policy_state_organization_unique"),
            )
            .unique()
            .build(),
        ]
    }
}
