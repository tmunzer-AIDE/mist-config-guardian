//! The redesigned outage detection's evaluations. Python has no equivalent, so this collection is this backend's own,
//! written only when `OUTAGE_DETECTION` is on.

use crate::common::{StoredDocument, index, now, py_int, zero};
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{DateTime, Document};
use serde::{Deserialize, Serialize};

str_enum!(
    /// Whether an evaluation still has checks to run.
    OutageEvaluationStatus { Active = "active", Final = "final" }
);

/// A device that received the change at the evaluated site, as its device events named it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutageDevice {
    /// `ap`, `switch` or `gateway`.
    pub device_type: String,
    /// Lower-case MAC without separators.
    pub device_mac: String,
}

/// One change at one site: what it reached, and its verdict as of the latest check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutageEvaluation {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub change_group_id: ObjectId,
    pub audit_id: String,
    pub site_id: String,
    pub status: OutageEvaluationStatus,
    /// Checks run so far.
    #[serde(default = "zero", serialize_with = "py_int")]
    pub checks: i64,
    /// When the next check is due.
    pub next_check_at: DateTime,
    /// When the devices applied the change, as of the latest check: the first configured event at the site, else the
    /// change itself.
    pub pushed_at: Option<DateTime>,
    #[serde(default)]
    pub devices: Vec<OutageDevice>,
    /// The change's scope at the site (`guardian_core::change_scope::ScopeItem`), as of the latest check.
    #[serde(default)]
    pub scope: Vec<Document>,
    /// The verdict (`guardian_core::outage_verdict::Verdict`) of the latest check.
    pub verdict: Option<Document>,
    /// Why the latest check could not run; the next one tries again.
    pub last_error: Option<String>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for OutageEvaluation {
    const COLLECTION: &'static str = "outage_evaluations";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("change_group_id", 1),
                    ("site_id", 1),
                ],
                Some("outage_evaluation_unique"),
            )
            .unique()
            .build(),
            index(
                &[("status", 1), ("next_check_at", 1)],
                Some("outage_evaluation_due"),
            )
            .build(),
            index(
                &[("organization_id", 1), ("site_id", 1), ("created_at", -1)],
                None,
            )
            .build(),
        ]
    }
}
