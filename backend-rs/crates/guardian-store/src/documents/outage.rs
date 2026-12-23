//! The redesigned outage detection's evaluations, and what people said of them. Python has no equivalent, so this collection is this backend's own,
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
    /// The change's scope at the site (`guardian_core::change_scope::ScopeItem`), as of the latest check. Each item's
    /// `object` is the position of its object in the change group's `changed_objects`.
    #[serde(default)]
    pub scope: Vec<Document>,
    /// The verdict (`guardian_core::outage_verdict::Verdict`) of the latest check.
    pub verdict: Option<Document>,
    /// The most alarming of `likely` and `possibly` any check gave, kept when a later check clears it.
    #[serde(default)]
    pub flagged: Option<String>,
    /// The first check that flagged the change.
    #[serde(default)]
    pub flagged_at: Option<DateTime>,
    /// The first check since the latest flag that no longer flagged it: the outage recovered then.
    #[serde(default)]
    pub recovered_at: Option<DateTime>,
    /// The grade of a flag that was taken back: a later check, or the present rules applied to what was stored,
    /// found that what raised it is not held against the change. `flagged` is empty again then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_at: Option<DateTime>,
    /// The version of the evidence rules the verdict was last weighed under; none on verdicts from before they were
    /// versioned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<i64>,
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
                &[
                    ("status", 1),
                    ("verdict.evidence_pruned_at", 1),
                    ("updated_at", 1),
                ],
                Some("outage_retention"),
            )
            .build(),
            // The outage list: an organization's evaluations in a window.
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
        ]
    }
}

str_enum!(
    /// Whether the person who looked thinks the change caused what was flagged.
    OutageFeedbackVerdict { Related = "related", NotRelated = "not_related" }
);

/// One person's answer to "was this outage caused by the change?", one per person and change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutageFeedback {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub change_group_id: ObjectId,
    pub user_id: ObjectId,
    pub verdict: OutageFeedbackVerdict,
    /// The grade the change had when the person answered, to measure each grade's false positive rate.
    pub grade: Option<String>,
    pub note: Option<String>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for OutageFeedback {
    const COLLECTION: &'static str = "outage_feedback";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("change_group_id", 1),
                    ("user_id", 1),
                ],
                Some("outage_feedback_unique"),
            )
            .unique()
            .build(),
        ]
    }
}
