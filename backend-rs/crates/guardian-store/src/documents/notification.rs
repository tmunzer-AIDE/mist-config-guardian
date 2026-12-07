//! `models/notification.py`.

use crate::common::{StoredDocument, index, now};
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Notification category shown as the feed tag.
    NotificationKind {
        Critical = "critical", Restore = "restore", Webhook = "webhook", Approval = "approval",
        Snapshot = "snapshot", Credential = "credential", Reconciliation = "reconciliation",
        Impact = "impact", Policy = "policy", Freeze = "freeze",
    }
);
str_enum!(
    /// Severity that drives the notification's tone.
    NotificationSeverity { Critical = "crit", Warning = "warn", Info = "info", Ok = "ok" }
);
str_enum!(
    /// Application page a notification links to.
    NotificationTarget {
        Overview = "overview", Changes = "changes", History = "history", Restore = "restore", Impact = "impact", Settings = "settings",
        Checks = "checks",
    }
);

fn overview() -> NotificationTarget {
    NotificationTarget::Overview
}

/// One member's acknowledgement of a notification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NotificationReadReceipt {
    pub user_id: ObjectId,
    pub read_at: DateTime,
}

/// One notification, organization-wide or addressed to one recipient, with read state per member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub user_id: Option<ObjectId>,
    pub kind: NotificationKind,
    pub severity: NotificationSeverity,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default = "overview")]
    pub target: NotificationTarget,
    #[serde(default)]
    pub target_params: IndexMap<String, String>,
    #[serde(default)]
    pub mandatory: bool,
    #[serde(default)]
    pub read_by: Vec<NotificationReadReceipt>,
    pub dedupe_key: Option<String>,
}

impl StoredDocument for Notification {
    const COLLECTION: &'static str = "notifications";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
            index(
                &[
                    ("organization_id", 1),
                    ("user_id", 1),
                    ("read_by.user_id", 1),
                ],
                None,
            )
            .build(),
            index(
                &[("organization_id", 1), ("dedupe_key", 1)],
                Some("notification_dedupe_unique"),
            )
            .unique()
            .partial(doc! { "dedupe_key": { "$type": "string" } })
            .build(),
        ]
    }
}
