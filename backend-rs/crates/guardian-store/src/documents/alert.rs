//! Alerts that leave the application: where notifications are sent (email, Slack, Microsoft Teams or a generic
//! webhook) and what happened to each delivery. Python had neither, so both collections are this backend's own.

use crate::common::{StoredDocument, index, now, py_int, zero};
use crate::str_enum;
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

str_enum!(
    /// How a channel delivers.
    AlertChannelKind { Email = "email", Slack = "slack", Teams = "teams", Webhook = "webhook" }
);
str_enum!(
    /// The least severe notification a channel accepts.
    AlertMinimumSeverity { Info = "info", Warning = "warn", Critical = "crit" }
);
str_enum!(
    /// Where one delivery stands.
    AlertDeliveryStatus { Queued = "queued", Sent = "sent", Failed = "failed" }
);

/// One destination for notifications, managed by administrators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertChannel {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    pub kind: AlertChannelKind,
    #[serde(default = "crate::common::yes")]
    pub enabled: bool,
    /// Email channels: the recipients.
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Slack, Teams and webhook channels: the URL, sealed (it carries the destination's credential).
    pub encrypted_url: Option<String>,
    /// The URL's host, shown in place of the URL.
    #[serde(default)]
    pub url_host: String,
    /// Webhook channels: the HMAC signing secret, sealed. `None` sends unsigned requests.
    pub encrypted_signing_secret: Option<String>,
    pub minimum_severity: AlertMinimumSeverity,
    /// Notification kinds to send; empty sends every kind.
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Organizations whose notifications are sent; empty sends every organization's.
    #[serde(default)]
    pub organization_ids: Vec<ObjectId>,
    pub created_by: Option<ObjectId>,
    pub last_delivery_at: Option<DateTime>,
    pub last_delivery_ok: Option<bool>,
    pub last_delivery_detail: Option<String>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for AlertChannel {
    const COLLECTION: &'static str = "alert_channels";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![index(&[("enabled", 1)], None).build()]
    }
}

/// One notification sent, or being sent, to one channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertDelivery {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub notification_id: ObjectId,
    pub channel_id: ObjectId,
    pub organization_id: ObjectId,
    pub status: AlertDeliveryStatus,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub attempts: i64,
    pub last_error: Option<String>,
    pub sent_at: Option<DateTime>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for AlertDelivery {
    const COLLECTION: &'static str = "alert_deliveries";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("notification_id", 1), ("channel_id", 1)],
                Some("alert_delivery_unique"),
            )
            .unique()
            .build(),
            index(&[("channel_id", 1), ("created_at", -1)], None).build(),
            // Deliveries are kept 30 days.
            index(&[("created_at", 1)], Some("alert_delivery_expiry"))
                .ttl(30 * 24 * 3600)
                .build(),
        ]
    }
}
