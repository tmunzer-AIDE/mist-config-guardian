//! Change freeze windows: periods an administrator declares during which nothing should change. Python had none, so
//! the collection is this backend's own.

use crate::common::{StoredDocument, index, now};
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

/// One freeze: from `starts_at` up to, but not including, `ends_at`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FreezeWindow {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    /// Why the freeze was declared, shown beside it.
    #[serde(default)]
    pub note: String,
    pub starts_at: DateTime,
    pub ends_at: DateTime,
    /// The organizations the freeze covers; empty covers every organization.
    #[serde(default)]
    pub organization_ids: Vec<ObjectId>,
    /// Changes Guardian recorded before this instant have been looked at; `None` until the watch first runs.
    pub checked_through: Option<DateTime>,
    /// Changes inside the freeze whose objects Guardian had not captured yet when the watch saw them; it looks again.
    #[serde(default)]
    pub pending: Vec<ObjectId>,
    pub created_by: Option<ObjectId>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl FreezeWindow {
    /// Whether the freeze covers an organization.
    pub fn covers(&self, organization_id: ObjectId) -> bool {
        self.organization_ids.is_empty() || self.organization_ids.contains(&organization_id)
    }

    /// Whether an instant falls inside the freeze.
    pub fn holds(&self, at: DateTime) -> bool {
        self.starts_at <= at && at < self.ends_at
    }
}

impl StoredDocument for FreezeWindow {
    const COLLECTION: &'static str = "freeze_windows";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![index(&[("ends_at", 1)], None).build()]
    }
}
