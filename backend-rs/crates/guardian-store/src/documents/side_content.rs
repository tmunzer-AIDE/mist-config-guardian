//! Side content: what Mist keeps behind a URL of an object rather than in it (a map's floorplan, a portal's
//! template and image, a device's photos). Python never backs it up, so these two collections are this
//! backend's own, written only when `SIDE_CONTENT` is on.

use crate::common::{StoredDocument, index, now, py_int};
use bson::oid::ObjectId;
use bson::{Binary, DateTime};
use serde::{Deserialize, Serialize};

/// One piece of content, stored once whatever number of objects and captures name it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SideContentBlob {
    /// The SHA-256 of `data`, in lowercase hex.
    #[serde(rename = "_id")]
    pub id: String,
    pub content_type: String,
    #[serde(serialize_with = "py_int")]
    pub size: i64,
    pub data: Binary,
    #[serde(default = "now")]
    pub created_at: DateTime,
}

impl StoredDocument for SideContentBlob {
    const COLLECTION: &'static str = "side_content_blobs";
    fn indexes() -> Vec<mongodb::IndexModel> {
        Vec::new()
    }
}

/// What one slot of an object held from `captured_at` on, until the next capture of that slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SideContentCapture {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub logical_object_id: ObjectId,
    /// The slot's name, such as `image` or `portal_template` (`side_content::SLOTS` in the server).
    pub slot: String,
    /// The URL it was read from, without its query, which Mist signs anew on each read; none once emptied.
    pub source: Option<String>,
    /// The blob's id; none when the object no longer has that content.
    pub sha256: Option<String>,
    pub content_type: Option<String>,
    pub size: Option<i64>,
    pub snapshot_id: Option<ObjectId>,
    #[serde(default = "now")]
    pub captured_at: DateTime,
}

impl StoredDocument for SideContentCapture {
    const COLLECTION: &'static str = "side_content_captures";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("logical_object_id", 1), ("slot", 1), ("captured_at", -1)],
                Some("side_content_capture_history"),
            )
            .build(),
        ]
    }
}
