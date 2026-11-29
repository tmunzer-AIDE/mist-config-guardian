//! `models/snapshot.py`: logical objects, incarnations, immutable versions and snapshot manifests.

use crate::common::{StoredDocument, index, now, py_int, zero};
use crate::str_enum;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use serde::{Deserialize, Serialize};

str_enum!(
    /// Snapshot collection reason.
    SnapshotKind { Initial = "initial", Reconciliation = "reconciliation", Manual = "manual" }
);
str_enum!(
    /// Snapshot execution state.
    SnapshotStatus { Pending = "pending", Running = "running", Completed = "completed", Partial = "partial", Failed = "failed" }
);
str_enum!(
    /// Reason an immutable object version was created.
    VersionEvent { Initial = "initial", Created = "created", Updated = "updated", Deleted = "deleted", Restored = "restored" }
);
str_enum!(
    /// Object scope.
    ObjectScope { Org = "org", Site = "site" }
);

fn pending() -> SnapshotStatus {
    SnapshotStatus::Pending
}

/// A typed UUID reference found inside configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObjectReference {
    pub target_mist_id: String,
    pub target_type: Option<String>,
    pub target_logical_object_id: Option<ObjectId>,
    pub field_path: String,
}

/// A scoped collection failure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotError {
    pub object_type: String,
    pub scope_id: Option<String>,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
}

/// Stable application identity across Mist UUID incarnations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalObject {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub scope: ObjectScope,
    pub object_type: String,
    pub source_key: String,
    pub current_mist_id: String,
    pub site_mist_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub current_version: i64,
}

impl StoredDocument for LogicalObject {
    const COLLECTION: &'static str = "logical_objects";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("scope", 1),
                    ("object_type", 1),
                    ("source_key", 1),
                ],
                Some("logical_object_source_unique"),
            )
            .unique()
            .build(),
            index(&[("organization_id", 1), ("site_mist_id", 1)], None).build(),
            index(&[("organization_id", 1), ("is_deleted", 1)], None).build(),
            index(
                &[
                    ("organization_id", 1),
                    ("is_deleted", 1),
                    ("updated_at", -1),
                    ("_id", 1),
                ],
                None,
            )
            .build(),
            index(
                &[
                    ("organization_id", 1),
                    ("object_type", 1),
                    ("current_mist_id", 1),
                ],
                None,
            )
            .build(),
        ]
    }
}

/// One Mist UUID incarnation of a logical object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectIncarnation {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub logical_object_id: ObjectId,
    pub mist_object_id: String,
    pub site_mist_id: Option<String>,
    #[serde(serialize_with = "py_int")]
    pub ordinal: i64,
    #[serde(default = "now")]
    pub started_at: DateTime,
    pub ended_at: Option<DateTime>,
}

impl StoredDocument for ObjectIncarnation {
    const COLLECTION: &'static str = "object_incarnations";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("logical_object_id", 1), ("ordinal", 1)],
                Some("logical_incarnation_ordinal_unique"),
            )
            .unique()
            .build(),
            index(
                &[
                    ("organization_id", 1),
                    ("mist_object_id", 1),
                    ("site_mist_id", 1),
                ],
                Some("incarnation_mist_lookup"),
            )
            .build(),
        ]
    }
}

/// Immutable canonical configuration version. `configuration` holds secrets as protected markers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectVersion {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub logical_object_id: ObjectId,
    pub incarnation_id: ObjectId,
    pub snapshot_id: Option<ObjectId>,
    #[serde(serialize_with = "py_int")]
    pub version: i64,
    pub event: VersionEvent,
    pub configuration: Document,
    pub configuration_hash: String,
    #[serde(default)]
    pub changed_fields: Vec<String>,
    #[serde(default)]
    pub references: Vec<ObjectReference>,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default = "now")]
    pub observed_at: DateTime,
    pub actor: Option<String>,
    pub audit_id: Option<String>,
}

impl StoredDocument for ObjectVersion {
    const COLLECTION: &'static str = "object_versions";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[
                    ("organization_id", 1),
                    ("logical_object_id", 1),
                    ("version", 1),
                ],
                Some("object_version_unique"),
            )
            .unique()
            .build(),
            index(&[("organization_id", 1), ("observed_at", -1)], None).build(),
            index(&[("organization_id", 1), ("audit_id", 1)], None).build(),
            index(&[("references.target_mist_id", 1)], None).build(),
        ]
    }
}

/// Coverage and progress for a snapshot collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub organization_id: ObjectId,
    pub kind: SnapshotKind,
    #[serde(default = "pending")]
    pub status: SnapshotStatus,
    #[serde(default = "crate::common::yes")]
    pub active: bool,
    pub started_at: Option<DateTime>,
    pub completed_at: Option<DateTime>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub discovered_objects: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub created_versions: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub unchanged_objects: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub deleted_objects: i64,
    #[serde(default)]
    pub errors: Vec<SnapshotError>,
    /// Side content this backend could not read (`SIDE_CONTENT`). Kept apart from `errors`: the configuration
    /// itself was read, so the snapshot's status says so. Never written while empty, so Python's documents
    /// round-trip unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub side_content_errors: Vec<SnapshotError>,
}

impl StoredDocument for SnapshotManifest {
    const COLLECTION: &'static str = "snapshot_manifests";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("organization_id", 1), ("created_at", -1)], None).build(),
            index(&[("organization_id", 1), ("status", 1)], None).build(),
            index(
                &[("organization_id", 1), ("active", 1)],
                Some("one_active_snapshot_per_organization"),
            )
            .unique()
            .partial(doc! { "active": true })
            .build(),
        ]
    }
}
