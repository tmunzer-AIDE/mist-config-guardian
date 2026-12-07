//! The Git mirror of an organization's backups: where it pushes, and what it last pushed. Python had none, so both
//! collections are this backend's own.

use crate::common::{StoredDocument, index, now, py_int, zero};
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

/// One organization's mirror: a branch of a Git repository reached over HTTPS, which Guardian alone writes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GitMirror {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    #[serde(default = "crate::common::yes")]
    pub enabled: bool,
    /// The repository's HTTPS clone URL, without credentials.
    pub url: String,
    pub branch: String,
    pub username: String,
    /// The access token or password, sealed.
    pub encrypted_token: String,
    /// The commit this mirror last pushed, in hex. `None` makes the next push a full one.
    pub last_commit: Option<String>,
    pub last_sync_at: Option<DateTime>,
    pub last_success_at: Option<DateTime>,
    pub last_error: Option<String>,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub commits_pushed: i64,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub files: i64,
    /// While in the future, a push is running; another one waits for it.
    pub lease_until: Option<DateTime>,
    pub created_by: Option<ObjectId>,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
}

impl StoredDocument for GitMirror {
    const COLLECTION: &'static str = "git_mirrors";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("organization_id", 1)],
                Some("git_mirror_organization_unique"),
            )
            .unique()
            .build(),
        ]
    }
}

/// One file the mirror last pushed: the object it holds, at which version, where, and the blob's id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GitMirrorFile {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub organization_id: ObjectId,
    pub logical_object_id: ObjectId,
    pub path: String,
    /// The blob's object id, in hex.
    pub blob: String,
    #[serde(serialize_with = "py_int")]
    pub version: i64,
}

impl StoredDocument for GitMirrorFile {
    const COLLECTION: &'static str = "git_mirror_files";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(
                &[("organization_id", 1), ("logical_object_id", 1)],
                Some("git_mirror_file_unique"),
            )
            .unique()
            .build(),
        ]
    }
}
