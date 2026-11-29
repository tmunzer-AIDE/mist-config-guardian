//! Lossless-read check: decode a stored document into its type, encode it again, and list every difference.
//!
//! A difference means the Rust type would change the document on its next write: a field the type does not know
//! (lost), a value written back with another BSON type or value (changed), or a field the stored document lacks that
//! the type fills with the model default (filled). The first two are failures. The third is what the Python backend
//! does too when it loads an older document and saves it.

use crate::common::StoredDocument;
use crate::documents::{
    application, approval, challenge, guardian, monitoring, notification, organization, restore,
    session, snapshot, user, webhook,
};
use bson::{Bson, Document};
use std::fmt;

/// One difference between a stored document and its re-encoding.
#[derive(Debug, Clone, PartialEq)]
pub enum Difference {
    /// The stored field is not written back.
    Lost { path: String },
    /// The stored value is written back differently.
    Changed {
        path: String,
        stored: String,
        written: String,
    },
    /// The stored document lacks the field and the type fills its default.
    Filled { path: String },
    /// A value written by an older release, read as its current spelling exactly as the Python model reads it.
    Migrated {
        path: String,
        stored: String,
        written: String,
    },
}

/// Legacy values the Python models translate on read: (collection, field, stored, current).
const KNOWN_MIGRATIONS: &[(&str, &str, &str, &str)] = &[
    ("organizations", "cloud_region", "global", "global_01"),
    ("organizations", "cloud_region", "europe", "emea_01"),
];

impl Difference {
    pub fn is_failure(&self) -> bool {
        !matches!(self, Self::Filled { .. } | Self::Migrated { .. })
    }

    pub fn path(&self) -> &str {
        match self {
            Self::Lost { path }
            | Self::Changed { path, .. }
            | Self::Filled { path }
            | Self::Migrated { path, .. } => path,
        }
    }
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lost { path } => write!(f, "{path}: not written back"),
            Self::Changed {
                path,
                stored,
                written,
            } => write!(f, "{path}: stored {stored}, written {written}"),
            Self::Filled { path } => write!(f, "{path}: missing, default filled"),
            Self::Migrated {
                path,
                stored,
                written,
            } => write!(f, "{path}: legacy {stored} read as {written}"),
        }
    }
}

/// Why a stored document did not decode at all.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct DecodeError(pub String);

/// Decode and re-encode one stored document as `T`.
pub fn round_trip<T: StoredDocument>(stored: &Document) -> Result<Vec<Difference>, DecodeError> {
    let typed: T = bson::from_document(stored.clone()).map_err(|e| DecodeError(e.to_string()))?;
    let written =
        bson::to_document(&typed).map_err(|e| DecodeError(format!("re-encoding failed: {e}")))?;
    let mut out = Vec::new();
    compare_documents("", stored, &written, &mut out);
    for diff in &mut out {
        if let Difference::Changed { path, .. } = diff {
            let (from, to) = (
                stored.get_str(path.as_str()).unwrap_or(""),
                written.get_str(path.as_str()).unwrap_or(""),
            );
            if KNOWN_MIGRATIONS
                .iter()
                .any(|(c, f, s, w)| *c == T::COLLECTION && f == path && *s == from && *w == to)
            {
                *diff = Difference::Migrated {
                    path: path.clone(),
                    stored: from.to_string(),
                    written: to.to_string(),
                };
            }
        }
    }
    Ok(out)
}

/// Round-trip a document of the named collection with that collection's type.
pub fn round_trip_collection(
    collection: &str,
    stored: &Document,
) -> Option<Result<Vec<Difference>, DecodeError>> {
    Some(match collection {
        "ai_request_audits" => round_trip::<application::AiRequestAudit>(stored),
        "application_configuration" => round_trip::<application::ApplicationConfiguration>(stored),
        "organizations" => round_trip::<organization::Organization>(stored),
        "users" => round_trip::<user::User>(stored),
        "user_sessions" => round_trip::<session::UserSession>(stored),
        "webauthn_credentials" => round_trip::<user::WebAuthnCredential>(stored),
        "webauthn_challenges" => round_trip::<challenge::WebAuthnChallenge>(stored),
        "pending_totp_enrollments" => round_trip::<challenge::PendingTotpEnrollment>(stored),
        "login_challenges" => round_trip::<challenge::LoginChallenge>(stored),
        "throttle_buckets" => round_trip::<challenge::ThrottleBucket>(stored),
        "logical_objects" => round_trip::<snapshot::LogicalObject>(stored),
        "object_incarnations" => round_trip::<snapshot::ObjectIncarnation>(stored),
        "object_versions" => round_trip::<snapshot::ObjectVersion>(stored),
        "snapshot_manifests" => round_trip::<snapshot::SnapshotManifest>(stored),
        "webhook_receipts" => round_trip::<webhook::WebhookReceipt>(stored),
        "audit_change_groups" => round_trip::<webhook::AuditChangeGroup>(stored),
        "restore_operations" => round_trip::<restore::RestoreOperation>(stored),
        "restore_operation_state" => round_trip::<restore::RestoreOperationStateRecord>(stored),
        "restore_leases" => round_trip::<restore::RestoreLease>(stored),
        "restore_approvals" => round_trip::<approval::RestoreApproval>(stored),
        "monitoring_sessions" => round_trip::<monitoring::MonitoringSession>(stored),
        "guardian_investigations" => round_trip::<guardian::GuardianInvestigation>(stored),
        "guardian_runs" => round_trip::<guardian::GuardianRun>(stored),
        "notifications" => round_trip::<notification::Notification>(stored),
        _ => return None,
    })
}

fn join(path: &str, step: &str) -> String {
    if path.is_empty() {
        step.to_string()
    } else {
        format!("{path}.{step}")
    }
}

fn describe(value: &Bson) -> String {
    let text = match value {
        Bson::String(s) if s.len() > 40 => format!(
            "\"{}...\"",
            &s[..s.char_indices().nth(37).map_or(s.len(), |(i, _)| i)]
        ),
        Bson::Document(_) => "{...}".to_string(),
        Bson::Array(a) => format!("[{} items]", a.len()),
        other => other.to_string(),
    };
    format!("{text} ({:?})", value.element_type())
}

fn compare_documents(path: &str, stored: &Document, written: &Document, out: &mut Vec<Difference>) {
    for (key, value) in stored {
        let here = join(path, key);
        match written.get(key) {
            None => out.push(Difference::Lost { path: here }),
            Some(other) => compare_values(&here, value, other, out),
        }
    }
    for key in written.keys() {
        if !stored.contains_key(key) {
            out.push(Difference::Filled {
                path: join(path, key),
            });
        }
    }
}

fn compare_values(path: &str, stored: &Bson, written: &Bson, out: &mut Vec<Difference>) {
    match (stored, written) {
        (Bson::Document(a), Bson::Document(b)) => compare_documents(path, a, b, out),
        (Bson::Array(a), Bson::Array(b)) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                compare_values(&join(path, &i.to_string()), x, y, out);
            }
        }
        (Bson::Double(a), Bson::Double(b))
            if a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan()) => {}
        (a, b) if a == b => {}
        (a, b) => out.push(Difference::Changed {
            path: path.to_string(),
            stored: describe(a),
            written: describe(b),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;
    use bson::oid::ObjectId;

    #[test]
    fn detects_lost_changed_and_filled_fields() {
        let id = ObjectId::new();
        let stored = doc! {
            "_id": id, "key": "k", "failures": 3_i64, "expires_at": bson::DateTime::now(), "surprise": 1,
        };
        let diffs = round_trip::<crate::documents::challenge::ThrottleBucket>(&stored).unwrap();
        let text: Vec<String> = diffs.iter().map(ToString::to_string).collect();
        assert!(
            text.iter()
                .any(|t| t.starts_with("surprise: not written back")),
            "{text:?}"
        );
        assert!(
            text.iter()
                .any(|t| t.starts_with("failures: stored 3 (Int64), written 3 (Int32)")),
            "{text:?}"
        );
        assert!(
            text.iter().any(|t| t.starts_with("created_at: missing")),
            "{text:?}"
        );
    }

    #[test]
    fn python_shaped_document_round_trips_exactly() {
        let now = bson::DateTime::now();
        let stored = doc! {
            "_id": ObjectId::new(), "created_at": now, "updated_at": now, "key": "k", "failures": 3, "expires_at": now,
        };
        assert!(
            round_trip::<crate::documents::challenge::ThrottleBucket>(&stored)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_plan_record_python_wrote_gains_no_bundle() {
        let now = bson::DateTime::now();
        let stored = doc! {
            "_id": ObjectId::new(), "created_at": now, "updated_at": now, "organization_id": ObjectId::new(),
            "operation_id": ObjectId::new(), "plan_hash": "h", "triggered_rules": [], "safety_snapshot": [],
            "verification": null, "compensates_operation_id": null, "compensation_operation_id": null,
        };
        assert!(
            round_trip::<crate::documents::restore::RestoreOperationStateRecord>(&stored)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_safety_snapshot_entry_python_stored_in_json_mode_round_trips() {
        let (logical, version) = (ObjectId::new(), ObjectId::new());
        let stored = doc! {
            "logical_object_id": logical.to_hex(), "order": 2, "action": "update", "scope": "site",
            "object_type": "wlans", "object_name": "Corp", "mist_object_id": "m", "site_mist_id": "s",
            "existed": true, "configuration": { "ssid": "Corp", "psk": { "$encrypted": "x", "$fingerprint": "f" } },
            "configuration_hash": "v2:h", "pre_version_id": version.to_hex(),
        };
        let entry: crate::documents::restore::SafetySnapshotEntry =
            bson::from_document(stored.clone()).unwrap();
        assert_eq!(
            (entry.logical_object_id, entry.pre_version_id),
            (logical, Some(version))
        );
        assert_eq!(bson::to_document(&entry).unwrap(), stored);
        // An absent site and version are stored as null, and ids written as ObjectIds still read.
        let sparse = doc! {
            "logical_object_id": logical, "order": 0, "action": "create", "scope": "org", "object_type": "sites",
            "object_name": "Lab", "mist_object_id": "m", "site_mist_id": null, "existed": false, "configuration": {},
            "configuration_hash": null, "pre_version_id": null,
        };
        let entry: crate::documents::restore::SafetySnapshotEntry =
            bson::from_document(sparse).unwrap();
        let written = bson::to_document(&entry).unwrap();
        assert_eq!(
            written.get_str("logical_object_id").unwrap(),
            logical.to_hex()
        );
        assert_eq!(written.get("pre_version_id"), Some(&bson::Bson::Null));
        assert_eq!(written.get("site_mist_id"), Some(&bson::Bson::Null));
    }

    #[test]
    fn every_collection_has_a_type() {
        for name in crate::documents::COLLECTIONS {
            assert!(round_trip_collection(name, &doc! {}).is_some(), "{name}");
        }
    }
}
