//! `models/challenge.py`: short-lived ceremony state with TTL indexes.

use crate::common::{StoredDocument, index, now, py_int, zero};
use crate::str_enum;
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

/// An unconfirmed, encrypted TOTP secret between enroll and confirm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTotpEnrollment {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub user_id: ObjectId,
    pub encrypted_secret: String,
    pub expires_at: DateTime,
}

impl StoredDocument for PendingTotpEnrollment {
    const COLLECTION: &'static str = "pending_totp_enrollments";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("user_id", 1)], Some("pending_totp_user_unique"))
                .unique()
                .build(),
            index(&[("expires_at", 1)], Some("pending_totp_ttl"))
                .ttl(0)
                .build(),
        ]
    }
}

str_enum!(
    /// What a WebAuthn challenge was issued for.
    ChallengePurpose { Registration = "registration", Authentication = "authentication" }
);

/// One issued WebAuthn challenge, consumed exactly once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnChallenge {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub handle: String,
    pub challenge: String,
    pub purpose: ChallengePurpose,
    pub user_id: Option<String>,
    pub expires_at: DateTime,
}

impl StoredDocument for WebAuthnChallenge {
    const COLLECTION: &'static str = "webauthn_challenges";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("handle", 1)], Some("webauthn_challenge_handle_unique"))
                .unique()
                .build(),
            index(&[("expires_at", 1)], Some("webauthn_challenge_ttl"))
                .ttl(0)
                .build(),
        ]
    }
}

/// A password-accepted sign-in waiting for its second factor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginChallenge {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub handle: String,
    pub user_id: String,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub attempts: i64,
    pub expires_at: DateTime,
}

impl StoredDocument for LoginChallenge {
    const COLLECTION: &'static str = "login_challenges";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("handle", 1)], Some("login_challenge_handle_unique"))
                .unique()
                .build(),
            index(&[("expires_at", 1)], Some("login_challenge_ttl"))
                .ttl(0)
                .build(),
        ]
    }
}

/// Failures counted against one key inside one window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThrottleBucket {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub key: String,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub failures: i64,
    pub expires_at: DateTime,
}

impl StoredDocument for ThrottleBucket {
    const COLLECTION: &'static str = "throttle_buckets";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("key", 1)], Some("throttle_bucket_key_unique"))
                .unique()
                .build(),
            index(&[("expires_at", 1)], Some("throttle_bucket_ttl"))
                .ttl(0)
                .build(),
        ]
    }
}
