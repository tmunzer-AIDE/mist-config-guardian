//! `models/user.py`.

use crate::common::{StoredDocument, index, now, py_int, py_int_opt, zero};
use crate::str_enum;
use bson::DateTime;
use bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

str_enum!(
    /// Application authorization role.
    UserRole { Viewer = "viewer", Operator = "operator", Administrator = "administrator" }
);
str_enum!(
    /// Account lifecycle as presented in user administration.
    UserStatus { Invited = "invited", Active = "active", Deactivated = "deactivated" }
);
str_enum!(
    /// Page the application opens after sign-in.
    LandingPage { Overview = "overview", Changes = "changes", History = "history", Restore = "restore", Impact = "impact" }
);
str_enum!(
    /// Clock display.
    Clock { H24 = "24h", H12 = "12h" }
);
str_enum!(
    /// Kind of authenticator a passkey lives on.
    DeviceKind { Platform = "platform", SecurityKey = "security_key" }
);

impl Default for UserRole {
    fn default() -> Self {
        Self::Viewer
    }
}
impl Default for UserStatus {
    fn default() -> Self {
        Self::Active
    }
}

/// Display preferences applied across the application.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserPreferences {
    #[serde(default = "utc")]
    pub timezone: String,
    #[serde(default = "h24")]
    pub clock: Clock,
    #[serde(default = "overview")]
    pub landing_page: LandingPage,
}

fn utc() -> String {
    "UTC".into()
}
fn h24() -> Clock {
    Clock::H24
}
fn overview() -> LandingPage {
    LandingPage::Overview
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            timezone: utc(),
            clock: Clock::H24,
            landing_page: LandingPage::Overview,
        }
    }
}

/// Confirmed TOTP enrollment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TotpEnrollment {
    pub encrypted_secret: String,
    pub confirmed_at: DateTime,
    #[serde(default)]
    pub recovery_code_hashes: Vec<String>,
    pub recovery_codes_viewed_at: Option<DateTime>,
}

/// A requested email change awaiting confirmation from the new address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingEmailChange {
    pub new_email: String,
    pub token_hash: String,
    pub requested_at: DateTime,
    pub expires_at: DateTime,
}

/// A local application user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub email: String,
    pub display_name: String,
    /// Argon2 in PHC string format.
    pub password_hash: String,
    #[serde(default)]
    pub role: UserRole,
    #[serde(default = "crate::common::yes")]
    pub is_active: bool,
    #[serde(default)]
    pub status: UserStatus,
    #[serde(default)]
    pub preferences: UserPreferences,
    pub totp: Option<TotpEnrollment>,
    #[serde(default, serialize_with = "py_int_opt")]
    pub totp_last_used_step: Option<i64>,
    pub pending_email_change: Option<PendingEmailChange>,
    pub invited_by: Option<ObjectId>,
    pub invitation_token_hash: Option<String>,
    pub invitation_expires_at: Option<DateTime>,
    pub invitation_revoked_at: Option<DateTime>,
    pub password_changed_at: Option<DateTime>,
    pub last_login_at: Option<DateTime>,
}

impl StoredDocument for User {
    const COLLECTION: &'static str = "users";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("email", 1)], Some("user_email_unique"))
                .unique()
                .build(),
            index(&[("role", 1), ("is_active", 1)], None).build(),
        ]
    }
}

/// One registered passkey, as py_webauthn's registration result was stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    #[serde(default = "now")]
    pub created_at: DateTime,
    #[serde(default = "now")]
    pub updated_at: DateTime,
    pub user_id: ObjectId,
    pub credential_id: String,
    pub public_key: String,
    #[serde(default = "zero", serialize_with = "py_int")]
    pub sign_count: i64,
    pub name: String,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(default = "platform")]
    pub device_kind: DeviceKind,
    #[serde(default)]
    pub backed_up: bool,
    pub last_used_at: Option<DateTime>,
}

fn platform() -> DeviceKind {
    DeviceKind::Platform
}

impl StoredDocument for WebAuthnCredential {
    const COLLECTION: &'static str = "webauthn_credentials";
    fn indexes() -> Vec<mongodb::IndexModel> {
        vec![
            index(&[("credential_id", 1)], Some("webauthn_credential_unique"))
                .unique()
                .build(),
            index(&[("user_id", 1), ("created_at", -1)], None).build(),
        ]
    }
}
