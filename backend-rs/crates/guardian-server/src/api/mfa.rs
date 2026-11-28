//! Second factors (`services/mfa.py`): authenticator enrollment through a pending record any replica can confirm,
//! single-use codes and recovery codes, the login challenge a password sign-in hands an enrolled account, and the
//! step-up check sensitive actions require.

use super::totp;
use super::{ApiError, ApiResult, Authenticated, tokens, users};
use crate::config::Settings;
use axum::http::StatusCode;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::user::User;
use mongodb::options::ReturnDocument;

pub const TOTP_SECRET_CONTEXT: &str = "totp-secret";
pub const PENDING_ENROLLMENT_LIFETIME_MINUTES: i64 = 15;
pub const ALREADY_ENROLLED: &str = "An authenticator application is already enrolled";
pub const NOT_ENROLLED: &str = "No authenticator application is enrolled";
pub const INVALID_CODE: &str = "That code is not valid";
const UNREADABLE_SECRET: &str = "The stored authenticator secret could not be read";

/// The material shown once while an authenticator is set up.
pub struct EnrollmentStart {
    pub secret: String,
    pub otpauth_uri: String,
    pub qr_svg: String,
}

/// Why enrollment could not be confirmed, each answered as Python answers it.
pub enum ConfirmError {
    AlreadyEnrolled,
    PendingExpired,
    InvalidCode,
    Unreadable,
}

/// The account and record a login challenge token names.
pub struct ChallengeRef {
    pub user_id: ObjectId,
    pub handle: String,
}

pub struct MfaService<'a> {
    store: &'a Store,
    settings: &'a Settings,
    vault: &'a Vault,
}

/// A Python `int` as pymongo stores it: 32 bits when it fits.
fn py_int(value: i64) -> Bson {
    i32::try_from(value).map_or(Bson::Int64(value), Bson::Int32)
}

impl<'a> MfaService<'a> {
    pub fn new(store: &'a Store, settings: &'a Settings, vault: &'a Vault) -> Self {
        Self {
            store,
            settings,
            vault,
        }
    }

    fn pending(&self) -> mongodb::Collection<Document> {
        self.store.raw("pending_totp_enrollments")
    }

    fn challenges(&self) -> mongodb::Collection<Document> {
        self.store.raw("login_challenges")
    }

    /// `DatabasePendingTotpEnrollmentStore.put`: replace the secret and expiry of an earlier attempt, or insert one.
    async fn put_pending(&self, user_id: ObjectId, encrypted_secret: &str) -> ApiResult<()> {
        let expires = || {
            DateTime::from_millis(
                DateTime::now().timestamp_millis() + PENDING_ENROLLMENT_LIFETIME_MINUTES * 60_000,
            )
        };
        let updated = self
            .pending()
            .update_one(
                doc! { "user_id": user_id },
                doc! { "$set": { "encrypted_secret": encrypted_secret, "expires_at": expires() } },
            )
            .await?;
        if updated.matched_count == 0 {
            let now = DateTime::now();
            self.pending()
                .insert_one(doc! {
                    "_id": ObjectId::new(),
                    "created_at": now,
                    "updated_at": now,
                    "user_id": user_id,
                    "encrypted_secret": encrypted_secret,
                    "expires_at": expires(),
                })
                .await?;
        }
        Ok(())
    }

    /// `take`: read and delete in one operation; an expired record is consumed and reported as none.
    async fn take_pending(&self, user_id: ObjectId) -> ApiResult<Option<String>> {
        let Some(record) = self
            .pending()
            .find_one_and_delete(doc! { "user_id": user_id })
            .await?
        else {
            return Ok(None);
        };
        let expires_at = record.get_datetime("expires_at")?;
        if expires_at.timestamp_millis() <= DateTime::now().timestamp_millis() {
            return Ok(None);
        }
        Ok(Some(record.get_str("encrypted_secret")?.to_string()))
    }

    fn decrypt(&self, encrypted: &str) -> Option<String> {
        self.vault
            .decrypt_for_context(encrypted, TOTP_SECRET_CONTEXT)
            .ok()
    }

    /// `begin_totp_enrollment`.
    pub async fn begin_enrollment(&self, user: &User) -> ApiResult<EnrollmentStart> {
        if user.totp.is_some() {
            return Err(ApiError::conflict(ALREADY_ENROLLED));
        }
        let secret = totp::generate_secret();
        let sealed = self
            .vault
            .encrypt_for_context(&secret, TOTP_SECRET_CONTEXT)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.put_pending(user.id, &sealed).await?;
        let otpauth_uri = totp::provisioning_uri(&secret, &user.email, &self.settings.totp_issuer);
        let qr_svg = totp::qr_svg(&otpauth_uri);
        Ok(EnrollmentStart {
            secret,
            otpauth_uri,
            qr_svg,
        })
    }

    /// `confirm_totp_enrollment`: the recovery codes, returned exactly once.
    pub async fn confirm_enrollment(
        &self,
        user: &mut User,
        code: &str,
    ) -> ApiResult<Result<Vec<String>, ConfirmError>> {
        if user.totp.is_some() {
            return Ok(Err(ConfirmError::AlreadyEnrolled));
        }
        let Some(sealed) = self.take_pending(user.id).await? else {
            return Ok(Err(ConfirmError::PendingExpired));
        };
        let Some(secret) = self.decrypt(&sealed) else {
            return Ok(Err(ConfirmError::Unreadable));
        };
        if totp::time_step(&secret, code).is_none() {
            self.put_pending(user.id, &sealed).await?;
            return Ok(Err(ConfirmError::InvalidCode));
        }
        let codes = totp::generate_recovery_codes();
        let now = DateTime::now();
        let enrollment = doc! {
            "encrypted_secret": sealed,
            "confirmed_at": now,
            "recovery_code_hashes": codes.iter().map(|c| totp::hash_recovery_code(c)).collect::<Vec<_>>(),
            "recovery_codes_viewed_at": now,
        };
        users::write_fields(self.store, user, doc! { "totp": enrollment }).await?;
        Ok(Ok(codes))
    }

    /// `disable_totp`, after the password: retire the enrollment and any pending one.
    pub async fn disable(&self, user: &mut User, password: String) -> ApiResult<()> {
        require_password(user, password).await?;
        if user.totp.is_none() {
            return Err(ApiError::conflict(NOT_ENROLLED));
        }
        users::write_fields(self.store, user, doc! { "totp": Bson::Null }).await?;
        self.pending()
            .delete_many(doc! { "user_id": user.id })
            .await?;
        Ok(())
    }

    /// `regenerate_recovery_codes`, after the password.
    pub async fn regenerate_recovery_codes(
        &self,
        user: &mut User,
        password: String,
    ) -> ApiResult<Vec<String>> {
        require_password(user, password).await?;
        let Some(enrollment) = &user.totp else {
            return Err(ApiError::conflict(NOT_ENROLLED));
        };
        let codes = totp::generate_recovery_codes();
        let mut stored = bson::to_document(enrollment)?;
        stored.insert(
            "recovery_code_hashes",
            codes
                .iter()
                .map(|c| totp::hash_recovery_code(c))
                .collect::<Vec<_>>(),
        );
        stored.insert("recovery_codes_viewed_at", DateTime::now());
        users::write_fields(self.store, user, doc! { "totp": stored }).await?;
        Ok(codes)
    }

    /// `verify_totp_code`: an authenticator code, accepted once.
    pub async fn verify_code(&self, user: &mut User, code: &str) -> ApiResult<bool> {
        let Some(enrollment) = &user.totp else {
            return Ok(false);
        };
        let secret = self
            .decrypt(&enrollment.encrypted_secret)
            .ok_or_else(|| anyhow::anyhow!(UNREADABLE_SECRET))?;
        let Some(step) = totp::time_step(&secret, code) else {
            return Ok(false);
        };
        self.claim_step(user, step).await
    }

    /// `claim_totp_step`: record a code's time step as used, while the stored step is still the one read.
    async fn claim_step(&self, user: &mut User, step: i64) -> ApiResult<bool> {
        let previous = user.totp_last_used_step;
        if previous.is_some_and(|p| step <= p) {
            return Ok(false);
        }
        let now = DateTime::now();
        let result = self
            .store
            .raw("users")
            .update_one(
                doc! { "_id": user.id, "totp_last_used_step": previous.map_or(Bson::Null, py_int) },
                doc! { "$set": { "totp_last_used_step": py_int(step), "updated_at": now } },
            )
            .await?;
        if result.modified_count != 1 {
            return Ok(false);
        }
        user.totp_last_used_step = Some(step);
        user.updated_at = now;
        Ok(true)
    }

    /// `consume_user_recovery_code`: remove one code from the stored list, matched by the database.
    pub async fn consume_recovery_code(&self, user: &mut User, code: &str) -> ApiResult<bool> {
        if user.totp.is_none() {
            return Ok(false);
        }
        let hash = totp::hash_recovery_code(code);
        let now = DateTime::now();
        let result = self
            .store
            .raw("users")
            .update_one(
                doc! { "_id": user.id, "totp.recovery_code_hashes": &hash },
                doc! { "$pull": { "totp.recovery_code_hashes": &hash }, "$set": { "updated_at": now } },
            )
            .await?;
        if result.modified_count != 1 {
            return Ok(false);
        }
        if let Some(enrollment) = &mut user.totp {
            enrollment.recovery_code_hashes.retain(|h| *h != hash);
        }
        user.updated_at = now;
        Ok(true)
    }

    /// `verify_second_factor`: an authenticator code, else an unused recovery code.
    pub async fn verify_second_factor(&self, user: &mut User, code: &str) -> ApiResult<bool> {
        if self.verify_code(user, code).await? {
            return Ok(true);
        }
        self.consume_recovery_code(user, code).await
    }

    /// `resolve_login_challenge`: the account and handle of a valid challenge token.
    pub fn resolve_login_challenge(&self, token: &str) -> Option<ChallengeRef> {
        let claims = tokens::decode(
            token,
            &self.settings.secret_key,
            super::auth::MFA_CHALLENGE_AUDIENCE,
        )
        .ok()?;
        let subject = claims.get("sub")?.as_str().filter(|s| !s.is_empty())?;
        let handle = claims.get("jti")?.as_str()?;
        Some(ChallengeRef {
            user_id: ObjectId::parse_str(subject).ok()?,
            handle: handle.to_string(),
        })
    }

    /// `record_login_attempt`: count one code; false once the challenge is unknown, spent, or exhausted.
    pub async fn record_login_attempt(&self, handle: &str) -> ApiResult<bool> {
        let now = DateTime::now();
        let Some(document) = self
            .challenges()
            .find_one_and_update(
                doc! { "handle": handle, "expires_at": { "$gt": now } },
                doc! { "$inc": { "attempts": 1 }, "$set": { "updated_at": now } },
            )
            .return_document(ReturnDocument::After)
            .await?
        else {
            return Ok(false);
        };
        let attempts = match document.get("attempts") {
            Some(Bson::Int32(n)) => i64::from(*n),
            Some(Bson::Int64(n)) => *n,
            _ => 0,
        };
        if attempts > self.settings.mfa_challenge_max_attempts {
            self.consume_login_challenge(handle).await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// `consume_login_challenge`: retire a challenge; only one of any number of concurrent calls sees true.
    pub async fn consume_login_challenge(&self, handle: &str) -> ApiResult<bool> {
        let result = self
            .challenges()
            .delete_one(doc! { "handle": handle })
            .await?;
        Ok(result.deleted_count == 1)
    }
}

/// `MfaService._require_password`: 403 when the re-entered password is wrong.
async fn require_password(user: &User, password: String) -> ApiResult<()> {
    let stored = user.password_hash.clone();
    if super::passwords::blocking(move || super::passwords::verify(&password, &stored)).await {
        Ok(())
    } else {
        Err(ApiError::forbidden(super::account::WRONG_PASSWORD))
    }
}

/// `require_fresh_mfa`: an enrolled account must be on a browser session that confirmed a code recently.
pub fn require_fresh(current: &Authenticated, settings: &Settings, store: &Store) -> ApiResult<()> {
    if current.user.totp.is_none() {
        return Ok(());
    }
    let sessions = super::sessions::SessionService::new(store, settings);
    if sessions.has_fresh_mfa(current.session.as_ref()) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Confirm your authenticator code again before continuing",
        ))
    }
}
