//! Attempt counting (`services/throttling.py`): every credential check is counted per account and per client address
//! before it is made, inside a window, and refused with 429 once a limit is passed.

use super::{ApiError, ApiResult};
use crate::config::Settings;
use axum::http::{StatusCode, header};
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use guardian_store::Store;
use mongodb::options::ReturnDocument;

/// Passkey ceremonies one address may start while the challenges they store live.
pub const CEREMONY_STARTS_PER_ADDRESS: i64 = 300;
/// How long a passkey challenge lives (`security/webauthn.py`).
pub const CHALLENGE_TTL_SECONDS: i64 = 300;

/// One counted key, its limit, and its own window when it does not share the sign-in window.
#[derive(Debug, Clone)]
pub struct Scope {
    pub key: String,
    pub limit: i64,
    pub window_seconds: Option<i64>,
}

pub struct Throttle<'a> {
    store: &'a Store,
    settings: &'a Settings,
}

impl<'a> Throttle<'a> {
    pub fn new(store: &'a Store, settings: &'a Settings) -> Self {
        Self { store, settings }
    }

    fn collection(&self) -> mongodb::Collection<Document> {
        self.store.raw("throttle_buckets")
    }

    pub fn account(&self, email: &str) -> Scope {
        Scope {
            key: format!("account:{}", email.trim().to_lowercase()),
            limit: self.settings.sign_in_failures_per_account,
            window_seconds: None,
        }
    }

    pub fn user(&self, user_id: ObjectId) -> Scope {
        Scope {
            key: format!("user:{user_id}"),
            limit: self.settings.sign_in_failures_per_account,
            window_seconds: None,
        }
    }

    pub fn second_factor(&self, user_id: ObjectId) -> Scope {
        Scope {
            key: format!("mfa:{user_id}"),
            limit: self.settings.sign_in_failures_per_account,
            window_seconds: None,
        }
    }

    pub fn address(&self, host: &str) -> Scope {
        Scope {
            key: format!("address:{host}"),
            limit: self.settings.sign_in_failures_per_address,
            window_seconds: None,
        }
    }

    pub fn ceremony(&self, host: &str) -> Scope {
        Scope {
            key: format!("ceremony:{host}"),
            limit: CEREMONY_STARTS_PER_ADDRESS,
            window_seconds: Some(CHALLENGE_TTL_SECONDS),
        }
    }

    pub fn invitation_target(&self, user_id: ObjectId) -> Scope {
        Scope {
            key: format!("invite-target:{user_id}"),
            limit: self.settings.invitation_sends_per_target_per_minute,
            window_seconds: Some(60),
        }
    }

    pub fn invitation_sender(&self, admin_id: ObjectId) -> Scope {
        Scope {
            key: format!("invite-sender:{admin_id}"),
            limit: self.settings.invitation_sends_per_sender_per_hour,
            window_seconds: Some(3600),
        }
    }

    fn window(&self, scope: &Scope) -> i64 {
        scope
            .window_seconds
            .unwrap_or(self.settings.sign_in_throttle_window_minutes * 60)
    }

    /// The live count and expiry of a key; an expired bucket the TTL monitor has not removed yet counts as none.
    async fn failures(&self, key: &str) -> ApiResult<Option<(i64, DateTime)>> {
        let Some(bucket) = self.collection().find_one(doc! { "key": key }).await? else {
            return Ok(None);
        };
        let expires_at = bucket.get_datetime("expires_at").copied()?;
        if expires_at.timestamp_millis() <= DateTime::now().timestamp_millis() {
            return Ok(None);
        }
        Ok(Some((number(&bucket, "failures"), expires_at)))
    }

    /// Count one attempt in one operation, opening a window on the first.
    async fn record(&self, key: &str, window_seconds: i64) -> ApiResult<i64> {
        let now = DateTime::now();
        let document = self
            .collection()
            .find_one_and_update(
                doc! { "key": key },
                doc! {
                    "$inc": { "failures": 1 },
                    "$set": { "updated_at": now },
                    "$setOnInsert": {
                        "expires_at": DateTime::from_millis(now.timestamp_millis() + window_seconds * 1000),
                        "created_at": now,
                    },
                },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await?
            .ok_or_else(|| anyhow::anyhow!("upsert returned no document"))?;
        Ok(number(&document, "failures"))
    }

    async fn give_back(&self, key: &str) -> ApiResult<()> {
        self.collection()
            .update_one(
                doc! { "key": key, "failures": { "$gt": 0 } },
                doc! { "$inc": { "failures": -1 }, "$set": { "updated_at": DateTime::now() } },
            )
            .await?;
        Ok(())
    }

    /// Count an attempt before it is made; past a limit, give every count back and refuse with 429.
    pub async fn reserve(&self, scopes: &[Scope]) -> ApiResult<()> {
        let mut reserved: Vec<&Scope> = Vec::new();
        for scope in scopes {
            let count = self.record(&scope.key, self.window(scope)).await?;
            if count > scope.limit {
                let remaining = match self.failures(&scope.key).await? {
                    Some((_, expires_at)) => {
                        let seconds = (expires_at.timestamp_millis()
                            - DateTime::now().timestamp_millis())
                        .div_euclid(1000);
                        seconds.max(1)
                    }
                    None => 1,
                };
                reserved.push(scope);
                for given in reserved {
                    self.give_back(&given.key).await?;
                }
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("Too many attempts; try again in {remaining} seconds"),
                )
                .with_header(header::RETRY_AFTER, remaining.to_string()));
            }
            reserved.push(scope);
        }
        Ok(())
    }

    /// Count one failure against each scope, outside a reservation.
    pub async fn failed(&self, scopes: &[Scope]) -> ApiResult<()> {
        for scope in scopes {
            self.record(&scope.key, self.window(scope)).await?;
        }
        Ok(())
    }

    /// Give back reservations that were not failures.
    pub async fn release(&self, scopes: &[Scope]) -> ApiResult<()> {
        for scope in scopes {
            self.give_back(&scope.key).await?;
        }
        Ok(())
    }

    /// Forget the failures of scopes a success vindicates.
    pub async fn succeeded(&self, scopes: &[Scope]) -> ApiResult<()> {
        for scope in scopes {
            self.collection()
                .delete_many(doc! { "key": &scope.key })
                .await?;
        }
        Ok(())
    }
}

fn number(document: &Document, name: &str) -> i64 {
    match document.get(name) {
        Some(bson::Bson::Int32(n)) => i64::from(*n),
        Some(bson::Bson::Int64(n)) => *n,
        Some(bson::Bson::Double(n)) => *n as i64,
        _ => 0,
    }
}
