//! Browser sessions (`services/sessions.py`): an opaque cookie whose SHA-256 is stored, a CSRF cookie echoed in a
//! header on every state-changing request, idle and absolute lifetimes, and revocation that cannot be undone.

use super::tokens::{digest, same, token_urlsafe};
use super::{ApiResult, cookie, header_text};
use crate::config::Settings;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_store::Store;
use guardian_store::documents::session::UserSession;
use guardian_store::documents::user::User;

const TOKEN_BYTES: usize = 32;

/// The message a CSRF refusal carries.
pub type CsrfError = &'static str;

pub struct SessionService<'a> {
    store: &'a Store,
    settings: &'a Settings,
}

impl<'a> SessionService<'a> {
    pub fn new(store: &'a Store, settings: &'a Settings) -> Self {
        Self { store, settings }
    }

    fn collection(&self) -> mongodb::Collection<UserSession> {
        self.store.collection::<UserSession>()
    }

    /// Create a session and return it with the `Set-Cookie` values that carry it.
    pub async fn start(
        &self,
        user: &User,
        user_agent: Option<String>,
        ip_address: Option<String>,
        mfa_verified: bool,
    ) -> ApiResult<(UserSession, Vec<HeaderValue>)> {
        let token = token_urlsafe(TOKEN_BYTES);
        let csrf = token_urlsafe(TOKEN_BYTES);
        let now = DateTime::now();
        let session = UserSession {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            user_id: user.id,
            token_hash: digest(&token),
            csrf_hash: digest(&csrf),
            label: label(user_agent.as_deref()),
            user_agent,
            ip_address,
            location: None,
            last_seen_at: now,
            expires_at: DateTime::from_millis(
                now.timestamp_millis()
                    + i64::from(self.settings.session_absolute_lifetime_days) * 86_400_000,
            ),
            revoked_at: None,
            mfa_verified_at: mfa_verified.then_some(now),
        };
        self.collection().insert_one(&session).await?;
        let max_age = i64::from(self.settings.session_absolute_lifetime_days) * 86_400;
        let cookies = vec![
            self.cookie(
                &self.settings.session_cookie_name,
                &token,
                Some(max_age),
                true,
            ),
            self.cookie(&self.settings.csrf_cookie_name, &csrf, Some(max_age), false),
        ];
        Ok((session, cookies))
    }

    /// The `Set-Cookie` values that remove both cookies from the browser.
    pub fn clear(&self) -> Vec<HeaderValue> {
        [
            &self.settings.session_cookie_name,
            &self.settings.csrf_cookie_name,
        ]
        .into_iter()
        .map(|name| self.cookie(name, "\"\"", None, false))
        .collect()
    }

    /// Starlette's `set_cookie` (with `max_age`) and `delete_cookie` (without).
    fn cookie(
        &self,
        name: &str,
        value: &str,
        max_age: Option<i64>,
        http_only: bool,
    ) -> HeaderValue {
        let mut text = format!("{name}={value}");
        match max_age {
            Some(seconds) => text.push_str(&format!("; Max-Age={seconds}")),
            // `expires=0` is written by `http.cookies` as the current time.
            None => text.push_str(&format!(
                "; expires={}; Max-Age=0",
                chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT")
            )),
        }
        text.push_str("; Path=/");
        if let Some(domain) = &self.settings.session_cookie_domain {
            text.push_str(&format!("; Domain={domain}"));
        }
        if self.settings.session_cookie_secure {
            text.push_str("; Secure");
        }
        if http_only {
            text.push_str("; HttpOnly");
        }
        text.push_str(&format!(
            "; SameSite={}",
            self.settings.session_cookie_same_site
        ));
        HeaderValue::from_str(&text).expect("cookie values are header-safe")
    }

    /// `resolve_request_user`: the user and session of a live cookie session, `Ok(None)` without one, and the CSRF
    /// refusal of a state-changing request that does not prove it came from the application.
    pub async fn resolve(
        &self,
        method: &Method,
        headers: &HeaderMap,
    ) -> ApiResult<Result<Option<(User, UserSession)>, CsrfError>> {
        let Some(token) =
            cookie(headers, &self.settings.session_cookie_name).filter(|t| !t.is_empty())
        else {
            return Ok(Ok(None));
        };
        let Some(mut session) = self
            .collection()
            .find_one(doc! { "token_hash": digest(&token) })
            .await?
        else {
            return Ok(Ok(None));
        };
        if !self.is_live(&session) {
            return Ok(Ok(None));
        }
        if !matches!(
            *method,
            Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
        ) && let Err(refusal) = self.verify_csrf(headers, &session)
        {
            return Ok(Err(refusal));
        }
        let Some(user) = super::users::get(self.store, session.user_id).await? else {
            return Ok(Ok(None));
        };
        if !user.is_active {
            return Ok(Ok(None));
        }
        self.touch(&mut session).await?;
        Ok(Ok(Some((user, session))))
    }

    fn verify_csrf(&self, headers: &HeaderMap, session: &UserSession) -> Result<(), CsrfError> {
        let header =
            header_text(headers, &self.settings.csrf_header_name).filter(|h| !h.is_empty());
        let cookie = cookie(headers, &self.settings.csrf_cookie_name).filter(|c| !c.is_empty());
        let (Some(header), Some(cookie)) = (header, cookie) else {
            return Err("Missing or invalid CSRF token");
        };
        if !same(&header, &cookie) {
            return Err("Missing or invalid CSRF token");
        }
        if !same(&digest(&header), &session.csrf_hash) {
            return Err("CSRF token does not belong to this session");
        }
        Ok(())
    }

    /// Recheck a socket's session without extending its idle timeout.
    pub(super) async fn passive(&self, id: ObjectId) -> ApiResult<Option<super::Authenticated>> {
        let Some(session) = self
            .collection()
            .find_one(doc! {"_id":id})
            .await?
            .filter(|s| self.is_live(s))
        else {
            return Ok(None);
        };
        let Some(user) = super::users::get(self.store, session.user_id)
            .await?
            .filter(|u| u.is_active)
        else {
            return Ok(None);
        };
        Ok(Some(super::Authenticated {
            user,
            session: Some(session),
        }))
    }

    fn is_live(&self, session: &UserSession) -> bool {
        let now = DateTime::now().timestamp_millis();
        if session.revoked_at.is_some() || session.expires_at.timestamp_millis() <= now {
            return false;
        }
        let idle = i64::from(self.settings.session_idle_timeout_minutes) * 60_000;
        session.last_seen_at.timestamp_millis() + idle > now
    }

    /// Record activity at most once a minute, naming only the timestamps and only while the session is live.
    async fn touch(&self, session: &mut UserSession) -> ApiResult<()> {
        let now = DateTime::now();
        if now.timestamp_millis() - session.last_seen_at.timestamp_millis() < 60_000 {
            return Ok(());
        }
        let result = self
            .collection()
            .update_one(
                doc! { "_id": session.id, "revoked_at": null },
                doc! { "$set": { "last_seen_at": now, "updated_at": now } },
            )
            .await?;
        if result.modified_count > 0 {
            session.last_seen_at = now;
        }
        Ok(())
    }

    /// The user's live sessions, most recently seen first.
    pub async fn list_for_user(&self, user_id: ObjectId) -> ApiResult<Vec<UserSession>> {
        use futures_util::TryStreamExt;
        let sessions: Vec<UserSession> = self
            .collection()
            .find(doc! { "user_id": user_id, "revoked_at": null })
            .sort(doc! { "last_seen_at": -1 })
            .await?
            .try_collect()
            .await?;
        Ok(sessions.into_iter().filter(|s| self.is_live(s)).collect())
    }

    /// Revoke one of a user's own sessions, once.
    pub async fn revoke(&self, user_id: ObjectId, session_id: ObjectId) -> ApiResult<bool> {
        let now = DateTime::now();
        let result = self
            .collection()
            .update_one(
                doc! { "_id": session_id, "user_id": user_id, "revoked_at": null },
                doc! { "$set": { "revoked_at": now, "updated_at": now } },
            )
            .await?;
        Ok(result.modified_count == 1)
    }

    /// Revoke every session of a user, optionally keeping one.
    pub async fn revoke_all(&self, user_id: ObjectId, except: Option<ObjectId>) -> ApiResult<u64> {
        let now = DateTime::now();
        let mut criteria = doc! { "user_id": user_id, "revoked_at": null };
        if let Some(kept) = except {
            criteria.insert("_id", doc! { "$ne": kept });
        }
        let result = self
            .collection()
            .update_many(
                criteria,
                doc! { "$set": { "revoked_at": now, "updated_at": now } },
            )
            .await?;
        Ok(result.modified_count)
    }

    /// Record a completed step-up on a session.
    pub async fn mark_mfa_verified(&self, session: &mut UserSession) -> ApiResult<()> {
        let now = DateTime::now();
        self.collection()
            .update_one(
                doc! { "_id": session.id, "revoked_at": null },
                doc! { "$set": { "mfa_verified_at": now, "updated_at": now } },
            )
            .await?;
        session.mfa_verified_at = Some(now);
        Ok(())
    }

    /// Whether a session completed step-up inside the allowed window.
    pub fn has_fresh_mfa(&self, session: Option<&UserSession>) -> bool {
        let Some(verified) = session.and_then(|s| s.mfa_verified_at) else {
            return false;
        };
        let window = i64::from(self.settings.mfa_step_up_window_minutes) * 60_000;
        verified.timestamp_millis() + window > DateTime::now().timestamp_millis()
    }
}

/// The readable name of a client: browser and platform from its user agent.
pub fn label(user_agent: Option<&str>) -> String {
    let Some(agent) = user_agent.filter(|a| !a.is_empty()) else {
        return "Unknown client".into();
    };
    let browser = ["Firefox", "Edg", "Chrome", "Safari"]
        .into_iter()
        .find(|name| agent.contains(name));
    let platform = ["Windows", "Macintosh", "Linux", "Android", "iPhone"]
        .into_iter()
        .find(|name| agent.contains(name));
    let readable = |name: &str| -> String {
        match name {
            "Edg" => "Edge".into(),
            "Macintosh" => "macOS".into(),
            "iPhone" => "iOS".into(),
            other => other.into(),
        }
    };
    match (browser, platform) {
        (Some(b), Some(p)) => format!("{} on {}", readable(b), readable(p)),
        (Some(b), None) => readable(b),
        (None, _) => agent.chars().take(60).collect(),
    }
}

/// The user agent a session records.
pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    header_text(headers, header::USER_AGENT.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_read_as_python_writes_them() {
        assert_eq!(label(None), "Unknown client");
        assert_eq!(
            label(Some(
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit Chrome/131 Safari Edg/131"
            )),
            "Edge on Windows"
        );
        assert_eq!(label(Some("Mozilla/5.0 (iPhone) Safari")), "Safari on iOS");
        assert_eq!(label(Some("Firefox/133")), "Firefox");
        assert_eq!(label(Some(&"x".repeat(80))), "x".repeat(60));
    }
}
