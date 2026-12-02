//! Who a Mist credential belongs to (`integrations/mist.py`, `integrations/mist_session.py`): an organization
//! service token bound to one organization, read-only or able to write, and a Mist password sign-in run as a
//! browser session and signed out again.
//!
//! The errors carry Python's messages, because they reach the person as the response's `detail`.

use crate::mist::{MistEndpoint, region_base_url};
use guardian_core::capture::py_str;
use guardian_store::documents::organization::MistCloudRegion;
use reqwest::header::{COOKIE, HeaderMap, HeaderValue, REFERER, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::{Map, Value, json};
use std::time::Duration;

const READ_ONLY_ROLES: &[&str] = &["read", "readonly", "read_only", "viewer"];
const WRITE_ROLES: &[&str] = &["admin", "super_admin", "write"];
const TIMEOUT: Duration = Duration::from_secs(30);
/// The refusal of a credential that reaches the organization without write access.
pub const WRITE_ACCESS_REQUIRED: &str =
    "A Mist administrator credential with write access is required";

/// Why a credential cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MistError {
    /// `MistVerificationError`.
    Verification(String),
    /// `MistMfaRequiredError`: the password was right, a second factor is still owed.
    MfaRequired(String),
}

impl MistError {
    pub fn message(&self) -> &str {
        match self {
            Self::Verification(message) | Self::MfaRequired(message) => message,
        }
    }
}

fn refused(message: &str) -> MistError {
    MistError::Verification(message.to_string())
}

/// `MistOrganizationAccess`: the one organization a service token reaches.
#[derive(Debug, Clone)]
pub struct Access {
    pub org_id: String,
    pub org_name: String,
    pub privileges: Vec<String>,
    /// `str(identity.email or identity.name or "") or None`: who the credential acts as.
    pub actor: Option<String>,
}

fn actor_of(identity: &Map<String, Value>) -> Option<String> {
    Some(first_truthy(&[identity.get("email"), identity.get("name")]))
        .filter(|actor| !actor.is_empty())
}

fn client(endpoint: &MistEndpoint) -> Result<Client, MistError> {
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT);
    if !endpoint.use_proxy {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|_| refused("Mist identity verification is unavailable; try again"))
}

fn base_url(endpoint: &MistEndpoint, region: MistCloudRegion) -> String {
    endpoint
        .base_url_override
        .clone()
        .unwrap_or_else(|| region_base_url(region).to_string())
        .trim_end_matches('/')
        .to_string()
}

/// Python's truthiness of a JSON value.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

/// `str(a or b or c)`.
fn first_truthy(values: &[Option<&Value>]) -> String {
    values
        .iter()
        .find(|v| truthy(**v))
        .or(values.last())
        .and_then(|v| *v)
        .map(py_str)
        .unwrap_or_default()
}

/// `credential_headers`: a retained session's cookie, CSRF token and referer, or `Authorization: Token`. `None` for
/// a session credential that does not parse.
pub fn credential_headers(credential: &str) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    let Some(session) = credential.strip_prefix(crate::restores::SESSION_PREFIX) else {
        let mut authorization = HeaderValue::from_str(&format!("Token {credential}")).ok()?;
        authorization.set_sensitive(true);
        headers.insert(reqwest::header::AUTHORIZATION, authorization);
        return Some(headers);
    };
    let data = guardian_core::pyjson::loads(session).ok()?;
    let field = |name: &str| data.get(name).and_then(Value::as_str);
    let mut cookie = HeaderValue::from_str(field("cookie")?).ok()?;
    cookie.set_sensitive(true);
    headers.insert(COOKIE, cookie);
    headers.insert("x-csrftoken", HeaderValue::from_str(field("csrf")?).ok()?);
    headers.insert(
        REFERER,
        HeaderValue::from_str(&format!("{}/", field("origin")?)).ok()?,
    );
    Some(headers)
}

/// `_fetch_identity`: `GET /api/v1/self` with the token, which must answer 200 with an object.
async fn fetch_identity(
    token: &str,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
) -> Result<Map<String, Value>, MistError> {
    if !token.is_ascii() {
        return Err(refused(
            "The credential contains characters that cannot be sent to Mist",
        ));
    }
    let unavailable = || refused("Mist identity verification is unavailable; try again");
    let headers =
        credential_headers(token).ok_or_else(|| refused("Mist rejected the credential"))?;
    let response = client(endpoint)?
        .get(format!("{}/api/v1/self", base_url(endpoint, region)))
        .headers(headers)
        .send()
        .await
        .map_err(|_| unavailable())?;
    let status = response.status();
    let body = response.bytes().await.map_err(|_| unavailable())?;
    // The body is read before the status, as Python reads it.
    let identity: Value = serde_json::from_slice(&body)
        .map_err(|_| refused("Mist returned an invalid identity response"))?;
    match identity {
        Value::Object(map) if status == StatusCode::OK => Ok(map),
        _ => Err(refused("Mist rejected the credential")),
    }
}

fn role(privilege: &Map<String, Value>) -> String {
    let role = privilege.get("role");
    if truthy(role) {
        role.map(py_str).unwrap_or_default().to_lowercase()
    } else {
        String::new()
    }
}

/// `verify_read_only_token`, widened on purpose: the token reaches exactly one organization, with a role Mist names
/// as read-only or as able to write. Python refuses a token that can write; here the stored token may also be the
/// one a restore writes with when the administrator supplies none.
pub async fn verify_service_token(
    token: &str,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
) -> Result<Access, MistError> {
    let identity = fetch_identity(token, region, endpoint).await?;
    let Some(Value::Array(privileges)) = identity.get("privileges") else {
        return Err(refused(
            "Mist did not return organization privileges for this token",
        ));
    };
    let organizations: Vec<&Map<String, Value>> = privileges
        .iter()
        .filter_map(Value::as_object)
        .filter(|p| {
            p.get("scope").and_then(Value::as_str) == Some("org")
                && p.get("org_id").is_some_and(Value::is_string)
        })
        .collect();
    let mut ids: Vec<&str> = organizations
        .iter()
        .filter_map(|p| p.get("org_id").and_then(Value::as_str))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != 1 {
        return Err(refused(
            "An organization API token with access to exactly one organization is required",
        ));
    }
    let privilege = organizations[0];
    let role = role(privilege);
    if !READ_ONLY_ROLES.contains(&role.as_str()) && !WRITE_ROLES.contains(&role.as_str()) {
        return Err(refused(
            "Mist did not provide enough privilege metadata to prove the token is read-only",
        ));
    }
    let org_id = ids[0].to_string();
    let org_id_value = json!(org_id);
    Ok(Access {
        org_name: first_truthy(&[
            privilege.get("org_name"),
            privilege.get("name"),
            Some(&org_id_value),
        ]),
        privileges: ["role", "scope"]
            .iter()
            .filter_map(|key| privilege.get(*key).filter(|v| !v.is_null()))
            .map(py_str)
            .collect(),
        org_id,
        actor: actor_of(&identity),
    })
}

/// `verify_write_token`: a freshly supplied administrator credential, a token or a retained session, that can write
/// to this organization.
pub async fn verify_write_token(
    credential: &str,
    org_id: &str,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
) -> Result<Access, MistError> {
    let identity = fetch_identity(credential, region, endpoint).await?;
    let privilege = match identity.get("privileges") {
        Some(Value::Array(privileges)) => {
            privileges.iter().filter_map(Value::as_object).find(|p| {
                p.get("org_id").and_then(Value::as_str) == Some(org_id)
                    && p.get("scope").and_then(Value::as_str) == Some("org")
            })
        }
        _ => None,
    };
    let Some(privilege) = privilege else {
        return Err(refused(
            "The Mist administrator does not have access to the requested organization",
        ));
    };
    if !WRITE_ROLES.contains(&role(privilege).as_str()) {
        return Err(refused(WRITE_ACCESS_REQUIRED));
    }
    let org_id_value = json!(org_id);
    Ok(Access {
        org_name: first_truthy(&[
            privilege.get("org_name"),
            privilege.get("name"),
            Some(&org_id_value),
        ]),
        privileges: ["role", "scope"]
            .iter()
            .filter_map(|key| privilege.get(*key).filter(|v| !v.is_null()))
            .map(py_str)
            .collect(),
        org_id: org_id.to_string(),
        actor: actor_of(&identity),
    })
}

/// httpx's cookie jar as far as a Mist session uses it: names in the order first set, a later value replacing an
/// earlier one in place, and a cookie that expires on arrival removed.
#[derive(Default)]
struct Jar {
    cookies: Vec<(String, String)>,
    /// The headers set on Python's client once signed in. Its `Cookie` then stays as it was, since httpx adds the
    /// jar's cookies only to a request that has none, so a cookie Mist changes afterwards is not sent.
    signed_in: Option<HeaderMap>,
}

impl Jar {
    fn absorb(&mut self, headers: &HeaderMap) {
        for header in headers.get_all(SET_COOKIE) {
            let Ok(text) = header.to_str() else { continue };
            let mut parts = text.split(';');
            let Some((name, value)) = parts.next().and_then(|first| first.split_once('=')) else {
                continue;
            };
            let (name, value) = (name.trim().to_string(), value.trim().to_string());
            let expired = parts.any(|attribute| {
                let (key, item) = attribute.split_once('=').unwrap_or((attribute, ""));
                key.trim().eq_ignore_ascii_case("max-age")
                    && item.trim().parse::<i64>().is_ok_and(|age| age <= 0)
            });
            let found = self.cookies.iter().position(|(n, _)| *n == name);
            match (found, expired) {
                (Some(i), true) => {
                    self.cookies.remove(i);
                }
                (Some(i), false) => self.cookies[i].1 = value,
                (None, false) => self.cookies.push((name, value)),
                (None, true) => {}
            }
        }
    }

    fn header(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// `session_credential`: `mist-session:` and Python's `json.dumps` of the cookie header the signed-in client
    /// sends, the CSRF token and the origin.
    fn credential(&self, origin: &str) -> Result<String, MistError> {
        let headers = self.session(origin)?;
        let text = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let mut out = String::from(crate::restores::SESSION_PREFIX);
        for (index, (key, value)) in [
            ("cookie", text("cookie")),
            ("csrf", text("x-csrftoken")),
            ("origin", origin.to_string()),
        ]
        .iter()
        .enumerate()
        {
            out.push_str(if index == 0 { "{" } else { ", " });
            guardian_core::pyjson::write_str(key, &mut out);
            out.push_str(": ");
            guardian_core::pyjson::write_str(value, &mut out);
        }
        out.push('}');
        Ok(out)
    }

    /// `session_credential` turned into the headers `credential_headers` sends.
    fn session(&self, origin: &str) -> Result<HeaderMap, MistError> {
        let named = |prefix: &str| {
            self.cookies
                .iter()
                .find(|(name, _)| name == prefix || name.starts_with(&format!("{prefix}.")))
        };
        let (Some((_, csrf)), Some(_)) = (named("csrftoken"), named("sessionid")) else {
            return Err(refused("Mist did not return a complete login session"));
        };
        let mut headers = HeaderMap::new();
        let value = |text: &str| {
            HeaderValue::from_str(text)
                .map_err(|_| refused("Mist did not return a complete login session"))
        };
        let pinned = self
            .signed_in
            .as_ref()
            .and_then(|headers| headers.get(COOKIE))
            .and_then(|cookie| cookie.to_str().ok());
        let mut cookie = value(&pinned.map_or_else(|| self.header(), str::to_string))?;
        cookie.set_sensitive(true);
        headers.insert(COOKIE, cookie);
        headers.insert("x-csrftoken", value(csrf)?);
        headers.insert(REFERER, value(&format!("{origin}/"))?);
        Ok(headers)
    }
}

/// `require_completed_mfa`.
fn completed_mfa(identity: &Map<String, Value>) -> Result<(), MistError> {
    if truthy(identity.get("two_factor_required"))
        && identity.get("two_factor_passed") != Some(&Value::Bool(true))
    {
        return Err(MistError::MfaRequired(
            "Enter a valid Mist multi-factor code".into(),
        ));
    }
    Ok(())
}

/// What a person typed to sign in with their Mist account.
pub struct MistLogin<'a> {
    pub email: &'a str,
    pub password: &'a str,
    pub two_factor: Option<&'a str>,
}

/// `MistVerificationService.login` without keeping the session: sign in, read who it is, and always sign out.
pub async fn login(
    credentials: &MistLogin<'_>,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
) -> Result<Map<String, Value>, MistError> {
    signed_in(credentials, region, endpoint, false)
        .await
        .map(|(_, identity)| identity)
}

/// `MistVerificationService.login(retain_session=True)`: sign in and keep the session as a `mist-session:`
/// credential (`session_credential`), which the caller signs out. A failed sign-in is signed out here.
pub async fn login_retained(
    credentials: &MistLogin<'_>,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
) -> Result<(String, Map<String, Value>), MistError> {
    signed_in(credentials, region, endpoint, true).await
}

async fn signed_in(
    credentials: &MistLogin<'_>,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
    retain: bool,
) -> Result<(String, Map<String, Value>), MistError> {
    let http = client(endpoint)?;
    let origin = base_url(endpoint, region);
    let mut jar = Jar::default();
    let outcome = match session(&http, &origin, credentials, &mut jar).await {
        Ok(identity) => jar
            .credential(&origin)
            .map(|credential| (credential, identity)),
        Err(error) => Err(error),
    };
    if retain && outcome.is_ok() {
        return outcome;
    }
    if !jar.cookies.is_empty() {
        // Best effort, as `logout_session`: cleanup never replaces the outcome.
        let headers = jar.session(&origin).unwrap_or_else(|_| {
            jar.signed_in.clone().unwrap_or_else(|| {
                let mut headers = HeaderMap::new();
                if let Ok(cookie) = HeaderValue::from_str(&jar.header()) {
                    headers.insert(COOKIE, cookie);
                }
                headers
            })
        });
        let _ = http
            .post(format!("{origin}/api/v1/logout"))
            .headers(headers)
            .send()
            .await;
    }
    outcome
}

async fn session(
    http: &Client,
    origin: &str,
    credentials: &MistLogin<'_>,
    jar: &mut Jar,
) -> Result<Map<String, Value>, MistError> {
    let unavailable = || refused("Mist authentication is unavailable; try again");
    let mut payload = json!({ "email": credentials.email, "password": credentials.password });
    if let Some(code) = credentials.two_factor {
        payload["two_factor"] = json!(code);
    }
    let response = http
        .post(format!("{origin}/api/v1/login"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&payload).unwrap_or_default())
        .send()
        .await
        .map_err(|_| unavailable())?;
    jar.absorb(response.headers());
    let status = response.status();
    let body = response.bytes().await.map_err(|_| unavailable())?;
    if status != StatusCode::OK {
        return Err(refused("Mist rejected the login or multi-factor code"));
    }
    if !body.is_empty() {
        let login: Value = serde_json::from_slice(&body)
            .map_err(|_| refused("Mist returned an invalid login response"))?;
        if let Value::Object(login) = &login {
            completed_mfa(login)?;
        }
    }
    let headers = jar.session(origin)?;
    jar.signed_in = Some(headers.clone());
    let response = http
        .get(format!("{origin}/api/v1/self"))
        .headers(headers)
        .send()
        .await
        .map_err(|_| unavailable())?;
    jar.absorb(response.headers());
    let status = response.status();
    let body = response.bytes().await.map_err(|_| unavailable())?;
    if status != StatusCode::OK {
        return Err(refused("Mist rejected the login"));
    }
    let identity: Value = serde_json::from_slice(&body)
        .map_err(|_| refused("Mist returned an invalid identity response"))?;
    let identity = match identity {
        Value::Object(map) if truthy(map.get("email")) => map,
        _ => return Err(refused("Mist returned an invalid identity response")),
    };
    completed_mfa(&identity)?;
    if py_str(&identity["email"]).to_lowercase() != credentials.email.to_lowercase() {
        return Err(refused("Mist returned a different account identity"));
    }
    jar.session(origin)?;
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_jar_keeps_first_set_order_and_drops_what_expires() {
        let mut jar = Jar::default();
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("csrftoken.eu=c1; Path=/"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("sessionid.eu=s1; HttpOnly"),
        );
        headers.append(SET_COOKIE, HeaderValue::from_static("other=o; Max-Age=60"));
        jar.absorb(&headers);
        let mut later = HeaderMap::new();
        later.append(SET_COOKIE, HeaderValue::from_static("csrftoken.eu=c2"));
        later.append(SET_COOKIE, HeaderValue::from_static("other=; Max-Age=0"));
        jar.absorb(&later);
        assert_eq!(jar.header(), "csrftoken.eu=c2; sessionid.eu=s1");
        let headers = jar.session("https://api.eu.mist.com").unwrap();
        assert_eq!(headers["x-csrftoken"], "c2");
        assert_eq!(headers[REFERER], "https://api.eu.mist.com/");
        assert!(Jar::default().session("x").is_err());
    }

    #[test]
    fn a_name_falls_back_as_python_or_chains_do() {
        let blank = json!("");
        let name = json!("Lab");
        let id = json!("org-1");
        assert_eq!(first_truthy(&[Some(&blank), Some(&name), Some(&id)]), "Lab");
        assert_eq!(first_truthy(&[None, Some(&blank), Some(&id)]), "org-1");
    }
}
