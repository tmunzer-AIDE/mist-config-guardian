//! The short-lived Mist client a restore writes with (`integrations/mist_mutation.py`), under the administrator's
//! delegated credential: an API token, or a `mist-session:` login session it signs out of when it is closed.
//!
//! Its retries are Python's, chosen so a retry never applies a write twice. GET, PUT and DELETE are retried on 429,
//! 502, 503, 504 and on transport failures; POST only on 429, the one answer that proves Mist did not process it.
//! Three attempts, waiting 0.5 s then 1 s, or a numeric `Retry-After` up to 30 s. A write that failed in transport, was
//! answered with a server error, succeeded with an unreadable body, or failed after an earlier ambiguous attempt
//! reports `outcome_unknown`: Mist may hold it.

use crate::mist::{MistEndpoint, region_base_url};
use crate::restores::SESSION_PREFIX;
use crate::side_content::{Kind, Slot, template_body, write_path};
use guardian_core::registry::ObjectDefinition;
use guardian_store::documents::organization::MistCloudRegion;
use reqwest::{Method, StatusCode};
use serde_json::{Map, Value};
use std::time::Duration;

const MAX_ATTEMPTS: u32 = 3;
const RETRY_AFTER_CAP: Duration = Duration::from_secs(30);
const PAGE_LIMIT: u32 = 1000;

/// How a Mist write or read failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteErrorKind {
    /// Mist answered with a status the request did not succeed with (`MistMutationStatusError`).
    Status,
    /// No usable answer (`MistMutationTransportError`).
    Transport,
    /// An answer that is not what was asked for (`MistMutationError`).
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MistWriteError {
    pub kind: WriteErrorKind,
    pub message: String,
    /// Mist may have applied the write.
    pub outcome_unknown: bool,
    pub status_code: Option<u16>,
}

impl std::fmt::Display for MistWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MistWriteError {}

fn failure(
    kind: WriteErrorKind,
    message: impl Into<String>,
    outcome_unknown: bool,
) -> MistWriteError {
    MistWriteError {
        kind,
        message: message.into(),
        outcome_unknown,
        status_code: None,
    }
}

/// The final answer to a request, and whether an earlier attempt may already have applied it.
struct Sent {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
    ambiguous: bool,
}

/// The headers a delegated credential signs in with (`credential_headers`).
fn credential_headers(credential: &str) -> Result<Vec<(&'static str, String)>, MistWriteError> {
    let Some(session) = credential.strip_prefix(SESSION_PREFIX) else {
        return Ok(vec![("Authorization", format!("Token {credential}"))]);
    };
    let invalid = || {
        failure(
            WriteErrorKind::Invalid,
            "The delegated Mist session is malformed",
            false,
        )
    };
    let data: Value = guardian_core::pyjson::loads(session).map_err(|_| invalid())?;
    let field = |name: &str| {
        data.get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(invalid)
    };
    Ok(vec![
        ("Cookie", field("cookie")?),
        ("X-CSRFToken", field("csrf")?),
        ("Referer", format!("{}/", field("origin")?)),
    ])
}

/// The Mist calls a restore makes, which tests answer from memory.
pub trait MistObjects: Sync {
    fn create(
        &self,
        definition: &ObjectDefinition,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> impl Future<Output = Result<Map<String, Value>, MistWriteError>> + Send;

    fn get_current(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> impl Future<Output = Result<Option<Map<String, Value>>, MistWriteError>> + Send;

    fn list_objects(
        &self,
        definition: &ObjectDefinition,
        org_id: &str,
        site_id: Option<&str>,
    ) -> impl Future<Output = Result<Vec<Map<String, Value>>, MistWriteError>> + Send;

    fn update(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> impl Future<Output = Result<Option<Map<String, Value>>, MistWriteError>> + Send;

    fn delete(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> impl Future<Output = Result<(), MistWriteError>> + Send;

    /// Write one piece of side content back to the object it belongs to (`side_content::SLOTS`).
    #[allow(clippy::too_many_arguments)]
    fn write_side_content(
        &self,
        slot: &'static Slot,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
        content_type: &str,
        data: &[u8],
    ) -> impl Future<Output = Result<(), MistWriteError>> + Send {
        let _ = (slot, object_id, org_id, site_id, content_type, data);
        async {
            Err(failure(
                WriteErrorKind::Invalid,
                "this Mist cannot write side content",
                false,
            ))
        }
    }

    /// Assign one device of the organization's inventory to a site, never moving one already on another site.
    fn assign_to_site(
        &self,
        org_id: &str,
        site_id: &str,
        mac: &str,
    ) -> impl Future<Output = Result<Assignment, MistWriteError>> + Send {
        let _ = (org_id, site_id, mac);
        async {
            Err(failure(
                WriteErrorKind::Invalid,
                "this Mist cannot assign devices",
                false,
            ))
        }
    }
}

/// What Mist did with a device asked onto a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assignment {
    Assigned,
    /// Mist kept the device where it is, or no longer has it, with its reason.
    Refused(String),
}

impl MistObjects for MistWriter {
    async fn create(
        &self,
        definition: &ObjectDefinition,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Map<String, Value>, MistWriteError> {
        MistWriter::create(self, definition, configuration, org_id, site_id).await
    }

    async fn get_current(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        MistWriter::get_current(self, definition, object_id, org_id, site_id).await
    }

    async fn list_objects(
        &self,
        definition: &ObjectDefinition,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, MistWriteError> {
        MistWriter::list_objects(self, definition, org_id, site_id).await
    }

    async fn update(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        MistWriter::update(self, definition, object_id, configuration, org_id, site_id).await
    }

    async fn delete(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<(), MistWriteError> {
        MistWriter::delete(self, definition, object_id, org_id, site_id).await
    }

    async fn assign_to_site(
        &self,
        org_id: &str,
        site_id: &str,
        mac: &str,
    ) -> Result<Assignment, MistWriteError> {
        MistWriter::assign_to_site(self, org_id, site_id, mac).await
    }

    async fn write_side_content(
        &self,
        slot: &'static Slot,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
        content_type: &str,
        data: &[u8],
    ) -> Result<(), MistWriteError> {
        MistWriter::write_side_content(self, slot, object_id, org_id, site_id, content_type, data)
            .await
    }
}

/// What a request carries.
#[derive(Debug, Clone, Copy)]
pub enum Body<'a> {
    Json(&'a Map<String, Value>),
    /// One file, as the `file` field of a `multipart/form-data` body.
    File {
        filename: &'a str,
        content_type: &'a str,
        data: &'a [u8],
    },
}

/// A `multipart/form-data` body holding one `file` field, and its content type. The boundary comes from the file's
/// digest, so it does not occur in the file.
pub fn multipart(filename: &str, content_type: &str, data: &[u8]) -> (String, Vec<u8>) {
    use sha2::Digest;
    let boundary = format!(
        "guardian-{}",
        &hex::encode(sha2::Sha256::digest(data))[..32]
    );
    let mut body = Vec::with_capacity(data.len() + 256);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// The file name an image is uploaded under.
fn file_name(slot: &Slot, content_type: &str) -> String {
    let extension = match content_type {
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        _ => "png",
    };
    format!("{}.{extension}", slot.name)
}

/// How the client waits between attempts; tests record the delays instead.
pub type Sleep =
    std::sync::Arc<dyn Fn(Duration) -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

pub struct MistWriter {
    http: reqwest::Client,
    base_url: String,
    session: bool,
    /// The first back-off; Python waits 0.5 s, doubling.
    backoff_unit: Duration,
    sleep: Sleep,
}

impl MistWriter {
    pub fn new(
        credential: &str,
        region: MistCloudRegion,
        endpoint: &MistEndpoint,
    ) -> Result<Self, MistWriteError> {
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in credential_headers(credential)? {
            let mut value = reqwest::header::HeaderValue::from_str(&value).map_err(|_| {
                failure(
                    WriteErrorKind::Invalid,
                    "The delegated Mist credential is malformed",
                    false,
                )
            })?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30));
        if !endpoint.use_proxy {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|_| {
            failure(
                WriteErrorKind::Transport,
                "Unable to open a Mist client",
                false,
            )
        })?;
        Ok(Self {
            http,
            base_url: endpoint
                .base_url_override
                .clone()
                .unwrap_or_else(|| region_base_url(region).to_string())
                .trim_end_matches('/')
                .to_string(),
            session: credential.starts_with(SESSION_PREFIX),
            backoff_unit: endpoint.retry_unit * 2,
            sleep: std::sync::Arc::new(|delay| Box::pin(tokio::time::sleep(delay))),
        })
    }

    /// Wait between attempts with `sleep` instead.
    pub fn with_sleep(mut self, sleep: Sleep) -> Self {
        self.sleep = sleep;
        self
    }

    /// Sign out of a login session, best effort: cleanup must not replace a restore's own failure.
    pub async fn close(self) {
        if self.session {
            let _ = self
                .http
                .post(format!("{}/api/v1/logout", self.base_url))
                .send()
                .await;
        }
    }

    fn backoff(&self, attempt: u32) -> Duration {
        self.backoff_unit * 2u32.pow(attempt - 1)
    }

    fn retry_delay(&self, headers: &reqwest::header::HeaderMap, attempt: u32) -> Duration {
        let advertised = headers
            .get("Retry-After")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if !advertised.is_empty() && advertised.chars().all(|c| c.is_ascii_digit()) {
            let seconds: u64 = advertised.parse().unwrap_or(u64::MAX);
            return Duration::from_secs(seconds).min(RETRY_AFTER_CAP);
        }
        self.backoff(attempt)
    }

    /// One request, retried only where a retry cannot apply a write twice.
    async fn send(
        &self,
        method: Method,
        path: &str,
        action: &str,
        object_type: &str,
        body: Option<Body<'_>>,
        query: &[(String, String)],
    ) -> Result<Sent, MistWriteError> {
        let file = match body {
            Some(Body::File {
                filename,
                content_type,
                data,
            }) => Some(multipart(filename, content_type, data)),
            _ => None,
        };
        let write = method != Method::GET;
        let post = method == Method::POST;
        let mut ambiguous = false;
        for attempt in 1..=MAX_ATTEMPTS {
            let last = attempt == MAX_ATTEMPTS;
            let mut request = self
                .http
                .request(method.clone(), format!("{}{path}", self.base_url));
            if !query.is_empty() {
                request = request.query(query);
            }
            match (body, &file) {
                (Some(Body::Json(json)), _) => {
                    request = request
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .body(serde_json::to_vec(json).expect("a JSON object serializes"));
                }
                (Some(Body::File { .. }), Some((content_type, bytes))) => {
                    request = request
                        .header(reqwest::header::CONTENT_TYPE, content_type.as_str())
                        .body(bytes.clone());
                }
                _ => {}
            }
            let answer = async {
                let response = request.send().await?;
                let status = response.status();
                let headers = response.headers().clone();
                let body = response.bytes().await?.to_vec();
                Ok::<_, reqwest::Error>((status, headers, body))
            }
            .await;
            let (status, headers, body) = match answer {
                Ok(answer) => answer,
                Err(error) if error.is_builder() => {
                    return Err(failure(
                        WriteErrorKind::Transport,
                        format!("Mist returned an unusable answer to {action} {object_type}"),
                        write,
                    ));
                }
                Err(_) => {
                    if post || last {
                        return Err(failure(
                            WriteErrorKind::Transport,
                            format!("Unable to reach Mist to {action} {object_type}"),
                            write,
                        ));
                    }
                    ambiguous = ambiguous || write;
                    (self.sleep)(self.backoff(attempt)).await;
                    continue;
                }
            };
            let retryable_status = matches!(status.as_u16(), 429 | 502 | 503 | 504);
            let retryable = retryable_status && (!post || status == StatusCode::TOO_MANY_REQUESTS);
            if !retryable || last {
                return Ok(Sent {
                    status,
                    headers,
                    body,
                    ambiguous,
                });
            }
            ambiguous = ambiguous || (write && status.is_server_error());
            (self.sleep)(self.retry_delay(&headers, attempt)).await;
        }
        unreachable!("the last attempt returns")
    }

    /// Classify the final answer (`_response_payload`).
    fn payload(
        sent: &Sent,
        action: &str,
        object_type: &str,
        write: bool,
    ) -> Result<Option<Value>, MistWriteError> {
        if !matches!(sent.status.as_u16(), 200 | 201 | 202 | 204) {
            return Err(MistWriteError {
                kind: WriteErrorKind::Status,
                message: format!(
                    "Mist failed to {action} {object_type} ({})",
                    sent.status.as_u16()
                ),
                outcome_unknown: write && (sent.ambiguous || sent.status.is_server_error()),
                status_code: Some(sent.status.as_u16()),
            });
        }
        if sent.status == StatusCode::NO_CONTENT || sent.body.is_empty() {
            return Ok(None);
        }
        guardian_core::pyjson::loads_slice(&sent.body)
            .map(Some)
            .map_err(|_| {
                failure(
                    WriteErrorKind::Invalid,
                    format!("Mist returned invalid JSON after {action} of {object_type}"),
                    write,
                )
            })
    }

    fn collection(
        definition: &ObjectDefinition,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<String, MistWriteError> {
        definition.path(org_id, site_id).ok_or_else(|| {
            failure(
                WriteErrorKind::Invalid,
                format!("site_id is required for {}", definition.key),
                false,
            )
        })
    }

    /// The read, update and delete path of one object: the collection's for a singleton. Sites are listed under
    /// the organization but each one lives at `/sites/{id}`; Mist answers 404 under `/orgs/{org}/sites/{id}`.
    fn item(
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<String, MistWriteError> {
        if definition.key == "sites" {
            return Ok(format!("/api/v1/sites/{object_id}"));
        }
        let collection = Self::collection(definition, org_id, site_id)?;
        Ok(if definition.is_list {
            format!("{collection}/{object_id}")
        } else {
            collection
        })
    }

    /// Create one configuration object.
    pub async fn create(
        &self,
        definition: &ObjectDefinition,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Map<String, Value>, MistWriteError> {
        let path = Self::collection(definition, org_id, site_id)?;
        let sent = self
            .send(
                Method::POST,
                &path,
                "create",
                &definition.key,
                Some(Body::Json(configuration)),
                &[],
            )
            .await?;
        match Self::payload(&sent, "create", &definition.key, true)? {
            Some(Value::Object(created)) => Ok(created),
            _ => Err(failure(
                WriteErrorKind::Invalid,
                format!("Mist did not return the created {}", definition.key),
                true,
            )),
        }
    }

    /// Read one live object; `None` when Mist says it does not exist.
    pub async fn get_current(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        let path = Self::item(definition, object_id, org_id, site_id)?;
        let sent = self
            .send(Method::GET, &path, "read", &definition.key, None, &[])
            .await?;
        if sent.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        match Self::payload(&sent, "read", &definition.key, false)? {
            Some(Value::Object(current)) => Ok(Some(current)),
            _ => Err(failure(
                WriteErrorKind::Invalid,
                format!("Mist did not return the current {}", definition.key),
                false,
            )),
        }
    }

    /// Every live object of one type at one scope, paged and filtered as the collector reads it.
    pub async fn list_objects(
        &self,
        definition: &ObjectDefinition,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, MistWriteError> {
        let path = Self::collection(definition, org_id, site_id)?;
        let mut items = Vec::new();
        let mut page = 1u64;
        loop {
            let mut query = definition.request_params.clone();
            query.push(("limit".into(), PAGE_LIMIT.to_string()));
            query.push(("page".into(), page.to_string()));
            let sent = self
                .send(Method::GET, &path, "list", &definition.key, None, &query)
                .await?;
            let mut payload = Self::payload(&sent, "list", &definition.key, false)?;
            if let (Some(key), Some(Value::Object(envelope))) =
                (&definition.response_items_key, &mut payload)
            {
                payload = envelope.remove(key);
            }
            let Some(Value::Array(list)) = payload else {
                return Err(failure(
                    WriteErrorKind::Invalid,
                    format!("Mist returned an invalid list for {}", definition.key),
                    false,
                ));
            };
            let count = list.len() as u64;
            items.extend(list.into_iter().filter_map(|item| match item {
                Value::Object(map) => Some(map),
                _ => None,
            }));
            if crate::mist::is_last_page(&sent.headers, page, count) {
                return Ok(items);
            }
            page += 1;
        }
    }

    /// Replace one configuration object; what Mist returned, when it returned an object.
    pub async fn update(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        let path = Self::item(definition, object_id, org_id, site_id)?;
        let sent = self
            .send(
                Method::PUT,
                &path,
                "update",
                &definition.key,
                Some(Body::Json(configuration)),
                &[],
            )
            .await?;
        Ok(
            match Self::payload(&sent, "update", &definition.key, true)? {
                Some(Value::Object(updated)) => Some(updated),
                _ => None,
            },
        )
    }

    /// Delete one configuration object. A retry answered 404 after an attempt that may have reached Mist means that
    /// attempt deleted it.
    pub async fn delete(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<(), MistWriteError> {
        let path = Self::item(definition, object_id, org_id, site_id)?;
        let sent = self
            .send(Method::DELETE, &path, "delete", &definition.key, None, &[])
            .await?;
        if sent.ambiguous && sent.status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Self::payload(&sent, "delete", &definition.key, true)?;
        Ok(())
    }

    /// `PUT /orgs/{org_id}/inventory` with `op: assign` and `no_reassign`, so a device an administrator moved to
    /// another site stays there. Mist lists the MACs it assigned under `success`, and why the others were not under
    /// `reason`. A refusal after an attempt that may have reached Mist cannot tell a device already moved from one
    /// that attempt assigned, so it reports the outcome unknown.
    pub async fn assign_to_site(
        &self,
        org_id: &str,
        site_id: &str,
        mac: &str,
    ) -> Result<Assignment, MistWriteError> {
        let mut body = Map::new();
        body.insert("op".into(), Value::from("assign"));
        body.insert("site_id".into(), Value::from(site_id));
        body.insert("macs".into(), Value::from(vec![mac]));
        body.insert("no_reassign".into(), Value::from(true));
        let sent = self
            .send(
                Method::PUT,
                &format!("/api/v1/orgs/{org_id}/inventory"),
                "assign",
                "inventory",
                Some(Body::Json(&body)),
                &[],
            )
            .await?;
        let answer = Self::payload(&sent, "assign", "inventory", true)?;
        let listed = |field: &str| -> Vec<String> {
            answer
                .as_ref()
                .and_then(|answer| answer.get(field))
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        if listed("success")
            .iter()
            .any(|assigned| assigned.eq_ignore_ascii_case(mac))
        {
            return Ok(Assignment::Assigned);
        }
        if sent.ambiguous {
            return Err(failure(
                WriteErrorKind::Invalid,
                "Mist refused a device assignment an earlier attempt may have made",
                true,
            ));
        }
        let reasons = listed("reason");
        Ok(Assignment::Refused(if reasons.is_empty() {
            "Mist did not assign it".into()
        } else {
            reasons.join("; ")
        }))
    }

    /// Upload an image to the slot's endpoint, or put a portal template, which Mist takes as JSON.
    pub async fn write_side_content(
        &self,
        slot: &'static Slot,
        object_id: &str,
        org_id: &str,
        site_id: Option<&str>,
        content_type: &str,
        data: &[u8],
    ) -> Result<(), MistWriteError> {
        let path = write_path(slot, object_id, org_id, site_id).ok_or_else(|| {
            failure(
                WriteErrorKind::Invalid,
                format!("site_id is required for {}", slot.object_type),
                false,
            )
        })?;
        let what = slot.name.replace('_', " ");
        let sent = match slot.kind {
            Kind::Image => {
                let filename = file_name(slot, content_type);
                self.send(
                    Method::POST,
                    &path,
                    "upload",
                    &what,
                    Some(Body::File {
                        filename: &filename,
                        content_type,
                        data,
                    }),
                    &[],
                )
                .await?
            }
            Kind::Template => {
                let Ok(Value::Object(template)) = serde_json::from_slice::<Value>(data) else {
                    return Err(failure(
                        WriteErrorKind::Invalid,
                        "The stored portal template is not a JSON object",
                        false,
                    ));
                };
                let body = template_body(slot, template);
                self.send(
                    Method::PUT,
                    &path,
                    "write",
                    &what,
                    Some(Body::Json(&body)),
                    &[],
                )
                .await?
            }
        };
        let action = match slot.kind {
            Kind::Image => "upload",
            Kind::Template => "write",
        };
        Self::payload(&sent, action, &what, true)?;
        Ok(())
    }
}
