//! The OpenAI-compatible provider client (`integrations/ai_provider.py`): chat completions, model discovery and the
//! connection check.
//!
//! Only bounded, already-redacted evidence is ever passed to [`Provider::complete`]; the client never inspects or
//! logs what it sends. Failures become the same readable, secret-free sentences Python writes, including the httpx
//! exception name Python puts in a transport failure. reqwest does not tell every transport failure apart the way
//! httpx does, so those names are approximated: a refused or unresolved connection is `ConnectError`, a connection
//! that ends early `RemoteProtocolError`, an unusable URL `UnsupportedProtocol`.

use guardian_core::capture::{py_str, truthy};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::{Map, Value, json};
use std::time::{Duration, Instant};

/// `_TEST_MAX_TOKENS`.
const TEST_MAX_TOKENS: i64 = 16;
/// The default `max_response_bytes`: a completion larger than this is refused while it is read.
pub const MAX_RESPONSE_BYTES: usize = 1_048_576;

/// `AiProviderError`: a failure whose message is safe to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ProviderError(pub String);

/// `AiMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub role: String,
    pub content: String,
}

impl Message {
    pub fn new(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.to_string(),
            content: content.into(),
        }
    }
}

/// What a completion may be asked to return (`ResponseFormat`).
#[derive(Debug, Clone, PartialEq)]
pub enum ResponseFormat {
    /// Free text: the request carries no `response_format`.
    Text,
    /// Any JSON object; the shape is described in the prompt.
    JsonObject,
    /// One named JSON schema. `strict` is sent only when it is asked for: a schema outside the provider's strict
    /// subset, such as one with a root `oneOf`, is refused or downgraded when the flag is set.
    JsonSchema {
        name: String,
        schema: Value,
        strict: bool,
    },
}

impl ResponseFormat {
    /// `_response_format`: the request fragment, or nothing for plain text.
    fn payload(&self) -> Option<Value> {
        match self {
            Self::Text => None,
            Self::JsonObject => Some(json!({ "type": "json_object" })),
            Self::JsonSchema {
                name,
                schema,
                strict,
            } => {
                let mut fragment = json!({ "name": name, "schema": schema });
                if *strict {
                    fragment["strict"] = json!(true);
                }
                Some(json!({ "type": "json_schema", "json_schema": fragment }))
            }
        }
    }
}

/// `AiCompletion`: a completion and the usage the provider reported for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    pub content: String,
    pub model: String,
    pub request_tokens: Option<i64>,
    pub response_tokens: Option<i64>,
    pub duration_ms: i64,
    pub finish_reason: Option<String>,
}

/// `AiModel`: one model the provider advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiModel {
    pub id: String,
    pub owned_by: Option<String>,
    pub context_window: Option<i64>,
}

/// Why the API key cannot go in the `Authorization` header, found before any request is made but reported, as
/// Python reports it, only when a request is attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyProblem {
    /// Python's `UnicodeEncodeError`: a character outside ASCII.
    NotAscii,
    /// h11's refusal of a header value: an ASCII control character, or whitespace at the end.
    IllegalValue,
}

/// `OpenAiCompatibleProvider`: one HTTP client bound to one endpoint, model and key.
pub struct Provider {
    http: Result<reqwest::Client, String>,
    base_url: String,
    model: String,
    authorization: Result<Option<HeaderValue>, KeyProblem>,
    timeout: Duration,
    max_response_tokens: i64,
    max_response_bytes: usize,
}

impl Provider {
    /// A client for `base_url` (its trailing `/` dropped), waiting at most `timeout` to connect and for each read,
    /// as httpx applies one timeout to each phase.
    pub fn new(
        base_url: &str,
        model: &str,
        api_key: &str,
        timeout: Duration,
        max_response_tokens: i64,
    ) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeout)
            .read_timeout(timeout)
            .build()
            .map_err(|e| e.to_string());
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            authorization: authorization(api_key),
            timeout,
            max_response_tokens,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// A smaller response limit, for tests.
    pub fn with_max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    /// `describe_http_failure` for a transport failure.
    fn transport(&self, error: &reqwest::Error) -> ProviderError {
        if error.is_timeout() {
            return ProviderError(format!(
                "The provider did not respond within {} seconds.",
                py_g(self.timeout.as_secs_f64())
            ));
        }
        let name = if error.is_builder() {
            "UnsupportedProtocol"
        } else if error.is_connect() {
            "ConnectError"
        } else {
            "RemoteProtocolError"
        };
        ProviderError(format!("The provider could not be reached: {name}."))
    }

    fn unusable() -> ProviderError {
        ProviderError("The provider returned an unusable response.".into())
    }

    /// A request to `path`, with the key when there is one.
    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, ProviderError> {
        let header = match &self.authorization {
            Ok(header) => header.clone(),
            Err(KeyProblem::NotAscii) => {
                return Err(ProviderError(
                    "The API key contains characters that cannot be sent in a request header."
                        .into(),
                ));
            }
            Err(KeyProblem::IllegalValue) => {
                return Err(ProviderError(
                    "The provider could not be reached: LocalProtocolError.".into(),
                ));
            }
        };
        let http = self.http.as_ref().map_err(|_| {
            ProviderError("The provider could not be reached: UnsupportedProtocol.".into())
        })?;
        let mut request = http.request(method, format!("{}{path}", self.base_url));
        if let Some(header) = header {
            request = request.header(AUTHORIZATION, header);
        }
        Ok(request)
    }

    /// Send, and refuse anything but a 2xx as httpx's `raise_for_status` does.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, ProviderError> {
        let response = request.send().await.map_err(|e| self.transport(&e))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ProviderError(describe_status(status, &self.model)));
        }
        Ok(response)
    }

    /// `complete`: a chat completion at temperature 0. `max_tokens` of `None` or 0 uses the client's own bound.
    pub async fn complete(
        &self,
        messages: &[Message],
        max_tokens: Option<i64>,
        format: &ResponseFormat,
    ) -> Result<Completion, ProviderError> {
        let mut payload = json!({
            "model": self.model,
            "temperature": 0,
            "max_tokens": max_tokens.filter(|&m| m != 0).unwrap_or(self.max_response_tokens),
            "messages": messages
                .iter()
                .map(|m| json!({ "role": m.role, "content": m.content }))
                .collect::<Vec<_>>(),
        });
        if let Some(requested) = format.payload() {
            payload["response_format"] = requested;
        }
        let started = Instant::now();
        let request = self
            .request(reqwest::Method::POST, "/chat/completions")?
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&payload).expect("a JSON value serializes"));
        let mut response = self.send(request).await?;
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| self.transport(&e))? {
            data.extend_from_slice(&chunk);
            if data.len() > self.max_response_bytes {
                return Err(ProviderError(
                    "The provider response exceeded the byte limit.".into(),
                ));
            }
        }
        let envelope = parse_json(&data).ok_or_else(Self::unusable)?;
        let choice = envelope
            .as_object()
            .and_then(|e| e.get("choices"))
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(Value::as_object)
            .ok_or_else(Self::unusable)?;
        let content = choice
            .get("message")
            .and_then(Value::as_object)
            .and_then(|message| message.get("content"))
            .ok_or_else(Self::unusable)?;
        let Value::String(content) = content else {
            return Err(ProviderError(
                "The provider returned a completion without text content.".into(),
            ));
        };
        let usage = envelope.get("usage").and_then(Value::as_object);
        let model = envelope
            .get("model")
            .filter(|m| truthy(m))
            .map_or_else(|| self.model.clone(), py_str);
        Ok(Completion {
            content: content.clone(),
            model,
            request_tokens: usage_value(usage, "prompt_tokens"),
            response_tokens: usage_value(usage, "completion_tokens"),
            duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
            finish_reason: choice
                .get("finish_reason")
                .and_then(Value::as_str)
                .filter(|r| finish_reason(r))
                .map(str::to_string),
        })
    }

    /// `POST {base}/decision`: one JEV-style decision request (finite-choice fields scored over one or more
    /// contexts), with this client's model added. The answer is returned as JSON for the caller to check; `timeout`
    /// bounds the whole exchange. Request and response text are kept out of the server's previews.
    pub async fn decide(&self, body: &Value, timeout: Duration) -> Result<Value, ProviderError> {
        let mut payload = body.clone();
        if let Value::Object(map) = &mut payload {
            map.insert("model".into(), Value::String(self.model.clone()));
        }
        let request = self
            .request(reqwest::Method::POST, "/decision")?
            .header(CONTENT_TYPE, "application/json")
            .header("X-Oracle-App", "mist-config-guardian")
            .header("X-Oracle-Omit-Preview", "1")
            .timeout(timeout)
            .body(serde_json::to_vec(&payload).expect("a JSON value serializes"));
        let mut response = self.send(request).await?;
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| self.transport(&e))? {
            data.extend_from_slice(&chunk);
            if data.len() > self.max_response_bytes {
                return Err(ProviderError(
                    "The provider response exceeded the byte limit.".into(),
                ));
            }
        }
        parse_json(&data)
            .filter(Value::is_object)
            .ok_or_else(Self::unusable)
    }

    /// `list_models`: the advertised models, sorted by identifier.
    pub async fn list_models(&self) -> Result<Vec<AiModel>, ProviderError> {
        let response = self
            .send(self.request(reqwest::Method::GET, "/models")?)
            .await?;
        let data = response.bytes().await.map_err(|e| self.transport(&e))?;
        let envelope = parse_json(&data).ok_or_else(Self::unusable)?;
        let entries = envelope
            .as_object()
            .and_then(|e| e.get("data"))
            .ok_or_else(Self::unusable)?;
        let Value::Array(entries) = entries else {
            return Err(ProviderError(
                "The provider returned a model list that is not an array.".into(),
            ));
        };
        let mut models: Vec<AiModel> = entries.iter().filter_map(parse_model).collect();
        models.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(models)
    }

    /// `test_connection`: prove the key and the model with a minimal completion.
    pub async fn test_connection(&self) -> (bool, String) {
        let messages = [
            Message::new("system", "Reply with the single word OK."),
            Message::new("user", "OK"),
        ];
        match self
            .complete(&messages, Some(TEST_MAX_TOKENS), &ResponseFormat::Text)
            .await
        {
            Ok(completion) => (true, format!("Connected to {}.", completion.model)),
            Err(error) => (false, error.0),
        }
    }
}

/// The `Authorization` header for a key, or why it cannot be sent. An empty key sends none.
fn authorization(api_key: &str) -> Result<Option<HeaderValue>, KeyProblem> {
    if api_key.is_empty() {
        return Ok(None);
    }
    if !api_key.is_ascii() {
        return Err(KeyProblem::NotAscii);
    }
    if api_key.ends_with([' ', '\t']) {
        return Err(KeyProblem::IllegalValue);
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {api_key}"))
        .map_err(|_| KeyProblem::IllegalValue)?;
    header.set_sensitive(true);
    Ok(Some(header))
}

/// `_describe_status`.
pub fn describe_status(status: StatusCode, model: &str) -> String {
    let code = status.as_u16();
    match code {
        401 | 403 => format!("The provider rejected the API key (HTTP {code})."),
        404 => {
            format!("The provider does not expose model '{model}' at this base URL (HTTP 404).")
        }
        429 => "The provider is rate limiting this deployment (HTTP 429).".into(),
        500.. => format!("The provider reported a server error (HTTP {code})."),
        _ => format!("The provider rejected the request (HTTP {code})."),
    }
}

/// `json.loads` of a response body, which also reads one with a UTF-8 byte order mark.
fn parse_json(data: &[u8]) -> Option<Value> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    serde_json::from_slice(data).ok()
}

/// `_usage_value`: a non-negative JSON integer, never a float or a boolean.
fn usage_value(usage: Option<&Map<String, Value>>, key: &str) -> Option<i64> {
    usage?.get(key)?.as_i64().filter(|&v| v >= 0)
}

/// `_FINISH_REASON`: `^[A-Za-z0-9_-]{1,32}$`.
fn finish_reason(reason: &str) -> bool {
    (1..=32).contains(&reason.len())
        && reason
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `_parse_model`: a bare identifier, or an object with a non-empty `id`.
fn parse_model(entry: &Value) -> Option<AiModel> {
    match entry {
        Value::String(id) => Some(AiModel {
            id: id.clone(),
            owned_by: None,
            context_window: None,
        }),
        Value::Object(fields) => {
            let id = fields.get("id")?.as_str().filter(|id| !id.is_empty())?;
            // `context_window or context_length`, then `isinstance(.., int)`, where a boolean counts as one.
            let window = fields
                .get("context_window")
                .filter(|w| truthy(w))
                .or_else(|| fields.get("context_length"));
            let context_window = match window {
                Some(Value::Bool(b)) => Some(i64::from(*b)),
                Some(Value::Number(n)) => n.as_i64(),
                _ => None,
            };
            Some(AiModel {
                id: id.to_string(),
                owned_by: fields
                    .get("owned_by")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                context_window,
            })
        }
        _ => None,
    }
}

/// Python's `f"{value:g}"`: six significant digits, without trailing zeros, in exponent form outside 1e-4 to 1e6.
pub fn py_g(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let exponent = format!("{value:.5e}");
    let (mantissa, power) = exponent.split_once('e').expect("exponent form");
    let power: i32 = power.parse().expect("an exponent");
    if (-4..6).contains(&power) {
        let decimals = usize::try_from(5 - power).unwrap_or(0);
        let fixed = format!("{value:.decimals$}");
        let fixed = if fixed.contains('.') {
            fixed
                .trim_end_matches('0')
                .trim_end_matches('.')
                .to_string()
        } else {
            fixed
        };
        return fixed;
    }
    let mantissa = if mantissa.contains('.') {
        mantissa.trim_end_matches('0').trim_end_matches('.')
    } else {
        mantissa
    };
    let sign = if power < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", power.abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_print_as_python_formats_them() {
        for (value, text) in [
            (45.0, "45"),
            (0.5, "0.5"),
            (2.25, "2.25"),
            (1234567.0, "1.23457e+06"),
            (100000.0, "100000"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.0 / 3.0, "0.333333"),
        ] {
            assert_eq!(py_g(value), text, "{value}");
        }
    }

    #[test]
    fn statuses_read_as_python_words_them() {
        let say = |code| describe_status(StatusCode::from_u16(code).unwrap(), "m");
        assert_eq!(say(401), "The provider rejected the API key (HTTP 401).");
        assert_eq!(say(403), "The provider rejected the API key (HTTP 403).");
        assert_eq!(
            say(404),
            "The provider does not expose model 'm' at this base URL (HTTP 404)."
        );
        assert_eq!(
            say(429),
            "The provider is rate limiting this deployment (HTTP 429)."
        );
        assert_eq!(say(500), "The provider reported a server error (HTTP 500).");
        assert_eq!(say(503), "The provider reported a server error (HTTP 503).");
        assert_eq!(say(302), "The provider rejected the request (HTTP 302).");
        assert_eq!(say(499), "The provider rejected the request (HTTP 499).");
    }

    #[test]
    fn a_key_that_cannot_be_a_header_is_found_before_any_request() {
        assert_eq!(authorization(""), Ok(None));
        assert!(authorization("sk-test").unwrap().is_some());
        assert_eq!(authorization("sk-té"), Err(KeyProblem::NotAscii));
        assert_eq!(authorization("sk\ntest"), Err(KeyProblem::IllegalValue));
        assert_eq!(authorization("sk-test "), Err(KeyProblem::IllegalValue));
        assert_eq!(authorization("sk-test\t"), Err(KeyProblem::IllegalValue));
        assert!(authorization(" sk-test").unwrap().is_some());
    }

    #[test]
    fn models_are_read_as_python_reads_them() {
        let parse = |v: Value| parse_model(&v);
        assert_eq!(parse(json!("")).unwrap().id, "");
        assert_eq!(parse(json!({ "id": "" })), None);
        assert_eq!(parse(json!({ "id": 5 })), None);
        assert_eq!(parse(json!(5)), None);
        let model =
            parse(json!({ "id": "a", "owned_by": 3, "context_window": 0, "context_length": 8192 }))
                .unwrap();
        assert_eq!(model.owned_by, None);
        assert_eq!(model.context_window, Some(8192));
        let model = parse(json!({ "id": "a", "owned_by": "me", "context_window": true })).unwrap();
        assert_eq!(model.owned_by.as_deref(), Some("me"));
        assert_eq!(model.context_window, Some(1));
        let model = parse(json!({ "id": "a", "context_window": 4.0 })).unwrap();
        assert_eq!(model.context_window, None);
    }

    #[test]
    fn finish_reasons_and_usage_are_bounded() {
        assert!(finish_reason("stop"));
        assert!(finish_reason(&"a".repeat(32)));
        assert!(!finish_reason(&"a".repeat(33)));
        assert!(!finish_reason(""));
        assert!(!finish_reason("end turn"));
        let usage = json!({ "a": 3, "b": -1, "c": 2.0, "d": true, "e": "4" });
        let usage = usage.as_object();
        assert_eq!(usage_value(usage, "a"), Some(3));
        for key in ["b", "c", "d", "e", "f"] {
            assert_eq!(usage_value(usage, key), None, "{key}");
        }
        assert_eq!(usage_value(None, "a"), None);
    }

    #[test]
    fn response_formats_send_strict_only_when_asked() {
        assert_eq!(ResponseFormat::Text.payload(), None);
        assert_eq!(
            ResponseFormat::JsonObject.payload(),
            Some(json!({ "type": "json_object" }))
        );
        let format = |strict| ResponseFormat::JsonSchema {
            name: "n".into(),
            schema: json!({ "type": "object" }),
            strict,
        };
        assert_eq!(
            format(false).payload(),
            Some(
                json!({ "type": "json_schema", "json_schema": { "name": "n", "schema": { "type": "object" } } })
            )
        );
        assert_eq!(
            format(true).payload().unwrap()["json_schema"]["strict"],
            true
        );
    }
}
