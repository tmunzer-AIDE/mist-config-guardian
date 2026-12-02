//! `integrations/mist_mcp.py`: a bounded Streamable HTTP client for the existing Mist MCP endpoint, and
//! `GuardianMcpTransport` (`services/guardian.py`), which hands it to the Reader as its MCP transport.
//!
//! A call's `timeout` bounds the whole exchange in wall-clock time, from connecting to the last byte of the body, so
//! an event stream that keeps sending heartbeats cannot outlive the caller's phase deadline. Python needs a separate
//! wall-clock bound for that because httpx bounds each period of inactivity; reqwest's request timeout is already
//! total. A call without a timeout keeps the client's 20 s connect and read bounds, like Python's default.

use guardian_core::capture::py_str;
use guardian_core::guardian::evidence::json_size;
use guardian_core::guardian::reader::{BoxFuture, McpTransport, TransportError};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The default bound on the bytes one exchange may read.
pub const MAX_WIRE_BYTES: usize = 262_144;
/// Python's `MistMcpError.detail` keeps at most this many characters of server text.
const MAX_DETAIL_CHARS: usize = 2_000;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
const PROTOCOL_VERSION: &str = "2025-03-26";

/// `MistMcpError`: a code (`invalid_response`, `transport`, `response_limit`, `tool_error`) and the server's text,
/// which callers redact and bound before they store or show it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct MistMcpError {
    pub code: &'static str,
    pub detail: String,
}

impl MistMcpError {
    fn new(code: &'static str) -> Self {
        Self {
            code,
            detail: String::new(),
        }
    }

    fn tool_error(detail: &str) -> Self {
        Self {
            code: "tool_error",
            detail: detail.chars().take(MAX_DETAIL_CHARS).collect(),
        }
    }
}

fn invalid() -> MistMcpError {
    MistMcpError::new("invalid_response")
}

fn transport() -> MistMcpError {
    MistMcpError::new("transport")
}

/// `MistMcpClient`: one session with the endpoint, opened by `connect`.
pub struct MistMcpClient {
    http: reqwest::Client,
    url: reqwest::Url,
    /// The headers every exchange sends, joined by the session id and the protocol version once they are known.
    headers: Mutex<HeaderMap>,
    max_wire_bytes: usize,
    next_id: AtomicU64,
}

impl MistMcpClient {
    /// The client for `url` with the region named by `cloud` (a host such as `api.mist.com`); no request is made.
    /// A URL that is not plain HTTP(S) with a host, or carries credentials or a fragment, is refused.
    pub fn new(
        url: &str,
        token: &str,
        cloud: &str,
        max_wire_bytes: usize,
    ) -> Result<Self, MistMcpError> {
        let url = endpoint(url, cloud).ok_or_else(invalid)?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, header(&format!("Bearer {token}"), true)?);
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(
            HeaderName::from_static("x-mist-base-url"),
            header(&format!("https://{cloud}"), false)?,
        );
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_TIMEOUT)
            .read_timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(|_| transport())?;
        Ok(Self {
            http,
            url,
            headers: Mutex::new(headers),
            max_wire_bytes,
            next_id: AtomicU64::new(0),
        })
    }

    /// `__aenter__`: the client after the `initialize` exchange and its `notifications/initialized` notice.
    pub async fn connect(
        url: &str,
        token: &str,
        cloud: &str,
        max_wire_bytes: usize,
    ) -> Result<Self, MistMcpError> {
        let client = Self::new(url, token, cloud, max_wire_bytes)?;
        let result = client
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mist-config-guardian", "version": "1"},
                }),
                false,
                None,
            )
            .await?;
        let version = result
            .get("protocolVersion")
            .map_or_else(|| PROTOCOL_VERSION.to_string(), py_str);
        let version = header(&version, true)?;
        client
            .headers
            .lock()
            .expect("the header lock is never poisoned")
            .insert(HeaderName::from_static("mcp-protocol-version"), version);
        client
            .rpc("notifications/initialized", json!({}), true, None)
            .await?;
        Ok(client)
    }

    /// The endpoint as requested, with the region in its query.
    pub fn url(&self) -> &str {
        self.url.as_str()
    }

    /// One JSON-RPC exchange, bounded by `timeout` seconds in wall-clock time.
    pub async fn rpc(
        &self,
        method: &str,
        params: Value,
        notification: bool,
        timeout: Option<f64>,
    ) -> Result<Map<String, Value>, MistMcpError> {
        let identity = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let mut payload = json!({"jsonrpc": "2.0", "method": method, "params": params});
        if !notification {
            payload["id"] = json!(identity);
        }
        let headers = self
            .headers
            .lock()
            .expect("the header lock is never poisoned")
            .clone();
        let mut request = self
            .http
            .post(self.url.clone())
            .headers(headers)
            .header(CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&payload).expect("a JSON value serializes"));
        if let Some(bound) = timeout.and_then(seconds) {
            request = request.timeout(bound);
        }
        let mut response = request.send().await.map_err(|_| transport())?;
        let status = response.status();
        if !status.is_success() {
            return Err(transport());
        }
        if let Some(session) = response.headers().get("mcp-session-id") {
            self.headers
                .lock()
                .expect("the header lock is never poisoned")
                .insert(HeaderName::from_static("mcp-session-id"), session.clone());
        }
        if notification && matches!(status.as_u16(), 200 | 202 | 204) {
            return Ok(Map::new());
        }
        let streamed = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("text/event-stream"));
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| transport())? {
            body.extend_from_slice(&chunk);
            if body.len() > self.max_wire_bytes {
                return Err(MistMcpError::new("response_limit"));
            }
            if streamed && let Some(item) = answered(&body, identity)? {
                return result(&item);
            }
        }
        if streamed {
            return Err(invalid());
        }
        let item = parse(&body).ok_or_else(invalid)?;
        let Value::Object(item) = item else {
            return Err(invalid());
        };
        if !same_id(item.get("id"), identity) {
            return Err(invalid());
        }
        result(&item)
    }

    /// `tools/list`.
    pub async fn list_tools(
        &self,
        timeout: Option<f64>,
    ) -> Result<Map<String, Value>, MistMcpError> {
        self.rpc("tools/list", json!({}), false, timeout).await
    }

    /// `tools/call`.
    pub async fn call_tool(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
        timeout: Option<f64>,
    ) -> Result<Map<String, Value>, MistMcpError> {
        self.rpc(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
            false,
            timeout,
        )
        .await
    }
}

/// A positive, finite number of seconds; reqwest cannot take anything else.
fn seconds(timeout: f64) -> Option<Duration> {
    Duration::try_from_secs_f64(timeout.max(0.0)).ok()
}

/// A header value as httpx would send it: text outside ASCII cannot be encoded (Python's `UnicodeEncodeError`, an
/// invalid response when it comes from the server), and a value h11 refuses never leaves the client.
fn header(value: &str, sensitive: bool) -> Result<HeaderValue, MistMcpError> {
    if !value.is_ascii() {
        return Err(invalid());
    }
    let mut header = HeaderValue::from_str(value).map_err(|_| transport())?;
    if value.ends_with([' ', '\t']) {
        return Err(transport());
    }
    header.set_sensitive(sensitive);
    Ok(header)
}

/// The endpoint with `cloud` set in its query, as Python rebuilds it: its other non-empty parameters kept in order,
/// the last value of a repeated name at its first position, and the whole query written by `urlencode`.
fn endpoint(url: &str, cloud: &str) -> Option<reqwest::Url> {
    let mut parsed = reqwest::Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "https" | "http")
        || parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some_and(|f| !f.is_empty())
    {
        return None;
    }
    let mut query: Vec<(String, String)> = Vec::new();
    for (name, value) in parsed
        .query()
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (unquote_plus(name), unquote_plus(value)))
        .chain([("cloud".to_string(), cloud.to_string())])
    {
        match query.iter_mut().find(|(known, _)| *known == name) {
            Some(entry) => entry.1 = value,
            None => query.push((name, value)),
        }
    }
    let encoded: Vec<String> = query
        .iter()
        .map(|(name, value)| format!("{}={}", quote_plus(name), quote_plus(value)))
        .collect();
    parsed.set_query(Some(&encoded.join("&")));
    parsed.set_fragment(None);
    Some(parsed)
}

/// `urllib.parse.quote_plus` over UTF-8.
pub fn quote_plus(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// `urllib.parse.unquote_plus`: `+` is a space, a valid `%XX` a byte, and invalid UTF-8 is replaced.
fn unquote_plus(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len()
                && hex(bytes[index + 1]).is_some()
                && hex(bytes[index + 2]).is_some() =>
            {
                out.push(hex(bytes[index + 1]).unwrap() * 16 + hex(bytes[index + 2]).unwrap());
                index += 3;
            }
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|d| d as u8)
}

/// JSON as Python's `json.loads` reads bytes: a UTF-8 byte order mark is allowed.
fn parse(body: &[u8]) -> Option<Value> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    guardian_core::pyjson::loads_slice(body).ok()
}

/// Python's `item.get("id") == identity`: a number of that value, or `True` for 1.
fn same_id(id: Option<&Value>, identity: u64) -> bool {
    match id {
        Some(Value::Number(n)) => match (n.as_u64(), n.as_i64(), n.as_f64()) {
            (Some(u), _, _) => u == identity,
            (None, Some(_), _) => false,
            (None, None, Some(f)) => f == identity as f64,
            _ => false,
        },
        Some(Value::Bool(b)) => u64::from(*b) == identity,
        _ => false,
    }
}

/// The event that answers `identity` among the complete events received so far. The body is read again from the
/// start each time, as Python does, and nothing is read until it is complete UTF-8.
fn answered(body: &[u8], identity: u64) -> Result<Option<Map<String, Value>>, MistMcpError> {
    let Ok(text) = std::str::from_utf8(body) else {
        return Ok(None);
    };
    let text = text.replace("\r\n", "\n");
    let blocks: Vec<&str> = text.split("\n\n").collect();
    for block in &blocks[..blocks.len() - 1] {
        let event: Vec<&str> = py_lines(block)
            .into_iter()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|data| data.trim_start_matches(py_space))
            .collect();
        if event.is_empty() {
            continue;
        }
        let item = guardian_core::pyjson::loads(&event.join("\n")).map_err(|_| invalid())?;
        let Value::Object(item) = item else {
            return Err(invalid());
        };
        if same_id(item.get("id"), identity) {
            return Ok(Some(item));
        }
    }
    Ok(None)
}

/// Python's `str.isspace` for one character, which `lstrip()` strips.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `str.splitlines()`: every line boundary Python knows, without the boundaries.
fn py_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\x0b'
                | '\x0c'
                | '\x1c'
                | '\x1d'
                | '\x1e'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !boundary {
            continue;
        }
        lines.push(&text[start..index]);
        let mut end = index + c.len_utf8();
        if c == '\r'
            && let Some((next, '\n')) = chars.peek().copied()
        {
            chars.next();
            end = next + 1;
        }
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// `_result`: the result of a JSON-RPC answer, or the error it carries.
fn result(item: &Map<String, Value>) -> Result<Map<String, Value>, MistMcpError> {
    if let Some(error) = item.get("error") {
        let detail = match error {
            Value::Object(error) => match error.get("message") {
                Some(Value::String(message)) => message.as_str(),
                _ => "",
            },
            _ => "",
        };
        return Err(MistMcpError::tool_error(detail));
    }
    match item.get("result") {
        Some(Value::Object(result)) => Ok(result.clone()),
        _ => Err(invalid()),
    }
}

/// `GuardianMcpTransport`: the endpoint as the Reader's transport, with the result bounded and one error type.
pub struct GuardianMcpTransport {
    client: MistMcpClient,
}

impl GuardianMcpTransport {
    pub fn new(client: MistMcpClient) -> Self {
        Self { client }
    }

    fn bounded(
        outcome: Result<Map<String, Value>, MistMcpError>,
        max_bytes: usize,
    ) -> Result<Value, TransportError> {
        let result =
            outcome.map_err(|error| TransportError(format!("{}: {}", error.code, error.detail)))?;
        if json_size(&result) > max_bytes as i64 {
            return Err(TransportError(format!(
                "The result is above the {max_bytes}-byte transport bound."
            )));
        }
        Ok(Value::Object(result))
    }
}

impl McpTransport for GuardianMcpTransport {
    fn list_tools(
        &self,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        Box::pin(
            async move { Self::bounded(self.client.list_tools(Some(timeout)).await, max_bytes) },
        )
    }

    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: &'a Map<String, Value>,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(async move {
            Self::bounded(
                self.client.call_tool(name, arguments, Some(timeout)).await,
                max_bytes,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_region_is_set_in_the_query_as_python_rebuilds_it() {
        let url = endpoint(
            "https://mcp.example.test/mcp/mist?cloud=api.eu.mist.com&a=1&blank=&a=2&b=x+y%2F",
            "api.mist.com",
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://mcp.example.test/mcp/mist?cloud=api.mist.com&a=2&b=x+y%2F"
        );
        assert_eq!(
            endpoint("http://h/mcp", "api.mist.com").unwrap().as_str(),
            "http://h/mcp?cloud=api.mist.com"
        );
    }

    #[test]
    fn an_endpoint_with_credentials_a_fragment_or_another_scheme_is_refused() {
        for url in [
            "ftp://h/mcp",
            "https://user@h/mcp",
            "https://user:pw@h/mcp",
            "https://:pw@h/mcp",
            "https://h/mcp#part",
            "not a url",
            "file:///mcp",
        ] {
            assert!(endpoint(url, "api.mist.com").is_none(), "{url}");
        }
        assert!(endpoint("https://h/mcp#", "api.mist.com").is_some());
    }

    #[test]
    fn quoting_follows_urllib() {
        assert_eq!(quote_plus("a b/c~d*e"), "a+b%2Fc~d%2Ae");
        assert_eq!(quote_plus("é"), "%C3%A9");
        assert_eq!(unquote_plus("a+b%2fc%zz%"), "a b/c%zz%");
        assert_eq!(unquote_plus("%ff"), "\u{fffd}");
    }

    #[test]
    fn an_answer_is_matched_by_its_id_like_python_compares_it() {
        assert!(same_id(Some(&json!(3)), 3));
        assert!(same_id(Some(&json!(3.0)), 3));
        assert!(same_id(Some(&json!(true)), 1));
        assert!(!same_id(Some(&json!("3")), 3));
        assert!(!same_id(Some(&json!(-3)), 3));
        assert!(!same_id(None, 3));
    }

    #[test]
    fn events_are_read_once_complete_and_matched_by_id() {
        let body = b"event: message\r\ndata: {\"id\": 1, \"result\": {}}\r\n\r\ndata:{\"id\":2,\r\ndata: \"result\":{\"ok\":true}}\n\n";
        assert_eq!(
            answered(body, 2).unwrap().unwrap()["result"],
            json!({"ok": true})
        );
        assert!(answered(b"data: {\"id\": 2}", 2).unwrap().is_none());
        assert!(answered(b": ping\n\n: ping\n\n", 2).unwrap().is_none());
        assert_eq!(
            answered(b"data: [1]\n\n", 2).unwrap_err().code,
            "invalid_response"
        );
        assert_eq!(
            answered(b"data: {\n\n", 2).unwrap_err().code,
            "invalid_response"
        );
        // A body cut inside a character is read once the rest of it arrives.
        assert!(
            answered(
                "data: {\"id\": 2, \"é\": 1}\n\n".as_bytes()[..20].as_ref(),
                2
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn an_error_answer_keeps_its_message_and_a_result_must_be_an_object() {
        let error = result(
            json!({"error": {"message": "x".repeat(3000)}})
                .as_object()
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!((error.code, error.detail.len()), ("tool_error", 2000));
        let error = result(json!({"error": "boom"}).as_object().unwrap()).unwrap_err();
        assert_eq!((error.code, error.detail.as_str()), ("tool_error", ""));
        assert_eq!(
            result(json!({"result": [1]}).as_object().unwrap())
                .unwrap_err()
                .code,
            "invalid_response"
        );
    }

    #[test]
    fn events_wait_for_valid_text_and_strip_what_python_strips() {
        // Invalid UTF-8 is never decoded, so the event is never read, however complete it looks.
        assert!(
            answered(b"data: {\"id\": 2, \"x\": \"\xff\"}\n\n", 2)
                .unwrap()
                .is_none()
        );
        // `lstrip()` also takes the separators JSON would refuse.
        assert!(
            answered(b"data:\x1f {\"id\": 2, \"result\": {}}\n\n", 2)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_json_answer_may_open_with_a_byte_order_mark() {
        assert_eq!(parse(b"\xef\xbb\xbf{\"id\": 1}"), Some(json!({"id": 1})));
        assert_eq!(parse(b"{\"id\": 1}"), Some(json!({"id": 1})));
    }

    #[test]
    fn a_token_httpx_could_not_send_is_refused_as_python_fails_it() {
        let code = |token: &str| {
            MistMcpClient::new("https://h/mcp", token, "api.mist.com", 1024)
                .err()
                .map(|e| e.code)
        };
        assert_eq!(code("tökén"), Some("invalid_response"));
        assert_eq!(code("token "), Some("transport"));
        assert_eq!(code("to\nken"), Some("transport"));
        assert_eq!(code("token"), None);
    }

    #[test]
    fn lines_split_where_python_splits_them() {
        assert_eq!(
            py_lines("a\r\nb\rc\x0bd\u{2028}e\n"),
            vec!["a", "b", "c", "d", "e"]
        );
    }
}
