//! `MistRuleTransport` (`services/guardian.py`): one organization's bounded Mist reads for the rule plug-ins, made
//! only through the Reader, which has already scoped the path and set the window.
//!
//! A refused status reads as httpx's `HTTPStatusError` does, because its text becomes the error evidence's detail.
//! Other failures name what failed in words of their own: Python stores httpx's and the JSON parser's own messages,
//! which no Rust library writes.

use crate::mist::region_base_url;
use crate::mist_mcp::quote_plus;
use guardian_core::guardian::reader::{BoxFuture, RuleTransport, TransportError};
use guardian_store::documents::organization::MistCloudRegion;
use indexmap::IndexMap;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, HeaderValue, LOCATION};
use serde_json::Value;
use std::time::Duration;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

pub struct MistRuleTransport {
    http: Result<reqwest::Client, String>,
    base_url: String,
}

impl MistRuleTransport {
    /// The transport for one region with the organization's service token. `base_url` replaces the region host,
    /// for tests against a local server.
    pub fn new(token: &str, region: MistCloudRegion, base_url: Option<&str>) -> Self {
        let http = HeaderValue::from_str(&format!("Token {token}"))
            .map_err(|_| "Illegal header value".to_string())
            .and_then(|mut authorization| {
                authorization.set_sensitive(true);
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert(AUTHORIZATION, authorization);
                reqwest::Client::builder()
                    .default_headers(headers)
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(DEFAULT_TIMEOUT)
                    .read_timeout(DEFAULT_TIMEOUT)
                    .build()
                    .map_err(|e| e.to_string())
            });
        Self {
            http,
            base_url: base_url
                .unwrap_or_else(|| region_base_url(region))
                .trim_end_matches('/')
                .to_string(),
        }
    }

    /// The URL as httpx writes it in an error: the path, then the parameters as `urlencode` writes them.
    fn url(&self, path: &str, params: &IndexMap<String, String>) -> String {
        let mut url = format!("{}{path}", self.base_url);
        if !params.is_empty() {
            let query: Vec<String> = params
                .iter()
                .map(|(name, value)| format!("{}={}", quote_plus(name), quote_plus(value)))
                .collect();
            url.push('?');
            url.push_str(&query.join("&"));
        }
        url
    }

    /// `fetch`: one bounded read, the wire bounded as it arrives rather than after the whole body is buffered.
    pub async fn read(
        &self,
        path: &str,
        params: &IndexMap<String, String>,
        timeout: f64,
        max_bytes: usize,
    ) -> Result<Value, TransportError> {
        let http = self.http.as_ref().map_err(|e| TransportError(e.clone()))?;
        let url = self.url(path, params);
        let mut request = http.get(&url);
        if let Ok(bound) = Duration::try_from_secs_f64(timeout.max(0.0)) {
            request = request.timeout(bound);
        }
        let mut response = request.send().await.map_err(|e| failure(&e))?;
        let status = response.status();
        if !status.is_success() {
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok());
            return Err(TransportError(status_error(status, &url, location)));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| failure(&e))? {
            body.extend_from_slice(&chunk);
            if body.len() > max_bytes {
                return Err(TransportError(format!(
                    "The response is above the {max_bytes}-byte transport bound."
                )));
            }
        }
        let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&body);
        guardian_core::pyjson::loads_slice(body)
            .map_err(|_| TransportError("The response is not JSON.".into()))
    }
}

impl RuleTransport for MistRuleTransport {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a IndexMap<String, String>,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        Box::pin(self.read(path, params, timeout, max_bytes))
    }
}

/// A transport failure, named after the httpx exception it stands for. A timeout has no text in httpx.
fn failure(error: &reqwest::Error) -> TransportError {
    TransportError(
        if error.is_timeout() {
            ""
        } else if error.is_connect() {
            "All connection attempts failed"
        } else {
            "The connection failed while the response was read."
        }
        .to_string(),
    )
}

/// The reason phrase httpx falls back to: the HTTP crate's name, except where httpx keeps an older one.
fn reason(status: StatusCode) -> &'static str {
    match status.as_u16() {
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        416 => "Requested Range Not Satisfiable",
        _ => status.canonical_reason().unwrap_or(""),
    }
}

/// `Response.raise_for_status`'s message.
pub fn status_error(status: StatusCode, url: &str, location: Option<&str>) -> String {
    let code = status.as_u16();
    let kind = match code / 100 {
        1 => "Informational response",
        3 => "Redirect response",
        4 => "Client error",
        5 => "Server error",
        _ => "Invalid status code",
    };
    let redirect = match location {
        Some(location) if matches!(code, 301 | 302 | 303 | 307 | 308) => {
            format!("Redirect location: '{location}'\n")
        }
        _ => String::new(),
    };
    format!(
        "{kind} '{code} {}' for url '{url}'\n{redirect}For more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/{code}",
        reason(status)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_status_reads_like_httpx() {
        assert_eq!(
            status_error(
                StatusCode::NOT_FOUND,
                "https://api.mist.com/api/v1/x?a=1",
                None
            ),
            "Client error '404 Not Found' for url 'https://api.mist.com/api/v1/x?a=1'\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/404"
        );
        assert_eq!(
            status_error(StatusCode::FOUND, "u", Some("https://elsewhere")),
            "Redirect response '302 Found' for url 'u'\nRedirect location: 'https://elsewhere'\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/302"
        );
        assert!(
            status_error(StatusCode::SERVICE_UNAVAILABLE, "u", Some("x"))
                .starts_with("Server error '503 Service Unavailable'")
        );
        assert!(
            status_error(StatusCode::NOT_MODIFIED, "u", Some("x"))
                .starts_with("Redirect response '304 Not Modified' for url 'u'\nFor more")
        );
    }

    #[test]
    fn reason_phrases_are_httpx_ones() {
        let phrase = |code: u16| reason(StatusCode::from_u16(code).unwrap());
        assert_eq!(phrase(413), "Request Entity Too Large");
        assert_eq!(phrase(414), "Request-URI Too Long");
        assert_eq!(phrase(416), "Requested Range Not Satisfiable");
        assert_eq!(phrase(422), "Unprocessable Entity");
        assert_eq!(phrase(429), "Too Many Requests");
    }

    #[test]
    fn the_url_carries_the_parameters_as_urlencode_writes_them() {
        let transport = MistRuleTransport::new("t", MistCloudRegion::Emea01, None);
        let params: IndexMap<String, String> = [
            ("start".to_string(), "1".to_string()),
            ("type".to_string(), "a p".to_string()),
        ]
        .into();
        assert_eq!(
            transport.url("/api/v1/sites/s/stats/devices", &params),
            "https://api.eu.mist.com/api/v1/sites/s/stats/devices?start=1&type=a+p"
        );
        assert_eq!(
            transport.url("/api/v1/self", &IndexMap::new()),
            "https://api.eu.mist.com/api/v1/self"
        );
    }
}
