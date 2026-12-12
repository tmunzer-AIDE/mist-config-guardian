//! The read-only Mist configuration client (`integrations/mist_config.py`, `integrations/mist_paging.py`).
//!
//! It makes the same requests in the same order as the Python client: the registry path, the definition's request
//! parameters, then `limit=1000&page=N` for lists; three attempts, waiting 0.25 s, 0.5 s between them, or what a
//! numeric `Retry-After` asks for up to 5 s, on a refused connection, a 429 or a 5xx. Its errors carry the Python
//! messages, because they end up in `processing_error`.

use guardian_core::capture::PyError;
use guardian_core::registry::ObjectDefinition;
use guardian_store::documents::organization::MistCloudRegion;
use reqwest::StatusCode;
use serde_json::{Map, Value};
use std::time::Duration;

const MAX_READ_ATTEMPTS: u32 = 3;
const PAGE_LIMIT: u32 = 1000;

/// The API host of each Mist cloud region (`integrations/mist.py`).
pub fn region_base_url(region: MistCloudRegion) -> &'static str {
    use MistCloudRegion::*;
    match region {
        Global01 => "https://api.mist.com",
        Global02 => "https://api.gc1.mist.com",
        Global03 => "https://api.ac2.mist.com",
        Global04 => "https://api.gc2.mist.com",
        Global05 => "https://api.gc4.mist.com",
        Emea01 => "https://api.eu.mist.com",
        Emea02 => "https://api.gc3.mist.com",
        Emea03 => "https://api.ac6.mist.com",
        Emea04 => "https://api.gc6.mist.com",
        Apac01 => "https://api.ac5.mist.com",
        Apac02 => "https://api.gc5.mist.com",
        Apac03 => "https://api.gc7.mist.com",
    }
}

/// Where the client sends requests, and how long it waits between attempts.
#[derive(Debug, Clone)]
pub struct MistEndpoint {
    /// Every region's requests go here instead of the region host; for tests against a local server.
    pub base_url_override: Option<String>,
    /// The first retry delay; Python waits 0.25 s, doubling.
    pub retry_unit: Duration,
    /// Use the environment's HTTP proxy settings.
    pub use_proxy: bool,
}

impl Default for MistEndpoint {
    fn default() -> Self {
        Self {
            base_url_override: None,
            retry_unit: Duration::from_millis(250),
            use_proxy: true,
        }
    }
}

fn read_error(message: impl Into<String>) -> PyError {
    PyError::new("MistReadError", message)
}

/// One organization's read-only session.
pub struct MistClient {
    organization: Option<bson::oid::ObjectId>,
    http: reqwest::Client,
    base_url: String,
    retry_unit: Duration,
}

struct Page {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl MistClient {
    pub fn new(
        token: &str,
        region: MistCloudRegion,
        endpoint: &MistEndpoint,
    ) -> Result<Self, PyError> {
        let mut headers = reqwest::header::HeaderMap::new();
        let mut authorization =
            reqwest::header::HeaderValue::from_str(&format!("Token {token}"))
                .map_err(|_| PyError::new("LocalProtocolError", "Illegal header value"))?;
        authorization.set_sensitive(true);
        headers.insert(reqwest::header::AUTHORIZATION, authorization);
        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(30));
        if !endpoint.use_proxy {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| PyError::new("RuntimeError", format!("HTTP client: {e}")))?;
        let base_url = endpoint
            .base_url_override
            .clone()
            .unwrap_or_else(|| region_base_url(region).to_string());
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            retry_unit: endpoint.retry_unit,
            organization: None,
        })
    }

    pub(crate) fn for_org(mut self, id: bson::oid::ObjectId) -> Self {
        self.organization = Some(id);
        self
    }

    /// Every object of a registry definition.
    pub async fn fetch(
        &self,
        definition: &ObjectDefinition,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, PyError> {
        let path = definition.path(org_id, site_id).ok_or_else(|| {
            PyError::new(
                "ValueError",
                format!("site_id is required for {}", definition.key),
            )
        })?;
        let params: Vec<(String, String)> = definition.request_params.clone();
        if !definition.is_list {
            let page = self.get(&path, &params).await?;
            return match response_json(&page, &path)? {
                Value::Object(map) => Ok(vec![map]),
                _ => Err(read_error(format!(
                    "Mist returned an invalid object for {}",
                    definition.key
                ))),
            };
        }
        let mut items = Vec::new();
        let mut page_number = 1u64;
        loop {
            let mut query = params.clone();
            query.push(("limit".into(), PAGE_LIMIT.to_string()));
            query.push(("page".into(), page_number.to_string()));
            let page = self.get(&path, &query).await?;
            let mut payload = response_json(&page, &definition.key)?;
            if let (Some(key), Value::Object(map)) = (&definition.response_items_key, &mut payload)
            {
                payload = map.remove(key).unwrap_or(Value::Null);
            }
            let Value::Array(list) = payload else {
                return Err(read_error(format!(
                    "Mist returned an invalid list for {}",
                    definition.key
                )));
            };
            let page_items = list.len() as u64;
            items.extend(list.into_iter().filter_map(|item| match item {
                Value::Object(map) => Some(map),
                _ => None,
            }));
            if is_last_page(&page.headers, page_number, page_items) {
                return Ok(items);
            }
            page_number += 1;
        }
    }

    async fn get(&self, path: &str, query: &[(String, String)]) -> Result<Page, PyError> {
        let url = format!("{}{}", self.base_url, path);
        for attempt in 0..MAX_READ_ATTEMPTS {
            let last = attempt == MAX_READ_ATTEMPTS - 1;
            let result = async {
                if let Some(org) = self.organization {
                    crate::metrics::mist_request(org, false);
                }
                let response = self.http.get(&url).query(query).send().await?;
                let status = response.status();
                let headers = response.headers().clone();
                let body = response.bytes().await?.to_vec();
                Ok::<_, reqwest::Error>(Page {
                    status,
                    headers,
                    body,
                })
            }
            .await;
            match result {
                Err(error) => {
                    tracing::debug!(%error, path, attempt, "Mist request failed");
                    if last {
                        return Err(read_error(format!(
                            "Unable to reach Mist while reading {path}"
                        )));
                    }
                    tokio::time::sleep(self.backoff(attempt)).await;
                }
                Ok(page) => {
                    if page.status != StatusCode::TOO_MANY_REQUESTS && page.status.as_u16() < 500 {
                        return Ok(page);
                    }
                    if last {
                        return Ok(page);
                    }
                    let delay = page
                        .headers
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|v| v.parse::<f64>().ok())
                        .map(|seconds| self.retry_unit.mul_f64(seconds.min(5.0) * 4.0))
                        .unwrap_or_else(|| self.backoff(attempt));
                    tokio::time::sleep(delay).await;
                }
            }
        }
        unreachable!("the last attempt returns")
    }

    /// `0.25 * 2**attempt` seconds, in units of `retry_unit` so tests can shrink it.
    fn backoff(&self, attempt: u32) -> Duration {
        self.retry_unit * 2u32.pow(attempt)
    }
}

/// `raise_for_status()` then `json()`: anything but a 2xx, or a body that is not JSON, is a read error naming `what`.
fn response_json(page: &Page, what: &str) -> Result<Value, PyError> {
    let unreadable = || read_error(format!("Unable to read {what} from Mist"));
    if !page.status.is_success() {
        return Err(unreadable());
    }
    let body = page
        .body
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(&page.body);
    guardian_core::pyjson::loads_slice(body).map_err(|_| unreadable())
}

/// `is_last_page`: an empty page or a missing total ends the listing; without a usable limit the page's own length
/// stands in.
pub(crate) fn is_last_page(
    headers: &reqwest::header::HeaderMap,
    page: u64,
    page_items: u64,
) -> bool {
    let total = integer_header(headers, "X-Page-Total");
    let limit = integer_header(headers, "X-Page-Limit")
        .filter(|l| *l != 0)
        .unwrap_or(i128::from(page_items));
    match total {
        None => true,
        Some(_) if page_items == 0 => true,
        Some(total) => i128::from(page) * limit >= total,
    }
}

/// Python's `int(value)` on a header: surrounding whitespace, a sign, and underscores between digits are accepted.
fn integer_header(headers: &reqwest::header::HeaderMap, name: &str) -> Option<i128> {
    let value = headers.get(name)?;
    let text: String = value.as_bytes().iter().map(|b| char::from(*b)).collect();
    py_int(&text)
}

fn py_int(text: &str) -> Option<i128> {
    let text = guardian_core::capture::py_strip(text);
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let value: i128 = digits.replace('_', "").parse().ok()?;
    Some(if negative { -value } else { value })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_parse_like_python_int() {
        for (text, expected) in [
            ("12", Some(12)),
            (" +1_000 ", Some(1000)),
            ("-3", Some(-3)),
            ("1__0", None),
            ("_1", None),
            ("1.0", None),
            ("", None),
            ("0x10", None),
        ] {
            assert_eq!(py_int(text), expected, "{text:?}");
        }
    }

    #[test]
    fn pages_end_as_python_decides() {
        let headers = |pairs: &[(&'static str, &str)]| {
            let mut map = reqwest::header::HeaderMap::new();
            for (k, v) in pairs {
                map.insert(*k, v.parse().unwrap());
            }
            map
        };
        assert!(is_last_page(&headers(&[]), 1, 1000));
        assert!(!is_last_page(
            &headers(&[("X-Page-Total", "1500")]),
            1,
            1000
        ));
        // Without a limit header the page's own length stands in, so a short page does not end the listing.
        assert!(!is_last_page(&headers(&[("X-Page-Total", "1500")]), 2, 500));
        assert!(is_last_page(&headers(&[("X-Page-Total", "1500")]), 3, 500));
        assert!(!is_last_page(
            &headers(&[("X-Page-Total", "30"), ("X-Page-Limit", "10")]),
            2,
            10
        ));
        assert!(is_last_page(
            &headers(&[("X-Page-Total", "30"), ("X-Page-Limit", "0")]),
            1,
            0
        ));
        assert!(!is_last_page(
            &headers(&[("X-Page-Total", "30"), ("X-Page-Limit", "x")]),
            1,
            7
        ));
    }
}
