//! The compact signal stored beside an allowlisted device event (`webhooks/deployment.py`).
//!
//! Guardian's deployment pairing reads `event_type`, `device_mac`, `site_id` and `occurred_at` back from it; names,
//! prose and secrets never enter it.

use serde_json::{Map, Value};

/// Readings above this are epoch milliseconds, below it epoch seconds.
const EPOCH_MILLISECONDS: f64 = 100_000_000_000.0;

const EVENTS: &[(&str, &str)] = &[
    ("AP_CONFIG_CHANGED_BY_RRM", "pending"),
    ("AP_CONFIG_CHANGED_BY_USER", "pending"),
    ("GW_CONFIG_CHANGED_BY_USER", "pending"),
    ("SW_CONFIG_CHANGED_BY_USER", "pending"),
    ("AP_CONFIGURED", "configured"),
    ("GW_CONFIGURED", "configured"),
    ("SW_CONFIGURED", "configured"),
    ("AP_CONFIG_FAILED", "failed"),
    ("GW_CONFIG_FAILED", "failed"),
    ("SW_CONFIG_FAILED", "failed"),
    ("GW_CONFIG_REVERTED", "reverted"),
    ("SW_CONFIG_REVERTED", "reverted"),
];

pub const GAP_DEVICE: &str = "Device identity is missing or invalid.";
pub const GAP_SITE: &str = "Site identity is missing or invalid.";
pub const GAP_TIME: &str = "Event occurrence time is missing or invalid.";

/// What one device event said, in the stored vocabulary.
#[derive(Debug, Clone, PartialEq)]
pub struct Signal {
    pub event_type: String,
    pub outcome: &'static str,
    pub device_type: &'static str,
    pub device_mac: Option<String>,
    pub site_id: Option<uuid::Uuid>,
    /// Milliseconds since the epoch, truncated as BSON stores a Python datetime.
    pub occurred_at_ms: Option<i64>,
    pub gaps: Vec<&'static str>,
}

/// The first non-empty string among `keys`, or "".
fn first_string<'a>(payload: &'a Map<String, Value>, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| match payload.get(*k) {
            Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or("")
}

/// Python's `datetime.fromtimestamp(...)`, stored with millisecond precision.
fn timestamp(payload: &Map<String, Value>) -> Option<i64> {
    for key in ["timestamp", "when", "occurred_at"] {
        let Some(Value::Number(n)) = payload.get(key) else {
            continue;
        };
        let value = n.as_f64()?;
        if !(value > 0.0 && value.is_finite()) {
            continue;
        }
        let seconds = if value > EPOCH_MILLISECONDS {
            value / 1000.0
        } else {
            value
        };
        // datetime supports years 1 to 9999.
        if seconds >= 253_402_300_800.0 {
            continue;
        }
        // CPython splits the float with modf and rounds the fraction to microseconds, ties to even; PyMongo then
        // keeps whole milliseconds.
        let whole = seconds.trunc();
        let mut micros = ((seconds - whole) * 1e6).round_ties_even();
        let mut whole = whole as i64;
        if micros >= 1e6 {
            micros -= 1e6;
            whole += 1;
        }
        return Some(whole * 1000 + micros as i64 / 1000);
    }
    None
}

/// Python's `UUID(text)`: hex digits with optional hyphens and braces and an optional `urn:uuid:` prefix.
fn parse_uuid(text: &str) -> Option<uuid::Uuid> {
    let text = text.strip_prefix("urn:").unwrap_or(text);
    let text = text.strip_prefix("uuid:").unwrap_or(text);
    let text = text.trim_matches(|c| c == '{' || c == '}');
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    uuid::Uuid::parse_str(&hex).ok()
}

/// The signal for an allowlisted device event, or `None` for anything else.
pub fn normalize_deployment(topic: &str, payload: &Map<String, Value>) -> Option<Signal> {
    let event_type = first_string(payload, &["type", "event_type"]);
    let outcome = EVENTS
        .iter()
        .find(|(e, _)| *e == event_type)
        .map(|(_, o)| *o);
    let (true, Some(outcome)) = (topic == "device-events", outcome) else {
        return None;
    };
    let mac: String = first_string(payload, &["mac", "device_mac", "ap_mac"])
        .replace([':', '-'], "")
        .to_lowercase();
    let mac = (mac.len() == 12 && mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(mac);
    let site = parse_uuid(first_string(payload, &["site_id"]));
    let occurred = timestamp(payload);
    let mut gaps = Vec::new();
    if mac.is_none() {
        gaps.push(GAP_DEVICE);
    }
    if site.is_none() {
        gaps.push(GAP_SITE);
    }
    if occurred.is_none() {
        gaps.push(GAP_TIME);
    }
    Some(Signal {
        event_type: event_type.to_string(),
        outcome,
        device_type: match &event_type[..2] {
            "AP" => "ap",
            "SW" => "switch",
            _ => "gateway",
        },
        device_mac: mac,
        site_id: site,
        occurred_at_ms: occurred,
        gaps,
    })
}
