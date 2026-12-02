//! `guardian/payloads.py`: untrusted JSON in, bounded redacted JSON out.
//!
//! Everything an external read returns is redacted before it can be stored, shown or hashed, and cut to a shape that
//! fits an evidence item's byte budget. The transport bound (1 MB of wire bytes) and the evidence budget (4 KB per
//! stored item) are different limits: a result inside the first and above the second is kept as a digest.

use super::contracts::EvidenceRepresentation;
use super::evidence::json_size;
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const MAX_DEPTH: usize = 12;
pub const MAX_FIELDS: usize = 100;
pub const MAX_ITEMS: usize = 50;
pub const MAX_STRING: usize = 2_000;
pub const MAX_KEY: usize = 120;
pub const DIGEST_ROWS: [usize; 3] = [10, 5, 2];
pub const REDACTED: &str = "[redacted]";

const SCHEMA_MAPS: [&str; 5] = [
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
];
const SCHEMA_PROSE: [&str; 4] = ["description", "examples", "title", "$comment"];
const REFERENCES: [&str; 2] = ["$ref", "$dynamicRef"];

fn secret_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?i)password|passphrase|secret|token|private.?key|api.?key|credential|^psk$|^key$|^keys$|auth_?keys?|communit(y|ies)|pre_?shared|certificate",
        )
        .expect("a valid pattern")
    })
}

fn bearer_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+").expect("a valid pattern"))
}

fn unsafe_run() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"[\x00-\x1f\x7f\s]+").expect("a valid pattern"))
}

/// The first `max` characters of `text`.
pub fn prefix(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// `secret_name`: whether an argument or field name names credential material.
pub fn secret_name(name: &str) -> bool {
    secret_pattern().is_match(name)
}

/// `redact`: redact secrets, and cut width and string length while `bounded`, so nothing unbounded reaches storage.
/// The depth guard applies either way, because it bounds the recursion itself.
pub fn redact(value: &Value, secrets: &[String], bounded: bool) -> Value {
    redact_at(value, secrets, bounded, 0)
}

fn redact_at(value: &Value, secrets: &[String], bounded: bool, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return Value::String("[depth omitted]".to_string());
    }
    let limit = |max: usize| if bounded { max } else { usize::MAX };
    match value {
        Value::Object(map) => {
            if map.contains_key("$encrypted") {
                return Value::String(REDACTED.to_string());
            }
            let mut out = Map::new();
            for (key, item) in map.iter().take(limit(MAX_FIELDS)) {
                let redacted = if secret_name(key) {
                    Value::String(REDACTED.to_string())
                } else {
                    redact_at(item, secrets, bounded, depth + 1)
                };
                out.insert(prefix(key, limit(MAX_KEY)), redacted);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(limit(MAX_ITEMS))
                .map(|item| redact_at(item, secrets, bounded, depth + 1))
                .collect(),
        ),
        Value::String(text) => {
            let mut text = text.clone();
            for secret in secrets.iter().filter(|s| !s.is_empty()) {
                text = text.replace(secret.as_str(), REDACTED);
            }
            let text = bearer_pattern().replace_all(&text, format!("Bearer {REDACTED}").as_str());
            Value::String(prefix(&text, limit(MAX_STRING)))
        }
        other => other.clone(),
    }
}

/// `redact_text`: one bounded, single-line, credential-free copy of external text.
pub fn redact_text(text: &str, secrets: &[String], max_chars: usize) -> String {
    let redacted = match redact(&Value::String(text.to_string()), secrets, true) {
        Value::String(s) => s,
        _ => String::new(),
    };
    let collapsed = unsafe_run().replace_all(&redacted, " ");
    prefix(py_trim(&collapsed), max_chars)
}

/// Python's `str.strip()`.
fn py_trim(text: &str) -> &str {
    crate::capture::py_strip(text)
}

/// `without_fields`: the result with the named keys removed at any depth.
pub fn without_fields(value: &Value, names: &[String]) -> Value {
    without_at(value, names, 0)
}

fn without_at(value: &Value, names: &[String], depth: usize) -> Value {
    if names.is_empty() || depth > MAX_DEPTH {
        return value.clone();
    }
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| !names.iter().any(|name| name == *key))
                .map(|(key, item)| (key.clone(), without_at(item, names, depth + 1)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| without_at(item, names, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `payload_of`: evidence payloads are objects; a result that is not one is carried under `result`.
pub fn payload_of(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => {
            let mut map = Map::new();
            map.insert("result".to_string(), other);
            map
        }
    }
}

/// A JSON integer, as Python's `type(value) is int` sees it.
fn integer(value: Option<&Value>) -> Option<i128> {
    match value? {
        Value::Number(n) if n.is_i64() => n.as_i64().map(i128::from),
        Value::Number(n) if n.is_u64() => n.as_u64().map(i128::from),
        _ => None,
    }
}

/// `has_more`: whether the result says it is one page of a longer answer, which makes the collection partial.
pub fn has_more(value: &Value, limit: Option<i64>) -> bool {
    has_more_at(value, limit, 0)
}

fn has_more_at(value: &Value, limit: Option<i64>, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    if let (Some(limit), Value::Array(items)) = (limit, value)
        && items.len() as i128 >= i128::from(limit)
    {
        return true;
    }
    match value {
        Value::Object(map) => {
            let mut count = integer(map.get("count"));
            for key in ["results", "data"] {
                if let Some(Value::Array(rows)) = map.get(key) {
                    count = Some(rows.len() as i128);
                }
            }
            if let (Some(count), Some(total)) = (count, integer(map.get("total")))
                && total > count
            {
                return true;
            }
            let flagged = map.get("has_more").is_some_and(crate::capture::truthy)
                || map.get("next_cursor").is_some_and(crate::capture::truthy);
            flagged || map.values().any(|item| has_more_at(item, None, depth + 1))
        }
        Value::Array(items) => items.iter().any(|item| has_more_at(item, None, depth + 1)),
        _ => false,
    }
}

/// `row_counts`: how many rows each list of the whole validated result held, before redaction or any cut.
pub fn row_counts(value: &Value) -> Map<String, Value> {
    let mut counts = Map::new();
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if let Value::Array(rows) = item {
                    counts.insert(prefix(key, MAX_KEY), Value::from(rows.len()));
                }
            }
        }
        Value::Array(rows) => {
            counts.insert("result".to_string(), Value::from(rows.len()));
        }
        _ => {}
    }
    counts
}

/// `omits`: whether [`redact`] would leave anything out. A redacted secret is not an omission; a cut row is.
pub fn omits(value: &Value) -> bool {
    omits_at(value, 0)
}

fn omits_at(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    match value {
        Value::Object(map) => {
            map.len() > MAX_FIELDS
                || (!map.contains_key("$encrypted")
                    && map.iter().any(|(key, item)| {
                        !secret_name(key)
                            && (key.chars().count() > MAX_KEY || omits_at(item, depth + 1))
                    }))
        }
        Value::Array(items) => {
            items.len() > MAX_ITEMS || items.iter().any(|item| omits_at(item, depth + 1))
        }
        Value::String(text) => text.chars().count() > MAX_STRING,
        _ => false,
    }
}

/// Python's `type(value).__name__` for a JSON value.
fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `shrink`: the payload, then ever smaller digests of it, ending at counts that always fit. `rows` are the counts of
/// the whole validated result; `allow_full` is false when redaction already cut the result.
pub fn shrink(
    payload: &Map<String, Value>,
    rows: Option<&Map<String, Value>>,
    allow_full: bool,
) -> Vec<(Map<String, Value>, EvidenceRepresentation, String)> {
    let mut out = Vec::new();
    if allow_full {
        out.push((payload.clone(), EvidenceRepresentation::Full, String::new()));
    }
    let size = json_size(payload);
    let rows: Map<String, Value> = match rows {
        Some(rows) => rows.clone(),
        None => payload
            .iter()
            .filter_map(|(key, value)| match value {
                Value::Array(items) => Some((key.clone(), Value::from(items.len()))),
                _ => None,
            })
            .collect(),
    };
    let keys: Map<String, Value> = payload
        .iter()
        .map(|(key, value)| (key.clone(), Value::from(type_name(value))))
        .collect();
    let detail = format!(
        "The result exceeded the evidence bounds ({size} redacted bytes); it is stored as a digest."
    );
    let header = |shown: usize| -> Map<String, Value> {
        let mut header = Map::new();
        header.insert("original_bytes".to_string(), Value::from(size));
        header.insert("rows".to_string(), Value::Object(rows.clone()));
        header.insert("keys".to_string(), Value::Object(keys.clone()));
        header.insert("rows_shown".to_string(), Value::from(shown));
        header
    };
    for shown in DIGEST_ROWS {
        let mut digest = Map::new();
        digest.insert("digest".to_string(), Value::Object(header(shown)));
        for (key, value) in payload {
            if let Value::Array(items) = value {
                digest.insert(
                    key.clone(),
                    Value::Array(items.iter().take(shown).cloned().collect()),
                );
            }
        }
        out.push((digest, EvidenceRepresentation::Digest, detail.clone()));
    }
    let mut counts = Map::new();
    counts.insert("digest".to_string(), Value::Object(header(0)));
    out.push((counts, EvidenceRepresentation::Digest, detail.clone()));
    let total: i64 = rows.values().filter_map(Value::as_i64).sum();
    let mut last = Map::new();
    let mut inner = Map::new();
    inner.insert("original_bytes".to_string(), Value::from(size));
    inner.insert("row_count".to_string(), Value::from(total));
    last.insert("digest".to_string(), Value::Object(inner));
    out.push((last, EvidenceRepresentation::Digest, detail));
    out
}

/// `local_references_only`: a discovered schema must never send validation to a URL the catalogue chose.
pub fn local_references_only(schema: &Value) -> bool {
    match schema {
        Value::Object(map) => {
            let nonlocal = REFERENCES.iter().any(|key| match map.get(*key) {
                None => false,
                Some(Value::String(target)) => !target.starts_with('#'),
                Some(_) => true,
            });
            !nonlocal && map.values().all(local_references_only)
        }
        Value::Array(items) => items.iter().all(local_references_only),
        _ => true,
    }
}

/// `compact_schema`: keep types, enums, required fields and defaults, and drop prose and the named properties.
pub fn compact_schema(schema: &Value, drop: &[&str]) -> Value {
    compact(schema, drop, false)
}

fn compact(schema: &Value, drop: &[&str], names: bool) -> Value {
    match schema {
        Value::Object(map) if names => Value::Object(
            map.iter()
                .filter(|(key, _)| !drop.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), compact(value, drop, false)))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| !SCHEMA_PROSE.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), compact_child(key, value, drop)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| compact(item, drop, false))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn compact_child(key: &str, value: &Value, drop: &[&str]) -> Value {
    // `required` lists argument names, so a dropped argument leaves the schema it is dropped from satisfiable.
    if key == "required"
        && let Value::Array(items) = value
    {
        return Value::Array(
            items
                .iter()
                .map(crate::capture::py_str)
                .filter(|name| !drop.contains(&name.as_str()))
                .map(Value::String)
                .collect(),
        );
    }
    compact(value, drop, SCHEMA_MAPS.contains(&key))
}
