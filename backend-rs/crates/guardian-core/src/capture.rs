//! The pure parts of recording a configuration version (`services/snapshots.py`, `snapshots/references.py`,
//! `snapshots/canonical_form.py`, `snapshots/registry.py` naming, and the event time of
//! `services/webhook_processing.py`).
//!
//! Configurations arrive from the Mist API as JSON and are compared the way Python compares the dicts `json.loads`
//! returns: `1 == 1.0 == True`, a missing top-level field equals `null`, and key order never matters.

use crate::registry::ObjectDefinition;
use bson::{Bson, Document};
use serde_json::{Map, Number, Value};

/// The identity a captured object is matched by: `{site or "org"}:{type}:{mist id}`.
pub fn source_key(
    definition: &ObjectDefinition,
    site_id: Option<&str>,
    mist_object_id: &str,
) -> String {
    format!(
        "{}:{}:{}",
        site_or_org(site_id),
        definition.key,
        mist_object_id
    )
}

/// The object's Mist id, or `{site or "org"}:{type}` for a singleton without one.
pub fn object_id(
    configuration: &Map<String, Value>,
    definition: &ObjectDefinition,
    site_id: Option<&str>,
) -> String {
    match configuration.get("id") {
        Some(Value::String(id)) if !id.is_empty() => id.clone(),
        _ => format!("{}:{}", site_or_org(site_id), definition.key),
    }
}

fn site_or_org(site_id: Option<&str>) -> &str {
    site_id.filter(|s| !s.is_empty()).unwrap_or("org")
}

/// The first filled-in name field, stripped as Python's `str.strip` does.
pub fn explicit_name(
    configuration: &Map<String, Value>,
    definition: &ObjectDefinition,
) -> Option<String> {
    definition
        .name_fields
        .iter()
        .find_map(|field| match configuration.get(field) {
            Some(Value::String(value)) if !py_strip(value).is_empty() => {
                Some(py_strip(value).to_string())
            }
            _ => None,
        })
}

/// A display name: the explicit name, else the first 12 characters of the id, else the definition's label.
pub fn object_name(configuration: &Map<String, Value>, definition: &ObjectDefinition) -> String {
    if let Some(name) = explicit_name(configuration, definition) {
        return name;
    }
    match configuration.get("id") {
        Some(id) if truthy(id) => py_str(id).chars().take(12).collect(),
        _ => definition.label.clone(),
    }
}

/// Python's `str.strip()`: Unicode whitespace, plus the four separator controls Python also counts.
pub fn py_strip(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// Python truthiness of a JSON value.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// Python's `str(value)` for a JSON value.
pub fn py_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// Python's `repr` of a JSON value. Non-ASCII characters Python considers unprintable are approximated by the
/// common categories (controls, format characters, separators, private use); no Mist identifier contains them.
pub fn py_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => number_text(n),
        Value::String(s) => repr_str(s),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| format!("{}: {}", repr_str(k), py_repr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn number_text(n: &Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let mut out = String::new();
    crate::pyjson::write_float(n.as_f64().unwrap_or(f64::NAN), &mut out);
    match out.as_str() {
        "NaN" => "nan".into(),
        "Infinity" => "inf".into(),
        "-Infinity" => "-inf".into(),
        _ => out,
    }
}

fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if !printable(c) => {
                let code = c as u32;
                if code < 0x100 {
                    out.push_str(&format!("\\x{code:02x}"));
                } else if code < 0x10000 {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\U{code:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn printable(c: char) -> bool {
    let code = c as u32;
    if c == ' ' {
        return true;
    }
    !(code < 0x20
        || (0x7f..=0xa0).contains(&code)
        || code == 0xad
        || c.is_whitespace()
        || (0x200b..=0x200f).contains(&code)
        || (0x202a..=0x202e).contains(&code)
        || (0x2060..=0x206f).contains(&code)
        || code == 0xfeff
        || (0xfff9..=0xfffb).contains(&code)
        || (0xe000..=0xf8ff).contains(&code)
        || code >= 0xf0000)
}

/// Whether two values are equal once both are canonicalized under `ignored` (Python `==` on the canonical forms).
pub fn canonical_eq(a: &Value, b: &Value, ignored: &[String]) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let kept =
                |map: &Map<String, Value>| map.keys().filter(|k| !ignored.contains(k)).count();
            kept(a) == kept(b)
                && a.iter()
                    .filter(|(k, _)| !ignored.contains(k))
                    .all(|(k, v)| b.get(k).is_some_and(|w| canonical_eq(v, w, ignored)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(v, w)| canonical_eq(v, w, ignored))
        }
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Null, Value::Null) => true,
        _ => match (numeric(a), numeric(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        },
    }
}

/// Python's numeric tower for JSON values: `bool` is an `int`, and an `int` equals a `float` only exactly.
#[derive(Debug, Clone, Copy)]
enum Numeric {
    Int(i128),
    Float(f64),
}

impl PartialEq for Numeric {
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Numeric::Int(a), Numeric::Int(b)) => a == b,
            (Numeric::Float(a), Numeric::Float(b)) => a == b,
            (Numeric::Int(i), Numeric::Float(f)) | (Numeric::Float(f), Numeric::Int(i)) => {
                f.is_finite() && f.fract() == 0.0 && f.abs() < 1.7e38 && f as i128 == i
            }
        }
    }
}

fn numeric(value: &Value) -> Option<Numeric> {
    match value {
        Value::Bool(b) => Some(Numeric::Int(i128::from(*b))),
        Value::Number(n) => Some(if let Some(i) = n.as_i64() {
            Numeric::Int(i128::from(i))
        } else if let Some(u) = n.as_u64() {
            Numeric::Int(i128::from(u))
        } else {
            Numeric::Float(n.as_f64()?)
        }),
        _ => None,
    }
}

/// Sorted top-level fields whose canonical values differ, a field missing on one side reading as `null`.
pub fn changed_top_level_fields(
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    ignored: &[String],
) -> Vec<String> {
    let mut keys: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| !ignored.contains(k))
        .collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| {
            !canonical_eq(
                before.get(*k).unwrap_or(&Value::Null),
                after.get(*k).unwrap_or(&Value::Null),
                ignored,
            )
        })
        .cloned()
        .collect()
}

/// UUID values that may identify other configuration objects, as `(target, dotted path)`, in document order.
/// `id`, `org_id`, `site_id` and `tag_uuid` keys are skipped at every depth.
pub fn uuid_references(configuration: &Map<String, Value>) -> Vec<(String, String)> {
    const NON_REFERENCE_FIELDS: &[&str] = &["id", "org_id", "site_id", "tag_uuid"];
    fn visit(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    if !NON_REFERENCE_FIELDS.contains(&key.as_str()) {
                        visit(child, &join(path, key), out);
                    }
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    visit(child, &join(path, &index.to_string()), out);
                }
            }
            Value::String(s) if is_uuid(s) => out.push((s.clone(), path.to_string())),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (key, child) in configuration {
        if !NON_REFERENCE_FIELDS.contains(&key.as_str()) {
            visit(child, key, &mut out);
        }
    }
    out
}

fn join(path: &str, step: &str) -> String {
    if path.is_empty() {
        step.to_string()
    } else {
        format!("{path}.{step}")
    }
}

/// 8-4-4-4-12 hexadecimal digits, either case, and nothing else.
pub fn is_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// An integer MongoDB cannot store; PyMongo refuses it with the same message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("MongoDB can only handle up to 8-byte ints")]
pub struct IntegerOverflow;

/// A JSON configuration as PyMongo stores the dict: integers as int32 when they fit, else int64; floats as double.
pub fn json_to_bson(configuration: &Map<String, Value>) -> Result<Document, IntegerOverflow> {
    fn convert(value: &Value) -> Result<Bson, IntegerOverflow> {
        Ok(match value {
            Value::Null => Bson::Null,
            Value::Bool(b) => Bson::Boolean(*b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    match i32::try_from(i) {
                        Ok(small) => Bson::Int32(small),
                        Err(_) => Bson::Int64(i),
                    }
                } else if n.is_u64() {
                    return Err(IntegerOverflow);
                } else {
                    Bson::Double(n.as_f64().unwrap_or(f64::NAN))
                }
            }
            Value::String(s) => Bson::String(s.clone()),
            Value::Array(items) => {
                Bson::Array(items.iter().map(convert).collect::<Result<_, _>>()?)
            }
            Value::Object(map) => Bson::Document(json_to_bson(map)?),
        })
    }
    map_document(configuration, convert)
}

fn map_document(
    map: &Map<String, Value>,
    convert: fn(&Value) -> Result<Bson, IntegerOverflow>,
) -> Result<Document, IntegerOverflow> {
    let mut out = Document::new();
    for (key, value) in map {
        out.insert(key.clone(), convert(value)?);
    }
    Ok(out)
}

/// A stored configuration read back as the JSON value Python's dict compares like. Only JSON-shaped BSON comes from
/// Mist; anything else becomes a string no JSON value equals.
pub fn bson_to_json(document: &Document) -> Map<String, Value> {
    fn convert(value: &Bson) -> Value {
        match value {
            Bson::Null => Value::Null,
            Bson::Boolean(b) => Value::Bool(*b),
            Bson::Int32(i) => Value::from(*i),
            Bson::Int64(i) => Value::from(*i),
            Bson::Double(f) => Number::from_f64(*f)
                .map_or_else(|| Value::String(format!("\u{0}double:{f}")), Value::Number),
            Bson::String(s) => Value::String(s.clone()),
            Bson::Array(items) => Value::Array(items.iter().map(convert).collect()),
            Bson::Document(d) => Value::Object(bson_to_json(d)),
            other => Value::String(format!("\u{0}bson:{other}")),
        }
    }
    document
        .iter()
        .map(|(k, v)| (k.clone(), convert(v)))
        .collect()
}

/// An exception Python raises, by class name and message, as `processing_error` records it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}: {message}")]
pub struct PyError {
    pub kind: &'static str,
    pub message: String,
}

impl PyError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Mist stamps events with epoch seconds, or milliseconds past this boundary.
const EPOCH_MILLISECOND_BOUNDARY: f64 = 100_000_000_000.0;

/// `WebhookProcessingService._event_time`: the first positive numeric `timestamp`, `when` or `occurred_at`, as
/// `datetime.fromtimestamp(..., UTC)` stored in whole milliseconds. Unlike the deployment normalizer it does not
/// skip times past year 9999: Python raises there, and so does this, with the same message.
pub fn event_time(payload: &Map<String, Value>) -> Result<Option<i64>, PyError> {
    for key in ["timestamp", "when", "occurred_at"] {
        let Some(Value::Number(n)) = payload.get(key) else {
            continue;
        };
        let (whole, micros) = if let Some(i) = n
            .as_i64()
            .filter(|i| (*i as f64) <= EPOCH_MILLISECOND_BOUNDARY)
        {
            if i <= 0 {
                continue;
            }
            (i, 0)
        } else {
            let value = n.as_f64().unwrap_or(f64::NAN);
            if value.is_nan() || value <= 0.0 {
                continue;
            }
            let seconds = if value > EPOCH_MILLISECOND_BOUNDARY {
                value / 1000.0
            } else {
                value
            };
            split_seconds(seconds)?
        };
        check_year(whole)?;
        return Ok(Some(whole * 1000 + micros / 1000));
    }
    Ok(None)
}

/// CPython's float to (time_t, microseconds): modf, the fraction rounded half to even.
fn split_seconds(seconds: f64) -> Result<(i64, i64), PyError> {
    let mut whole = seconds.trunc();
    let mut micros = ((seconds - whole) * 1e6).round_ties_even();
    if micros >= 1e6 {
        micros -= 1e6;
        whole += 1.0;
    }
    if whole.is_nan() || whole >= 9_223_372_036_854_775_808.0 {
        return Err(PyError::new(
            "OverflowError",
            "timestamp out of range for platform time_t",
        ));
    }
    Ok((whole as i64, micros as i64))
}

/// glibc's `gmtime` refuses a year whose `tm_year` overflows an int; `datetime` refuses years past 9999.
fn check_year(seconds: i64) -> Result<(), PyError> {
    let days = i128::from(seconds).div_euclid(86_400);
    let year = civil_year(days);
    let tm_year = year - 1900;
    if i32::try_from(tm_year).is_err() {
        return Err(PyError::new(
            "OSError",
            "[Errno 75] Value too large for defined data type",
        ));
    }
    let year = (tm_year as i32).wrapping_add(1900);
    if !(1..=9999).contains(&year) {
        return Err(PyError::new(
            "ValueError",
            format!("year {year} is out of range"),
        ));
    }
    Ok(())
}

/// The proleptic Gregorian year of a day count from 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil_year(days: i128) -> i128 {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    yoe + era * 400 + i128::from(month <= 2)
}

/// `_first_string`: the first non-empty string among `keys`.
pub fn first_string<'a>(payload: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| match payload.get(*key) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn equality_follows_python() {
        let none: Vec<String> = vec![];
        assert!(canonical_eq(&json!(1), &json!(1.0), &none));
        assert!(canonical_eq(&json!(true), &json!(1), &none));
        assert!(!canonical_eq(
            &json!(9007199254740993_i64),
            &json!(9007199254740992.0),
            &none
        ));
        assert!(canonical_eq(
            &json!({"a": 1, "b": [1, {"x": 0}]}),
            &json!({"b": [1.0, {"x": false}], "a": true}),
            &none
        ));
        assert!(!canonical_eq(&json!("1"), &json!(1), &none));
        let ignored = vec!["modified_time".to_string()];
        assert!(canonical_eq(
            &json!({"a": {"modified_time": 1}}),
            &json!({"a": {}}),
            &ignored
        ));
    }

    #[test]
    fn changed_fields_read_missing_as_null() {
        let ignored = vec!["modified_time".to_string()];
        let before = map(json!({"a": 1, "b": null, "modified_time": 1, "c": [1]}));
        let after = map(json!({"a": 2, "modified_time": 2, "c": [1], "d": 0}));
        assert_eq!(
            changed_top_level_fields(&before, &after, &ignored),
            vec!["a", "d"]
        );
    }

    #[test]
    fn references_skip_identity_fields_at_every_depth() {
        let u = "978c48e6-6ef6-11e6-8bbf-02e208b2d34F";
        let config = map(
            json!({"id": u, "a": u, "b": [{"tag_uuid": u, "c": u}, u], "d": {"site_id": u}, "e": format!("{u}\n")}),
        );
        assert_eq!(
            uuid_references(&config),
            vec![
                (u.to_string(), "a".to_string()),
                (u.to_string(), "b.0.c".to_string()),
                (u.to_string(), "b.1".to_string())
            ]
        );
    }

    #[test]
    fn names_and_ids() {
        let definition = crate::registry::get_definition("org", "wlans").unwrap();
        assert_eq!(
            object_name(
                &map(json!({"ssid": " \u{1c}guest\u{a0}", "name": "n"})),
                definition
            ),
            "guest"
        );
        assert_eq!(
            object_name(&map(json!({"ssid": "  ", "name": "n"})), definition),
            "n"
        );
        assert_eq!(
            object_name(&map(json!({"id": "0123456789abcdef"})), definition),
            "0123456789ab"
        );
        assert_eq!(object_name(&map(json!({"id": 1.0})), definition), "1.0");
        assert_eq!(
            object_name(&map(json!({"id": ["it's"]})), definition),
            "[\"it's\"]"
        );
        assert_eq!(
            object_name(&map(json!({"id": 0})), definition),
            definition.label
        );
        assert_eq!(
            object_id(&map(json!({"id": ""})), definition, Some("")),
            "org:wlans"
        );
        assert_eq!(source_key(definition, Some("s"), "x"), "s:wlans:x");
    }

    #[test]
    fn integers_are_stored_as_pymongo_stores_them() {
        let doc = json_to_bson(&map(
            json!({"a": 1, "b": 3_000_000_000_i64, "c": 1.0, "d": [-0]}),
        ))
        .unwrap();
        assert_eq!(doc.get("a"), Some(&Bson::Int32(1)));
        assert_eq!(doc.get("b"), Some(&Bson::Int64(3_000_000_000)));
        assert_eq!(doc.get("c"), Some(&Bson::Double(1.0)));
        assert_eq!(
            json_to_bson(&map(json!({"a": u64::MAX}))),
            Err(IntegerOverflow)
        );
        // json.loads reads "-0" as the integer 0; serde_json must not turn it into a negative float.
        let parsed = crate::pyjson::loads(r#"{"a": -0}"#).unwrap();
        let parsed = parsed.as_object().unwrap();
        assert_eq!(
            json_to_bson(parsed).unwrap().get("a"),
            Some(&Bson::Int32(0))
        );
    }

    #[test]
    fn event_times_and_their_errors_match_cpython() {
        let t = |v: Value| event_time(&map(json!({"timestamp": v})));
        assert_eq!(t(json!(1_700_000_000)), Ok(Some(1_700_000_000_000)));
        assert_eq!(t(json!(1_700_000_000_123_i64)), Ok(Some(1_700_000_000_123)));
        assert_eq!(t(json!(1700000000.0000005)), Ok(Some(1_700_000_000_000)));
        assert_eq!(t(json!(true)), Ok(None));
        assert_eq!(t(json!(-5)), Ok(None));
        assert_eq!(t(json!(253402300799999_i64)), Ok(Some(253_402_300_799_998)));
        assert_eq!(t(json!(100000000000.0)), Ok(Some(100_000_000_000_000)));
        assert_eq!(t(json!(100000000001_i64)), Ok(Some(100_000_000_001)));
        // Past the millisecond boundary the value is divided first.
        let error = |v: Value| t(v).unwrap_err().to_string();
        assert_eq!(
            error(json!(253402300800000.0)),
            "ValueError: year 10000 is out of range"
        );
        assert_eq!(
            error(json!(1e18)),
            "ValueError: year 31690708 is out of range"
        );
        assert_eq!(
            error(json!(6.7e19)),
            "ValueError: year 2123147449 is out of range"
        );
        assert_eq!(
            error(json!(6.8e19)),
            "OSError: [Errno 75] Value too large for defined data type"
        );
        assert_eq!(
            error(json!(6.77679762335328e19)),
            "ValueError: year -2147483648 is out of range"
        );
        assert_eq!(
            error(json!(9.2e21)),
            "OSError: [Errno 75] Value too large for defined data type"
        );
        assert_eq!(
            error(json!(9.3e21)),
            "OverflowError: timestamp out of range for platform time_t"
        );
        // Only the first numeric field counts.
        assert_eq!(
            event_time(&map(json!({"timestamp": "x", "when": 10}))),
            Ok(Some(10_000))
        );
    }
}
