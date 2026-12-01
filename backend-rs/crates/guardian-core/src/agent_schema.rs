//! Guardian's versioned agent action schema, and the fingerprint a structured-output capability record is bound to
//! (`guardian/agent_schema.py`).
//!
//! One JSON object per turn: either one tool call or one report. The setup-time probe asks a provider to honor this
//! schema and then validates what comes back against it, because some servers accept `response_format` and ignore
//! it. The schema text is Python's `json.dumps(ACTION_SCHEMA, separators=(",", ":"))`, byte for byte, and the
//! validator below checks exactly this schema, which `tools/gen_golden.py` holds to Python's `jsonschema` verdicts.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// `ACTION_SCHEMA_VERSION`. A change to the schema bumps it, which invalidates every stored capability record.
pub const ACTION_SCHEMA_VERSION: &str = "2";
/// `ACTION_SCHEMA_NAME`.
pub const ACTION_SCHEMA_NAME: &str = "guardian_action";
/// `ACTION_SCHEMA_STRICT`: false, because the root is a `oneOf`, which a provider's strict subset excludes.
pub const ACTION_SCHEMA_STRICT: bool = false;

/// `ACTION_SCHEMA`, as Python serializes it compactly.
pub const ACTION_SCHEMA: &str = concat!(
    r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"GuardianAction","oneOf":["#,
    r#"{"type":"object","properties":{"action":{"const":"call"},"tool":{"type":"string","minLength":1,"maxLength":64},"#,
    r#""arguments":{"type":"object"},"purpose":{"type":"string","maxLength":500}},"required":["action","tool","arguments"],"#,
    r#""additionalProperties":false},"#,
    r#"{"type":"object","properties":{"action":{"const":"report"},"#,
    r#""peak_impact":{"enum":["none","info","warning","critical"]},"#,
    r#""current_impact":{"enum":["none","info","warning","critical"]},"#,
    r#""confidence":{"enum":["low","medium"]},"summary":{"type":"string","maxLength":2000},"#,
    r#""evidence":{"type":"array","items":{"type":"string","pattern":"^E[1-9][0-9]{0,5}$"},"maxItems":20},"#,
    r#""findings":{"type":"array","items":{"type":"object","properties":{"text":{"type":"string","minLength":1,"maxLength":500},"#,
    r#""impact":{"enum":["none","info","warning","critical"]},"#,
    r#""evidence":{"type":"array","items":{"type":"string","pattern":"^E[1-9][0-9]{0,5}$"},"maxItems":20}},"#,
    r#""required":["text","impact"],"additionalProperties":false},"maxItems":20},"#,
    r#""impacted_devices":{"type":"array","items":{"type":"object","properties":{"mac":{"type":"string","minLength":1,"maxLength":32},"#,
    r#""impact":{"enum":["none","info","warning","critical"]},"#,
    r#""evidence":{"type":"array","items":{"type":"string","pattern":"^E[1-9][0-9]{0,5}$"},"maxItems":20}},"#,
    r#""required":["mac","impact"],"additionalProperties":false},"maxItems":20},"#,
    r#""gaps":{"type":"array","items":{"type":"string","maxLength":500},"maxItems":20}},"#,
    r#""required":["action","peak_impact","current_impact","confidence","summary","evidence"],"#,
    r#""additionalProperties":false}]}"#,
);

/// `PROBE_INSTRUCTION`: the system message of the capability probe.
pub const PROBE_INSTRUCTION: &str = "You answer with exactly one JSON object matching the Guardian action schema, and nothing else: no prose, no code fence, no explanation.";

/// `MAX_TEXT_CHARS` and `MAX_SUMMARY_CHARS` (`guardian/contracts.py`), `MAX_CITATIONS` and `MAX_REPORT_ITEMS`.
const MAX_TEXT_CHARS: usize = 500;
const MAX_SUMMARY_CHARS: usize = 2000;
const MAX_TOOL_CHARS: usize = 64;
const MAX_MAC_CHARS: usize = 32;
const MAX_ITEMS: usize = 20;
/// `BANDS`.
const BANDS: [&str; 4] = ["none", "info", "warning", "critical"];
const CONFIDENCES: [&str; 2] = ["low", "medium"];

/// `probe_request()`: the probe's user message, which carries the schema itself.
pub fn probe_request() -> String {
    format!(
        "Guardian action schema:\n{ACTION_SCHEMA}\n\nAnswer with the report action: action \"report\", peak_impact \"none\", current_impact \"none\", confidence \"low\", summary \"capability probe\" and an empty evidence array."
    )
}

/// `capability_fingerprint`: the provider endpoint, model and schema version a capability record is bound to. No
/// credential is part of it.
pub fn capability_fingerprint(base_url: &str, model: &str, schema_version: &str) -> String {
    let material = format!(
        "{}\n{model}\n{schema_version}",
        base_url.trim_end_matches('/')
    );
    hex::encode(Sha256::digest(material.as_bytes()))
}

/// `validates_as_action`: whether returned content is one JSON action of the current schema. Prose and fenced JSON
/// are not.
///
/// Python's `json.loads` also reads `NaN`, `Infinity` and lone surrogate escapes, which `serde_json` refuses; such
/// content is refused here. No action of this schema needs them.
pub fn validates_as_action(content: &str) -> bool {
    serde_json::from_str::<Value>(content).is_ok_and(|action| is_action(&action))
}

/// Whether one parsed answer is an action: the root `oneOf` holds exactly one of a call and a report, and the two
/// can never both hold because their `action` constants differ.
pub fn is_action(action: &Value) -> bool {
    let Some(fields) = action.as_object() else {
        return false;
    };
    is_call(fields) || is_report(fields)
}

fn is_call(fields: &Map<String, Value>) -> bool {
    only(fields, &["action", "tool", "arguments", "purpose"])
        && fields.get("action").is_some_and(|a| a == "call")
        && fields
            .get("tool")
            .is_some_and(|t| text(t, 1, MAX_TOOL_CHARS))
        && fields.get("arguments").is_some_and(Value::is_object)
        && fields
            .get("purpose")
            .is_none_or(|p| text(p, 0, MAX_TEXT_CHARS))
}

fn is_report(fields: &Map<String, Value>) -> bool {
    only(
        fields,
        &[
            "action",
            "peak_impact",
            "current_impact",
            "confidence",
            "summary",
            "evidence",
            "findings",
            "impacted_devices",
            "gaps",
        ],
    ) && fields.get("action").is_some_and(|a| a == "report")
        && fields.get("peak_impact").is_some_and(|b| one_of(b, &BANDS))
        && fields
            .get("current_impact")
            .is_some_and(|b| one_of(b, &BANDS))
        && fields
            .get("confidence")
            .is_some_and(|c| one_of(c, &CONFIDENCES))
        && fields
            .get("summary")
            .is_some_and(|s| text(s, 0, MAX_SUMMARY_CHARS))
        && fields.get("evidence").is_some_and(evidence)
        && fields
            .get("findings")
            .is_none_or(|f| items(f, |item| cited(item, "text", MAX_TEXT_CHARS)))
        && fields
            .get("impacted_devices")
            .is_none_or(|d| items(d, |item| cited(item, "mac", MAX_MAC_CHARS)))
        && fields
            .get("gaps")
            .is_none_or(|g| items(g, |gap| text(gap, 0, MAX_TEXT_CHARS)))
}

/// A finding or an impacted device: its named text, an impact band, and optionally its citations.
fn cited(item: &Value, name: &str, max: usize) -> bool {
    let Some(fields) = item.as_object() else {
        return false;
    };
    only(fields, &[name, "impact", "evidence"])
        && fields.get(name).is_some_and(|t| text(t, 1, max))
        && fields.get("impact").is_some_and(|b| one_of(b, &BANDS))
        && fields.get("evidence").is_none_or(evidence)
}

/// `additionalProperties: false`.
fn only(fields: &Map<String, Value>, allowed: &[&str]) -> bool {
    fields.keys().all(|key| allowed.contains(&key.as_str()))
}

/// A string with `minLength` and `maxLength`, which count code points.
fn text(value: &Value, min: usize, max: usize) -> bool {
    value
        .as_str()
        .is_some_and(|s| (min..=max).contains(&s.chars().count()))
}

fn one_of(value: &Value, allowed: &[&str]) -> bool {
    value.as_str().is_some_and(|s| allowed.contains(&s))
}

/// An array of at most `MAX_ITEMS` entries, each valid.
fn items(value: &Value, valid: impl Fn(&Value) -> bool) -> bool {
    value
        .as_array()
        .is_some_and(|list| list.len() <= MAX_ITEMS && list.iter().all(valid))
}

/// Citations: `E1` to `E999999`.
fn evidence(value: &Value) -> bool {
    items(value, |id| id.as_str().is_some_and(evidence_id))
}

/// `^E[1-9][0-9]{0,5}$` as Python's `re.search` reads it, where `$` also matches before one final newline.
fn evidence_id(id: &str) -> bool {
    let id = id.strip_suffix('\n').unwrap_or(id);
    let Some(digits) = id.strip_prefix('E') else {
        return false;
    };
    (1..=6).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0')
}

/// `action_error`: why one parsed answer is not an action of this schema, safe to show, or `None` when it is one.
///
/// Python picks the error with `jsonschema.best_match`. The root `oneOf` fails with the errors of both branches as its
/// context, and `best_match` descends into the one context error that is strictly most relevant: the deepest instance
/// path, then the earliest path, then one whose subschema's `type` the instance matches. When two context errors tie,
/// it keeps the `oneOf` error itself, whose location is the answer itself. The errors below are the ones Python's
/// validator yields for each branch, with the path and type match `best_match` ranks them by.
pub fn action_error(action: &Value) -> Option<String> {
    let mut call = Vec::new();
    call_errors(action, &mut Vec::new(), &mut call);
    let mut report = Vec::new();
    report_errors(action, &mut Vec::new(), &mut report);
    if call.is_empty() || report.is_empty() {
        return None;
    }
    let errors: Vec<SchemaError> = call.into_iter().chain(report).collect();
    let best = errors.iter().min_by(|a, b| a.rank().cmp(&b.rank()))?;
    let ties = errors.iter().filter(|e| e.rank() == best.rank()).count();
    let location = if ties > 1 || best.path.is_empty() {
        "the answer itself".to_string()
    } else {
        best.path
            .iter()
            .map(|part| match part {
                Part::Key(key) => (*key).to_string(),
                Part::Index(index) => index.to_string(),
            })
            .collect::<Vec<_>>()
            .join(".")
    };
    Some(format!(
        "The answer is not one call or one report: it does not match the schema at {location}."
    ))
}

/// One step of an error's instance path. The keys are the schema's own property names, so none needs masking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Key(&'static str),
    Index(usize),
}

/// One validation error: where it is, and whether the instance there has the type its subschema names.
struct SchemaError {
    path: Vec<Part>,
    matches_type: bool,
}

impl SchemaError {
    /// `relevance`, as `heapq.nsmallest` orders it: deeper first, then the earlier path, then a type match.
    fn rank(&self) -> (std::cmp::Reverse<usize>, &[Part], bool) {
        (
            std::cmp::Reverse(self.path.len()),
            &self.path,
            !self.matches_type,
        )
    }
}

fn fail(path: &[Part], matches_type: bool, out: &mut Vec<SchemaError>) {
    out.push(SchemaError {
        path: path.to_vec(),
        matches_type,
    });
}

type Check = fn(&Value, &mut Vec<Part>, &mut Vec<SchemaError>);

/// An object schema: `type`, `properties` in schema order, `required` and `additionalProperties: false`.
fn object_errors(
    value: &Value,
    path: &mut Vec<Part>,
    properties: &[(&'static str, Check)],
    required: &[&str],
    out: &mut Vec<SchemaError>,
) {
    let Some(fields) = value.as_object() else {
        return fail(path, false, out);
    };
    for (name, check) in properties {
        if let Some(item) = fields.get(*name) {
            path.push(Part::Key(name));
            check(item, path, out);
            path.pop();
        }
    }
    for name in required {
        if !fields.contains_key(*name) {
            fail(path, true, out);
        }
    }
    if fields
        .keys()
        .any(|key| !properties.iter().any(|(name, _)| name == key))
    {
        fail(path, true, out);
    }
}

/// `{"type": "string", "minLength": min, "maxLength": max}`.
fn string_errors(value: &Value, path: &[Part], min: usize, max: usize, out: &mut Vec<SchemaError>) {
    match value.as_str() {
        None => fail(path, false, out),
        Some(text) if !(min..=max).contains(&text.chars().count()) => fail(path, true, out),
        Some(_) => {}
    }
}

/// `{"enum": [...]}` or `{"const": ...}`: no `type`, so the instance never matches one.
fn choice_errors(value: &Value, path: &[Part], allowed: &[&str], out: &mut Vec<SchemaError>) {
    if !one_of(value, allowed) {
        fail(path, false, out);
    }
}

/// `{"type": "array", "items": ..., "maxItems": 20}`.
fn array_errors(value: &Value, path: &mut Vec<Part>, item: Check, out: &mut Vec<SchemaError>) {
    let Some(list) = value.as_array() else {
        return fail(path, false, out);
    };
    for (index, entry) in list.iter().enumerate() {
        path.push(Part::Index(index));
        item(entry, path, out);
        path.pop();
    }
    if list.len() > MAX_ITEMS {
        fail(path, true, out);
    }
}

fn call_errors(value: &Value, path: &mut Vec<Part>, out: &mut Vec<SchemaError>) {
    object_errors(
        value,
        path,
        &[
            ("action", |v, p, o| choice_errors(v, p, &["call"], o)),
            ("tool", |v, p, o| string_errors(v, p, 1, MAX_TOOL_CHARS, o)),
            ("arguments", |v, p, o| {
                if !v.is_object() {
                    fail(p, false, o);
                }
            }),
            ("purpose", |v, p, o| {
                string_errors(v, p, 0, MAX_TEXT_CHARS, o)
            }),
        ],
        &["action", "tool", "arguments"],
        out,
    );
}

fn report_errors(value: &Value, path: &mut Vec<Part>, out: &mut Vec<SchemaError>) {
    object_errors(
        value,
        path,
        &[
            ("action", |v, p, o| choice_errors(v, p, &["report"], o)),
            ("peak_impact", |v, p, o| choice_errors(v, p, &BANDS, o)),
            ("current_impact", |v, p, o| choice_errors(v, p, &BANDS, o)),
            ("confidence", |v, p, o| choice_errors(v, p, &CONFIDENCES, o)),
            ("summary", |v, p, o| {
                string_errors(v, p, 0, MAX_SUMMARY_CHARS, o)
            }),
            ("evidence", evidence_errors),
            ("findings", |v, p, o| array_errors(v, p, finding_errors, o)),
            ("impacted_devices", |v, p, o| {
                array_errors(v, p, device_errors, o)
            }),
            ("gaps", |v, p, o| {
                array_errors(v, p, |g, p, o| string_errors(g, p, 0, MAX_TEXT_CHARS, o), o);
            }),
        ],
        &[
            "action",
            "peak_impact",
            "current_impact",
            "confidence",
            "summary",
            "evidence",
        ],
        out,
    );
}

fn evidence_errors(value: &Value, path: &mut Vec<Part>, out: &mut Vec<SchemaError>) {
    array_errors(
        value,
        path,
        |id, p, o| match id.as_str() {
            None => fail(p, false, o),
            Some(text) if !evidence_id(text) => fail(p, true, o),
            Some(_) => {}
        },
        out,
    );
}

fn finding_errors(value: &Value, path: &mut Vec<Part>, out: &mut Vec<SchemaError>) {
    object_errors(
        value,
        path,
        &[
            ("text", |v, p, o| string_errors(v, p, 1, MAX_TEXT_CHARS, o)),
            ("impact", |v, p, o| choice_errors(v, p, &BANDS, o)),
            ("evidence", evidence_errors),
        ],
        &["text", "impact"],
        out,
    );
}

fn device_errors(value: &Value, path: &mut Vec<Part>, out: &mut Vec<SchemaError>) {
    object_errors(
        value,
        path,
        &[
            ("mac", |v, p, o| string_errors(v, p, 1, MAX_MAC_CHARS, o)),
            ("impact", |v, p, o| choice_errors(v, p, &BANDS, o)),
            ("evidence", evidence_errors),
        ],
        &["mac", "impact"],
        out,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report() -> Value {
        json!({
            "action": "report", "peak_impact": "none", "current_impact": "none", "confidence": "low",
            "summary": "capability probe", "evidence": [],
        })
    }

    #[test]
    fn the_schema_text_is_one_json_object() {
        let schema: Value = serde_json::from_str(ACTION_SCHEMA).unwrap();
        assert_eq!(schema["title"], "GuardianAction");
        assert_eq!(schema["oneOf"].as_array().unwrap().len(), 2);
        assert!(probe_request().contains(ACTION_SCHEMA));
    }

    #[test]
    fn the_fingerprint_ignores_a_trailing_slash() {
        assert_eq!(
            capability_fingerprint("http://x/v1/", "m", "2"),
            "d7f2d70118cdbf52478ab373ed13276dbdfaa08f7fd3d283af3358920d4e552a"
        );
        assert_eq!(
            capability_fingerprint("http://x/v1", "m", "2"),
            capability_fingerprint("http://x/v1///", "m", "2")
        );
    }

    #[test]
    fn the_probe_answer_is_an_action_and_prose_is_not() {
        assert!(validates_as_action(&report().to_string()));
        assert!(validates_as_action(
            r#" {"action":"call","tool":"t","arguments":{}} "#
        ));
        assert!(!validates_as_action("```json\n{}\n```"));
        assert!(!validates_as_action("[]"));
    }

    #[test]
    fn lengths_are_bounded_where_python_bounds_them() {
        let device = |mac: &str| {
            let mut action = report();
            action["impacted_devices"] = json!([{ "mac": mac, "impact": "info" }]);
            is_action(&action)
        };
        assert!(device(&"a".repeat(32)));
        assert!(!device(&"a".repeat(33)));
        assert!(!device(""));
        let finding = |text: &str| {
            let mut action = report();
            action["findings"] = json!([{ "text": text, "impact": "info" }]);
            is_action(&action)
        };
        assert!(finding(&"😀".repeat(500)));
        assert!(!finding(&"a".repeat(501)));
    }

    #[test]
    fn citations_follow_the_python_pattern() {
        for (id, valid) in [
            ("E1", true),
            ("E999999", true),
            ("E1\n", true),
            ("E1\n\n", false),
            ("E0", false),
            ("E01", false),
            ("E1234567", false),
            ("e1", false),
            ("E", false),
            ("E١", false),
        ] {
            let mut action = report();
            action["evidence"] = json!([id]);
            assert_eq!(is_action(&action), valid, "{id:?}");
        }
    }
}
