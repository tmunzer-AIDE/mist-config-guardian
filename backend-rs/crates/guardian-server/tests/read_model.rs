//! The change-group read model, the device impact projection and Pydantic's datetime reading, against values the
//! Python backend computed itself (`tools/gen_read_model.py`).

use bson::{Bson, Document};
use guardian_server::api::validate::py_moment;
use guardian_server::change_groups::{summarize, validated_group};
use guardian_server::device_impact::impact_from_session;
use guardian_store::documents::monitoring::MonitoringSession;
use guardian_store::documents::webhook::AuditChangeGroup;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;

const GROUP_FIELDS: &[&str] = &[
    "impact_severity",
    "recovery_state",
    "baseline_confidence",
    "degraded_metrics",
    "deterministic_assessment",
    "summary",
    "evidence",
];
const SESSION_FIELDS: &[&str] = &[
    "impact_severity",
    "peak_impact_severity",
    "degraded_metrics",
    "deterministic_summary",
    "assessment",
    "incidents",
];

fn rows(name: &str) -> Vec<Value> {
    // GUARDIAN_GOLDEN_DIR points at another copy of the data; the committed one was recorded from the Python backend.
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    let path = format!("{dir}/{name}");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A document as the database returns it, from the extended JSON Python wrote.
fn stored<T: DeserializeOwned>(value: &Value) -> T {
    let Bson::Document(document) = Bson::try_from(value.clone()).unwrap() else {
        panic!("not a document: {value}");
    };
    bson::from_document(document).unwrap()
}

/// The named fields of a document as it would be stored, in relaxed extended JSON, without the evaluation clock.
fn picked<T: Serialize>(document: &T, fields: &[&str]) -> Value {
    let full = bson::to_document(document).unwrap();
    let mut picked = Document::new();
    for field in fields {
        let mut value = full.get(*field).cloned().unwrap_or(Bson::Null);
        if let Bson::Document(assessment) = &mut value {
            assessment.remove("evaluated_at");
        }
        picked.insert(*field, value);
    }
    Bson::Document(picked).into_relaxed_extjson()
}

/// The first place two values differ, as a path, for a readable failure.
fn difference(left: &Value, right: &Value, path: &str) -> Option<String> {
    match (left, right) {
        (Value::Object(a), Value::Object(b)) => {
            for key in a.keys().chain(b.keys()) {
                let here = format!("{path}.{key}");
                match (a.get(key), b.get(key)) {
                    (Some(x), Some(y)) => {
                        if let Some(found) = difference(x, y, &here) {
                            return Some(found);
                        }
                    }
                    (x, y) => return Some(format!("{here}: {x:?} != {y:?}")),
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => a
            .iter()
            .zip(b)
            .enumerate()
            .find_map(|(i, (x, y))| difference(x, y, &format!("{path}[{i}]"))),
        _ => (left != right).then(|| format!("{path}: {left} != {right}")),
    }
}

fn same(left: &Value, right: &Value, what: &str) {
    if let Some(found) = difference(left, right, "") {
        panic!("{what}: {found}");
    }
}

#[test]
fn change_group_summaries_match_python() {
    let rows = rows("change_groups.jsonl");
    assert!(rows.len() >= 300);
    for (i, row) in rows.iter().enumerate() {
        let group: AuditChangeGroup = stored(&row["group"]);
        let sessions: Vec<MonitoringSession> = row["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(stored)
            .collect();
        let names: HashMap<String, String> = serde_json::from_value(row["names"].clone()).unwrap();
        let viewer = row["viewer"].as_str().unwrap();
        let historical = row["historical"].as_bool().unwrap();

        let summary = summarize(&group, &sessions, &names, viewer, historical);
        // The Overview's own fields, which Python never had.
        let types: std::collections::BTreeSet<&str> = group
            .changed_objects
            .iter()
            .map(|object| object.object_type.as_str())
            .collect();
        assert_eq!(
            summary.object_types,
            types.into_iter().collect::<Vec<_>>(),
            "row {i}: object types"
        );
        assert_eq!(
            summary.objects.len(),
            group.changed_objects.len().min(10),
            "row {i}: objects"
        );
        for (named, object) in summary.objects.iter().zip(&group.changed_objects) {
            assert_eq!(
                (named.logical_object_id.as_str(), named.object_name.as_str()),
                (
                    object.logical_object_id.to_hex().as_str(),
                    object.object_name.as_str()
                ),
            );
        }
        let mut summary = serde_json::to_value(&summary).unwrap();
        let fields = summary.as_object_mut().unwrap();
        fields.remove("object_types");
        fields.remove("objects");
        same(&summary, &row["summary"], &format!("row {i}: summary"));

        let (clean, checked) = validated_group(&group, &sessions, &names);
        same(
            &picked(&clean, GROUP_FIELDS),
            &row["validated_group"],
            &format!("row {i}: validated group"),
        );
        let checked: Vec<Value> = checked
            .iter()
            .map(|session| picked(session, SESSION_FIELDS))
            .collect();
        same(
            &Value::Array(checked),
            &row["validated_sessions"],
            &format!("row {i}: validated sessions"),
        );
    }
}

#[test]
fn device_impacts_match_python() {
    let rows = rows("device_impacts.jsonl");
    assert!(rows.len() >= 300);
    let moment = |value: &Value| bson::DateTime::from_millis(value.as_i64().unwrap());
    for (i, row) in rows.iter().enumerate() {
        let session: MonitoringSession = stored(&row["session"]);
        let snapshots: Vec<bson::DateTime> = row["snapshot_times"]
            .as_array()
            .unwrap()
            .iter()
            .map(moment)
            .collect();
        let impact = impact_from_session(
            &session,
            &snapshots,
            moment(&row["end"]),
            row["historical"].as_bool().unwrap(),
        );
        same(
            &serde_json::to_value(&impact).unwrap(),
            &row["impact"],
            &format!("row {i}: device impact"),
        );
    }
}

#[test]
fn query_datetimes_read_as_pydantic_reads_them() {
    let rows = rows("datetimes.jsonl");
    assert!(rows.len() >= 2000);
    for row in &rows {
        let text = row["text"].as_str().unwrap();
        let read = match py_moment(text) {
            Ok(moment) => json!({
                "text": text,
                "millis": moment.to_bson().timestamp_millis(),
                "iso": moment.iso(),
                "start": moment.minus_hours(24).and_then(|start| start.iso()),
            }),
            Err(error) => json!({
                "text": text,
                "type": error.kind,
                "msg": error.message(),
                "ctx": { "error": error.detail },
            }),
        };
        assert_eq!(&read, row, "{text:?}");
    }
}
