//! What AI assistance sends about a comparison, and how the answer is read (`services/ai_assist.py`).
//!
//! The provider only ever receives the redacted structured diff: field paths, change kinds, sections and the
//! non-secret display values. A secret entry carries a placeholder instead of its values, and a final guard refuses
//! any package that still names the encrypted or fingerprint marker. The prompt text is byte for byte what Python
//! sends, since the provider's answer depends on it.

use crate::capture::{py_str, py_strip, truthy};
use crate::diffing::{
    ChangeKind, ConfigurationDiff, DiffEntry, ENCRYPTED_MARKER, FINGERPRINT_MARKER,
};
use crate::pyjson::{self, KeyOrder};
use serde::Serialize;
use serde_json::{Map, Value, json};

/// `MAX_EVIDENCE_ENTRIES`: how many changes one request carries at most.
pub const MAX_EVIDENCE_ENTRIES: usize = 120;

/// `_SUMMARY_SYSTEM_PROMPT`.
pub const SUMMARY_SYSTEM_PROMPT: &str = concat!(
    "You explain network configuration changes to an engineer. You receive a ",
    "deterministic, redacted diff: field paths, change kinds, and non-secret ",
    "display values only. Never speculate about values you were not given and ",
    "never ask for secrets. Answer with a JSON object containing: 'summary' (a ",
    "short paragraph describing what this version changes), 'intent' (an array ",
    "of short strings describing the apparent intent), and 'flags' (an array of ",
    "objects with 'level' of crit, warn, or info, 'text', and 'ref' set to one ",
    "of the supplied field paths).",
);

/// `_FOLLOWUP_SYSTEM_PROMPT`.
pub const FOLLOWUP_SYSTEM_PROMPT: &str = concat!(
    "You answer one question about a single deterministic, redacted ",
    "configuration diff. Use only the supplied evidence. If the evidence does ",
    "not contain the answer, say so plainly. Reply with plain text, no JSON, ",
    "and never request or infer secret values.",
);

/// `AI_DISCLAIMER`, shown with every answer.
pub const DISCLAIMER: &str = "Field names and values only — secrets are never sent.";

const SECRET_PLACEHOLDER: &str = "redacted";
const EVIDENCE_NOTE: &str =
    "Secrets were removed before this request; entries marked secret carry no values.";

/// `AiEvidenceError`: the package still names protected material, so nothing is sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The evidence package still contains protected material and was not sent")]
pub struct EvidenceError;

fn kind_name(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "ADDED",
        ChangeKind::Modified => "MODIFIED",
        ChangeKind::Removed => "REMOVED",
    }
}

/// `_entry_evidence`: the flags only when set, and a secret's values replaced by the placeholder.
fn entry_evidence(entry: &DiffEntry) -> Value {
    let mut evidence = Map::new();
    evidence.insert("field".into(), json!(entry.field));
    evidence.insert("kind".into(), json!(kind_name(entry.kind)));
    evidence.insert("section".into(), json!(entry.section));
    evidence.insert("note".into(), json!(entry.note));
    if entry.notable {
        evidence.insert("notable".into(), json!(true));
    }
    if entry.reordered {
        evidence.insert("reordered".into(), json!(true));
    }
    if entry.secret {
        evidence.insert("secret".into(), json!(true));
        evidence.insert("before".into(), json!(SECRET_PLACEHOLDER));
        evidence.insert("after".into(), json!(SECRET_PLACEHOLDER));
    } else {
        evidence.insert("before".into(), json!(entry.before));
        evidence.insert("after".into(), json!(entry.after));
    }
    Value::Object(evidence)
}

/// Take `candidate` unless an equal entry is still owed from an earlier list, in which case that debt is paid.
fn take<'a>(
    candidate: &'a DiffEntry,
    owed: &mut Vec<&'a DiffEntry>,
    selected: &mut Vec<&'a DiffEntry>,
) {
    match owed.iter().position(|entry| *entry == candidate) {
        Some(position) => {
            owed.remove(position);
        }
        None => selected.push(candidate),
    }
}

/// `_selected_entries`: the notable changes, then the compact list, then each section's entries, every change once.
///
/// Python removes repeats by object identity: the notable entries are the same objects as the first entries of
/// the compact list and of their sections. Here they are copies, so a repeat is an equal entry still owed from an
/// earlier list. Equal entries are interchangeable, and the notable list always holds the first of several equal
/// ones (it is a stable, truncated selection in diff order), so paying the first equal one owed selects the same
/// sequence of changes.
pub fn selected_entries(diff: &ConfigurationDiff, limit: usize) -> Vec<&DiffEntry> {
    let mut selected: Vec<&DiffEntry> = diff.notable.iter().collect();
    let mut owed = selected.clone();
    for entry in &diff.entries {
        if selected.len() >= limit {
            break;
        }
        take(entry, &mut owed, &mut selected);
    }
    // Everything selected so far is owed once more by the sections, which hold every entry of the diff.
    let mut owed = selected.clone();
    for entry in diff.sections.iter().flat_map(|section| &section.entries) {
        if selected.len() >= limit {
            break;
        }
        take(entry, &mut owed, &mut selected);
    }
    selected.truncate(limit);
    selected
}

/// `build_evidence`, guarded, written as `json.dumps(..., separators=(",", ":"))` writes it.
pub fn evidence_json(diff: &ConfigurationDiff, limit: usize) -> Result<String, EvidenceError> {
    let entries = selected_entries(diff, limit);
    let sections: Vec<Value> = diff
        .sections
        .iter()
        .map(|section| {
            json!({
                "name": section.name,
                "path": section.path,
                "changed": section.counts.changed,
                "added": section.counts.added,
                "modified": section.counts.modified,
                "removed": section.counts.removed,
                "notable": section.notable,
            })
        })
        .collect();
    let evidence = json!({
        "counts": {
            "changed": diff.counts.changed,
            "added": diff.counts.added,
            "modified": diff.counts.modified,
            "removed": diff.counts.removed,
        },
        "sections": sections,
        "changes": entries.iter().map(|entry| entry_evidence(entry)).collect::<Vec<_>>(),
        "changes_omitted": (diff.counts.changed - entries.len() as i64).max(0),
        "note": EVIDENCE_NOTE,
    });
    let text = pyjson::dumps_json(&evidence, KeyOrder::AsIs);
    // `_guard` searches Python's default `json.dumps` output; neither marker holds a character that a separator or
    // an escape could create or hide, so the compact text holds a marker exactly when that output does.
    if text.contains(ENCRYPTED_MARKER) || text.contains(FINGERPRINT_MARKER) {
        return Err(EvidenceError);
    }
    Ok(text)
}

/// The user message of a summary request (`build_summary_messages`).
pub fn summary_prompt(diff: &ConfigurationDiff) -> Result<String, EvidenceError> {
    evidence_json(diff, MAX_EVIDENCE_ENTRIES)
}

/// The user message of a follow-up request (`build_followup_messages`): the evidence and the one question.
pub fn followup_prompt(diff: &ConfigurationDiff, question: &str) -> Result<String, EvidenceError> {
    let evidence = evidence_json(diff, MAX_EVIDENCE_ENTRIES)?;
    let mut out = format!("{{\"evidence\":{evidence},\"question\":");
    pyjson::write_str(question, &mut out);
    out.push('}');
    Ok(out)
}

/// `AiAssistCard`: one card the model's answer produced beside the deterministic diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Card {
    pub kind: &'static str,
    pub level: String,
    pub text: String,
    pub field: Option<String>,
}

/// `str(value or "")`.
fn text_or_empty(value: Option<&Value>) -> String {
    match value {
        Some(value) if truthy(value) => py_str(value),
        _ => String::new(),
    }
}

/// `_intent_cards`: one info card per non-blank item of a list.
fn intent_cards(intent: Option<&Value>) -> Vec<Card> {
    let Some(Value::Array(items)) = intent else {
        return Vec::new();
    };
    items
        .iter()
        .map(py_str)
        .filter_map(|text| {
            let text = py_strip(&text);
            (!text.is_empty()).then(|| Card {
                kind: "intent",
                level: "info".into(),
                text: text.to_string(),
                field: None,
            })
        })
        .collect()
}

/// `_flag_cards`: one card per mapping with text; an unknown level is a warning, and only a non-empty string ref
/// names a field.
fn flag_cards(flags: Option<&Value>) -> Vec<Card> {
    let Some(Value::Array(items)) = flags else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let item = item.as_object()?;
            let text = py_strip(&text_or_empty(item.get("text"))).to_string();
            if text.is_empty() {
                return None;
            }
            let level = match item.get("level") {
                Some(level) if truthy(level) => py_str(level).to_lowercase(),
                _ => "warn".into(),
            };
            let field = match item.get("ref") {
                Some(Value::String(reference)) if !reference.is_empty() => Some(reference.clone()),
                _ => None,
            };
            Some(Card {
                kind: "flag",
                level: if matches!(level.as_str(), "info" | "warn" | "crit") {
                    level
                } else {
                    "warn".into()
                },
                text,
                field,
            })
        })
        .collect()
}

/// `parse_summary`: the summary paragraph and its cards from a JSON object, or the whole answer as the summary.
pub fn parse_summary(content: &str) -> (String, Vec<Card>) {
    let whole = || py_strip(content).to_string();
    let Ok(Value::Object(payload)) = pyjson::loads(content) else {
        return (whole(), Vec::new());
    };
    let summary = py_strip(&text_or_empty(payload.get("summary"))).to_string();
    let summary = if summary.is_empty() { whole() } else { summary };
    let mut cards = intent_cards(payload.get("intent"));
    cards.extend(flag_cards(payload.get("flags")));
    (summary, cards)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diffing::{DiffCounts, DiffSection};

    fn entry(field: &str, notable: bool) -> DiffEntry {
        DiffEntry {
            field: field.into(),
            kind: ChangeKind::Modified,
            before: Some("a".into()),
            after: Some("b".into()),
            note: String::new(),
            section: "s".into(),
            notable,
            secret: false,
            secret_unknown: false,
            reordered: false,
        }
    }

    fn diff(
        entries: Vec<DiffEntry>,
        notable: Vec<DiffEntry>,
        sections: Vec<Vec<DiffEntry>>,
    ) -> ConfigurationDiff {
        ConfigurationDiff {
            mode: "chips",
            summary: String::new(),
            counts: DiffCounts::default(),
            entries,
            notable,
            sections: sections
                .into_iter()
                .map(|entries| DiffSection {
                    key: "s".into(),
                    name: "S".into(),
                    path: "s".into(),
                    counts: DiffCounts::default(),
                    detail: String::new(),
                    notable: 0,
                    entries,
                    entries_included: true,
                })
                .collect(),
            entries_included: true,
            truncated: false,
            secret_fields: 0,
        }
    }

    fn fields(selected: &[&DiffEntry]) -> Vec<String> {
        selected.iter().map(|e| e.field.clone()).collect()
    }

    #[test]
    fn equal_entries_are_each_selected_once_per_occurrence() {
        // Two equal changes, both notable, around another: both are sent, each once.
        let (x, y) = (entry("x", true), entry("y", false));
        let all = vec![x.clone(), y.clone(), x.clone()];
        let chips = diff(all.clone(), vec![x.clone(), x.clone()], vec![all.clone()]);
        assert_eq!(fields(&selected_entries(&chips, 120)), ["x", "x", "y"]);
        // The notable list cut short holds the first of them: the second comes in diff order.
        let cut = diff(all.clone(), vec![x.clone()], vec![all.clone()]);
        assert_eq!(fields(&selected_entries(&cut, 120)), ["x", "y", "x"]);
        let sections = diff(Vec::new(), vec![x.clone()], vec![all]);
        assert_eq!(fields(&selected_entries(&sections, 120)), ["x", "y", "x"]);
        assert_eq!(fields(&selected_entries(&sections, 2)), ["x", "y"]);
        assert!(selected_entries(&sections, 0).is_empty());
    }

    #[test]
    fn a_marker_anywhere_in_the_package_refuses_it() {
        let mut leaked = entry("x", false);
        leaked.after = Some("{'$fingerprint': 'f'}".into());
        assert_eq!(
            evidence_json(&diff(vec![leaked.clone()], Vec::new(), Vec::new()), 120),
            Err(EvidenceError)
        );
        // Not sent at all, so not inspected.
        assert!(evidence_json(&diff(vec![leaked], Vec::new(), Vec::new()), 0).is_ok());
    }
}
