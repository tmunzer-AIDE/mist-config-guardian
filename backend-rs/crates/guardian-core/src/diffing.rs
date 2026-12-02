//! The secret-safe walk that compares two stored configurations (`snapshots/diffing.py`), and the diff the API
//! returns from it (`services/diff.py`): entries grouped into sections, summarized, and exported as a JSON Patch.
//!
//! Both documents are redacted before anything is emitted, so no encrypted value reaches a response or an export.
//! Configurations are compared in their comparison form: keys sorted by code point and volatile metadata dropped at
//! every depth.

use crate::pyjson::{KeyOrder, dumps_bson, write_float};
use crate::registry::DEFAULT_IGNORED_FIELDS;
use crate::secrets::redact_configuration;
use bson::{Bson, Document};
use serde::Serialize;
use serde_json::{Map, Number, Value, json};
use std::collections::HashSet;

pub const ENCRYPTED_MARKER: &str = "$encrypted";
pub const FINGERPRINT_MARKER: &str = "$fingerprint";
pub const DIFF_SECRET_MASK: &str = "********";
pub const MAX_ENTRIES: usize = 5000;
const IDENTITY_KEYS: &[&str] = &["id", "_id", "name", "mac", "port_id"];
/// `GENERATED_DEVICE_IMAGE_FIELDS` and the thumbnail, hidden from this display-only view on top of the hash's set.
const DISPLAY_IGNORED_FIELDS: &[&str] =
    &["image1_url", "image2_url", "image3_url", "thumbnail_url"];
const VALUE_DISPLAY_LIMIT: usize = 120;
const INLINE_LIST_LIMIT: usize = 8;
const REORDER_DISPLAY_LIMIT: usize = 6;
const COMPACT_MODE_LIMIT: i64 = 8;
const MAX_NOTABLE: usize = 10;

const NOTABLE_RULES: &[(&str, &[&str])] = &[
    (
        "security",
        &["auth", "psk", "radius", "cert", "acl", "firewall"],
    ),
    (
        "topology",
        &["vlan", "network", "subnet", "route", "gateway"],
    ),
    ("radio", &["rf_template", "channel", "power", "band"]),
];

fn category_clause(category: &str) -> &'static str {
    match category {
        "security" => {
            "Security-relevant field: review authentication and access control before rollout."
        }
        "topology" => "Topology field: addressing or reachability can change for attached devices.",
        "radio" => "Radio field: coverage or capacity can change on the affected devices.",
        _ => "A removed field takes its previous behaviour with it.",
    }
}

const SECTION_LABELS: &[(&str, &str)] = &[
    ("band_24", "Band 2.4 GHz"),
    ("band_5", "Band 5 GHz"),
    ("band_6", "Band 6 GHz"),
];

const ACRONYMS: &[&str] = &[
    "acl", "ap", "bgp", "dhcp", "dhcpd", "dns", "idp", "ip", "lan", "mtu", "nac", "nat", "ntp",
    "poe", "psk", "qos", "radius", "rf", "snmp", "ssid", "ssh", "tacacs", "vlan", "vpn", "wan",
    "wlan",
];

/// `COMPARISON_IGNORED_FIELDS`.
pub fn comparison_ignored(key: &str) -> bool {
    DEFAULT_IGNORED_FIELDS.contains(&key) || DISPLAY_IGNORED_FIELDS.contains(&key)
}

/// Classification of one changed configuration leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ChangeKind {
    Added,
    Modified,
    Removed,
}

/// `DiffEntry`: one changed leaf as display strings, never raw values.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiffEntry {
    pub field: String,
    pub kind: ChangeKind,
    pub before: Option<String>,
    pub after: Option<String>,
    pub note: String,
    pub section: String,
    pub notable: bool,
    pub secret: bool,
    pub secret_unknown: bool,
    pub reordered: bool,
}

/// `DiffCounts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DiffCounts {
    pub changed: i64,
    pub added: i64,
    pub modified: i64,
    pub removed: i64,
}

impl DiffCounts {
    fn count(&mut self, kind: ChangeKind) {
        self.changed += 1;
        match kind {
            ChangeKind::Added => self.added += 1,
            ChangeKind::Removed => self.removed += 1,
            ChangeKind::Modified => self.modified += 1,
        }
    }
}

/// `is_secret`: any mapping carrying the encrypted marker, whatever its value.
pub fn is_secret(value: &Bson) -> bool {
    matches!(value, Bson::Document(d) if d.contains_key(ENCRYPTED_MARKER))
}

fn secret_fingerprint(value: &Bson) -> Option<&str> {
    match value {
        Bson::Document(d) => match d.get(FINGERPRINT_MARKER) {
            Some(Bson::String(s)) if !s.is_empty() => Some(s),
            _ => None,
        },
        _ => None,
    }
}

fn secret_payload(value: &Bson) -> Option<&str> {
    match value {
        Bson::Document(d) => match d.get(ENCRYPTED_MARKER) {
            Some(Bson::String(s)) => Some(s),
            _ => None,
        },
        _ => None,
    }
}

/// `redact_value`: any fragment, not only a document.
fn redact_value(value: &Bson) -> Bson {
    if is_secret(value) {
        return Bson::String(DIFF_SECRET_MASK.into());
    }
    match value {
        Bson::Document(d) => Bson::Document(redact_configuration(d)),
        Bson::Array(items) => Bson::Array(items.iter().map(redact_value).collect()),
        other => other.clone(),
    }
}

/// `stable_json`, for equality: any encoding that tells apart what `json.dumps` tells apart will do.
pub fn stable_json(value: &Bson) -> String {
    let redacted = redact_value(value);
    dumps_bson(&redacted, KeyOrder::Sorted).unwrap_or_else(|_| format!("\u{0}{redacted:?}"))
}

/// `str(value)` for a scalar.
fn py_str(value: &Bson) -> String {
    match value {
        Bson::Null => "None".into(),
        Bson::Boolean(true) => "True".into(),
        Bson::Boolean(false) => "False".into(),
        Bson::Int32(i) => i.to_string(),
        Bson::Int64(i) => i.to_string(),
        Bson::Double(f) => float_str(*f),
        Bson::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `str(float)`: `repr`, with Python's names for the values JSON has none for.
fn float_str(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf" } else { "-inf" }.into();
    }
    let mut out = String::new();
    write_float(f, &mut out);
    out
}

fn truncate(text: &str) -> String {
    if text.chars().count() <= VALUE_DISPLAY_LIMIT {
        return text.to_string();
    }
    let mut out: String = text.chars().take(VALUE_DISPLAY_LIMIT - 1).collect();
    out.push('…');
    out
}

fn render_scalar(value: &Bson) -> Option<String> {
    match value {
        Bson::Null => Some("null".into()),
        Bson::Boolean(b) => Some(if *b { "true" } else { "false" }.into()),
        Bson::Int32(_) | Bson::Int64(_) | Bson::Double(_) => Some(py_str(value)),
        Bson::String(s) if s.is_empty() => Some("\"\"".into()),
        Bson::String(s) => Some(truncate(s)),
        _ => None,
    }
}

/// `render_value`: a short, secret-free display string; `None` for a side that does not exist.
fn render_value(value: Option<&Bson>) -> Option<String> {
    let value = value?;
    if is_secret(value) {
        return Some(DIFF_SECRET_MASK.into());
    }
    if let Some(scalar) = render_scalar(value) {
        return Some(scalar);
    }
    Some(match value {
        Bson::Document(d) if d.is_empty() => "empty object".into(),
        Bson::Document(d) => format!("{} fields", d.len()),
        Bson::Array(items) if items.is_empty() => "empty list".into(),
        Bson::Array(items) => {
            let inline: Vec<Option<String>> = items.iter().map(render_scalar).collect();
            if items.len() <= INLINE_LIST_LIMIT && inline.iter().all(Option::is_some) {
                truncate(&inline.into_iter().flatten().collect::<Vec<_>>().join(", "))
            } else {
                format!("{} entries", items.len())
            }
        }
        other => truncate(&py_str(other)),
    })
}

/// `section_key`: the first path segment.
fn section_key(path: &str) -> String {
    path.split(['.', '['])
        .next()
        .unwrap_or_default()
        .to_string()
}

fn notable_category(path: &str, kind: ChangeKind) -> Option<&'static str> {
    let lowered = path.to_lowercase();
    for (category, tokens) in NOTABLE_RULES {
        if tokens.iter().any(|token| lowered.contains(token)) {
            return Some(category);
        }
    }
    (kind == ChangeKind::Removed).then_some("removal")
}

/// `DiffPath`: the text a diff displays and the segments that keep every key whole.
#[derive(Debug, Clone, Default)]
pub struct DiffPath {
    pub text: String,
    pub segments: Vec<String>,
}

impl DiffPath {
    fn key(&self, key: &str) -> Self {
        let text = if self.text.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.text)
        };
        let mut segments = self.segments.clone();
        segments.push(key.to_string());
        Self { text, segments }
    }

    fn item(&self, key: &str) -> Self {
        let mut segments = self.segments.clone();
        segments.push(key.to_string());
        Self {
            text: format!("{}[{key}]", self.text),
            segments,
        }
    }
}

#[derive(PartialEq)]
enum SecretComparison {
    Equal,
    Different,
    Unknown,
}

fn compare_secrets(before: &Bson, after: &Bson) -> SecretComparison {
    if let (Some(b), Some(a)) = (secret_fingerprint(before), secret_fingerprint(after)) {
        return if a == b {
            SecretComparison::Equal
        } else {
            SecretComparison::Different
        };
    }
    match (secret_payload(before), secret_payload(after)) {
        (Some(b), Some(a)) if a == b => SecretComparison::Equal,
        _ => SecretComparison::Unknown,
    }
}

/// `DiffBuilder`: the entries, each one's path segments, and the counts, while walking two documents.
#[derive(Debug)]
pub struct DiffBuilder {
    pub entries: Vec<DiffEntry>,
    pub paths: Vec<Vec<String>>,
    pub counts: DiffCounts,
    pub truncated: bool,
    pub secret_fields: i64,
    max_entries: usize,
}

impl DiffBuilder {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            paths: Vec::new(),
            counts: DiffCounts::default(),
            truncated: false,
            secret_fields: 0,
            max_entries,
        }
    }

    fn add(
        &mut self,
        path: &DiffPath,
        kind: ChangeKind,
        before: Option<&Bson>,
        after: Option<&Bson>,
        secret: bool,
        secret_unknown: bool,
    ) {
        self.counts.count(kind);
        if secret {
            self.secret_fields += 1;
        }
        if self.entries.len() >= self.max_entries {
            self.truncated = true;
            return;
        }
        let rendered_before = if secret && before.is_some() {
            Some(DIFF_SECRET_MASK.to_string())
        } else {
            render_value(before)
        };
        let rendered_after = if secret && after.is_some() {
            Some(DIFF_SECRET_MASK.to_string())
        } else {
            render_value(after)
        };
        let category = if secret_unknown {
            None
        } else {
            notable_category(&path.text, kind)
        };
        let note = build_note(
            &path.text,
            kind,
            rendered_before.as_deref(),
            rendered_after.as_deref(),
            category,
            secret,
            secret_unknown,
        );
        self.paths.push(path.segments.clone());
        self.entries.push(DiffEntry {
            field: path.text.clone(),
            kind,
            before: rendered_before,
            after: rendered_after,
            note,
            section: section_key(&path.text),
            notable: category.is_some(),
            secret,
            secret_unknown,
            reordered: false,
        });
    }

    /// Compare two values (`None` where a side does not exist) and emit every changed leaf below them.
    pub fn walk(&mut self, path: &DiffPath, before: Option<&Bson>, after: Option<&Bson>) {
        if before.is_some_and(is_secret) || after.is_some_and(is_secret) {
            self.walk_secret(path, before, after);
            return;
        }
        let (before, after) = match (before, after) {
            (None, None) => return,
            (None, Some(after)) => return self.walk_one_sided(path, after, ChangeKind::Added),
            (Some(before), None) => return self.walk_one_sided(path, before, ChangeKind::Removed),
            (Some(before), Some(after)) => (before, after),
        };
        match (before, after) {
            (Bson::Document(b), Bson::Document(a)) => self.walk_mapping(path, b, a),
            (Bson::Array(b), Bson::Array(a)) => self.walk_sequence(path, b, a),
            _ => {
                if stable_json(before) != stable_json(after) {
                    self.add(
                        path,
                        ChangeKind::Modified,
                        Some(before),
                        Some(after),
                        false,
                        false,
                    );
                }
            }
        }
    }

    fn walk_one_sided(&mut self, path: &DiffPath, value: &Bson, kind: ChangeKind) {
        let sides = |value| match kind {
            ChangeKind::Removed => (Some(value), None),
            _ => (None, Some(value)),
        };
        if is_secret(value) {
            let (before, after) = sides(value);
            self.add(path, kind, before, after, true, false);
            return;
        }
        match value {
            Bson::Document(d) if !d.is_empty() => {
                for (key, child) in d {
                    self.walk_one_sided(&path.key(key), child, kind);
                }
            }
            Bson::Array(items) if !items.is_empty() => {
                for (index, child) in items.iter().enumerate() {
                    self.walk_one_sided(&path.item(&index.to_string()), child, kind);
                }
            }
            _ => {
                let (before, after) = sides(value);
                self.add(path, kind, before, after, false, false);
            }
        }
    }

    fn walk_secret(&mut self, path: &DiffPath, before: Option<&Bson>, after: Option<&Bson>) {
        match (before, after) {
            (_, None) => self.add(path, ChangeKind::Removed, before, None, true, false),
            (None, _) => self.add(path, ChangeKind::Added, None, after, true, false),
            (Some(b), Some(a)) if is_secret(b) && is_secret(a) => {
                let decision = compare_secrets(b, a);
                if decision == SecretComparison::Equal {
                    return;
                }
                let unknown = decision == SecretComparison::Unknown;
                self.add(path, ChangeKind::Modified, before, after, true, unknown);
            }
            _ => self.add(path, ChangeKind::Modified, before, after, true, false),
        }
    }

    fn walk_mapping(&mut self, path: &DiffPath, before: &Document, after: &Document) {
        for key in ordered_keys(before, after) {
            self.walk(&path.key(key), before.get(key), after.get(key));
        }
    }

    fn walk_sequence(&mut self, path: &DiffPath, before: &[Bson], after: &[Bson]) {
        match identity_key(before, after) {
            Some(identity) => self.walk_identified(path, before, after, identity),
            None => self.walk_positional(path, before, after),
        }
    }

    fn walk_identified(
        &mut self,
        path: &DiffPath,
        before: &[Bson],
        after: &[Bson],
        identity: &str,
    ) {
        let before_map = identity_map(before, identity);
        let after_map = identity_map(after, identity);
        let before_keys: Vec<&str> = before_map.iter().map(|(k, _)| k.as_str()).collect();
        let after_keys: Vec<&str> = after_map.iter().map(|(k, _)| k.as_str()).collect();
        let before_set: HashSet<&str> = before_keys.iter().copied().collect();
        let after_set: HashSet<&str> = after_keys.iter().copied().collect();
        if before_set == after_set && before_keys != after_keys {
            self.add_reorder(path, &before_keys, &after_keys);
        }
        let lookup = |map: &[(String, &Bson)], key: &str| -> Option<Bson> {
            map.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| (*v).clone())
        };
        for (key, value) in &before_map {
            if !after_set.contains(key.as_str()) {
                self.walk_one_sided(&path.item(key), value, ChangeKind::Removed);
            }
        }
        for (key, value) in &after_map {
            match lookup(&before_map, key) {
                Some(previous) => self.walk(&path.item(key), Some(&previous), Some(value)),
                None => self.walk_one_sided(&path.item(key), value, ChangeKind::Added),
            }
        }
    }

    fn walk_positional(&mut self, path: &DiffPath, before: &[Bson], after: &[Bson]) {
        if is_pure_reorder(before, after) {
            let render = |items: &[Bson]| -> Vec<String> {
                items
                    .iter()
                    .map(|item| render_value(Some(item)).unwrap_or_else(|| "null".into()))
                    .collect()
            };
            let (b, a) = (render(before), render(after));
            let b: Vec<&str> = b.iter().map(String::as_str).collect();
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            self.add_reorder(path, &b, &a);
            return;
        }
        let shared = before.len().min(after.len());
        for index in 0..shared {
            self.walk(
                &path.item(&index.to_string()),
                Some(&before[index]),
                Some(&after[index]),
            );
        }
        for (index, item) in before.iter().enumerate().skip(after.len()) {
            self.walk_one_sided(&path.item(&index.to_string()), item, ChangeKind::Removed);
        }
        for (index, item) in after.iter().enumerate().skip(before.len()) {
            self.walk_one_sided(&path.item(&index.to_string()), item, ChangeKind::Added);
        }
    }

    fn add_reorder(&mut self, path: &DiffPath, before_keys: &[&str], after_keys: &[&str]) {
        let count = after_keys.len();
        let mut note = format!(
            "{} entries were reordered; the same {count} {} are still present.",
            path.text,
            if count == 1 { "item" } else { "items" }
        );
        let category = notable_category(&path.text, ChangeKind::Modified);
        if let Some(category) = category {
            note = format!("{note} {}", category_clause(category));
        }
        self.counts.count(ChangeKind::Modified);
        if self.entries.len() >= self.max_entries {
            self.truncated = true;
            return;
        }
        self.paths.push(path.segments.clone());
        self.entries.push(DiffEntry {
            field: path.text.clone(),
            kind: ChangeKind::Modified,
            before: Some(render_order(before_keys)),
            after: Some(render_order(after_keys)),
            note,
            section: section_key(&path.text),
            notable: category.is_some(),
            secret: false,
            secret_unknown: false,
            reordered: true,
        });
    }
}

fn render_order(keys: &[&str]) -> String {
    if keys.len() <= REORDER_DISPLAY_LIMIT {
        return truncate(&keys.join(", "));
    }
    let head = keys[..REORDER_DISPLAY_LIMIT].join(", ");
    truncate(&format!("{head}, … ({} total)", keys.len()))
}

/// `_ordered_keys`: the first document's keys, then the second's that the first lacks.
fn ordered_keys<'a>(before: &'a Document, after: &'a Document) -> Vec<&'a str> {
    let mut keys: Vec<&str> = before.keys().map(String::as_str).collect();
    keys.extend(
        after
            .keys()
            .map(String::as_str)
            .filter(|k| !before.contains_key(k)),
    );
    keys
}

fn identity_map<'a>(items: &'a [Bson], identity: &str) -> Vec<(String, &'a Bson)> {
    let mut mapping: Vec<(String, &Bson)> = Vec::new();
    for item in items {
        if let Bson::Document(d) = item {
            let key = d.get(identity).map(py_str).unwrap_or_default();
            match mapping.iter_mut().find(|(k, _)| *k == key) {
                Some(slot) => slot.1 = item,
                None => mapping.push((key, item)),
            }
        }
    }
    mapping
}

fn identity_key(before: &[Bson], after: &[Bson]) -> Option<&'static str> {
    if before.is_empty() || after.is_empty() {
        return None;
    }
    let all_mappings = |items: &[Bson]| items.iter().all(|i| matches!(i, Bson::Document(_)));
    if !all_mappings(before) || !all_mappings(after) {
        return None;
    }
    IDENTITY_KEYS
        .iter()
        .copied()
        .find(|candidate| identifies(before, candidate) && identifies(after, candidate))
}

fn identifies(items: &[Bson], candidate: &str) -> bool {
    let mut seen = HashSet::new();
    for item in items {
        let Bson::Document(d) = item else {
            return false;
        };
        let value = match d.get(candidate) {
            None | Some(Bson::Null | Bson::Document(_) | Bson::Array(_)) => return false,
            Some(value) => value,
        };
        if !seen.insert(py_str(value)) {
            return false;
        }
    }
    true
}

fn is_pure_reorder(before: &[Bson], after: &[Bson]) -> bool {
    if before.len() != after.len() || before.is_empty() {
        return false;
    }
    let mut b: Vec<String> = before.iter().map(stable_json).collect();
    let mut a: Vec<String> = after.iter().map(stable_json).collect();
    if b == a {
        return false;
    }
    b.sort();
    a.sort();
    b == a
}

fn build_note(
    path: &str,
    kind: ChangeKind,
    before: Option<&str>,
    after: Option<&str>,
    category: Option<&str>,
    secret: bool,
    secret_unknown: bool,
) -> String {
    let note = base_note(path, kind, before, after, secret, secret_unknown);
    match category {
        Some(category) => format!("{note} {}", category_clause(category)),
        None => note,
    }
}

fn base_note(
    path: &str,
    kind: ChangeKind,
    before: Option<&str>,
    after: Option<&str>,
    secret: bool,
    secret_unknown: bool,
) -> String {
    if secret_unknown {
        return format!(
            "{path} may have changed; both values are stored encrypted and cannot be compared."
        );
    }
    if secret {
        let verb = match kind {
            ChangeKind::Added => "was added",
            ChangeKind::Removed => "was removed",
            ChangeKind::Modified => "changed",
        };
        return format!("{path} {verb}; the value is stored encrypted and is never displayed.");
    }
    let before = before.filter(|s| !s.is_empty());
    let after = after.filter(|s| !s.is_empty());
    match kind {
        ChangeKind::Added => match after {
            Some(after) => format!("{path} was added with value {after}."),
            None => format!("{path} was added."),
        },
        ChangeKind::Removed => match before {
            Some(before) => format!("{path} was removed; its previous value was {before}."),
            None => format!("{path} was removed."),
        },
        ChangeKind::Modified => format!(
            "{path} changed from {} to {}.",
            before.unwrap_or("None"),
            after.unwrap_or("None")
        ),
    }
}

/// `canonicalize`: keys sorted by code point, list order kept, ignored keys dropped at every depth.
fn canonicalize(value: &Bson, ignored: &dyn Fn(&str) -> bool) -> Bson {
    match value {
        Bson::Document(d) => Bson::Document(canonical_document(d, ignored)),
        Bson::Array(items) => Bson::Array(items.iter().map(|v| canonicalize(v, ignored)).collect()),
        other => other.clone(),
    }
}

fn canonical_document(document: &Document, ignored: &dyn Fn(&str) -> bool) -> Document {
    let mut keys: Vec<&String> = document.keys().filter(|k| !ignored(k)).collect();
    keys.sort();
    keys.into_iter()
        .map(|k| (k.clone(), canonicalize(&document[k], ignored)))
        .collect()
}

/// `comparison_document`: the configuration without volatile metadata. Its own keys keep their stored order; every
/// value below them is in canonical order.
pub fn comparison_document(configuration: &Document) -> Document {
    comparison_document_ignoring(configuration, &comparison_ignored)
}

/// [`comparison_document`] under another set of ignored fields, such as one object type's own.
pub fn comparison_document_ignoring(
    configuration: &Document,
    ignored: &dyn Fn(&str) -> bool,
) -> Document {
    configuration
        .iter()
        .filter(|(k, _)| !ignored(k))
        .map(|(k, v)| (k.clone(), canonicalize(v, ignored)))
        .collect()
}

/// `_walk_changes`: the diff walker over two configurations compared under `ignored`, as `changed_paths` and
/// `changed_entries` use it. Its `paths` and `entries` match index for index; `truncated` means it stopped at
/// [`MAX_ENTRIES`].
pub fn walk_changes(
    before: &Document,
    after: &Document,
    ignored: &dyn Fn(&str) -> bool,
) -> DiffBuilder {
    let mut builder = DiffBuilder::new(MAX_ENTRIES);
    builder.walk(
        &DiffPath::default(),
        Some(&Bson::Document(comparison_document_ignoring(
            before, ignored,
        ))),
        Some(&Bson::Document(comparison_document_ignoring(
            after, ignored,
        ))),
    );
    builder
}

/// `redact_document`: the comparison view with every protected value redacted.
pub fn redact_document(configuration: &Document) -> Document {
    redact_configuration(&comparison_document(configuration))
}

/// `count_document_lines`: the tallest `json.dumps(indent=2)` rendering of the redacted documents, in lines.
pub fn count_document_lines(documents: &[&Document]) -> usize {
    fn lines(value: &Bson) -> usize {
        match value {
            Bson::Document(d) if !d.is_empty() => 2 + d.values().map(lines).sum::<usize>(),
            Bson::Array(items) if !items.is_empty() => 2 + items.iter().map(lines).sum::<usize>(),
            _ => 1,
        }
    }
    documents
        .iter()
        .map(|d| lines(&Bson::Document(redact_document(d))))
        .max()
        .unwrap_or(0)
}

/// A redacted BSON value as the JSON Python writes for it.
pub fn bson_value_to_json(value: &Bson) -> Value {
    match value {
        Bson::Null => Value::Null,
        Bson::Boolean(b) => Value::Bool(*b),
        Bson::Int32(i) => Value::from(*i),
        Bson::Int64(i) => Value::from(*i),
        Bson::Double(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        Bson::String(s) => Value::String(s.clone()),
        Bson::Array(items) => Value::Array(items.iter().map(bson_value_to_json).collect()),
        Bson::Document(d) => Value::Object(
            d.iter()
                .map(|(k, v)| (k.clone(), bson_value_to_json(v)))
                .collect::<Map<_, _>>(),
        ),
        other => Value::String(py_str(other)),
    }
}

fn pointer(path: &[String]) -> String {
    path.iter()
        .map(|segment| format!("/{}", segment.replace('~', "~0").replace('/', "~1")))
        .collect()
}

/// `build_json_patch`: RFC 6902 operations from one redacted document to the other.
pub fn build_json_patch(before: &Document, after: &Document) -> Vec<Value> {
    let mut operations = Vec::new();
    patch_mapping(
        &[],
        &redact_document(before),
        &redact_document(after),
        &mut operations,
    );
    operations
}

fn patch_value(path: &[String], before: &Bson, after: &Bson, operations: &mut Vec<Value>) {
    match (before, after) {
        (Bson::Document(b), Bson::Document(a)) => patch_mapping(path, b, a, operations),
        (Bson::Array(b), Bson::Array(a)) => patch_sequence(path, b, a, operations),
        _ => {
            if stable_json(before) != stable_json(after) {
                operations.push(json!({
                    "op": "replace", "path": pointer(path), "value": bson_value_to_json(after),
                }));
            }
        }
    }
}

fn child(path: &[String], segment: &str) -> Vec<String> {
    let mut child = path.to_vec();
    child.push(segment.to_string());
    child
}

fn patch_mapping(
    path: &[String],
    before: &Document,
    after: &Document,
    operations: &mut Vec<Value>,
) {
    for key in ordered_keys(before, after) {
        let child = child(path, key);
        match (before.get(key), after.get(key)) {
            (_, None) => operations.push(json!({ "op": "remove", "path": pointer(&child) })),
            (None, Some(added)) => operations.push(json!({
                "op": "add", "path": pointer(&child), "value": bson_value_to_json(added),
            })),
            (Some(b), Some(a)) => patch_value(&child, b, a, operations),
        }
    }
}

fn patch_sequence(path: &[String], before: &[Bson], after: &[Bson], operations: &mut Vec<Value>) {
    let shared = before.len().min(after.len());
    for index in 0..shared {
        patch_value(
            &child(path, &index.to_string()),
            &before[index],
            &after[index],
            operations,
        );
    }
    for index in (after.len()..before.len()).rev() {
        operations
            .push(json!({ "op": "remove", "path": pointer(&child(path, &index.to_string())) }));
    }
    for item in after.iter().skip(before.len()) {
        operations.push(json!({
            "op": "add", "path": pointer(&child(path, "-")), "value": bson_value_to_json(item),
        }));
    }
}

/// `str.casefold()` for sorting: lower case, with the folds that differ from it.
pub fn casefold(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// `section_label`: a section key for a person to read.
pub fn section_label(key: &str) -> String {
    if let Some((_, label)) = SECTION_LABELS.iter().find(|(k, _)| *k == key) {
        return (*label).to_string();
    }
    let replaced = key.replace('-', "_");
    let words: Vec<&str> = replaced.split('_').filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return key.to_string();
    }
    let acronym = |word: &str| ACRONYMS.contains(&word.to_lowercase().as_str());
    let mut rendered: Vec<String> = words
        .iter()
        .map(|w| {
            if acronym(w) {
                w.to_uppercase()
            } else {
                w.to_lowercase()
            }
        })
        .collect();
    if !acronym(&rendered[0]) {
        rendered[0] = capitalize(&rendered[0]);
    }
    rendered.join(" ")
}

/// `str.capitalize()`.
fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect(),
        None => String::new(),
    }
}

/// `DiffSection`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiffSection {
    pub key: String,
    pub name: String,
    pub path: String,
    pub counts: DiffCounts,
    pub detail: String,
    pub notable: i64,
    pub entries: Vec<DiffEntry>,
    pub entries_included: bool,
}

/// `ConfigurationDiff`, without the two version references the API adds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigurationDiff {
    pub mode: &'static str,
    pub summary: String,
    pub counts: DiffCounts,
    pub entries: Vec<DiffEntry>,
    pub notable: Vec<DiffEntry>,
    pub sections: Vec<DiffSection>,
    pub entries_included: bool,
    pub truncated: bool,
    pub secret_fields: i64,
}

fn section_path(key: &str, before: &Document, after: &Document) -> String {
    match after.get(key).or_else(|| before.get(key)) {
        Some(Bson::Document(_)) => format!("{key}{{}}"),
        Some(Bson::Array(_)) => format!("{key}[]"),
        _ => key.to_string(),
    }
}

fn section_detail(counts: &DiffCounts) -> String {
    let parts = [
        (counts.added, "added"),
        (counts.modified, "modified"),
        (counts.removed, "removed"),
    ];
    let shown: Vec<String> = parts
        .iter()
        .filter(|(count, _)| *count != 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect();
    if shown.is_empty() {
        "no changes".into()
    } else {
        shown.join(", ")
    }
}

fn summary(counts: &DiffCounts) -> String {
    let noun = if counts.changed == 1 {
        "field"
    } else {
        "fields"
    };
    format!(
        "{} {noun} changed · {} added · {} modified · {} removed",
        counts.changed, counts.added, counts.modified, counts.removed
    )
}

fn build_sections(entries: &[DiffEntry], before: &Document, after: &Document) -> Vec<DiffSection> {
    let mut grouped: Vec<(String, Vec<DiffEntry>)> = Vec::new();
    for entry in entries {
        match grouped.iter_mut().find(|(key, _)| *key == entry.section) {
            Some((_, list)) => list.push(entry.clone()),
            None => grouped.push((entry.section.clone(), vec![entry.clone()])),
        }
    }
    let mut sections: Vec<DiffSection> = grouped
        .into_iter()
        .map(|(key, section_entries)| {
            let mut counts = DiffCounts {
                changed: section_entries.len() as i64,
                ..DiffCounts::default()
            };
            for entry in &section_entries {
                match entry.kind {
                    ChangeKind::Added => counts.added += 1,
                    ChangeKind::Removed => counts.removed += 1,
                    ChangeKind::Modified => counts.modified += 1,
                }
            }
            let notable = section_entries.iter().filter(|e| e.notable).count() as i64;
            DiffSection {
                name: section_label(&key),
                path: section_path(&key, before, after),
                detail: section_detail(&counts),
                key,
                counts,
                notable,
                entries: section_entries,
                entries_included: true,
            }
        })
        .collect();
    sections.sort_by_cached_key(|s| (s.notable == 0, casefold(&s.name)));
    sections
}

fn notable_entries(entries: &[DiffEntry]) -> Vec<DiffEntry> {
    let mut notable: Vec<DiffEntry> = entries.iter().filter(|e| e.notable).cloned().collect();
    notable.sort_by_key(|e| e.kind != ChangeKind::Removed);
    notable.truncate(MAX_NOTABLE);
    notable
}

/// `diff_configurations`: the redacted structured diff. Without entries it carries only sections and counts;
/// `sections` limits entry bodies to the named sections, so a large diff can be read one section at a time.
pub fn diff_configurations(
    before: &Document,
    after: &Document,
    include_entries: bool,
    sections: Option<&[String]>,
    max_entries: usize,
) -> ConfigurationDiff {
    let before = comparison_document(before);
    let after = comparison_document(after);
    let mut builder = DiffBuilder::new(max_entries);
    builder.walk(
        &DiffPath::default(),
        Some(&Bson::Document(before.clone())),
        Some(&Bson::Document(after.clone())),
    );
    builder
        .entries
        .sort_by_key(|e| (e.secret, e.secret_unknown));
    let counts = builder.counts;
    let mode = if counts.changed <= COMPACT_MODE_LIMIT {
        "chips"
    } else {
        "sections"
    };
    let mut all_sections = build_sections(&builder.entries, &before, &after);
    for section in &mut all_sections {
        let unwanted = sections.is_some_and(|wanted| !wanted.contains(&section.key));
        if !include_entries || unwanted {
            section.entries = Vec::new();
            section.entries_included = false;
        }
    }
    ConfigurationDiff {
        mode,
        summary: summary(&counts),
        counts,
        entries: if include_entries && mode == "chips" {
            builder.entries.clone()
        } else {
            Vec::new()
        },
        notable: if include_entries {
            notable_entries(&builder.entries)
        } else {
            Vec::new()
        },
        sections: all_sections,
        entries_included: include_entries,
        truncated: builder.truncated,
        secret_fields: builder.secret_fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bson::doc;

    #[test]
    fn labels_read_as_python_writes_them() {
        assert_eq!(section_label("band_24"), "Band 2.4 GHz");
        assert_eq!(section_label("vlan_ids"), "VLAN ids");
        assert_eq!(section_label("port-usages"), "Port usages");
        assert_eq!(section_label("dhcpd_config"), "DHCPD config");
        assert_eq!(section_label("__"), "__");
        assert_eq!(section_label("ssidName"), "Ssidname");
    }

    #[test]
    fn keys_are_walked_before_first_then_added() {
        let before = doc! { "a": 1, "c": 1 };
        let after = doc! { "b": 1, "c": 2 };
        let mut builder = DiffBuilder::new(MAX_ENTRIES);
        builder.walk(
            &DiffPath::default(),
            Some(&Bson::Document(before)),
            Some(&Bson::Document(after)),
        );
        let fields: Vec<&str> = builder.entries.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(fields, ["a", "c", "b"]);
    }

    #[test]
    fn lines_count_as_an_indented_dump() {
        let document = doc! { "a": [1, 2], "b": {}, "c": { "d": [] }, "modified_time": 1 };
        // {, "a": [, 1, 2, ], "b": {}, "c": {, "d": [], }, }
        assert_eq!(count_document_lines(&[&document]), 10);
        assert_eq!(count_document_lines(&[]), 0);
    }
}
