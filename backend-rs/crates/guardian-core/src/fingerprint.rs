//! The one definition-aware comparison every restore check uses (`snapshots/fingerprint.py`).
//!
//! Safety snapshots, write guards, restored versions and read-after-write verification compare the same Mist objects
//! the collector hashes, so each digest is the collector's and each comparison drops the same fields. Mist returns
//! some secrets it holds as a run of asterisks; a comparison leaves such a masked location out of both sides, by exact
//! location.

use crate::canonical::{HashKey, canonical_json};
use crate::capture::canonical_eq;
use crate::registry::ObjectDefinition;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// One step to a location in a configuration: a mapping key or a list position. A key may itself contain a dot or
/// look like a number, so locations are compared step for step, never as dotted strings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    Key(String),
    Index(usize),
}

pub type SecretPath = Vec<Step>;

/// A location for a person to read (`format_secret_path`). Never for comparing two.
pub fn format_secret_path(path: &[Step]) -> String {
    path.iter()
        .map(|step| match step {
            Step::Key(key) => key.clone(),
            Step::Index(index) => index.to_string(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// The keyed digest the collector stores for this configuration.
pub fn fingerprint(
    definition: &ObjectDefinition,
    key: &HashKey,
    configuration: &Map<String, Value>,
) -> String {
    key.hash(&canonical_json(configuration, &definition.ignored_fields))
}

/// Whether a stored digest of either hash generation describes this configuration. No digest matches nothing.
pub fn fingerprint_matches(
    definition: &ObjectDefinition,
    key: &HashKey,
    stored: Option<&str>,
    configuration: &Map<String, Value>,
) -> bool {
    stored.is_some_and(|stored| {
        key.matches(
            stored,
            &canonical_json(configuration, &definition.ignored_fields),
        )
    })
}

/// Fields Mist computes from other objects rather than storing as an object's own configuration. Rust only: the
/// registry is Python's and stays unchanged. A site group's `site_ids` lists the sites that name it, so a restore that
/// adds a site to a group it recreated changes the group without writing it.
pub fn computed_fields(definition: &ObjectDefinition) -> &'static [&'static str] {
    match (definition.scope, definition.key.as_str()) {
        (crate::registry::Scope::Org, "sitegroups") => &["site_ids"],
        _ => &[],
    }
}

fn restore_ignored(definition: &ObjectDefinition) -> Vec<String> {
    let mut ignored = definition.ignored_fields.clone();
    ignored.extend(
        computed_fields(definition)
            .iter()
            .map(|field| field.to_string()),
    );
    ignored
}

/// The digest a restore records of what it wrote, which its reversal later expects: the collector's, without the
/// computed fields, which other writes of the same restore may change. The same as [`fingerprint`] for every type
/// without computed fields.
pub fn restore_fingerprint(
    definition: &ObjectDefinition,
    key: &HashKey,
    configuration: &Map<String, Value>,
) -> String {
    key.hash(&canonical_json(configuration, &restore_ignored(definition)))
}

/// Whether a stored digest describes this configuration, as the collector or as a restore takes it.
pub fn restore_fingerprint_matches(
    definition: &ObjectDefinition,
    key: &HashKey,
    stored: Option<&str>,
    configuration: &Map<String, Value>,
) -> bool {
    fingerprint_matches(definition, key, stored, configuration)
        || stored.is_some_and(|stored| {
            key.matches(
                stored,
                &canonical_json(configuration, &restore_ignored(definition)),
            )
        })
}

/// Whether a value is a mask: a non-empty run of asterisks.
pub fn is_mask(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c == '*')
}

/// The sensitive locations holding a mask, which cannot be replayed (`find_unavailable_secrets`). Field names are
/// compared in lower case; a masked value is not descended into.
pub fn find_unavailable_secrets(value: &Value, sensitive: &[String]) -> BTreeSet<SecretPath> {
    fn walk(
        value: &Value,
        sensitive: &[String],
        path: &mut SecretPath,
        out: &mut BTreeSet<SecretPath>,
    ) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    path.push(Step::Key(key.clone()));
                    if sensitive.contains(&key.to_lowercase())
                        && child.as_str().is_some_and(is_mask)
                    {
                        out.insert(path.clone());
                    } else {
                        walk(child, sensitive, path, out);
                    }
                    path.pop();
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    path.push(Step::Index(index));
                    walk(child, sensitive, path, out);
                    path.pop();
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(value, sensitive, &mut Vec::new(), &mut out);
    out
}

/// The value at a location, `None` when it is not there (`at_path`). A key only reads a mapping and a position only
/// reads a list.
pub fn at_path<'a>(value: &'a Value, path: &[Step]) -> Option<&'a Value> {
    path.iter()
        .try_fold(value, |value, step| match (step, value) {
            (Step::Key(key), Value::Object(map)) => map.get(key),
            (Step::Index(index), Value::Array(items)) => items.get(*index),
            _ => None,
        })
}

/// A copy without exactly those locations (`without_paths`): a same-named field elsewhere stays.
pub fn without_paths(value: &Value, paths: &BTreeSet<SecretPath>) -> Value {
    fn strip(value: &Value, paths: &BTreeSet<SecretPath>, path: &mut SecretPath) -> Value {
        match value {
            Value::Object(map) => {
                let mut kept = Map::new();
                for (key, child) in map {
                    path.push(Step::Key(key.clone()));
                    if !paths.contains(path) {
                        kept.insert(key.clone(), strip(child, paths, path));
                    }
                    path.pop();
                }
                Value::Object(kept)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(index, child)| {
                        path.push(Step::Index(index));
                        let stripped = strip(child, paths, path);
                        path.pop();
                        stripped
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    strip(value, paths, &mut Vec::new())
}

/// Top-level fields whose values differ under the collector's field policy, masked secrets aside
/// (`differing_fields`). A field present on one side only differs. `fields` restricts the comparison to what was
/// written, since Mist echoes fields a payload never carried. Only names are returned, never values.
pub fn differing_fields(
    definition: &ObjectDefinition,
    expected: &Map<String, Value>,
    actual: &Map<String, Value>,
    fields: Option<&[String]>,
) -> Vec<String> {
    let expected = Value::Object(expected.clone());
    let actual = Value::Object(actual.clone());
    let sensitive = &definition.sensitive_fields;
    let mut masked = find_unavailable_secrets(&expected, sensitive);
    masked.extend(find_unavailable_secrets(&actual, sensitive));
    let left = without_paths(&expected, &masked);
    let right = without_paths(&actual, &masked);
    let (Value::Object(left), Value::Object(right)) = (left, right) else {
        unreachable!("a mapping stays a mapping");
    };
    let keys: BTreeSet<String> = match fields {
        Some(fields) => fields.iter().cloned().collect(),
        None => expected
            .as_object()
            .into_iter()
            .chain(actual.as_object())
            .flat_map(|map| map.keys().cloned())
            .collect(),
    };
    let ignored = &definition.ignored_fields;
    keys.into_iter()
        .filter(|key| !ignored.contains(key))
        .filter(|key| match (left.get(key), right.get(key)) {
            (None, None) => false,
            (Some(a), Some(b)) => !canonical_eq(a, b, ignored),
            _ => true,
        })
        .collect()
}

/// Whether two configurations agree under the collector's field policy, tolerating masked secrets.
pub fn equivalent(
    definition: &ObjectDefinition,
    expected: &Map<String, Value>,
    actual: &Map<String, Value>,
    fields: Option<&[String]>,
) -> bool {
    differing_fields(definition, expected, actual, fields).is_empty()
}

/// What Mist now holds, with each secret it masked filled from the value just written (`restored_configuration`).
/// A mask nothing written can fill stays a mask.
pub fn restored_configuration(
    definition: &ObjectDefinition,
    readback: &Map<String, Value>,
    written: &Map<String, Value>,
) -> Map<String, Value> {
    let mut restored = Value::Object(readback.clone());
    let written = Value::Object(written.clone());
    for path in find_unavailable_secrets(&restored, &definition.sensitive_fields) {
        let Some(Value::String(value)) = at_path(&written, &path) else {
            continue;
        };
        if value.is_empty() || is_mask(value) {
            continue;
        }
        let (Some(Step::Key(last)), parent) = (path.last(), &path[..path.len() - 1]) else {
            continue;
        };
        if let Some(Value::Object(parent)) = at_path_mut(&mut restored, parent) {
            parent.insert(last.clone(), Value::String(value.clone()));
        }
    }
    match restored {
        Value::Object(map) => map,
        _ => unreachable!("a mapping stays a mapping"),
    }
}

fn at_path_mut<'a>(value: &'a mut Value, path: &[Step]) -> Option<&'a mut Value> {
    path.iter()
        .try_fold(value, |value, step| match (step, value) {
            (Step::Key(key), Value::Object(map)) => map.get_mut(key),
            (Step::Index(index), Value::Array(items)) => items.get_mut(*index),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::get_definition;
    use serde_json::json;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn key(name: &str) -> Step {
        Step::Key(name.into())
    }

    #[test]
    fn masks_are_found_by_exact_location() {
        let found = find_unavailable_secrets(
            &json!({ "auth": { "PSK": "****", "keys": ["***", ""] }, "psk": "real", "a.b": { "psk": "**" } }),
            &["psk".to_string(), "keys".to_string()],
        );
        assert_eq!(
            found,
            BTreeSet::from([vec![key("a.b"), key("psk")], vec![key("auth"), key("PSK")]])
        );
        assert_eq!(
            format_secret_path(&[key("a"), Step::Index(1), key("b")]),
            "a.1.b"
        );
    }

    #[test]
    fn a_location_is_read_only_through_the_matching_container() {
        let value = json!({ "a": [{ "b": 1 }], "0": 2 });
        assert_eq!(
            at_path(&value, &[key("a"), Step::Index(0), key("b")]),
            Some(&json!(1))
        );
        assert_eq!(at_path(&value, &[Step::Index(0)]), None);
        assert_eq!(at_path(&value, &[key("a"), key("0")]), None);
        assert_eq!(at_path(&value, &[key("a"), Step::Index(3)]), None);
    }

    #[test]
    fn a_mask_hides_only_its_own_location() {
        let wlans = get_definition("org", "wlans").unwrap();
        let stored =
            map(json!({ "ssid": "Corp", "auth": { "psk": "secret" }, "modified_time": 1 }));
        assert!(equivalent(
            wlans,
            &stored,
            &map(json!({ "ssid": "Corp", "auth": { "psk": "********" }, "modified_time": 2 })),
            None
        ));
        assert_eq!(
            differing_fields(
                wlans,
                &stored,
                &map(json!({ "ssid": "Guest", "auth": { "psk": "********" } })),
                None
            ),
            vec!["ssid"]
        );
        // A real secret that came back different is a difference.
        assert!(!equivalent(
            wlans,
            &stored,
            &map(json!({ "ssid": "Corp", "auth": { "psk": "other" } })),
            None
        ));
        // A field on one side only differs; restricted to what was written, an echoed field does not.
        let echoed = map(json!({ "ssid": "Corp", "auth": { "psk": "secret" }, "vlan_id": 1 }));
        assert!(!equivalent(wlans, &stored, &echoed, None));
        assert!(equivalent(
            wlans,
            &stored,
            &echoed,
            Some(&["ssid".into(), "auth".into()])
        ));
        assert!(!equivalent(
            wlans,
            &stored,
            &echoed,
            Some(&["vlan_id".into()])
        ));
        assert!(equivalent(
            wlans,
            &stored,
            &echoed,
            Some(&["absent".into()])
        ));
    }

    #[test]
    fn a_restored_configuration_fills_each_mask_from_what_was_written() {
        let wlans = get_definition("org", "wlans").unwrap();
        let restored = restored_configuration(
            wlans,
            &map(
                json!({ "auth": { "psk": "****" }, "radius": [{ "secret": "***" }], "other": { "psk": "**" } }),
            ),
            &map(
                json!({ "auth": { "psk": "real" }, "radius": [{ "secret": "s" }], "other": { "psk": "***" } }),
            ),
        );
        assert_eq!(
            Value::Object(restored),
            json!({ "auth": { "psk": "real" }, "radius": [{ "secret": "s" }], "other": { "psk": "**" } })
        );
    }

    #[test]
    fn a_fingerprint_is_the_collectors_digest() {
        let wlans = get_definition("org", "wlans").unwrap();
        let key = HashKey::derive("k");
        let read = map(json!({ "ssid": "Corp", "modified_time": 1 }));
        let digest = fingerprint(wlans, &key, &read);
        assert!(fingerprint_matches(
            wlans,
            &key,
            Some(&digest),
            &map(json!({ "ssid": "Corp", "modified_time": 2 }))
        ));
        assert!(!fingerprint_matches(wlans, &key, None, &read));
        assert!(!fingerprint_matches(
            wlans,
            &key,
            Some(&digest),
            &map(json!({ "ssid": "Guest" }))
        ));
    }

    #[test]
    fn an_empty_string_is_not_a_mask_and_only_the_exact_location_is_stripped() {
        assert!(!is_mask(""));
        assert!(is_mask("***"));
        let value = json!({ "psk": "secret", "radius": { "psk": "kept" } });
        let stripped = without_paths(&value, &BTreeSet::from([vec![key("radius"), key("psk")]]));
        assert_eq!(stripped, json!({ "psk": "secret", "radius": {} }));
    }
}
