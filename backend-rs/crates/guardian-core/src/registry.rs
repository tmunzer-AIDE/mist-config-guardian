//! The restorable Mist object registry (`snapshots/registry.py`).
//!
//! The definitions are data exported from the Python registry before that backend was removed, so stored hashes and
//! protected fields stay what Python wrote. Change `data/registry.json` deliberately: it decides what every stored
//! configuration hash covers.
//!
//! The types Python never backed up (design gap C1) are this backend's own, in `data/extended_registry.json`. They are
//! looked up like any other, so what was captured of them reads and restores, but they are collected only when
//! `EXTENDED_COVERAGE` is on: off, every capture matches Python's for the shadow run.

use serde::Deserialize;
use std::sync::OnceLock;

/// Object scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Org,
    Site,
}

impl Scope {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Org => "org",
            Self::Site => "site",
        }
    }
}

/// Read, identity and restore metadata for one Mist object type.
#[derive(Debug, Clone, Deserialize)]
pub struct ObjectDefinition {
    pub key: String,
    pub label: String,
    pub scope: Scope,
    pub endpoint: String,
    pub family: Option<String>,
    pub is_list: bool,
    pub name_fields: Vec<String>,
    pub request_params: Vec<(String, String)>,
    pub response_items_key: Option<String>,
    pub create_supported: bool,
    pub update_supported: bool,
    pub delete_supported: bool,
    pub read_only_fields: Vec<String>,
    /// Fields left out of the configuration hash, read-only fields included.
    pub ignored_fields: Vec<String>,
    /// Field names, in lower case, whose string values are encrypted at rest.
    pub sensitive_fields: Vec<String>,
    pub restore_excluded_fields: Vec<String>,
}

impl ObjectDefinition {
    /// The Mist API path of the collection or singleton.
    pub fn path(&self, org_id: &str, site_id: Option<&str>) -> Option<String> {
        if self.scope == Scope::Site && site_id.is_none() {
            return None;
        }
        Some(
            self.endpoint
                .replace("{org_id}", org_id)
                .replace("{site_id}", site_id.unwrap_or("")),
        )
    }
}

/// The fields every object type ignored before type-specific ignored fields existed (Python's
/// `DEFAULT_IGNORED_FIELDS`). Hashes stored then were taken with the type-specific fields included, and Python's own
/// hash backfill accepts this policy as a known older one.
pub const DEFAULT_IGNORED_FIELDS: &[&str] = &["created_time", "modified_time", "last_seen"];

/// Every definition, organization objects first, in the Python order.
pub fn definitions() -> &'static [ObjectDefinition] {
    static DEFINITIONS: OnceLock<Vec<ObjectDefinition>> = OnceLock::new();
    DEFINITIONS.get_or_init(|| {
        serde_json::from_str(include_str!("../data/registry.json"))
            .expect("the embedded registry is valid")
    })
}

/// The types Python never backed up, organization objects first.
pub fn extended_definitions() -> &'static [ObjectDefinition] {
    static EXTENDED: OnceLock<Vec<ObjectDefinition>> = OnceLock::new();
    EXTENDED.get_or_init(|| {
        serde_json::from_str(include_str!("../data/extended_registry.json"))
            .expect("the embedded extended registry is valid")
    })
}

/// The types a snapshot collects: Python's, then this backend's own when extended coverage is on.
pub fn collected(extended: bool) -> impl Iterator<Item = &'static ObjectDefinition> {
    definitions().iter().chain(
        extended
            .then(extended_definitions)
            .unwrap_or_default()
            .iter(),
    )
}

/// Look up a definition by stored scope and type, Python's first. An unknown scope is read as `org`, as in Python.
pub fn get_definition(scope: &str, object_type: &str) -> Option<&'static ObjectDefinition> {
    let scope = if scope == "site" {
        Scope::Site
    } else {
        Scope::Org
    };
    collected(true).find(|d| d.scope == scope && d.key == object_type)
}

/// Resolve impact vocabulary, including the historical singular `wlan`.
pub fn impact_definition(scope: &str, object_type: &str) -> Option<&'static ObjectDefinition> {
    if scope != "org" && scope != "site" {
        return None;
    }
    get_definition(
        scope,
        if object_type == "wlan" {
            "wlans"
        } else {
            object_type
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extended_types_are_new_and_found_like_the_others() {
        for extended in extended_definitions() {
            assert!(
                !definitions()
                    .iter()
                    .any(|d| d.scope == extended.scope && d.key == extended.key),
                "{} is already in Python's registry",
                extended.key
            );
            assert!(std::ptr::eq(
                get_definition(extended.scope.as_str(), &extended.key).unwrap(),
                extended
            ));
        }
        assert_eq!(collected(false).count(), definitions().len());
        assert_eq!(
            collected(true).count(),
            definitions().len() + extended_definitions().len()
        );
        assert_eq!(
            get_definition("org", "wxtunnels").unwrap().endpoint,
            "/api/v1/orgs/{org_id}/wxtunnels"
        );
    }

    #[test]
    fn registry_loads() {
        assert!(definitions().len() > 40);
        let wlans = get_definition("site", "wlans").unwrap();
        assert!(wlans.ignored_fields.contains(&"modified_time".to_string()));
        assert!(wlans.sensitive_fields.contains(&"psk".to_string()));
        assert_eq!(impact_definition("org", "wlan").unwrap().key, "wlans");
        assert_eq!(
            get_definition("org", "data")
                .unwrap()
                .path("o1", None)
                .unwrap(),
            "/api/v1/orgs/o1"
        );
    }
}
