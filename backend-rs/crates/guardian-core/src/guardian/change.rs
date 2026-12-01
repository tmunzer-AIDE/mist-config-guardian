//! Guardian's change model (`guardian/change.py`): which paths of which attributes an audit changed, and a bounded,
//! masked view of them.
//!
//! An atom `A<n>` is one logical object version's top-level functional attribute, with every path the diff walker
//! found below it. Atoms carry paths only. Masked before/after values leave this module only through
//! [`change_view`], the one bounded view the prompt and the report share.

use super::contracts::{
    ChangeAtom, Checked, ContractError, MAX_IDENTIFIER_CHARS, MAX_TEXT_CHARS, Validate,
    check_length, check_pattern,
};
use super::evidence::{Bounded, BudgetError, CHANGE_VIEW_BUDGET, bounded};
use crate::capture::changed_top_level_fields;
use crate::diffing::{self, bson_value_to_json, walk_changes};
use crate::registry::{DEFAULT_IGNORED_FIELDS, get_definition};
use bson::Document;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Map;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

pub const CHANGE_VIEW_CHANGES_PER_ATOM: usize = 3;
pub const MAX_VIEW_PATH_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Org,
    Site,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Org => "org",
            Self::Site => "site",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObjectChangeKind {
    Created,
    #[default]
    Modified,
    Deleted,
}

/// `covers`: whether `prefix` names `path` or an ancestor of it, comparing whole segments, so `ports.1` never covers
/// `ports.10`.
pub fn covers(prefix: &[String], path: &[String]) -> bool {
    prefix.len() <= path.len() && path[..prefix.len()] == *prefix
}

/// `ObjectChange`: one changed logical object version as stored, its identity and its protected configuration on
/// each side. `before` is empty for a created object and `after` for a deleted one.
#[derive(Debug, Clone, PartialEq)]
pub struct ObjectChange {
    pub logical_object_id: String,
    pub scope: Scope,
    pub object_type: String,
    pub name: String,
    pub version: i64,
    pub before: Document,
    pub after: Document,
    pub site_id: Option<String>,
    pub device_mac: Option<String>,
    pub mist_id: Option<String>,
}

/// `ChangedObject`: one changed logical object version, its identity and how the audit changed it, never its values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedObject {
    pub logical_object_id: String,
    pub scope: Scope,
    pub object_type: String,
    #[serde(default)]
    pub name: String,
    pub version: i64,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub device_mac: Option<String>,
    #[serde(default)]
    pub mist_id: Option<String>,
    #[serde(default)]
    pub change_kind: ObjectChangeKind,
}

fn check_identifier(name: &str, value: &str) -> Checked {
    check_length(name, value, 1, MAX_IDENTIFIER_CHARS)
}

fn check_optional(name: &str, value: &Option<String>) -> Checked {
    value
        .as_deref()
        .map_or(Ok(()), |value| check_identifier(name, value))
}

impl Validate for ChangedObject {
    fn validate(&self) -> Checked {
        check_identifier("logical object id", &self.logical_object_id)?;
        check_identifier("object type", &self.object_type)?;
        check_length("name", &self.name, 0, MAX_IDENTIFIER_CHARS)?;
        if self.version < 1 {
            return Err(ContractError("A version is at least 1".into()));
        }
        check_optional("site id", &self.site_id)?;
        if let Some(mac) = &self.device_mac {
            check_pattern("device mac", mac)?;
        }
        check_optional("mist id", &self.mist_id)
    }
}

/// `PathChange`: one changed location for display, the diff's path text and its masked, shortened values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathChange {
    pub path: String,
    pub kind: ChangeKind,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
}

impl Validate for PathChange {
    fn validate(&self) -> Checked {
        check_length("path", &self.path, 1, MAX_VIEW_PATH_CHARS)?;
        for value in [&self.before, &self.after].into_iter().flatten() {
            check_length("display value", value, 0, MAX_TEXT_CHARS)?;
        }
        Ok(())
    }
}

/// `AtomView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtomView {
    pub id: String,
    pub object_type: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub device_mac: Option<String>,
    pub attribute: String,
    pub path_count: i64,
    pub paths_complete: bool,
    #[serde(default)]
    pub changes: Vec<PathChange>,
}

/// `ChangeSet`: the atoms of one audit, the objects they belong to, and the first few masked changes of each atom.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSet {
    #[serde(default)]
    pub objects: Vec<ChangedObject>,
    #[serde(default)]
    pub atoms: Vec<ChangeAtom>,
    #[serde(default)]
    pub masked: IndexMap<String, Vec<PathChange>>,
}

impl Validate for ChangeSet {
    fn validate(&self) -> Checked {
        self.objects.iter().try_for_each(Validate::validate)?;
        self.atoms.iter().try_for_each(Validate::validate)?;
        for changes in self.masked.values() {
            changes.iter().try_for_each(Validate::validate)?;
        }
        if self
            .atoms
            .iter()
            .any(|atom| self.find_object(atom).is_none())
        {
            return Err(ContractError(
                "Every atom belongs to an object of the change set".into(),
            ));
        }
        if self
            .masked
            .keys()
            .any(|id| !self.atoms.iter().any(|atom| atom.id == *id))
        {
            return Err(ContractError(
                "Masked changes belong to atoms of the change set".into(),
            ));
        }
        Ok(())
    }
}

impl ChangeSet {
    fn find_object(&self, atom: &ChangeAtom) -> Option<&ChangedObject> {
        self.objects.iter().find(|item| {
            item.logical_object_id == atom.logical_object_id && item.version == atom.version
        })
    }

    /// `object_of`: the object an atom belongs to.
    pub fn object_of(&self, atom: &ChangeAtom) -> &ChangedObject {
        self.find_object(atom)
            .unwrap_or_else(|| panic!("{} belongs to no object of the change set", atom.id))
    }
}

/// `build_change_set`: atoms with stable ids, objects in (logical object, version) order, then attributes by name.
///
/// Metadata fields never form atoms or paths: each object is compared under its registry definition's ignored
/// fields. When the walker's cap truncates an object, every atom of that object is incomplete, and a changed
/// attribute the walker never reached still gets an atom whose only path is the attribute.
pub fn build_change_set(changes: Vec<ObjectChange>) -> Result<ChangeSet, ContractError> {
    let mut ordered = changes;
    ordered
        .sort_by(|a, b| (&a.logical_object_id, a.version).cmp(&(&b.logical_object_id, b.version)));
    if ordered.windows(2).any(|pair| {
        pair[0].logical_object_id == pair[1].logical_object_id && pair[0].version == pair[1].version
    }) {
        return Err(ContractError(
            "Each logical object version appears once in a change set".into(),
        ));
    }
    let mut set = ChangeSet::default();
    for change in &ordered {
        let object = ChangedObject {
            logical_object_id: change.logical_object_id.clone(),
            scope: change.scope,
            object_type: change.object_type.clone(),
            name: change.name.chars().take(MAX_IDENTIFIER_CHARS).collect(),
            version: change.version,
            site_id: change.site_id.clone(),
            device_mac: change.device_mac.clone(),
            mist_id: change.mist_id.clone(),
            change_kind: object_change_kind(change),
        };
        object.validate()?;
        set.objects.push(object);
        let ignored = ignored_fields(change);
        let is_ignored = |key: &str| ignored.iter().any(|field| field == key);
        let walk = walk_changes(&change.before, &change.after, &is_ignored);
        let complete = !walk.truncated;
        let mut paths: BTreeMap<String, BTreeSet<Vec<String>>> = BTreeMap::new();
        for path in &walk.paths {
            let path = nameable(path)?;
            paths.entry(path[0].clone()).or_default().insert(path);
        }
        if !complete {
            let before = json_map(&change.before);
            let after = json_map(&change.after);
            for attribute in changed_top_level_fields(&before, &after, &ignored) {
                if let Entry::Vacant(slot) = paths.entry(attribute) {
                    let path = nameable(std::slice::from_ref(slot.key()))?;
                    slot.insert(BTreeSet::from([path]));
                }
            }
        }
        let mut samples = masked_samples(&walk)?;
        for (attribute, attribute_paths) in paths {
            let atom = ChangeAtom {
                id: format!("A{}", set.atoms.len() + 1),
                logical_object_id: change.logical_object_id.clone(),
                version: change.version,
                paths: attribute_paths.into_iter().collect(),
                paths_complete: complete,
                attribute: attribute.clone(),
            };
            atom.validate()?;
            set.masked.insert(
                atom.id.clone(),
                samples.remove(&attribute).unwrap_or_default(),
            );
            set.atoms.push(atom);
        }
    }
    Ok(set)
}

/// `change_view`: atoms in id order with their first masked changes, within `budget`; omitted atoms counted by
/// object type.
pub fn change_view(change: &ChangeSet, budget: i64) -> Result<Bounded<AtomView>, BudgetError> {
    let views: Vec<AtomView> = change
        .atoms
        .iter()
        .map(|atom| {
            let changed = change.object_of(atom);
            AtomView {
                id: atom.id.clone(),
                object_type: changed.object_type.clone(),
                name: changed.name.clone(),
                site_id: changed.site_id.clone(),
                device_mac: changed.device_mac.clone(),
                attribute: atom.attribute.clone(),
                path_count: atom.paths.len() as i64,
                paths_complete: atom.paths_complete,
                changes: change.masked.get(&atom.id).cloned().unwrap_or_default(),
            }
        })
        .collect();
    bounded(
        views,
        budget,
        |view| view.id[1..].parse::<u64>().unwrap_or(u64::MAX),
        |view| view.object_type.clone(),
        Bounded::new,
    )
}

/// [`change_view`] within the prompt's change budget.
pub fn default_change_view(change: &ChangeSet) -> Result<Bounded<AtomView>, BudgetError> {
    change_view(change, CHANGE_VIEW_BUDGET)
}

/// `_object_change_kind`: a deleted object has no configuration after it.
fn object_change_kind(change: &ObjectChange) -> ObjectChangeKind {
    if change.after.is_empty() {
        ObjectChangeKind::Deleted
    } else if change.before.is_empty() {
        ObjectChangeKind::Created
    } else {
        ObjectChangeKind::Modified
    }
}

/// `_ignored_fields`: the definition's own set, or the default one for a type the registry does not know.
fn ignored_fields(change: &ObjectChange) -> Vec<String> {
    match get_definition(change.scope.as_str(), &change.object_type) {
        Some(definition) => definition.ignored_fields.clone(),
        None => DEFAULT_IGNORED_FIELDS
            .iter()
            .map(|field| field.to_string())
            .collect(),
    }
}

fn json_map(document: &Document) -> Map<String, serde_json::Value> {
    document
        .iter()
        .map(|(key, value)| (key.clone(), bson_value_to_json(value)))
        .collect()
}

/// `_nameable`: the path as far as each segment can be named. A parent stands for a child whose key is empty or
/// too long.
/// Python fails on an empty path too (a configuration that is itself a secret marker changes there).
fn nameable(path: &[String]) -> Result<Vec<String>, ContractError> {
    if path.is_empty() {
        return Err(ContractError("A change has no top-level attribute".into()));
    }
    for (index, segment) in path.iter().enumerate() {
        if !(1..=MAX_IDENTIFIER_CHARS).contains(&segment.chars().count()) {
            if index == 0 {
                return Err(ContractError(format!(
                    "A changed top-level attribute is empty or longer than {MAX_IDENTIFIER_CHARS} characters"
                )));
            }
            return Ok(path[..index].to_vec());
        }
    }
    Ok(path.to_vec())
}

/// `_masked_samples`: the first few display entries of each attribute, in path order.
fn masked_samples(
    walk: &diffing::DiffBuilder,
) -> Result<BTreeMap<String, Vec<PathChange>>, ContractError> {
    let mut located: Vec<(&Vec<String>, &diffing::DiffEntry)> =
        walk.paths.iter().zip(&walk.entries).collect();
    located.sort_by(|a, b| a.0.cmp(b.0));
    let mut samples: BTreeMap<String, Vec<PathChange>> = BTreeMap::new();
    for (path, entry) in located {
        let attribute = samples.entry(path[0].clone()).or_default();
        if attribute.len() < CHANGE_VIEW_CHANGES_PER_ATOM {
            let change = PathChange {
                path: shorten(&entry.field),
                kind: match entry.kind {
                    diffing::ChangeKind::Added => ChangeKind::Added,
                    diffing::ChangeKind::Modified => ChangeKind::Modified,
                    diffing::ChangeKind::Removed => ChangeKind::Removed,
                },
                before: entry.before.clone(),
                after: entry.after.clone(),
            };
            change.validate()?;
            attribute.push(change);
        }
    }
    Ok(samples)
}

fn shorten(text: &str) -> String {
    if text.chars().count() <= MAX_VIEW_PATH_CHARS {
        text.to_string()
    } else {
        let kept: String = text.chars().take(MAX_VIEW_PATH_CHARS - 1).collect();
        format!("{kept}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(segments: &[&str]) -> Vec<String> {
        segments.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn covering_compares_whole_segments() {
        assert!(covers(
            &path(&["ports", "1"]),
            &path(&["ports", "1", "vlan"])
        ));
        assert!(!covers(&path(&["ports", "1"]), &path(&["ports", "10"])));
        assert!(!covers(&path(&["ports", "1", "x"]), &path(&["ports", "1"])));
    }

    #[test]
    fn a_long_segment_is_named_by_its_parent() {
        let long = "k".repeat(MAX_IDENTIFIER_CHARS + 1);
        assert_eq!(nameable(&path(&["a", &long, "b"])).unwrap(), path(&["a"]));
        assert!(nameable(&path(&[""])).is_err());
    }
}
