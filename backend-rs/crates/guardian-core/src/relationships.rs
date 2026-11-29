//! How Mist objects relate (`data/relationships.json`): the relationship catalog that dependency-aware restore
//! plans from.
//!
//! A link names the field of one object type that holds another object's id, the types it may point at, and what
//! the link means for a restore:
//!
//! - `requires`: the object needs the target to exist. A deleted target is recreated first; a live one is left as
//!   it is.
//! - `assigned`: a list of where the object applies. A target that stays deleted is dropped from it.
//! - `contains`: deleting the target deletes this object, so restoring the target brings it back.
//!
//! Site containment is implicit: every site-scoped object belongs to its site, except the types Mist unassigns to
//! the inventory when the site is deleted. `uncovered` lists id fields whose target type is not backed up yet.
//!
//! The catalog is data so both backends, and `tools/check_catalog.py`, read the same file. That tool checks every
//! path against the public Mist OpenAPI specification.

use crate::capture::is_uuid;
use crate::registry::{Scope, get_definition};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::sync::OnceLock;

/// What a link means for a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Requires,
    Assigned,
    Contains,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requires => "requires",
            Self::Assigned => "assigned",
            Self::Contains => "contains",
        }
    }
}

/// A registry object type, by scope and key (`org:wlans`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypeKey {
    pub scope: Scope,
    pub key: &'static str,
}

impl TypeKey {
    fn parse(text: &str) -> Self {
        let (scope, key) = text
            .split_once(':')
            .unwrap_or_else(|| panic!("catalog type {text:?} has no scope"));
        let scope = match scope {
            "org" => Scope::Org,
            "site" => Scope::Site,
            other => panic!("catalog type {text:?} has an unknown scope {other:?}"),
        };
        let definition = get_definition(scope.as_str(), key)
            .unwrap_or_else(|| panic!("catalog type {text:?} is not in the registry"));
        Self {
            scope,
            key: definition.key.as_str(),
        }
    }

    pub fn matches(&self, scope: &str, object_type: &str) -> bool {
        self.scope.as_str() == scope && self.key == object_type
    }
}

impl std::fmt::Display for TypeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.scope.as_str(), self.key)
    }
}

/// One step of a catalog path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A named field.
    Field(String),
    /// Each element of a list (`[]`).
    Each,
    /// Each value of a map (`*`).
    Values,
}

fn parse_path(text: &str) -> Vec<Step> {
    let mut steps = Vec::new();
    for part in text.split('.') {
        let (name, each) = match part.strip_suffix("[]") {
            Some(name) => (name, true),
            None => (part, false),
        };
        match name {
            "*" => steps.push(Step::Values),
            "" => panic!("catalog path {text:?} has an empty field"),
            name => steps.push(Step::Field(name.to_string())),
        }
        if each {
            steps.push(Step::Each);
        }
    }
    steps
}

/// One catalogued link.
#[derive(Debug, Clone)]
pub struct Link {
    pub from: Vec<TypeKey>,
    /// The path as the catalog writes it.
    pub path: String,
    pub steps: Vec<Step>,
    pub to: Vec<TypeKey>,
    pub kind: Kind,
    /// Mist behaviour this link assumes that is still to be checked in a sandbox organization.
    pub confirm: Option<String>,
}

/// An id field whose target type is not backed up yet.
#[derive(Debug, Clone)]
pub struct Uncovered {
    pub from: Vec<TypeKey>,
    pub path: String,
    pub steps: Vec<Step>,
    /// The target, in words.
    pub target: String,
    pub note: String,
}

/// The whole catalog.
#[derive(Debug)]
pub struct Catalog {
    pub links: Vec<Link>,
    pub uncovered: Vec<Uncovered>,
    /// Site-scoped types Mist unassigns, rather than deletes, with their site.
    pub unassigned_with_site: Vec<TypeKey>,
    pub site_confirm: Option<String>,
    /// The OpenAPI schemas each registry type is checked against.
    pub schemas: Vec<(TypeKey, Vec<String>)>,
}

#[derive(Deserialize)]
struct RawLink {
    from: Vec<String>,
    path: String,
    to: Vec<String>,
    kind: Kind,
    confirm: Option<String>,
}

#[derive(Deserialize)]
struct RawUncovered {
    from: Vec<String>,
    path: String,
    #[serde(rename = "type")]
    target: String,
    note: String,
}

#[derive(Deserialize)]
struct RawSite {
    unassigned_on_delete: Vec<String>,
    confirm: Option<String>,
}

#[derive(Deserialize)]
struct RawCatalog {
    schemas: indexmap::IndexMap<String, Vec<String>>,
    site: RawSite,
    links: Vec<RawLink>,
    uncovered: Vec<RawUncovered>,
}

fn types(texts: &[String]) -> Vec<TypeKey> {
    texts.iter().map(|text| TypeKey::parse(text)).collect()
}

/// The embedded catalog.
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let raw: RawCatalog = serde_json::from_str(include_str!("../data/relationships.json"))
            .expect("the embedded relationship catalog is valid");
        Catalog {
            links: raw
                .links
                .into_iter()
                .map(|link| Link {
                    from: types(&link.from),
                    steps: parse_path(&link.path),
                    path: link.path,
                    to: types(&link.to),
                    kind: link.kind,
                    confirm: link.confirm,
                })
                .collect(),
            uncovered: raw
                .uncovered
                .into_iter()
                .map(|entry| Uncovered {
                    from: types(&entry.from),
                    steps: parse_path(&entry.path),
                    path: entry.path,
                    target: entry.target,
                    note: entry.note,
                })
                .collect(),
            unassigned_with_site: types(&raw.site.unassigned_on_delete),
            site_confirm: raw.site.confirm,
            schemas: raw
                .schemas
                .into_iter()
                .map(|(key, schemas)| (TypeKey::parse(&key), schemas))
                .collect(),
        }
    })
}

impl Catalog {
    /// The links one object type declares.
    pub fn links_from(&self, scope: &str, object_type: &str) -> Vec<&Link> {
        self.links
            .iter()
            .filter(|link| link.from.iter().any(|t| t.matches(scope, object_type)))
            .collect()
    }

    /// The `contains` links whose parent is this type: the child types deleted with it, by the field naming it.
    pub fn children_of(&self, scope: &str, object_type: &str) -> Vec<&Link> {
        self.links
            .iter()
            .filter(|link| {
                link.kind == Kind::Contains && link.to.iter().any(|t| t.matches(scope, object_type))
            })
            .collect()
    }

    /// Whether Mist unassigns this site-scoped type, rather than deleting it, with its site.
    pub fn unassigned_with_site(&self, scope: &str, object_type: &str) -> bool {
        self.unassigned_with_site
            .iter()
            .any(|t| t.matches(scope, object_type))
    }

    /// Every link one configuration holds, each id at its concrete location, in catalog then document order.
    pub fn extract<'a>(
        &'a self,
        scope: &str,
        object_type: &str,
        configuration: &Map<String, Value>,
    ) -> Vec<Found<'a>> {
        let mut out = Vec::new();
        for link in self.links_from(scope, object_type) {
            for (location, id) in walk(&link.steps, configuration) {
                out.push(Found { link, location, id });
            }
        }
        out
    }

    /// The uncovered id fields one configuration holds, with a value set.
    pub fn uncovered_in<'a>(
        &'a self,
        scope: &str,
        object_type: &str,
        configuration: &Map<String, Value>,
    ) -> Vec<(&'a Uncovered, String, String)> {
        let mut out = Vec::new();
        for entry in &self.uncovered {
            if entry.from.iter().any(|t| t.matches(scope, object_type)) {
                for (location, id) in walk(&entry.steps, configuration) {
                    out.push((entry, location, id));
                }
            }
        }
        out
    }

    /// UUIDs the catalog does not explain, as `(id, dotted path)`: the safety net. They are shown in a plan and
    /// never cause a rollback.
    pub fn unclassified(
        &self,
        scope: &str,
        object_type: &str,
        configuration: &Map<String, Value>,
    ) -> Vec<(String, String)> {
        let known: Vec<String> = self
            .extract(scope, object_type, configuration)
            .into_iter()
            .map(|found| found.location)
            .chain(
                self.uncovered_in(scope, object_type, configuration)
                    .into_iter()
                    .map(|(_, location, _)| location),
            )
            .collect();
        crate::capture::uuid_references(configuration)
            .into_iter()
            .filter(|(_, path)| !known.contains(path))
            .collect()
    }
}

/// One id a configuration holds through a catalogued link.
#[derive(Debug, Clone)]
pub struct Found<'a> {
    pub link: &'a Link,
    /// The concrete dotted path, list positions included, as stored references write it (`applies.site_ids.0`).
    pub location: String,
    pub id: String,
}

/// The id strings a path reaches, with their concrete locations. Values that are not strings, and empty strings,
/// are not ids. A map step visits keys in document order.
fn walk(steps: &[Step], configuration: &Map<String, Value>) -> Vec<(String, String)> {
    fn visit(steps: &[Step], value: &Value, location: &str, out: &mut Vec<(String, String)>) {
        let Some((first, rest)) = steps.split_first() else {
            if let Value::String(id) = value
                && !id.is_empty()
            {
                out.push((location.to_string(), id.clone()));
            }
            return;
        };
        match (first, value) {
            (Step::Field(name), Value::Object(map)) => {
                if let Some(child) = map.get(name) {
                    visit(rest, child, &join(location, name), out);
                }
            }
            (Step::Each, Value::Array(items)) => {
                for (index, child) in items.iter().enumerate() {
                    visit(rest, child, &join(location, &index.to_string()), out);
                }
            }
            (Step::Values, Value::Object(map)) => {
                for (key, child) in map {
                    visit(rest, child, &join(location, key), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    visit(steps, &Value::Object(configuration.clone()), "", &mut out);
    out
}

fn join(path: &str, step: &str) -> String {
    if path.is_empty() {
        step.to_string()
    } else {
        format!("{path}.{step}")
    }
}

/// Whether an id names an object at all: Mist ids are UUIDs.
pub fn is_object_id(id: &str) -> bool {
    is_uuid(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::collected;
    use serde_json::json;

    fn config(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => unreachable!(),
        }
    }

    #[test]
    fn every_catalogued_type_is_in_the_registry_and_every_registry_type_is_catalogued() {
        let catalog = catalog();
        assert!(catalog.links.len() >= 50);
        for definition in collected(true) {
            assert!(
                catalog
                    .schemas
                    .iter()
                    .any(|(t, _)| t.matches(definition.scope.as_str(), &definition.key)),
                "{}:{} has no schema in the catalog",
                definition.scope.as_str(),
                definition.key
            );
        }
        for link in &catalog.links {
            assert!(
                !link.from.is_empty() && !link.to.is_empty(),
                "{}",
                link.path
            );
            if link.kind == Kind::Contains {
                // A child has one parent type through each field.
                assert_eq!(link.to.len(), 1, "{}", link.path);
            }
        }
        // Devices are unassigned with their site, not deleted.
        assert!(catalog.unassigned_with_site("site", "devices"));
        assert!(!catalog.unassigned_with_site("site", "wlans"));
    }

    #[test]
    fn paths_parse_into_fields_lists_and_maps() {
        assert_eq!(
            parse_path("ap_matching.rules[].port_config.*.radsec.mxcluster_ids[]"),
            vec![
                Step::Field("ap_matching".into()),
                Step::Field("rules".into()),
                Step::Each,
                Step::Field("port_config".into()),
                Step::Values,
                Step::Field("radsec".into()),
                Step::Field("mxcluster_ids".into()),
                Step::Each,
            ]
        );
    }

    #[test]
    fn links_are_found_at_their_concrete_locations() {
        let site = "1f6e0b1c-0000-4000-8000-000000000001";
        let group = "1f6e0b1c-0000-4000-8000-000000000002";
        let profile = "1f6e0b1c-0000-4000-8000-000000000003";
        let template = config(json!({
            "name": "Corp",
            "applies": { "site_ids": [site, 7, ""], "sitegroup_ids": [group] },
            "exceptions": { "site_ids": [] },
            "deviceprofile_ids": profile,
        }));
        let found = catalog().extract("org", "templates", &template);
        let seen: Vec<(&str, &str, Kind, &str)> = found
            .iter()
            .map(|f| {
                (
                    f.link.path.as_str(),
                    f.location.as_str(),
                    f.link.kind,
                    f.id.as_str(),
                )
            })
            .collect();
        // deviceprofile_ids is a list in Mist; a bare string there is not followed.
        assert_eq!(
            seen,
            vec![
                (
                    "applies.site_ids[]",
                    "applies.site_ids.0",
                    Kind::Assigned,
                    site
                ),
                (
                    "applies.sitegroup_ids[]",
                    "applies.sitegroup_ids.0",
                    Kind::Assigned,
                    group
                ),
            ]
        );
        assert_eq!(found[0].link.to[0].to_string(), "org:sites");
    }

    #[test]
    fn map_values_and_nested_lists_are_walked() {
        let tunnel = "1f6e0b1c-0000-4000-8000-00000000000a";
        let cluster = "1f6e0b1c-0000-4000-8000-00000000000b";
        let settings = config(json!({
            "ap_port_config": { "model_specific": {
                "AP32": { "eth1,eth2": { "mx_tunnel_id": tunnel, "radsec": { "mxcluster_ids": [cluster] } } },
            } },
        }));
        let found = catalog().extract("site", "settings", &settings);
        let locations: Vec<&str> = found.iter().map(|f| f.location.as_str()).collect();
        assert_eq!(
            locations,
            vec![
                "ap_port_config.model_specific.AP32.eth1,eth2.mx_tunnel_id",
                "ap_port_config.model_specific.AP32.eth1,eth2.radsec.mxcluster_ids.0",
            ]
        );
    }

    #[test]
    fn a_wlan_names_its_template_as_its_parent() {
        let template = "1f6e0b1c-0000-4000-8000-0000000000aa";
        let wlan = config(json!({ "ssid": "Guest", "template_id": template }));
        let found = catalog().extract("org", "wlans", &wlan);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].link.kind, Kind::Contains);
        assert!(found[0].link.confirm.is_some());
        let children: Vec<String> = catalog()
            .children_of("org", "templates")
            .into_iter()
            .flat_map(|link| link.from.iter().map(ToString::to_string))
            .collect();
        assert_eq!(children, vec!["org:wlans", "org:wxrules"]);
        let on_maps: Vec<String> = catalog()
            .children_of("site", "maps")
            .into_iter()
            .flat_map(|link| link.from.iter().map(ToString::to_string))
            .collect();
        assert_eq!(on_maps, vec!["site:zones", "site:beacons", "site:vbeacons"]);
    }

    #[test]
    fn uuids_outside_the_catalog_are_unclassified_and_nested_site_ids_are_classified() {
        let site = "1f6e0b1c-0000-4000-8000-000000000001";
        let stray = "1f6e0b1c-0000-4000-8000-0000000000ff";
        let role = config(json!({
            "name": "ops",
            "privileges": [{ "scope": "site", "site_id": site, "role": "admin" }],
            "notes": { "copied_from": stray },
        }));
        let found = catalog().extract("org", "ssoroles", &role);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].location, "privileges.0.site_id");
        assert_eq!(
            catalog().unclassified("org", "ssoroles", &role),
            vec![(stray.to_string(), "notes.copied_from".to_string())]
        );
        // A tunnel is backed up under extended coverage, so its id is a link like any other.
        let wlan = config(json!({ "wxtunnel_id": stray }));
        let found = catalog().extract("org", "wlans", &wlan);
        assert_eq!(found.len(), 1);
        assert!(
            found[0]
                .link
                .to
                .iter()
                .any(|t| t.matches("org", "wxtunnels"))
        );
        assert!(catalog().uncovered_in("org", "wlans", &wlan).is_empty());
        assert!(catalog().unclassified("org", "wlans", &wlan).is_empty());
    }
}
