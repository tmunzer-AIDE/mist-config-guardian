//! Which Mist audit events changed configuration, and what they changed (`webhooks/audits.py`).
//!
//! Ingestion stores an `audits` event only when [`is_configuration_change`] says so, and processing captures the
//! object [`resolve_audit_target`] names. Both read the event in its own key order, as Python iterates a dict.

use crate::registry::{ObjectDefinition, Scope, definitions};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

/// Singular audit nouns and `<noun>_id` fields, mapped to registry keys.
const OBJECT_ALIASES: &[(&str, &str)] = &[
    ("alarmtemplate", "alarmtemplates"),
    ("aptemplate", "aptemplates"),
    ("asset", "assets"),
    ("assetfilter", "assetfilters"),
    ("avprofile", "avprofiles"),
    ("beacon", "beacons"),
    ("device", "devices"),
    ("deviceprofile", "deviceprofiles"),
    ("gatewaytemplate", "gatewaytemplates"),
    ("idpprofile", "idpprofiles"),
    ("map", "maps"),
    ("mxcluster", "mxclusters"),
    ("mxedge", "mxedges"),
    ("mxtunnel", "mxtunnels"),
    ("nacportal", "nacportals"),
    ("nacrule", "nacrules"),
    ("nactag", "nactags"),
    ("network", "networks"),
    ("networktemplate", "networktemplates"),
    ("psk", "psks"),
    ("pskportal", "pskportals"),
    ("rftemplate", "rftemplates"),
    ("rssizone", "rssizones"),
    ("secpolicy", "secpolicies"),
    ("secintelprofile", "secintelprofiles"),
    ("service", "services"),
    ("servicepolicy", "servicepolicies"),
    ("site", "sites"),
    ("sitegroup", "sitegroups"),
    ("sitetemplate", "sitetemplates"),
    ("sso", "ssos"),
    ("ssorole", "ssoroles"),
    ("template", "templates"),
    ("vbeacon", "vbeacons"),
    ("vpn", "vpns"),
    ("webhook", "webhooks"),
    ("wlan", "wlans"),
    ("wxrule", "wxrules"),
    ("wxtag", "wxtags"),
    ("zone", "zones"),
];

/// Verbs that mark a configuration change wherever they appear in the message.
const CONFIG_VERBS: &[&str] = &[
    "add",
    "added",
    "assign",
    "assigned",
    "create",
    "created",
    "delete",
    "deleted",
    "disable",
    "disabled",
    "enable",
    "enabled",
    "modified",
    "modify",
    "remove",
    "removed",
    "rename",
    "renamed",
    "unassign",
    "unassigned",
    "update",
    "updated",
];

/// Fields ending in `_id` that never name the changed object.
const NON_OBJECT_IDS: &[&str] = &["admin_id", "audit_id", "org_id", "site_id"];

struct Patterns {
    message: Regex,
    verb: Regex,
    quoted: Regex,
    name: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        // Python's `$` also matches just before one trailing newline.
        message: Regex::new(
            r#"(?i)^(?:add|create|delete|modify|remove|update)\s+([a-zA-Z ]+?)(?:\s+"|\n?\z)"#,
        )
        .expect("valid pattern"),
        verb: Regex::new(&format!(r"(?i)\b(?:{})\b", CONFIG_VERBS.join("|")))
            .expect("valid pattern"),
        quoted: Regex::new(r#""[^"]*""#).expect("valid pattern"),
        name: Regex::new(r#""([^"]+)""#).expect("valid pattern"),
    })
}

/// The object an audit event changed.
#[derive(Debug, Clone)]
pub struct AuditTarget {
    pub definition: &'static ObjectDefinition,
    pub object_id: Option<String>,
    pub site_id: Option<String>,
    pub deleted: bool,
    pub object_name: Option<String>,
}

impl AuditTarget {
    /// Every definition the target may be stored under: Mist audits AP, switch and gateway profiles alike as
    /// `deviceprofile`, while the registry reads them as separate definitions of one endpoint.
    pub fn definitions(&self) -> Vec<&'static ObjectDefinition> {
        definitions()
            .iter()
            .filter(|d| d.scope == self.definition.scope && d.endpoint == self.definition.endpoint)
            .collect()
    }
}

/// A non-empty string, as Python's `_string`.
fn string(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => Some(s),
        _ => None,
    }
}

fn find(scope: Scope, fallback: Scope, key: &str) -> Option<&'static ObjectDefinition> {
    let in_scope = |scope: Scope| {
        definitions()
            .iter()
            .find(|d| d.scope == scope && d.key == key)
    };
    in_scope(scope).or_else(|| in_scope(fallback))
}

fn alias(noun: &str) -> Option<&'static str> {
    OBJECT_ALIASES
        .iter()
        .find(|(from, _)| *from == noun)
        .map(|(_, to)| *to)
}

/// Resolve the changed object from the audit's fields, falling back to its message text.
pub fn resolve_audit_target(payload: &Map<String, Value>) -> Option<AuditTarget> {
    let site_id = string(payload.get("site_id"));
    let (scope, fallback) = if site_id.is_some() {
        (Scope::Site, Scope::Org)
    } else {
        (Scope::Org, Scope::Site)
    };

    if let Some(explicit) = string(payload.get("object"))
        && let Some(definition) = find(scope, fallback, explicit)
    {
        return Some(target(
            definition,
            string(payload.get("id")),
            site_id,
            payload,
        ));
    }

    for (field, value) in payload {
        let Some(noun) = field.strip_suffix("_id") else {
            continue;
        };
        if NON_OBJECT_IDS.contains(&field.as_str()) {
            continue;
        }
        let Some(key) = alias(noun) else { continue };
        if let Some(definition) = find(scope, fallback, key) {
            return Some(target(definition, string(Some(value)), site_id, payload));
        }
    }

    let message = string(payload.get("message")).unwrap_or("");
    let captures = patterns().message.captures(message)?;
    let normalized = captures[1].replace(' ', "").to_lowercase();
    if normalized == "sitesettings" {
        // Settings are a site singleton: the audit's `id` names the action, not the object, and a site is required.
        site_id?;
        return Some(target(
            find(scope, fallback, "settings")?,
            None,
            site_id,
            payload,
        ));
    }
    let definition = find(scope, fallback, alias(&normalized).unwrap_or(""))?;
    let object_id = if definition.key == "sites" {
        site_id
    } else {
        None
    };
    Some(target(definition, object_id, site_id, payload))
}

/// Whether an audit event changed configuration rather than operated (logging in, accessing an org, a packet
/// capture). Quoted names are stripped before looking for a verb, so an org named "Update Test" does not make every
/// access of it look like a change.
pub fn is_configuration_change(payload: &Map<String, Value>) -> bool {
    if resolve_audit_target(payload).is_some() {
        return true;
    }
    let Some(message) = string(payload.get("message")) else {
        return false;
    };
    let p = patterns();
    p.verb.is_match(&p.quoted.replace_all(message, " "))
}

fn target(
    definition: &'static ObjectDefinition,
    object_id: Option<&str>,
    site_id: Option<&str>,
    payload: &Map<String, Value>,
) -> AuditTarget {
    let message = string(payload.get("message")).unwrap_or("");
    let lowered = message.trim().to_lowercase();
    AuditTarget {
        definition,
        object_id: object_id.filter(|id| *id != "None").map(str::to_string),
        site_id: if definition.scope == Scope::Site {
            site_id.map(str::to_string)
        } else {
            None
        },
        deleted: lowered.starts_with("delete ") || lowered.starts_with("remove "),
        object_name: patterns().name.captures(message).map(|c| c[1].to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn python_test_cases() {
        let site = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
        let t = resolve_audit_target(&map(
            json!({"site_id": site, "message": "Update Site Settings", "id": "a"}),
        ))
        .unwrap();
        assert_eq!(
            (t.definition.key.as_str(), t.object_id, t.site_id.as_deref()),
            ("settings", None, Some(site))
        );
        assert!(!is_configuration_change(&map(
            json!({"message": "Logged in"})
        )));
        assert!(is_configuration_change(&map(
            json!({"message": "Org API Token 1f258aca-3477-4c5a-a180-77d80929482b created"})
        )));
        assert!(!is_configuration_change(&map(
            json!({"message": "Accessed Org \"Update Test\""})
        )));
        let t = resolve_audit_target(&map(
            json!({"message": "Delete WLAN \"guest\"", "wlan_id": "None"}),
        ))
        .unwrap();
        assert_eq!(
            (
                t.definition.key.as_str(),
                t.object_id,
                t.deleted,
                t.object_name.as_deref()
            ),
            ("wlans", None, true, Some("guest"))
        );
    }
}
