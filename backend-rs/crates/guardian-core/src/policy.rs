//! Configuration checks: built-in rules read against an object's stored configuration. This backend's own; Python
//! has no equivalent.
//!
//! A rule looks at one object of one type and either passes or says what it found. Rules read only fields the Mist
//! API documents, treat a missing field as its documented default, and never look at a secret's value: a secret is
//! stored sealed, so a rule can tell that one is set and nothing else.

use serde_json::Value;

/// How much a finding matters. Only `Warning` and `Critical` are announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

/// Where an object lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Org,
    Site,
}

/// One built-in rule.
pub struct Rule {
    /// Stable: stored with findings and in each organization's switched-off list.
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    /// Why it matters, in a sentence or two.
    pub why: &'static str,
    /// What to change in Mist.
    pub fix: &'static str,
    /// The registry key of the objects it reads (`wlans`, `settings`, `webhooks`).
    pub object_type: &'static str,
    /// `None` reads the type at both scopes.
    pub scope: Option<Scope>,
    check: fn(&Value) -> Option<String>,
}

impl Rule {
    pub fn applies(&self, scope: Scope, object_type: &str) -> bool {
        self.object_type == object_type && self.scope.is_none_or(|s| s == scope)
    }

    /// What the rule found in `configuration`, or `None` when it passes.
    pub fn check(&self, configuration: &Value) -> Option<String> {
        (self.check)(configuration)
    }
}

/// Bumped when a rule is added or its reading changes, so that stored findings are read again.
pub const CATALOG_VERSION: i64 = 1;

/// The object types any rule reads.
pub const OBJECT_TYPES: &[&str] = &["wlans", "settings", "webhooks"];

pub const RULES: &[Rule] = &[
    Rule {
        id: "wlan-legacy-encryption",
        title: "WLAN uses WEP or TKIP",
        severity: Severity::Critical,
        why: "WEP and TKIP are broken: traffic on this network can be decrypted and the key recovered with freely available tools.",
        fix: "Set the WLAN's security to WPA2 or WPA3 with AES (CCMP), and move the devices that cannot do it to their own restricted network.",
        object_type: "wlans",
        scope: None,
        check: wlan_legacy_encryption,
    },
    Rule {
        id: "wlan-open",
        title: "WLAN is open, with no encryption and no portal",
        severity: Severity::Warning,
        why: "Anyone in range can join this network and read its traffic.",
        fix: "Add a guest portal, turn on OWE (Enhanced Open), or give the WLAN a passphrase or 802.1X.",
        object_type: "wlans",
        scope: None,
        check: wlan_open,
    },
    Rule {
        id: "wlan-guest-not-isolated",
        title: "Guest WLAN lets clients reach each other",
        severity: Severity::Warning,
        why: "On an open or portal network, a client can attack the others unless isolation stops them talking to each other.",
        fix: "Turn on client isolation for the WLAN.",
        object_type: "wlans",
        scope: None,
        check: wlan_guest_not_isolated,
    },
    Rule {
        id: "wlan-portal-bypass",
        title: "Guest portal is skipped when the cloud is unreachable",
        severity: Severity::Warning,
        why: "While the access points cannot reach Mist, guests join without the portal's sign-in or terms.",
        fix: "Turn off \"Bypass guest portal in case of exception\" unless staying online matters more than the sign-in.",
        object_type: "wlans",
        scope: None,
        check: wlan_portal_bypass,
    },
    Rule {
        id: "wlan-no-wpa3",
        title: "WLAN does not offer WPA3",
        severity: Severity::Info,
        why: "WPA3 protects against offline passphrase guessing and is required on 6 GHz. WPA2-only networks stay off that band.",
        fix: "Add WPA3 to the WLAN's security, in transition mode if older clients still need WPA2.",
        object_type: "wlans",
        scope: None,
        check: wlan_no_wpa3,
    },
    Rule {
        id: "org-password-policy",
        title: "No password policy for Mist administrators",
        severity: Severity::Warning,
        why: "Without a policy, administrator accounts of this organization may use short passwords and no second factor.",
        fix: "In Organization, Settings, turn on the password policy.",
        object_type: "settings",
        scope: Some(Scope::Org),
        check: org_password_policy,
    },
    Rule {
        id: "org-two-factor",
        title: "Two-factor authentication is not required",
        severity: Severity::Warning,
        why: "A stolen or guessed administrator password is enough to change this organization's network.",
        fix: "In the password policy, require two-factor authentication.",
        object_type: "settings",
        scope: Some(Scope::Org),
        check: org_two_factor,
    },
    Rule {
        id: "org-idle-timeout",
        title: "Mist sessions never time out when idle",
        severity: Severity::Info,
        why: "An unattended browser stays signed in to the Mist dashboard until the session itself expires.",
        fix: "In Organization, Settings, set a session inactivity timeout.",
        object_type: "settings",
        scope: Some(Scope::Org),
        check: org_idle_timeout,
    },
    Rule {
        id: "site-rogue-detection",
        title: "Rogue access point detection is off",
        severity: Severity::Info,
        why: "Access points plugged into this site's network by someone else, and ones imitating its SSIDs, go unreported.",
        fix: "In the site's settings, turn on rogue and honeypot AP detection.",
        object_type: "settings",
        scope: Some(Scope::Site),
        check: site_rogue_detection,
    },
    Rule {
        id: "webhook-unsigned",
        title: "Webhook has no secret",
        severity: Severity::Warning,
        why: "Without a secret Mist does not sign what it sends, so the receiver cannot tell Mist's messages from anyone else's.",
        fix: "Set a secret on the webhook and have the receiver check the X-Mist-Signature-v2 header.",
        object_type: "webhooks",
        scope: None,
        check: webhook_unsigned,
    },
    Rule {
        id: "webhook-insecure-transport",
        title: "Webhook is sent without verified TLS",
        severity: Severity::Warning,
        why: "Events, which carry client and device details, can be read or redirected on the way to the receiver.",
        fix: "Use an https URL and leave certificate verification on.",
        object_type: "webhooks",
        scope: None,
        check: webhook_insecure_transport,
    },
];

/// The rule of this id.
pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|rule| rule.id == id)
}

/// What every rule that reads this kind of object found in `configuration`.
pub fn evaluate(
    scope: Scope,
    object_type: &str,
    configuration: &Value,
) -> Vec<(&'static Rule, String)> {
    RULES
        .iter()
        .filter(|rule| rule.applies(scope, object_type))
        .filter_map(|rule| rule.check(configuration).map(|detail| (rule, detail)))
        .collect()
}

fn flag(value: &Value, path: &[&str]) -> Option<bool> {
    path.iter()
        .try_fold(value, |at, key| at.get(key))
        .and_then(Value::as_bool)
}

fn text<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(value, |at, key| at.get(key))
        .and_then(Value::as_str)
}

/// Whether a field holds something: a sealed secret, or any text that is not empty.
fn is_set(value: &Value, key: &str) -> bool {
    match value.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.trim().is_empty(),
        Some(_) => true,
    }
}

/// A WLAN that is switched off broadcasts nothing, so nothing is said of it.
fn wlan_on(wlan: &Value) -> bool {
    flag(wlan, &["enabled"]).unwrap_or(true)
}

/// Mist's default `auth.type` is `open`.
fn auth_type(wlan: &Value) -> &str {
    text(wlan, &["auth", "type"]).unwrap_or("open")
}

fn pairwise(wlan: &Value) -> Vec<&str> {
    wlan.get("auth")
        .and_then(|auth| auth.get("pairwise"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn portal_on(wlan: &Value) -> bool {
    flag(wlan, &["portal", "enabled"]).unwrap_or(false)
}

fn owe_on(wlan: &Value) -> bool {
    matches!(text(wlan, &["auth", "owe"]), Some("enabled" | "required"))
}

fn wlan_legacy_encryption(wlan: &Value) -> Option<String> {
    if !wlan_on(wlan) {
        return None;
    }
    match auth_type(wlan) {
        "wep" => return Some("Security is WEP.".into()),
        "psk-tkip" => return Some("Security is WPA with TKIP.".into()),
        "psk-wpa2-tkip" => return Some("Security is WPA2 with TKIP.".into()),
        _ => {}
    }
    if flag(wlan, &["auth", "wep_as_secondary_auth"]).unwrap_or(false) {
        return Some("WEP is allowed as a second way to join.".into());
    }
    let weak: Vec<&str> = pairwise(wlan)
        .into_iter()
        .filter(|cipher| matches!(*cipher, "wpa1-tkip" | "wpa2-tkip" | "wpa1-ccmp"))
        .collect();
    (!weak.is_empty()).then(|| format!("Allows {}.", weak.join(", ")))
}

fn wlan_open(wlan: &Value) -> Option<String> {
    (wlan_on(wlan) && auth_type(wlan) == "open" && !owe_on(wlan) && !portal_on(wlan)).then(|| {
        if flag(wlan, &["auth", "enable_mac_auth"]).unwrap_or(false) {
            "Security is open with MAC authentication only, and a MAC address is easy to copy."
                .into()
        } else {
            "Security is open, OWE is off and there is no guest portal.".into()
        }
    })
}

fn wlan_guest_not_isolated(wlan: &Value) -> Option<String> {
    let guest = portal_on(wlan) || auth_type(wlan) == "open";
    (wlan_on(wlan) && guest && !flag(wlan, &["isolation"]).unwrap_or(false)).then(|| {
        if portal_on(wlan) {
            "The WLAN has a guest portal and client isolation is off.".into()
        } else {
            "The WLAN is open and client isolation is off.".into()
        }
    })
}

fn wlan_portal_bypass(wlan: &Value) -> Option<String> {
    (wlan_on(wlan)
        && portal_on(wlan)
        && flag(wlan, &["portal", "bypass_when_cloud_down"]).unwrap_or(false))
    .then(|| "The portal is bypassed when the access point cannot reach the cloud.".into())
}

fn wlan_no_wpa3(wlan: &Value) -> Option<String> {
    if !wlan_on(wlan) {
        return None;
    }
    let kind = auth_type(wlan);
    // `eap192` is WPA3 Enterprise 192-bit; the legacy types have their own rule.
    if !matches!(kind, "psk" | "eap") || pairwise(wlan).contains(&"wpa3") {
        return None;
    }
    Some(
        if kind == "psk" {
            "Passphrase security offers WPA2 only."
        } else {
            "802.1X security offers WPA2 only."
        }
        .into(),
    )
}

fn org_password_policy(setting: &Value) -> Option<String> {
    (!flag(setting, &["password_policy", "enabled"]).unwrap_or(false))
        .then(|| "The password policy is off.".into())
}

fn org_two_factor(setting: &Value) -> Option<String> {
    // With the policy off, the policy rule says so; this one is about a policy that leaves the factor out.
    (flag(setting, &["password_policy", "enabled"]).unwrap_or(false)
        && !flag(setting, &["password_policy", "requires_two_factor_auth"]).unwrap_or(false))
    .then(|| "The password policy is on but does not require a second factor.".into())
}

fn org_idle_timeout(setting: &Value) -> Option<String> {
    let minutes = setting
        .get("ui_idle_timeout")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    (minutes <= 0).then(|| "The inactivity timeout is not set.".into())
}

fn site_rogue_detection(setting: &Value) -> Option<String> {
    (!flag(setting, &["rogue", "enabled"]).unwrap_or(false))
        .then(|| "Rogue AP detection is off for this site.".into())
}

fn webhook_on(webhook: &Value) -> bool {
    flag(webhook, &["enabled"]).unwrap_or(true)
}

fn webhook_unsigned(webhook: &Value) -> Option<String> {
    // Only `http-post` (the default) signs with a secret; the other types authenticate in their own way.
    let kind = text(webhook, &["type"]).unwrap_or("http-post");
    (webhook_on(webhook) && kind == "http-post" && !is_set(webhook, "secret"))
        .then(|| "The webhook posts to its URL with no secret.".into())
}

fn webhook_insecure_transport(webhook: &Value) -> Option<String> {
    if !webhook_on(webhook) {
        return None;
    }
    let url = text(webhook, &["url"]).unwrap_or("").trim();
    if url
        .get(..7)
        .is_some_and(|start| start.eq_ignore_ascii_case("http://"))
    {
        return Some("The URL uses http, so events travel unencrypted.".into());
    }
    (flag(webhook, &["verify_cert"]) == Some(false))
        .then(|| "Certificate verification is off.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeSet;

    fn found(scope: Scope, object_type: &str, configuration: Value) -> Vec<&'static str> {
        evaluate(scope, object_type, &configuration)
            .into_iter()
            .map(|(rule, _)| rule.id)
            .collect()
    }

    fn wlan(configuration: Value) -> Vec<&'static str> {
        found(Scope::Org, "wlans", configuration)
    }

    #[test]
    fn rule_ids_are_unique_and_every_rule_reads_a_known_type() {
        let ids: BTreeSet<&str> = RULES.iter().map(|rule| rule.id).collect();
        assert_eq!(ids.len(), RULES.len());
        for rule in RULES {
            assert!(OBJECT_TYPES.contains(&rule.object_type), "{}", rule.id);
            assert!(
                rule.id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{}",
                rule.id
            );
            assert!(!rule.why.is_empty() && !rule.fix.is_empty());
        }
        assert!(rule("wlan-open").is_some() && rule("nope").is_none());
    }

    #[test]
    fn a_well_protected_wlan_has_no_finding() {
        let good = json!({
            "ssid": "Corp", "enabled": true,
            "auth": { "type": "psk", "pairwise": ["wpa3", "wpa2-ccmp"], "psk": { "$encrypted": "x" } },
        });
        assert!(wlan(good).is_empty());
        let enterprise = json!({ "ssid": "Corp", "auth": { "type": "eap192" } });
        assert!(wlan(enterprise).is_empty());
    }

    #[test]
    fn legacy_encryption_is_found_by_type_cipher_or_secondary_wep() {
        for auth in [
            json!({ "type": "wep" }),
            json!({ "type": "psk-tkip" }),
            json!({ "type": "psk-wpa2-tkip" }),
            json!({ "type": "psk", "pairwise": ["wpa2-ccmp", "wpa1-tkip"] }),
            json!({ "type": "eap", "pairwise": ["wpa3"], "wep_as_secondary_auth": true }),
        ] {
            let ids = wlan(json!({ "ssid": "Old", "auth": auth }));
            assert!(ids.contains(&"wlan-legacy-encryption"), "{auth}");
        }
        let (_, detail) = evaluate(
            Scope::Site,
            "wlans",
            &json!({ "auth": { "type": "psk", "pairwise": ["wpa1-tkip", "wpa2-tkip", "wpa2-ccmp"] } }),
        )
        .into_iter()
        .find(|(rule, _)| rule.id == "wlan-legacy-encryption")
        .unwrap();
        assert_eq!(detail, "Allows wpa1-tkip, wpa2-tkip.");
    }

    #[test]
    fn an_open_wlan_is_found_unless_owe_or_a_portal_covers_it() {
        // No `auth` at all is Mist's default: open.
        assert_eq!(
            wlan(json!({ "ssid": "Lobby" })),
            ["wlan-open", "wlan-guest-not-isolated"]
        );
        assert_eq!(
            wlan(json!({ "ssid": "Lobby", "auth": { "type": "open" }, "isolation": true })),
            ["wlan-open"]
        );
        for covered in [
            json!({ "auth": { "type": "open", "owe": "required" }, "isolation": true }),
            json!({ "auth": { "type": "open", "owe": "enabled" }, "isolation": true }),
            json!({ "auth": { "type": "open" }, "portal": { "enabled": true }, "isolation": true }),
        ] {
            assert!(wlan(covered.clone()).is_empty(), "{covered}");
        }
        // OWE off is the same as no OWE.
        assert!(
            wlan(json!({ "auth": { "type": "open", "owe": "disabled" }, "isolation": true }))
                .contains(&"wlan-open")
        );
    }

    #[test]
    fn guest_wlans_need_isolation_and_a_portal_that_is_not_bypassed() {
        let guest = json!({
            "ssid": "Guest", "auth": { "type": "open" },
            "portal": { "enabled": true, "bypass_when_cloud_down": true },
        });
        assert_eq!(
            wlan(guest),
            ["wlan-guest-not-isolated", "wlan-portal-bypass"]
        );
        // A bypass setting left behind on a portal that is off means nothing.
        let off = json!({
            "auth": { "type": "psk", "pairwise": ["wpa3"] },
            "portal": { "enabled": false, "bypass_when_cloud_down": true },
        });
        assert!(wlan(off).is_empty());
    }

    #[test]
    fn wpa2_only_is_a_note_not_an_alarm() {
        let ids = wlan(json!({ "auth": { "type": "psk", "pairwise": ["wpa2-ccmp"] } }));
        assert_eq!(ids, ["wlan-no-wpa3"]);
        assert_eq!(rule("wlan-no-wpa3").unwrap().severity, Severity::Info);
        assert_eq!(wlan(json!({ "auth": { "type": "eap" } })), ["wlan-no-wpa3"]);
    }

    #[test]
    fn a_wlan_that_is_off_is_left_alone() {
        assert!(wlan(json!({ "enabled": false, "auth": { "type": "wep" } })).is_empty());
        assert!(wlan(json!({ "enabled": false })).is_empty());
    }

    #[test]
    fn organization_settings_are_read_at_the_organization_only() {
        assert_eq!(
            found(Scope::Org, "settings", json!({})),
            ["org-password-policy", "org-idle-timeout"]
        );
        assert_eq!(
            found(
                Scope::Org,
                "settings",
                json!({ "password_policy": { "enabled": true }, "ui_idle_timeout": 30 })
            ),
            ["org-two-factor"]
        );
        assert!(
            found(
                Scope::Org,
                "settings",
                json!({
                    "password_policy": { "enabled": true, "requires_two_factor_auth": true },
                    "ui_idle_timeout": 15,
                })
            )
            .is_empty()
        );
        // A site's settings have no password policy to speak of.
        assert_eq!(
            found(Scope::Site, "settings", json!({})),
            ["site-rogue-detection"]
        );
        assert!(
            found(
                Scope::Site,
                "settings",
                json!({ "rogue": { "enabled": true } })
            )
            .is_empty()
        );
    }

    #[test]
    fn webhooks_need_a_secret_and_verified_tls() {
        let hook = |extra: Value| {
            let mut hook = json!({ "name": "siem", "url": "https://siem.example.net/mist" });
            hook.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            found(Scope::Org, "webhooks", hook)
        };
        assert_eq!(hook(json!({})), ["webhook-unsigned"]);
        assert_eq!(hook(json!({ "secret": "" })), ["webhook-unsigned"]);
        // A sealed secret counts as set; its value is never read.
        assert!(hook(json!({ "secret": { "$encrypted": "x", "$fingerprint": "y" } })).is_empty());
        assert!(
            hook(json!({ "type": "splunk", "splunk_token": { "$encrypted": "x" } })).is_empty()
        );
        assert_eq!(
            hook(json!({ "secret": "s", "verify_cert": false })),
            ["webhook-insecure-transport"]
        );
        assert_eq!(
            hook(json!({ "secret": "s", "url": "HTTP://siem.example.net/mist" })),
            ["webhook-insecure-transport"]
        );
        assert!(hook(json!({ "enabled": false, "url": "http://x" })).is_empty());
        // Site webhooks are read too.
        assert_eq!(
            found(Scope::Site, "webhooks", json!({ "url": "https://x" })),
            ["webhook-unsigned"]
        );
    }

    #[test]
    fn other_object_types_have_no_rules() {
        assert!(found(Scope::Org, "networks", json!({})).is_empty());
        assert!(found(Scope::Site, "info", json!({})).is_empty());
    }
}
