//! Configuration checks: the built-in rules of `guardian_core::policy`, read against what each organization has
//! stored, with the findings kept in `policy_findings`. This backend's own; Python has no equivalent.
//!
//! An evaluation reads the current version of every object a rule looks at, and brings the stored findings in line:
//! a new one is opened, one that is gone is resolved, one that is back is reopened. An organization's first
//! evaluation is its baseline: what it finds is listed but not announced, since nobody just changed it. After that,
//! every finding of warning severity or more that opens is announced once, with who changed the object.

use crate::capture::is_duplicate_key;
use crate::notifications::{self, Emit};
use anyhow::{Context, Result};
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::policy::{self, CATALOG_VERSION, OBJECT_TYPES, Rule, Scope, Severity};
use guardian_jobs::{Handler, HandlerError};
use guardian_store::Store;
use guardian_store::documents::notification::{
    NotificationKind, NotificationSeverity, NotificationTarget,
};
use guardian_store::documents::organization::{Organization, OrganizationStatus};
use guardian_store::documents::policy::{PolicyFinding, PolicyState};
use guardian_store::documents::snapshot::{LogicalObject, ObjectScope, ObjectVersion};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

pub const EVALUATE_JOB: &str = "policy.evaluate";
pub const EVALUATE_EVERY: Duration = Duration::from_secs(300);
/// With nothing new stored, an organization is still read again this often.
const REFRESH_AFTER_MILLIS: i64 = 3_600_000;
const CHUNK: usize = 200;
/// How many findings one notification names.
const NAMED: usize = 5;

/// What one evaluation did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Nothing new was stored since the last evaluation, so nothing was read.
    pub skipped: bool,
    pub opened: usize,
    pub resolved: usize,
    pub open: usize,
}

/// One object a rule reads, with its current configuration.
pub struct Subject {
    pub id: ObjectId,
    pub scope: Scope,
    pub object_type: String,
    pub name: String,
    pub version: i64,
    pub actor: Option<String>,
    pub configuration: serde_json::Value,
}

/// What the rules find in `subjects`, by rule and object, leaving out the rules switched off.
pub fn findings_of<'a>(
    subjects: &'a [Subject],
    disabled: &[String],
) -> BTreeMap<(&'static str, ObjectId), (&'static Rule, String, &'a Subject)> {
    let mut found = BTreeMap::new();
    for subject in subjects {
        for (rule, detail) in
            policy::evaluate(subject.scope, &subject.object_type, &subject.configuration)
        {
            if !disabled.iter().any(|id| id == rule.id) {
                found.insert((rule.id, subject.id), (rule, detail, subject));
            }
        }
    }
    found
}

/// What to call an object in a sentence.
pub fn object_label(object_type: &str, scope: Scope, name: &str) -> String {
    let name = name.trim();
    match (object_type, scope) {
        ("settings", Scope::Org) => "the organization's settings".into(),
        ("settings", Scope::Site) if name.is_empty() => "a site's settings".into(),
        ("settings", Scope::Site) => format!("the settings of site {name}"),
        ("wlans", _) if !name.is_empty() => format!("WLAN {name}"),
        ("webhooks", _) if !name.is_empty() => format!("webhook {name}"),
        (kind, _) if name.is_empty() => format!("an object of type {kind}"),
        (kind, _) => format!("{kind} {name}"),
    }
}

/// The notification for the findings an evaluation opened, or `None` when none is worth announcing.
pub fn announcement(
    opened: &[(&Rule, &Subject)],
) -> Option<(NotificationSeverity, String, String)> {
    let worth: Vec<&(&Rule, &Subject)> = opened
        .iter()
        .filter(|(rule, _)| rule.severity >= Severity::Warning)
        .collect();
    let first = worth.first()?;
    let severity = if worth
        .iter()
        .any(|(rule, _)| rule.severity == Severity::Critical)
    {
        NotificationSeverity::Critical
    } else {
        NotificationSeverity::Warning
    };
    let line = |(rule, subject): &(&Rule, &Subject)| {
        let what = object_label(&subject.object_type, subject.scope, &subject.name);
        match subject.actor.as_deref().filter(|a| !a.trim().is_empty()) {
            Some(actor) => format!("{}: {what}, last changed by {actor}", rule.title),
            None => format!("{}: {what}", rule.title),
        }
    };
    if worth.len() == 1 {
        let (rule, subject) = first;
        let what = object_label(&subject.object_type, subject.scope, &subject.name);
        let mut body = format!("Found in {what}. {}", rule.why);
        if let Some(actor) = subject.actor.as_deref().filter(|a| !a.trim().is_empty()) {
            body.push_str(&format!(" Last changed by {actor}."));
        }
        return Some((severity, rule.title.to_string(), body));
    }
    let mut body: Vec<String> = worth.iter().take(NAMED).map(|item| line(item)).collect();
    if worth.len() > NAMED {
        body.push(format!("and {} more", worth.len() - NAMED));
    }
    Some((
        severity,
        format!("{} new configuration findings", worth.len()),
        body.join("\n"),
    ))
}

fn scope_of(scope: ObjectScope) -> Scope {
    match scope {
        ObjectScope::Org => Scope::Org,
        ObjectScope::Site => Scope::Site,
    }
}

/// The organization's state, as stored or as it starts.
pub async fn state(store: &Store, organization_id: ObjectId) -> Result<PolicyState> {
    let now = DateTime::now();
    Ok(store
        .collection::<PolicyState>()
        .find_one(doc! { "organization_id": organization_id })
        .await?
        .unwrap_or(PolicyState {
            id: ObjectId::new(),
            organization_id,
            disabled_rules: Vec::new(),
            last_version_id: None,
            catalog_version: 0,
            evaluated_at: None,
            created_at: now,
            updated_at: now,
        }))
}

async fn newest_version(store: &Store, organization_id: ObjectId) -> Result<Option<ObjectId>> {
    Ok(store
        .raw("object_versions")
        .find_one(doc! { "organization_id": organization_id })
        .sort(doc! { "observed_at": -1 })
        .projection(doc! { "_id": 1 })
        .await?
        .and_then(|found| found.get_object_id("_id").ok()))
}

async fn subjects(store: &Store, organization_id: ObjectId) -> Result<Vec<Subject>> {
    let objects: Vec<LogicalObject> = store
        .collection::<LogicalObject>()
        .find(doc! {
            "organization_id": organization_id,
            "is_deleted": false,
            "object_type": { "$in": OBJECT_TYPES },
        })
        .await?
        .try_collect()
        .await?;
    let mut versions: HashMap<ObjectId, ObjectVersion> = HashMap::new();
    for chunk in objects.chunks(CHUNK) {
        let any: Vec<Document> = chunk
            .iter()
            .map(|o| doc! { "logical_object_id": o.id, "version": o.current_version })
            .collect();
        let mut cursor = store
            .collection::<ObjectVersion>()
            .find(doc! { "organization_id": organization_id, "$or": any })
            .await?;
        while let Some(version) = cursor.try_next().await? {
            versions.insert(version.logical_object_id, version);
        }
    }
    Ok(objects
        .into_iter()
        .filter_map(|object| {
            let version = versions.remove(&object.id).filter(|v| !v.is_deleted)?;
            Some(Subject {
                id: object.id,
                scope: scope_of(object.scope),
                object_type: object.object_type,
                name: object.name,
                version: version.version,
                actor: version.actor,
                configuration: serde_json::to_value(&version.configuration).ok()?,
            })
        })
        .collect())
}

/// How an evaluation was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run {
    /// By the job: an organization with nothing new stored since its last evaluation is skipped.
    Scheduled,
    /// By someone, now.
    Forced,
    /// After a rule was switched: what it opens was already there, so it is not announced.
    Quiet,
}

/// Read one organization's configuration against the rules and bring its findings in line.
pub async fn evaluate(store: &Store, organization: &Organization, run: Run) -> Result<Outcome> {
    let state = state(store, organization.id).await?;
    let newest = newest_version(store, organization.id).await?;
    let now = DateTime::now();
    let fresh = state
        .evaluated_at
        .is_some_and(|at| now.timestamp_millis() - at.timestamp_millis() < REFRESH_AFTER_MILLIS);
    if run == Run::Scheduled
        && fresh
        && state.catalog_version == CATALOG_VERSION
        && state.last_version_id == newest
    {
        return Ok(Outcome {
            skipped: true,
            ..Outcome::default()
        });
    }
    // What was there before anyone could have been told: the first evaluation, a rule just switched on, and rules
    // an upgrade added.
    let baseline = state.evaluated_at.is_none()
        || run == Run::Quiet
        || state.catalog_version != CATALOG_VERSION;
    let subjects = subjects(store, organization.id).await?;
    let found = findings_of(&subjects, &state.disabled_rules);

    let collection = store.collection::<PolicyFinding>();
    let stored: Vec<PolicyFinding> = collection
        .find(doc! { "organization_id": organization.id })
        .await?
        .try_collect()
        .await?;
    let by_key: HashMap<(&str, ObjectId), &PolicyFinding> = stored
        .iter()
        .map(|f| ((f.rule_id.as_str(), f.logical_object_id), f))
        .collect();

    let mut outcome = Outcome::default();
    let mut opened: Vec<(&Rule, &Subject)> = Vec::new();
    let mut first_opened: Option<ObjectId> = None;
    for ((rule_id, object_id), (rule, detail, subject)) in &found {
        match by_key.get(&(*rule_id, *object_id)) {
            None => {
                let finding = PolicyFinding {
                    id: ObjectId::new(),
                    organization_id: organization.id,
                    rule_id: (*rule_id).to_string(),
                    logical_object_id: *object_id,
                    detail: detail.clone(),
                    first_version: subject.version,
                    version: subject.version,
                    actor: subject.actor.clone(),
                    baseline,
                    first_seen_at: now,
                    last_seen_at: now,
                    resolved_at: None,
                    accepted_at: None,
                    accepted_by: None,
                    accepted_note: None,
                };
                match collection.insert_one(&finding).await {
                    Ok(_) => {
                        outcome.opened += 1;
                        if !baseline {
                            first_opened.get_or_insert(finding.id);
                            opened.push((rule, subject));
                        }
                    }
                    // Another process is evaluating too, and opened it first.
                    Err(error) if is_duplicate_key(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Some(existing) if existing.resolved_at.is_some() => {
                // Back again: a new finding in all but its id. An acceptance was of the state it had then.
                let reopened = collection
                    .update_one(
                        doc! { "_id": existing.id, "resolved_at": { "$ne": null } },
                        doc! { "$set": {
                            "resolved_at": null, "detail": detail, "first_version": subject.version,
                            "version": subject.version, "actor": subject.actor.clone(), "baseline": baseline,
                            "first_seen_at": now, "last_seen_at": now,
                            "accepted_at": null, "accepted_by": null, "accepted_note": null,
                        } },
                    )
                    .await?;
                if reopened.modified_count == 1 {
                    outcome.opened += 1;
                    if !baseline {
                        first_opened.get_or_insert(existing.id);
                        opened.push((rule, subject));
                    }
                }
            }
            Some(existing) => {
                if existing.detail != *detail || existing.version != subject.version {
                    collection
                        .update_one(
                            doc! { "_id": existing.id },
                            doc! { "$set": { "detail": detail, "version": subject.version, "last_seen_at": now } },
                        )
                        .await?;
                }
            }
        }
    }
    let gone: Vec<ObjectId> = stored
        .iter()
        .filter(|f| {
            f.resolved_at.is_none()
                && !found.contains_key(&(
                    policy::rule(&f.rule_id).map_or("", |rule| rule.id),
                    f.logical_object_id,
                ))
        })
        .map(|f| f.id)
        .collect();
    if !gone.is_empty() {
        outcome.resolved = collection
            .update_many(
                doc! { "_id": { "$in": gone }, "resolved_at": null },
                doc! { "$set": { "resolved_at": now } },
            )
            .await?
            .modified_count as usize;
    }
    outcome.open = found.len();

    if let (Some((severity, title, body)), Some(first)) = (announcement(&opened), first_opened) {
        notifications::emit(
            store,
            Emit {
                organization_id: organization.id,
                user_id: None,
                kind: NotificationKind::Policy,
                severity,
                title,
                body,
                target: NotificationTarget::Checks,
                target_params: Vec::new(),
                dedupe_key: Some(format!(
                    "policy:{}:{}",
                    first.to_hex(),
                    now.timestamp_millis()
                )),
            },
        )
        .await
        .context("announcing configuration findings")?;
    }

    // Were a rule switched while this ran, what it read is already stale: leave the mark where it was, and the
    // next evaluation reads again.
    let unchanged = doc! {
        "$or": [
            { "disabled_rules": &state.disabled_rules },
            { "disabled_rules": { "$exists": false } },
        ],
    };
    let mut filter = doc! { "organization_id": organization.id };
    filter.extend(unchanged);
    let saved = store
        .collection::<PolicyState>()
        .update_one(
            filter,
            doc! {
                "$set": {
                    "last_version_id": newest, "catalog_version": CATALOG_VERSION,
                    "evaluated_at": now, "updated_at": now,
                },
                "$setOnInsert": {
                    "_id": ObjectId::new(), "disabled_rules": &state.disabled_rules, "created_at": now,
                },
            },
        )
        .upsert(true)
        .await;
    match saved {
        Ok(_) => {}
        // The state exists with other choices than the ones read: the upsert tried to add a second one.
        Err(error) if is_duplicate_key(&error) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(outcome)
}

/// Evaluate every organization that is not disabled. One organization's failure does not stop the others.
pub async fn evaluate_all(store: &Store) -> Result<usize> {
    let organizations: Vec<Organization> = store
        .collection::<Organization>()
        .find(doc! { "status": { "$ne": OrganizationStatus::Disabled.as_str() } })
        .await?
        .try_collect()
        .await?;
    let mut evaluated = 0;
    for organization in &organizations {
        match evaluate(store, organization, Run::Scheduled).await {
            Ok(outcome) => evaluated += usize::from(!outcome.skipped),
            Err(error) => {
                tracing::error!(error = format!("{error:#}"), organization = %organization.id, "configuration checks failed");
            }
        }
    }
    Ok(evaluated)
}

pub fn evaluate_handler(store: Store) -> Handler {
    Arc::new(move |_job, _cancel| {
        let store = store.clone();
        async move {
            evaluate_all(&store)
                .await
                .map(|_| ())
                .map_err(|e| HandlerError::new(e.to_string()))
        }
        .boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn subject(id: u8, kind: &str, name: &str, configuration: serde_json::Value) -> Subject {
        Subject {
            id: ObjectId::from_bytes([id; 12]),
            scope: Scope::Org,
            object_type: kind.into(),
            name: name.into(),
            version: 3,
            actor: None,
            configuration,
        }
    }

    #[test]
    fn findings_are_keyed_by_rule_and_object_and_leave_out_switched_off_rules() {
        let subjects = [
            subject(1, "wlans", "Lobby", json!({ "auth": { "type": "open" } })),
            subject(2, "wlans", "Corp", json!({ "auth": { "type": "eap192" } })),
            subject(3, "networks", "LAN", json!({})),
        ];
        let found = findings_of(&subjects, &[]);
        let keys: Vec<(&str, ObjectId)> = found.keys().copied().collect();
        assert_eq!(
            keys,
            [
                ("wlan-guest-not-isolated", subjects[0].id),
                ("wlan-open", subjects[0].id)
            ]
        );
        let found = findings_of(&subjects, &["wlan-open".to_string()]);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn objects_are_named_as_a_sentence_names_them() {
        assert_eq!(object_label("wlans", Scope::Org, "Guest"), "WLAN Guest");
        assert_eq!(
            object_label("settings", Scope::Org, "TM-LAB"),
            "the organization's settings"
        );
        assert_eq!(
            object_label("settings", Scope::Site, "HQ"),
            "the settings of site HQ"
        );
        assert_eq!(
            object_label("settings", Scope::Site, " "),
            "a site's settings"
        );
        assert_eq!(
            object_label("webhooks", Scope::Site, "siem"),
            "webhook siem"
        );
        assert_eq!(
            object_label("wlans", Scope::Org, ""),
            "an object of type wlans"
        );
    }

    #[test]
    fn only_warnings_and_worse_are_announced() {
        let lobby = subject(1, "wlans", "Lobby", json!({}));
        let mut old = subject(2, "wlans", "Old", json!({}));
        old.actor = Some("Ada Lovelace ada@example.net".into());
        let open = policy::rule("wlan-open").unwrap();
        let legacy = policy::rule("wlan-legacy-encryption").unwrap();
        let note = policy::rule("wlan-no-wpa3").unwrap();

        assert!(announcement(&[]).is_none());
        assert!(announcement(&[(note, &lobby)]).is_none());

        let (severity, title, body) = announcement(&[(note, &lobby), (open, &lobby)]).unwrap();
        assert_eq!(severity, NotificationSeverity::Warning);
        assert_eq!(title, "WLAN is open, with no encryption and no portal");
        assert!(
            body.starts_with("Found in WLAN Lobby. Anyone in range"),
            "{body}"
        );

        let (severity, title, body) = announcement(&[(open, &lobby), (legacy, &old)]).unwrap();
        assert_eq!(severity, NotificationSeverity::Critical);
        assert_eq!(title, "2 new configuration findings");
        assert_eq!(
            body,
            "WLAN is open, with no encryption and no portal: WLAN Lobby\n\
             WLAN uses WEP or TKIP: WLAN Old, last changed by Ada Lovelace ada@example.net"
        );

        let many: Vec<(&Rule, &Subject)> = (0..7).map(|_| (open, &lobby)).collect();
        let (_, title, body) = announcement(&many).unwrap();
        assert_eq!(title, "7 new configuration findings");
        assert!(body.ends_with("\nand 2 more"), "{body}");
    }
}
