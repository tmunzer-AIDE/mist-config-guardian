//! What a restore checks in Mist before it writes: the pre-restore safety snapshot taken before the first write
//! (`restore_compensation.capture_safety_snapshot`) and the live-state check right before each write
//! (`services/restore_write_guard.py`).
//!
//! Mist has no transactional multi-object write, so the only way to undo a partly applied restore is to record what
//! every object looked like before the first write and replay it in reverse. The snapshot is taken in the same pass
//! that revalidates live state, so nothing is written before the inverse of every planned write is known. A plan
//! can run for minutes, so each write checks again that its object did not change since.
//!
//! Every refusal is a [`MistWriteError`] the executor fails the run with, and names the object, never its values.

use crate::mist_write::{MistObjects, MistWriteError, WriteErrorKind};
use anyhow::Context as _;
use bson::doc;
use bson::oid::ObjectId;
use guardian_core::canonical::HashKey;
use guardian_core::capture::{bson_to_json, canonical_eq, explicit_name, json_to_bson};
use guardian_core::fingerprint::{
    computed_fields, equivalent, fingerprint, fingerprint_matches, restore_fingerprint,
    restore_fingerprint_matches,
};
use guardian_core::registry::{ObjectDefinition, get_definition};
use guardian_core::secrets::{protect_configuration, reveal_configuration};
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionType, RestoreOperation, SafetySnapshotEntry,
};
use guardian_store::documents::snapshot::ObjectVersion;
use mongodb::options::FindOneOptions;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

const DEBUG_MAX_FIELDS: usize = 20;
const DEBUG_MAX_FIELD_LENGTH: usize = 64;

/// A refusal before or instead of a write (`RestoreDriftError`, or a plain `MistMutationError`).
pub fn refused(message: impl Into<String>) -> MistWriteError {
    MistWriteError {
        kind: WriteErrorKind::Invalid,
        message: message.into(),
        outcome_unknown: false,
        status_code: None,
    }
}

/// A preflight check that stopped the run at one action: the action's order, and why. It reads as its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedAction {
    pub order: i64,
    pub error: MistWriteError,
}

impl std::fmt::Display for RefusedAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for RefusedAction {}

fn unsupported(action: &RestoreAction) -> MistWriteError {
    refused(format!(
        "Unsupported restore type: {}:{}",
        action.scope.as_str(),
        action.object_type
    ))
}

/// The registry definition an action is judged under; without one, nothing can be.
pub fn definition_of(action: &RestoreAction) -> Result<&'static ObjectDefinition, MistWriteError> {
    get_definition(action.scope.as_str(), &action.object_type).ok_or_else(|| unsupported(action))
}

/// Site ids that do not exist in Mist until this plan creates them.
pub fn recreated_site_ids(actions: &[RestoreAction]) -> HashSet<String> {
    actions
        .iter()
        .filter(|action| {
            action.object_type == "sites" && action.action == RestoreActionType::Create
        })
        .map(|action| action.current_mist_id.clone())
        .collect()
}

/// The ids one action's payload is rewritten with before it is written (`payload_id_map`). `created` maps the ids
/// this run recreated to their new ones; an id the plan remapped follows a later recreation of its target.
pub fn payload_id_map(
    action: &RestoreAction,
    created: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = action
        .reference_remap
        .iter()
        .map(|(old, live)| (old.clone(), created.get(live).unwrap_or(live).clone()))
        .collect();
    map.extend(created.iter().map(|(k, v)| (k.clone(), v.clone())));
    map
}

/// The newest version recorded for a logical object (`latest_version`).
pub async fn latest_version(
    store: &Store,
    logical_id: ObjectId,
) -> anyhow::Result<Option<ObjectVersion>> {
    Ok(store
        .collection::<ObjectVersion>()
        .find_one(doc! { "logical_object_id": logical_id })
        .with_options(
            FindOneOptions::builder()
                .sort(doc! { "version": -1 })
                .build(),
        )
        .await?)
}

/// What the restore needs to judge live state: the vault that opens stored secrets and the key the collector
/// digests with.
#[derive(Clone, Copy)]
pub struct Keys<'a> {
    pub vault: &'a Vault,
    pub hash: &'a HashKey,
}

/// What one object looked like immediately before this plan touched it (`build_snapshot_entry`). Shared by the
/// up-front capture and the deferred reads under a recreated site.
pub async fn build_snapshot_entry(
    store: &Store,
    keys: Keys<'_>,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    current: Option<&Map<String, Value>>,
    mist_object_id: &str,
    site_mist_id: Option<&str>,
) -> anyhow::Result<SafetySnapshotEntry> {
    let stored = latest_version(store, action.logical_object_id).await?;
    let configuration = match current {
        None => bson::Document::new(),
        Some(current) => protect_configuration(
            &json_to_bson(current).context("Mist returned an integer MongoDB cannot store")?,
            keys.vault,
            &definition.sensitive_fields,
        ),
    };
    Ok(SafetySnapshotEntry {
        logical_object_id: action.logical_object_id,
        order: action.order,
        action: action.action,
        scope: action.scope,
        object_type: action.object_type.clone(),
        object_name: action.object_name.clone(),
        mist_object_id: mist_object_id.to_string(),
        site_mist_id: site_mist_id.map(str::to_string),
        existed: current.is_some(),
        configuration,
        configuration_hash: current.map(|current| fingerprint(definition, keys.hash, current)),
        pre_version_id: stored
            .filter(|stored| !stored.is_deleted)
            .map(|stored| stored.id),
    })
}

/// Whether live state still allows an action, or the reversal already happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assessment {
    Proceed,
    AlreadyReversed,
}

/// Whether two configurations differ in no field but those Mist computes. Never for a type without computed fields,
/// whose digests already say everything.
fn same_but_computed(
    keys: Keys<'_>,
    definition: &ObjectDefinition,
    recorded: &Map<String, Value>,
    current: &Map<String, Value>,
) -> bool {
    !computed_fields(definition).is_empty()
        && restore_fingerprint(definition, keys.hash, recorded)
            == restore_fingerprint(definition, keys.hash, current)
}

/// The version a plan's action was reviewed against, for a type with computed fields: the one whose digest the plan
/// expects of live state.
async fn reviewed_version(
    store: &Store,
    keys: Keys<'_>,
    action: &RestoreAction,
    definition: &ObjectDefinition,
) -> anyhow::Result<Option<Map<String, Value>>> {
    let Some(expected) = action.expected_current_hash.as_deref() else {
        return Ok(None);
    };
    if computed_fields(definition).is_empty() || action.compensates_action_order.is_some() {
        return Ok(None);
    }
    let version = store
        .collection::<ObjectVersion>()
        .find_one(
            doc! { "logical_object_id": action.logical_object_id, "configuration_hash": expected },
        )
        .await?;
    Ok(version.and_then(|version| revealed(&version.configuration, keys.vault)))
}

fn revealed(document: &bson::Document, vault: &Vault) -> Option<Map<String, Value>> {
    reveal_configuration(document, vault)
        .ok()
        .map(|document| bson_to_json(&document))
}

/// Decide whether live state still allows this action (`assess_live_state`). A reversal may only replace what the
/// restore wrote; finding the object already where the reversal would leave it is a reversal with nothing to do.
pub fn assess_live_state(
    keys: Keys<'_>,
    action: &RestoreAction,
    current: Option<&Map<String, Value>>,
) -> Result<Assessment, MistWriteError> {
    assess_live_state_since(keys, action, current, None)
}

/// [`assess_live_state`], given the version the plan was reviewed against when it is known. Mist computes some fields
/// itself, such as the sites a site group lists, which change whenever another object moves; the version reviewed
/// lets such a field differ while everything a restore owns still agrees.
pub fn assess_live_state_since(
    keys: Keys<'_>,
    action: &RestoreAction,
    current: Option<&Map<String, Value>>,
    reviewed: Option<&Map<String, Value>>,
) -> Result<Assessment, MistWriteError> {
    let definition = definition_of(action)?;
    let reversal = action.compensates_action_order.is_some();
    let name = &action.object_name;
    if action.action == RestoreActionType::Create {
        return match current {
            None => Ok(Assessment::Proceed),
            // The delete this CREATE reverses may never have happened.
            Some(_) if action.outcome_unknown => Ok(Assessment::AlreadyReversed),
            Some(_) => Err(refused(format!(
                "{name} was recreated after this plan was reviewed"
            ))),
        };
    }
    let Some(current) = current else {
        if reversal && action.action == RestoreActionType::Delete {
            return Ok(Assessment::AlreadyReversed);
        }
        return Err(refused(format!("{name} no longer exists")));
    };
    let Some(expected) = action.expected_current_hash.as_deref() else {
        return assess_without_expected_hash(keys, action, current, definition);
    };
    if restore_fingerprint_matches(definition, keys.hash, Some(expected), current)
        || reviewed.is_some_and(|reviewed| same_but_computed(keys, definition, reviewed, current))
    {
        return Ok(Assessment::Proceed);
    }
    if reversal
        && action.action == RestoreActionType::Update
        && already_written(keys.vault, action, current, definition)
    {
        return Ok(Assessment::AlreadyReversed);
    }
    Err(refused(format!(
        "{name} changed after this plan was reviewed"
    )))
}

/// Whether live state already equals what this action would write, masked secrets aside. A payload whose secrets no
/// longer decrypt cannot be compared, so it is never taken as written.
fn already_written(
    vault: &Vault,
    action: &RestoreAction,
    current: &Map<String, Value>,
    definition: &ObjectDefinition,
) -> bool {
    revealed(&action.protected_configuration, vault)
        .is_some_and(|payload| equivalent(definition, &payload, current, None))
}

/// Judge an existing object whose restore recorded no digest of what it wrote (`_assess_without_expected_hash`).
fn assess_without_expected_hash(
    keys: Keys<'_>,
    action: &RestoreAction,
    current: &Map<String, Value>,
    definition: &ObjectDefinition,
) -> Result<Assessment, MistWriteError> {
    let reversal = action.compensates_action_order.is_some();
    let name = &action.object_name;
    if reversal && action.outcome_unknown {
        return Ok(Assessment::Proceed);
    }
    let written = if reversal {
        action
            .written_configuration
            .as_ref()
            .and_then(|written| revealed(written, keys.vault))
    } else {
        None
    };
    if let Some(written) = written {
        // Only what was written has to agree: Mist echoes fields a payload never carried.
        let fields: Vec<String> = written.keys().cloned().collect();
        if equivalent(definition, &written, current, Some(&fields)) {
            return Ok(Assessment::Proceed);
        }
        if action.action == RestoreActionType::Update
            && already_written(keys.vault, action, current, definition)
        {
            return Ok(Assessment::AlreadyReversed);
        }
        return Err(refused(format!(
            "{name} changed after this plan was reviewed"
        )));
    }
    Err(refused(if reversal {
        format!(
            "{name} has no record of what the restore wrote, so its reversal cannot check for changes made since"
        )
    } else {
        format!("{name} was recreated after this plan was reviewed")
    }))
}

/// Whether a live object shares the namespace a created object's name must be unique in. Organization WLANs belong to
/// a WLAN template, and the same SSID in several templates is ordinary.
fn same_name_group(
    definition: &ObjectDefinition,
    configuration: &Map<String, Value>,
    item: &Map<String, Value>,
) -> bool {
    if definition.scope == guardian_core::registry::Scope::Org && definition.key == "wlans" {
        return configuration.get("template_id").unwrap_or(&Value::Null)
            == item.get("template_id").unwrap_or(&Value::Null);
    }
    true
}

type Listings = HashMap<(String, Option<String>), Vec<Map<String, Value>>>;

/// Refuse to create an object Mist already holds under a new UUID with the same name (`_refuse_name_collision`).
/// The name is read as stored: no name field is sensitive, so nothing is decrypted to read it. `deleted_before`
/// holds the ids the plan deletes ahead of this CREATE.
async fn refuse_name_collision<M: MistObjects>(
    writer: &M,
    organization: &Organization,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    listings: &mut Listings,
    deleted_before: &HashSet<&str>,
) -> Result<(), MistWriteError> {
    let configuration = bson_to_json(&action.protected_configuration);
    let Some(name) = explicit_name(&configuration, definition) else {
        return Ok(());
    };
    let scope = (definition.key.clone(), action.site_mist_id.clone());
    if !listings.contains_key(&scope) {
        let listed = writer
            .list_objects(
                definition,
                &organization.mist_org_id,
                action.site_mist_id.as_deref(),
            )
            .await?;
        listings.insert(scope.clone(), listed);
    }
    for item in &listings[&scope] {
        let id = item.get("id").and_then(Value::as_str);
        if id != Some(action.current_mist_id.as_str())
            && !id.is_some_and(|id| deleted_before.contains(id))
            && same_name_group(definition, &configuration, item)
            && explicit_name(item, definition).as_deref() == Some(name.as_str())
        {
            let then = if action.compensates_action_order.is_some() {
                "plan the compensation again"
            } else {
                "rebuild the plan"
            };
            return Err(refused(format!(
                "{}: a {} named '{name}' already exists in Mist; it may have been recreated manually. Rename or \
                 remove it, then {then}",
                action.object_name, definition.key
            )));
        }
    }
    Ok(())
}

/// Revalidate live state and record the pre-restore state of every target (`capture_safety_snapshot`). Objects under
/// a site the plan recreates are left for the write guard, which reads them at the new site right before the write.
pub async fn capture_safety_snapshot<M: MistObjects>(
    writer: &M,
    store: &Store,
    keys: Keys<'_>,
    organization: &Organization,
    operation: &RestoreOperation,
) -> anyhow::Result<Vec<SafetySnapshotEntry>> {
    let mut entries = Vec::new();
    let mut listings = Listings::new();
    let recreated = recreated_site_ids(&operation.actions);
    let deleted_at: HashMap<&str, i64> = operation
        .actions
        .iter()
        .filter(|action| action.action == RestoreActionType::Delete)
        .map(|action| (action.current_mist_id.as_str(), action.order))
        .collect();
    for action in &operation.actions {
        if action
            .site_mist_id
            .as_ref()
            .is_some_and(|site| recreated.contains(site))
        {
            continue;
        }
        let at = |error: MistWriteError| RefusedAction {
            order: action.order,
            error,
        };
        let definition = definition_of(action).map_err(at)?;
        let current = writer
            .get_current(
                definition,
                &action.current_mist_id,
                &organization.mist_org_id,
                action.site_mist_id.as_deref(),
            )
            .await
            .map_err(at)?;
        let reviewed = reviewed_version(store, keys, action, definition).await?;
        let checked = async {
            let verdict =
                assess_live_state_since(keys, action, current.as_ref(), reviewed.as_ref())?;
            // A reversal that finds its work already done is skipped at execution, so it creates nothing.
            if action.action == RestoreActionType::Create && verdict == Assessment::Proceed {
                let deleted_before: HashSet<&str> = deleted_at
                    .iter()
                    .filter(|(_, order)| **order < action.order)
                    .map(|(id, _)| *id)
                    .collect();
                refuse_name_collision(
                    writer,
                    organization,
                    action,
                    definition,
                    &mut listings,
                    &deleted_before,
                )
                .await?;
            }
            Ok::<_, MistWriteError>(())
        }
        .await;
        if let Err(error) = checked {
            log_preflight_diagnostics(store, keys, operation, action, current.as_ref()).await;
            return Err(at(error).into());
        }
        entries.push(
            build_snapshot_entry(
                store,
                keys,
                action,
                definition,
                current.as_ref(),
                &action.current_mist_id,
                action.site_mist_id.as_deref(),
            )
            .await?,
        );
    }
    Ok(entries)
}

/// The category of one `switch_mgmt` value, never the value.
fn category(value: Option<&Value>) -> &'static str {
    match value {
        None => "missing",
        Some(Value::Null) => "null",
        Some(Value::String(s)) if s.is_empty() => "empty-string",
        Some(Value::String(s)) if s.chars().all(|c| c == '*') => "masked-string",
        Some(Value::String(_)) => "nonempty-string",
        Some(Value::Bool(_)) => "bool",
        Some(Value::Number(n)) if n.is_f64() => "float",
        Some(Value::Number(_)) => "int",
        Some(Value::Array(_)) => "list",
        Some(Value::Object(_)) => "dict",
    }
}

/// Describe only fixed schema paths and value categories (`_switch_management_differences`).
pub fn switch_management_differences(before: Option<&Value>, after: Option<&Value>) -> Vec<String> {
    const FIELDS: &[&str] = &[
        "config_revert_timer",
        "root_password",
        "local_accounts",
        "protect_re",
        "tacacs",
        "radius",
        "dhcp_option_fqdn",
    ];
    let (Some(Value::Object(before)), Some(Value::Object(after))) = (before, after) else {
        return Vec::new();
    };
    let mut differences: Vec<String> = FIELDS
        .iter()
        .filter(|key| before.get(**key) != after.get(**key))
        .map(|key| {
            format!(
                "switch_mgmt.{key}:stored={},live={}",
                category(before.get(*key)),
                category(after.get(*key))
            )
        })
        .collect();
    if before
        .keys()
        .chain(after.keys())
        .filter(|key| !FIELDS.contains(&key.as_str()))
        .any(|key| before.get(key) != after.get(key))
    {
        differences.push("switch_mgmt.<other-field>:different".into());
    }
    differences
}

/// Log bounded, value-free evidence of why a preflight check refused, without replacing the refusal
/// (`_log_preflight_diagnostics`).
async fn log_preflight_diagnostics(
    store: &Store,
    keys: Keys<'_>,
    operation: &RestoreOperation,
    action: &RestoreAction,
    current: Option<&Map<String, Value>>,
) {
    let described = async {
        let definition = get_definition(action.scope.as_str(), &action.object_type);
        let ignored: &[String] = definition.map_or(&[], |d| &d.ignored_fields);
        let expected_by_plan = |configuration: Option<&Map<String, Value>>| {
            configuration.is_some_and(|configuration| match definition {
                Some(definition) => fingerprint_matches(
                    definition,
                    keys.hash,
                    action.expected_current_hash.as_deref(),
                    configuration,
                ),
                None => action
                    .expected_current_hash
                    .as_deref()
                    .is_some_and(|stored| {
                        keys.hash.matches(
                            stored,
                            &guardian_core::canonical::canonical_json(configuration, &[]),
                        )
                    }),
            })
        };
        let baseline = store
            .collection::<ObjectVersion>()
            .find_one(doc! {
                "logical_object_id": action.logical_object_id,
                "configuration_hash": action.expected_current_hash.as_deref(),
            })
            .await?;
        let stored = match &baseline {
            None => None,
            Some(baseline) => Some(bson_to_json(&reveal_configuration(
                &baseline.configuration,
                keys.vault,
            )?)),
        };
        let mut changed: Vec<&String> = match (&stored, current) {
            (Some(before), Some(after)) => before
                .keys()
                .chain(after.keys())
                .filter(|key| !ignored.contains(key))
                .filter(|key| match (before.get(*key), after.get(*key)) {
                    (Some(a), Some(b)) => !canonical_eq(a, b, ignored),
                    _ => true,
                })
                .collect(),
            _ => Vec::new(),
        };
        changed.sort();
        changed.dedup();
        // Only schema-shaped top-level keys; never user-named map keys, values or secret fingerprints.
        let fields: Vec<&str> = changed
            .iter()
            .take(DEBUG_MAX_FIELDS)
            .map(|key| {
                let identifier = key
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_')
                    && key.chars().all(|c| c.is_alphanumeric() || c == '_');
                if identifier && key.chars().count() <= DEBUG_MAX_FIELD_LENGTH {
                    key.as_str()
                } else {
                    "<custom-field>"
                }
            })
            .collect();
        tracing::warn!(
            operation = %operation.id,
            action = action.order,
            baseline_found = baseline.is_some(),
            baseline_hash_matches = expected_by_plan(stored.as_ref()),
            live_hash_matches = expected_by_plan(current),
            live_exists = current.is_some(),
            changed_field_count = changed.len(),
            changed_fields = ?fields,
            switch_mgmt_differences = ?switch_management_differences(
                stored.as_ref().and_then(|s| s.get("switch_mgmt")),
                current.and_then(|c| c.get("switch_mgmt")),
            ),
            "restore_preflight_debug"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if let Err(error) = described {
        tracing::warn!(
            operation = %operation.id,
            action = action.order,
            diagnostics_unavailable = %error_type(&error),
            "restore_preflight_debug"
        );
    }
}

fn error_type(error: &anyhow::Error) -> &'static str {
    if error.downcast_ref::<mongodb::error::Error>().is_some() {
        "PyMongoError"
    } else {
        "CredentialDecryptionError"
    }
}

/// The pre-write state one action is about to replace (`WriteCheck`). `recorded` means the entry was taken here and
/// must be added to the stored snapshot before the write; `skip` means a reversal has nothing left to write.
#[derive(Debug, Clone)]
pub struct WriteCheck {
    pub entry: SafetySnapshotEntry,
    pub recorded: bool,
    pub skip: bool,
}

/// Where one write lands once earlier recreations are applied, and the facts its check needs.
pub struct WriteTarget<'a> {
    pub object_id: &'a str,
    pub site_id: Option<&'a str>,
    pub entry: Option<&'a SafetySnapshotEntry>,
    pub deferred: bool,
    pub compensating: bool,
}

/// Refuse a write whose target drifted since the safety snapshot, or record a deferred entry
/// (`check_before_write`).
pub async fn check_before_write<M: MistObjects>(
    writer: &M,
    store: &Store,
    keys: Keys<'_>,
    organization: &Organization,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    target: WriteTarget<'_>,
) -> anyhow::Result<WriteCheck> {
    let name = &action.object_name;
    if target.entry.is_none() && !target.deferred {
        return Err(refused(format!("{name} has no pre-restore safety snapshot entry")).into());
    }
    if action.action == RestoreActionType::Create {
        return check_create(
            writer,
            store,
            keys,
            organization,
            action,
            definition,
            target,
        )
        .await;
    }
    let live = writer
        .get_current(
            definition,
            target.object_id,
            &organization.mist_org_id,
            target.site_id,
        )
        .await?;
    // A reversal compares the live read with what it would write; a mask Mist returns is not a difference.
    if target.compensating
        && assess_live_state(keys, action, live.as_ref())? == Assessment::AlreadyReversed
    {
        let entry = match target.entry {
            Some(entry) => entry.clone(),
            None => {
                build_snapshot_entry(
                    store,
                    keys,
                    action,
                    definition,
                    live.as_ref(),
                    target.object_id,
                    target.site_id,
                )
                .await?
            }
        };
        return Ok(WriteCheck {
            entry,
            recorded: target.entry.is_none(),
            skip: true,
        });
    }
    let Some(live) = live else {
        return Err(refused(format!("{name} no longer exists in Mist")).into());
    };
    let Some(entry) = target.entry else {
        let entry = build_snapshot_entry(
            store,
            keys,
            action,
            definition,
            Some(&live),
            target.object_id,
            target.site_id,
        )
        .await?;
        return Ok(WriteCheck {
            entry,
            recorded: true,
            skip: false,
        });
    };
    let unchanged = fingerprint_matches(
        definition,
        keys.hash,
        entry.configuration_hash.as_deref(),
        &live,
    ) || revealed(&entry.configuration, keys.vault)
        .is_some_and(|recorded| same_but_computed(keys, definition, &recorded, &live));
    if !unchanged {
        return Err(refused(format!(
            "{name} changed in Mist after the pre-restore safety snapshot"
        ))
        .into());
    }
    Ok(WriteCheck {
        entry: entry.clone(),
        recorded: false,
        skip: false,
    })
}

/// Record where a CREATE lands, and skip one whose unconfirmed delete never removed the object (`_check_create`).
async fn check_create<M: MistObjects>(
    writer: &M,
    store: &Store,
    keys: Keys<'_>,
    organization: &Organization,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    target: WriteTarget<'_>,
) -> anyhow::Result<WriteCheck> {
    let unconfirmed_reversal = target.compensating && action.outcome_unknown;
    if let Some(entry) = target.entry {
        return Ok(WriteCheck {
            entry: entry.clone(),
            recorded: false,
            skip: unconfirmed_reversal && entry.existed,
        });
    }
    // The inverse of a delete that may never have happened: the object still there must be found, so it is skipped
    // rather than created twice. Otherwise, under a site created moments ago nothing can exist yet.
    let current = if unconfirmed_reversal {
        writer
            .get_current(
                definition,
                target.object_id,
                &organization.mist_org_id,
                target.site_id,
            )
            .await?
    } else {
        None
    };
    let entry = build_snapshot_entry(
        store,
        keys,
        action,
        definition,
        current.as_ref(),
        target.object_id,
        target.site_id,
    )
    .await?;
    let skip = unconfirmed_reversal && entry.existed;
    Ok(WriteCheck {
        entry,
        recorded: true,
        skip,
    })
}
