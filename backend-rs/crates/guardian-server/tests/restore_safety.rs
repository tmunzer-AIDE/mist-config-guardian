//! What a restore checks in Mist before it writes: the safety snapshot (`test_restore_compensation.py`, its safety
//! snapshot section) and the write guard (`test_restore_write_guard.py`), ported case for case against an in-memory
//! Mist. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB, where stored versions are read.

use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use guardian_core::canonical::{HashKey, canonical_json, legacy_configuration_hash};
use guardian_core::capture::json_to_bson;
use guardian_core::fingerprint::{computed_fields, restore_fingerprint};
use guardian_core::registry::{ObjectDefinition, get_definition};
use guardian_core::secrets::{is_protected, protect_configuration};
use guardian_core::vault::Vault;
use guardian_server::mist_write::{MistObjects, MistWriteError};
use guardian_server::restore_safety::{
    Keys, WriteCheck, WriteTarget, assess_live_state, build_snapshot_entry, capture_safety_snapshot,
    check_before_write, switch_management_differences,
};
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{RestoreAction, RestoreOperation, SafetySnapshotEntry};
use guardian_store::documents::snapshot::ObjectVersion;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY: &str = "test-key";

fn vault() -> Vault {
    Vault::new(KEY)
}

fn hash() -> HashKey {
    HashKey::derive(KEY)
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn digest(definition: &ObjectDefinition, configuration: &Value) -> String {
    hash().hash(&canonical_json(
        configuration.as_object().unwrap(),
        &definition.ignored_fields,
    ))
}

fn wlans() -> &'static ObjectDefinition {
    get_definition("site", "wlans").unwrap()
}

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let name = format!("guardian_safety_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

fn organization() -> Organization {
    bson::from_document(doc! {
        "_id": ObjectId::new(), "mist_org_id": "org-1", "name": "Lab", "status": "verified",
        "encrypted_service_token": "v1:encrypted-value", "service_token_last_four": "alue",
    })
    .unwrap()
}

fn action(order: i64, kind: &str) -> RestoreAction {
    bson::from_document(doc! {
        "logical_object_id": ObjectId::new(), "source_version_id": ObjectId::new(), "baseline_version_id": Bson::Null,
        "order": order, "action": kind, "scope": "site", "object_type": "wlans",
        "object_name": format!("wlan-{order}"), "current_mist_id": format!("mist-{order}"), "site_mist_id": "site-a",
        "protected_configuration": { "name": format!("wlan-{order}") }, "expected_current_hash": Bson::Null,
        "resulting_mist_id": Bson::Null, "error": Bson::Null, "applied_hash": Bson::Null,
        "written_configuration": Bson::Null, "resulting_site_mist_id": Bson::Null,
    })
    .unwrap()
}

fn org_action(
    order: i64,
    kind: &str,
    object_type: &str,
    name: &str,
    mist_id: &str,
) -> RestoreAction {
    let mut action = action(order, kind);
    action.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    action.object_type = object_type.into();
    action.object_name = name.into();
    action.current_mist_id = mist_id.into();
    action.site_mist_id = None;
    action
}

fn operation(organization: &Organization, actions: Vec<RestoreAction>) -> RestoreOperation {
    let mut operation: RestoreOperation = bson::from_document(doc! {
        "_id": ObjectId::new(), "organization_id": organization.id, "requested_by": ObjectId::new(),
        "mode": "non_destructive", "baseline_snapshot_id": Bson::Null, "superseded_by": Bson::Null,
        "target_at": bson::DateTime::now(), "status": "running", "credential_actor": "admin@example.com",
        "encrypted_delegated_credential": Bson::Null, "delegated_credential_expires_at": Bson::Null,
        "started_at": Bson::Null, "completed_at": Bson::Null, "task_id": Bson::Null,
    })
    .unwrap();
    operation.actions = actions;
    operation
}

fn bson_of(value: &Value) -> Document {
    json_to_bson(value.as_object().unwrap()).unwrap()
}

/// Live state by Mist id, and listings by type and site; every read and listing is recorded.
type Listings = HashMap<(String, Option<String>), Vec<Map<String, Value>>>;

#[derive(Default)]
struct FakeMist {
    live: HashMap<String, Map<String, Value>>,
    listing: Listings,
    refuse_listing: bool,
    reads: Mutex<Vec<(String, Option<String>)>>,
    listed: Mutex<Vec<(String, Option<String>)>>,
}

impl FakeMist {
    fn with(live: &[(&str, Value)]) -> Self {
        Self {
            live: live
                .iter()
                .map(|(id, value)| (id.to_string(), map(value.clone())))
                .collect(),
            ..Default::default()
        }
    }

    fn listing(mut self, key: &str, site: Option<&str>, items: Vec<Value>) -> Self {
        self.listing.insert(
            (key.into(), site.map(str::to_string)),
            items.into_iter().map(map).collect(),
        );
        self
    }

    fn reads(&self) -> Vec<(String, Option<String>)> {
        self.reads.lock().unwrap().clone()
    }

    fn listed(&self) -> Vec<(String, Option<String>)> {
        self.listed.lock().unwrap().clone()
    }
}

impl MistObjects for FakeMist {
    async fn create(
        &self,
        _: &ObjectDefinition,
        _: &Map<String, Value>,
        _: &str,
        _: Option<&str>,
    ) -> Result<Map<String, Value>, MistWriteError> {
        unreachable!("nothing is written before the checks")
    }

    async fn get_current(
        &self,
        _: &ObjectDefinition,
        object_id: &str,
        _: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        self.reads
            .lock()
            .unwrap()
            .push((object_id.into(), site_id.map(str::to_string)));
        Ok(self.live.get(object_id).cloned())
    }

    async fn list_objects(
        &self,
        definition: &ObjectDefinition,
        _: &str,
        site_id: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, MistWriteError> {
        let key = (definition.key.clone(), site_id.map(str::to_string));
        self.listed.lock().unwrap().push(key.clone());
        if self.refuse_listing {
            return Err(MistWriteError {
                kind: guardian_server::mist_write::WriteErrorKind::Status,
                message: "Mist failed to list wlans (403)".into(),
                outcome_unknown: false,
                status_code: Some(403),
            });
        }
        Ok(self.listing.get(&key).cloned().unwrap_or_default())
    }

    async fn update(
        &self,
        _: &ObjectDefinition,
        _: &str,
        _: &Map<String, Value>,
        _: &str,
        _: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        unreachable!("nothing is written before the checks")
    }

    async fn delete(
        &self,
        _: &ObjectDefinition,
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> Result<(), MistWriteError> {
        unreachable!("nothing is written before the checks")
    }
}

async fn capture(
    store: &Store,
    mist: &FakeMist,
    organization: &Organization,
    actions: Vec<RestoreAction>,
) -> Result<Vec<SafetySnapshotEntry>, String> {
    let (vault, hash) = (vault(), hash());
    let keys = Keys {
        vault: &vault,
        hash: &hash,
    };
    let operation = operation(organization, actions);
    capture_safety_snapshot(mist, store, keys, organization, &operation)
        .await
        .map_err(|error| error.to_string())
}

fn corp() -> Value {
    json!({ "name": "Corp", "psk": "super-secret", "enabled": true })
}

fn guest() -> Value {
    json!({ "name": "Guest", "enabled": false })
}

/// Everything logged while `run` runs, as text.
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn record_logs() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    // Tests run on parallel threads. A thread that first reaches a log line while no subscriber is in scope can cache
    // "never" for it just as another thread installs its capture below, and that capture then misses the line. A
    // global subscriber that discards everything keeps every line's interest above "never"; the capture in scope
    // still receives the events of its own thread.
    static GLOBAL: std::sync::Once = std::sync::Once::new();
    GLOBAL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
    });
    let buffer: Arc<Mutex<Vec<u8>>> = Arc::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Logs(writer.clone()))
        .with_ansi(false)
        .finish();
    (buffer, tracing::subscriber::set_default(subscriber))
}

fn text(buffer: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8(buffer.lock().unwrap().clone()).unwrap()
}

// ------------------------------------------------------------- safety snapshot

#[test]
fn switch_management_debug_does_not_log_values_or_account_names() {
    let before = json!({ "root_password": "********", "local_accounts": { "private-user": { "password": "private-value" } } });
    let after = json!({ "root_password": "private-root-password", "radius": { "enabled": true }, "unknown-private-key": "private" });
    let details = switch_management_differences(Some(&before), Some(&after));
    assert!(
        details.contains(
            &"switch_mgmt.root_password:stored=masked-string,live=nonempty-string".into()
        )
    );
    assert!(details.contains(&"switch_mgmt.radius:stored=missing,live=dict".into()));
    assert!(details.contains(&"switch_mgmt.<other-field>:different".into()));
    assert!(!format!("{details:?}").contains("private"));
}

#[tokio::test]
async fn the_safety_snapshot_records_the_pre_restore_state() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let corp_hash = digest(wlans(), &corp());
    let mut update = action(1, "update");
    update.expected_current_hash = Some(corp_hash.clone());
    let mist = FakeMist::with(&[("mist-1", corp())]);
    let entries = capture(
        &store,
        &mist,
        &organization,
        vec![action(0, "create"), update],
    )
    .await
    .unwrap();
    assert_eq!(
        entries.iter().map(|e| e.existed).collect::<Vec<_>>(),
        [false, true]
    );
    assert!(entries[0].configuration.is_empty());
    assert_eq!(entries[1].configuration.get_str("name").unwrap(), "Corp");
    assert!(is_protected(entries[1].configuration.get("psk").unwrap()));
    assert!(!format!("{:?}", entries[1].configuration).contains("super-secret"));
    assert_eq!(
        entries[1].configuration_hash.as_deref(),
        Some(corp_hash.as_str())
    );
    assert_eq!(entries[0].configuration_hash, None);
    assert_eq!(entries[1].pre_version_id, None);
}

#[tokio::test]
async fn a_changed_or_deleted_live_object_aborts_before_any_write() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut stale = action(0, "update");
    stale.expected_current_hash = Some("stale-hash".into());
    let error = capture(
        &store,
        &FakeMist::with(&[("mist-0", corp())]),
        &organization,
        vec![stale.clone()],
    )
    .await
    .unwrap_err();
    assert_eq!(error, "wlan-0 changed after this plan was reviewed");
    let error = capture(&store, &FakeMist::default(), &organization, vec![stale])
        .await
        .unwrap_err();
    assert_eq!(error, "wlan-0 no longer exists");
}

#[test]
fn a_rotated_mist_read_only_url_does_not_invalidate_the_plan() {
    let (vault, hash) = (vault(), hash());
    let keys = Keys {
        vault: &vault,
        hash: &hash,
    };
    for (scope, object_type, field) in [
        ("site", "devices", "image1_url"),
        ("site", "maps", "url"),
        ("site", "settings", "watched_station_url"),
        ("site", "wlans", "portal_template_url"),
        ("org", "data", "msp_logo_url"),
        ("org", "nacportals", "portal_authorize_url"),
    ] {
        let definition = get_definition(scope, object_type).unwrap();
        let mut captured = json!({ "id": "object-1", "name": "Configuration" });
        captured[field] = json!("https://generated.example/first");
        let mut live = captured.clone();
        live[field] = json!("https://generated.example/second");
        let mut update = org_action(0, "update", object_type, "Configuration", "object-1");
        update.scope = bson::from_bson(Bson::String(scope.into())).unwrap();
        update.expected_current_hash = Some(digest(definition, &captured));
        assert!(assess_live_state(keys, &update, Some(&map(live.clone()))).is_ok());
        live["name"] = json!("Different configuration");
        let error = assess_live_state(keys, &update, Some(&map(live))).unwrap_err();
        assert_eq!(
            error.message,
            "Configuration changed after this plan was reviewed"
        );
    }
}

#[test]
fn a_recreated_site_group_is_reversed_although_mist_listed_a_site_in_it_since() {
    // The restore recreated the group, read it back with no site, then assigned a site to it: Mist now lists that
    // site under the group's computed `site_ids`, which the restore never wrote.
    let (vault, hash) = (vault(), hash());
    let keys = Keys {
        vault: &vault,
        hash: &hash,
    };
    let groups = get_definition("org", "sitegroups").unwrap();
    assert_eq!(computed_fields(groups), ["site_ids"]);
    let read_back = json!({ "id": "group-1", "name": "Stores", "site_ids": [] });
    let mut reversal = org_action(1, "delete", "sitegroups", "Stores", "group-1");
    reversal.compensates_action_order = Some(0);
    reversal.expected_current_hash = Some(restore_fingerprint(groups, &hash, &map(read_back)));
    let live = json!({ "id": "group-1", "name": "Stores", "site_ids": ["site-1"] });
    assert!(assess_live_state(keys, &reversal, Some(&map(live))).is_ok());
    // Its own configuration still counts.
    let renamed = json!({ "id": "group-1", "name": "Shops", "site_ids": ["site-1"] });
    let error = assess_live_state(keys, &reversal, Some(&map(renamed))).unwrap_err();
    assert_eq!(error.message, "Stores changed after this plan was reviewed");
    // A plan's own expectation, the collector's digest, still matches as before.
    let mut update = org_action(0, "update", "sitegroups", "Stores", "group-1");
    let captured = json!({ "id": "group-1", "name": "Stores", "site_ids": ["site-1"] });
    update.expected_current_hash = Some(digest(groups, &captured));
    assert!(assess_live_state(keys, &update, Some(&map(captured))).is_ok());
    // Other types have no computed field: the restore digest is the collector's.
    let wlan = json!({ "id": "wlan-1", "ssid": "Corp", "site_ids": ["site-1"] });
    assert!(computed_fields(wlans()).is_empty());
    assert_eq!(
        restore_fingerprint(wlans(), &hash, &map(wlan.clone())),
        digest(wlans(), &wlan)
    );
}

/// Store the version a plan's action was reviewed against, under the digest the plan expects.
async fn store_reviewed(
    store: &Store,
    organization: &Organization,
    action: &RestoreAction,
    definition: &ObjectDefinition,
    configuration: &Value,
) {
    let vault = vault();
    store
        .collection::<ObjectVersion>()
        .insert_one(
            bson::from_document::<ObjectVersion>(doc! {
                "_id": ObjectId::new(), "organization_id": organization.id,
                "logical_object_id": action.logical_object_id, "incarnation_id": ObjectId::new(),
                "snapshot_id": Bson::Null, "version": 1, "event": "updated",
                "configuration": protect_configuration(
                    &bson_of(configuration), &vault, &definition.sensitive_fields,
                ),
                "configuration_hash": action.expected_current_hash.clone().unwrap(),
                "actor": Bson::Null, "audit_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_site_group_mist_listed_another_site_in_since_review_is_still_restored() {
    // A site moved into the group after the plan was reviewed: Mist now lists it under the group's computed
    // `site_ids`, which no restore writes.
    let Some(store) = store().await else { return };
    let organization = organization();
    let groups = get_definition("org", "sitegroups").unwrap();
    let reviewed = json!({ "id": "group-1", "name": "Stores", "site_ids": ["site-1"] });
    let mut update = org_action(0, "update", "sitegroups", "Stores", "group-1");
    update.expected_current_hash = Some(digest(groups, &reviewed));
    store_reviewed(&store, &organization, &update, groups, &reviewed).await;
    let moved = json!({ "id": "group-1", "name": "Stores", "site_ids": ["site-1", "site-2"] });
    let entries = capture(
        &store,
        &FakeMist::with(&[("group-1", moved)]),
        &organization,
        vec![update.clone()],
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 1);
    // Its own configuration still counts.
    let renamed = json!({ "id": "group-1", "name": "Shops", "site_ids": ["site-1", "site-2"] });
    let error = capture(
        &store,
        &FakeMist::with(&[("group-1", renamed)]),
        &organization,
        vec![update.clone()],
    )
    .await
    .unwrap_err();
    assert_eq!(error, "Stores changed after this plan was reviewed");
    // Without the version reviewed nothing tells the computed field apart, so the change still stops the restore.
    let mut unknown = update;
    unknown.logical_object_id = ObjectId::new();
    let moved = json!({ "id": "group-1", "name": "Stores", "site_ids": ["site-1", "site-2"] });
    let error = capture(
        &store,
        &FakeMist::with(&[("group-1", moved)]),
        &organization,
        vec![unknown],
    )
    .await
    .unwrap_err();
    assert_eq!(error, "Stores changed after this plan was reviewed");
}

#[tokio::test]
async fn a_wlan_changed_since_review_is_refused_even_with_its_reviewed_version_stored() {
    // Only a type with computed fields looks at the version reviewed.
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut update = action(0, "update");
    update.expected_current_hash = Some(digest(wlans(), &corp()));
    store_reviewed(&store, &organization, &update, wlans(), &corp()).await;
    let mut live = corp();
    live["enabled"] = json!(false);
    let error = capture(
        &store,
        &FakeMist::with(&[("mist-0", live)]),
        &organization,
        vec![update],
    )
    .await
    .unwrap_err();
    assert_eq!(error, "wlan-0 changed after this plan was reviewed");
}

#[tokio::test]
async fn a_site_group_whose_computed_sites_changed_since_the_snapshot_is_still_written() {
    // An earlier write of the same restore moved a site into the group.
    let Some(store) = store().await else { return };
    let (vault, hash) = (vault(), hash());
    let keys = Keys {
        vault: &vault,
        hash: &hash,
    };
    let groups = get_definition("org", "sitegroups").unwrap();
    let update = org_action(0, "update", "sitegroups", "Stores", "group-1");
    let recorded = map(json!({ "id": "group-1", "name": "Stores", "site_ids": [] }));
    let entry = build_snapshot_entry(&store, keys, &update, groups, Some(&recorded), "group-1", None)
        .await
        .unwrap();
    let check = |live: Value| {
        let mist = FakeMist::with(&[("group-1", live)]);
        let (update, entry) = (update.clone(), entry.clone());
        let store = store.clone();
        async move {
            let (vault, hash) = (vault(), hash());
            check_before_write(
                &mist,
                &store,
                Keys {
                    vault: &vault,
                    hash: &hash,
                },
                &organization(),
                &update,
                groups,
                WriteTarget {
                    object_id: "group-1",
                    site_id: None,
                    entry: Some(&entry),
                    deferred: false,
                    compensating: false,
                },
            )
            .await
            .map(|check| check.skip)
            .map_err(|error| error.to_string())
        }
    };
    let moved = json!({ "id": "group-1", "name": "Stores", "site_ids": ["site-1"] });
    assert_eq!(check(moved).await, Ok(false));
    let renamed = json!({ "id": "group-1", "name": "Shops", "site_ids": ["site-1"] });
    assert_eq!(
        check(renamed).await,
        Err("Stores changed in Mist after the pre-restore safety snapshot".into())
    );
}

#[tokio::test]
async fn the_preflight_debug_reports_fields_without_values() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let vault = vault();
    let mut stored = corp();
    stored["modified_time"] = json!(1);
    let mut update = action(0, "update");
    update.expected_current_hash = Some(digest(wlans(), &stored));
    store
        .collection::<ObjectVersion>()
        .insert_one(
            bson::from_document::<ObjectVersion>(doc! {
                "_id": ObjectId::new(), "organization_id": organization.id,
                "logical_object_id": update.logical_object_id, "incarnation_id": ObjectId::new(),
                "snapshot_id": Bson::Null, "version": 1, "event": "updated",
                "configuration": protect_configuration(&bson_of(&stored), &vault, &["psk".to_string()]),
                "configuration_hash": update.expected_current_hash.clone().unwrap(),
                "actor": Bson::Null, "audit_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let mut live = stored.clone();
    live["psk"] = json!("another-secret");
    live["modified_time"] = json!(2);
    let (logs, guard) = record_logs();
    let error = capture(
        &store,
        &FakeMist::with(&[("mist-0", live)]),
        &organization,
        vec![update],
    )
    .await
    .unwrap_err();
    drop(guard);
    assert_eq!(error, "wlan-0 changed after this plan was reviewed");
    let logged = text(&logs);
    assert!(logged.contains("restore_preflight_debug"), "{logged}");
    assert!(
        logged.contains("baseline_hash_matches=true live_hash_matches=false"),
        "{logged}"
    );
    assert!(logged.contains("changed_fields=[\"psk\"]"), "{logged}");
    for secret in ["super-secret", "another-secret", "modified_time"] {
        assert!(!logged.contains(secret), "{logged}");
    }
}

#[tokio::test]
async fn the_compensation_capture_accepts_what_the_restore_wrote_and_nothing_else() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut revert = action(0, "update");
    revert.expected_current_hash = Some(digest(wlans(), &guest()));
    revert.compensates_action_order = Some(4);
    revert.protected_configuration = bson_of(&corp());
    let entries = capture(
        &store,
        &FakeMist::with(&[("mist-0", guest())]),
        &organization,
        vec![revert.clone()],
    )
    .await
    .unwrap();
    assert!(entries[0].existed);
    let mut changed = guest();
    changed["vlan"] = json!(30);
    let error = capture(
        &store,
        &FakeMist::with(&[("mist-0", changed)]),
        &organization,
        vec![revert],
    )
    .await
    .unwrap_err();
    assert_eq!(error, "wlan-0 changed after this plan was reviewed");
}

#[tokio::test]
async fn a_plan_whose_expected_hash_predates_the_key_still_validates_and_detects_drift() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut update = action(0, "update");
    update.expected_current_hash = Some(legacy_configuration_hash(&canonical_json(
        corp().as_object().unwrap(),
        &wlans().ignored_fields,
    )));
    let entries = capture(
        &store,
        &FakeMist::with(&[("mist-0", corp())]),
        &organization,
        vec![update.clone()],
    )
    .await
    .unwrap();
    assert!(entries[0].existed);
    let mut disabled = corp();
    disabled["enabled"] = json!(false);
    let error = capture(
        &store,
        &FakeMist::with(&[("mist-0", disabled)]),
        &organization,
        vec![update],
    )
    .await
    .unwrap_err();
    assert_eq!(error, "wlan-0 changed after this plan was reviewed");
}

#[tokio::test]
async fn an_entry_names_the_newest_live_version_and_takes_the_live_digest() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut update = action(0, "update");
    update.expected_current_hash = Some(digest(wlans(), &corp()));
    let version = |number: i32, deleted: bool| {
        bson::from_document::<ObjectVersion>(doc! {
            "_id": ObjectId::new(), "organization_id": organization.id,
            "logical_object_id": update.logical_object_id, "incarnation_id": ObjectId::new(),
            "snapshot_id": Bson::Null, "version": number, "event": "updated",
            "configuration": { "name": "Corp", "enabled": false }, "configuration_hash": "stale",
            "is_deleted": deleted, "actor": Bson::Null, "audit_id": Bson::Null,
        })
        .unwrap()
    };
    let (older, newest) = (version(1, false), version(2, false));
    let versions = store.collection::<ObjectVersion>();
    versions.insert_one(&older).await.unwrap();
    versions.insert_one(&newest).await.unwrap();
    let mist = FakeMist::with(&[("mist-0", corp())]);
    let entries = capture(&store, &mist, &organization, vec![update.clone()])
        .await
        .unwrap();
    assert_eq!(entries[0].configuration_hash, update.expected_current_hash);
    assert_eq!(entries[0].pre_version_id, Some(newest.id));
    // A tombstone names nothing to go back to.
    versions.insert_one(version(3, true)).await.unwrap();
    let entries = capture(&store, &mist, &organization, vec![update])
        .await
        .unwrap();
    assert_eq!(entries[0].pre_version_id, None);
}

#[tokio::test]
async fn the_capture_leaves_objects_under_a_site_this_plan_recreates_for_later() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let site = org_action(0, "create", "sites", "Lab", "site-old");
    let mut settings = action(1, "update");
    settings.object_type = "settings".into();
    settings.current_mist_id = "site-old:settings".into();
    settings.site_mist_id = Some("site-old".into());
    let mut wlan = action(2, "create");
    wlan.site_mist_id = Some("site-old".into());
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-old"),
        vec![json!({ "id": "manual-uuid", "name": "wlan-2" })],
    );
    let entries = capture(&store, &mist, &organization, vec![site, settings, wlan])
        .await
        .unwrap();
    assert_eq!(mist.reads(), [("site-old".to_string(), None)]);
    assert_eq!(mist.listed(), [("sites".to_string(), None)]);
    assert_eq!(entries.iter().map(|e| e.order).collect::<Vec<_>>(), [0]);
}

#[tokio::test]
async fn a_create_is_refused_when_mist_already_has_an_object_with_that_name() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-a"),
        vec![json!({ "id": "manual-uuid", "name": "wlan-0" })],
    );
    let error = capture(&store, &mist, &organization, vec![action(0, "create")])
        .await
        .unwrap_err();
    assert_eq!(
        error,
        "wlan-0: a wlans named 'wlan-0' already exists in Mist; it may have been recreated manually. Rename or \
         remove it, then rebuild the plan"
    );
    // A reversal is planned again, not rebuilt.
    let mut reversal = action(0, "create");
    reversal.compensates_action_order = Some(2);
    let error = capture(&store, &mist, &organization, vec![reversal])
        .await
        .unwrap_err();
    assert!(
        error.ends_with("then plan the compensation again"),
        "{error}"
    );
}

#[tokio::test]
async fn a_create_with_a_free_name_lists_its_scope_once() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-a"),
        vec![json!({ "id": "other", "name": "Guest" })],
    );
    let entries = capture(
        &store,
        &mist,
        &organization,
        vec![action(0, "create"), action(1, "create")],
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        mist.listed(),
        [("wlans".to_string(), Some("site-a".to_string()))]
    );
}

#[tokio::test]
async fn a_reversal_that_finds_its_object_still_present_is_not_a_collision() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut recreate = action(0, "create");
    recreate.outcome_unknown = true;
    let present = json!({ "id": "mist-0", "name": "wlan-0" });
    let mist = FakeMist::with(&[("mist-0", present.clone())]).listing(
        "wlans",
        Some("site-a"),
        vec![present],
    );
    capture(&store, &mist, &organization, vec![recreate])
        .await
        .unwrap();
    assert!(mist.listed().is_empty());
}

#[tokio::test]
async fn the_object_a_create_targets_is_not_its_own_collision() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-a"),
        vec![json!({ "id": "mist-0", "name": "wlan-0" })],
    );
    let entries = capture(&store, &mist, &organization, vec![action(0, "create")])
        .await
        .unwrap();
    assert_eq!(entries.iter().map(|e| e.order).collect::<Vec<_>>(), [0]);
}

/// An exact plan deleting the hand-made replacement (`manual-uuid`) and recreating the original under its name.
fn replacement_and_original(delete_first: bool) -> Vec<RestoreAction> {
    let replacement_value = json!({ "id": "manual-uuid", "name": "wlan-0" });
    let mut replacement = action(if delete_first { 0 } else { 1 }, "delete");
    replacement.current_mist_id = "manual-uuid".into();
    replacement.protected_configuration = doc! { "name": "wlan-0" };
    replacement.expected_current_hash = Some(digest(wlans(), &replacement_value));
    let mut original = action(if delete_first { 1 } else { 0 }, "create");
    original.current_mist_id = "original-uuid".into();
    original.object_name = "wlan-0".into();
    original.protected_configuration = doc! { "name": "wlan-0" };
    let mut actions = vec![replacement, original];
    actions.sort_by_key(|a| a.order);
    actions
}

#[tokio::test]
async fn a_create_collides_only_with_an_object_its_plan_does_not_delete_first() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let replacement = json!({ "id": "manual-uuid", "name": "wlan-0" });
    let mist = FakeMist::with(&[("manual-uuid", replacement.clone())]).listing(
        "wlans",
        Some("site-a"),
        vec![replacement],
    );
    let entries = capture(&store, &mist, &organization, replacement_and_original(true))
        .await
        .unwrap();
    assert_eq!(entries.iter().map(|e| e.order).collect::<Vec<_>>(), [0, 1]);
    // Created first, the object would briefly exist twice; Mist may refuse it or keep both.
    let error = capture(
        &store,
        &mist,
        &organization,
        replacement_and_original(false),
    )
    .await
    .unwrap_err();
    assert!(
        error.contains("named 'wlan-0' already exists in Mist"),
        "{error}"
    );
}

#[tokio::test]
async fn a_create_without_an_explicit_name_cannot_be_checked() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut unnamed = action(0, "create");
    unnamed.protected_configuration = doc! { "name": "   ", "enabled": true };
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-a"),
        vec![json!({ "id": "manual-uuid", "name": "   " })],
    );
    capture(&store, &mist, &organization, vec![unnamed])
        .await
        .unwrap();
    assert!(mist.listed().is_empty());
}

#[tokio::test]
async fn a_listing_mist_refuses_fails_the_preflight_without_its_values() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mist = FakeMist {
        refuse_listing: true,
        ..Default::default()
    };
    let (logs, guard) = record_logs();
    let error = capture(&store, &mist, &organization, vec![action(0, "create")])
        .await
        .unwrap_err();
    drop(guard);
    assert_eq!(error, "Mist failed to list wlans (403)");
    assert!(text(&logs).contains("restore_preflight_debug"));
}

#[tokio::test]
async fn the_name_check_reads_the_stored_name_without_decrypting() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut create = action(0, "create");
    create.protected_configuration =
        doc! { "name": "wlan-0", "psk": { "$encrypted": "not-a-ciphertext" } };
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-a"),
        vec![json!({ "id": "manual-uuid", "name": "wlan-0" })],
    );
    let error = capture(&store, &mist, &organization, vec![create])
        .await
        .unwrap_err();
    assert!(
        error.contains("named 'wlan-0' already exists in Mist"),
        "{error}"
    );
}

fn org_wlan(template_id: Option<&str>, order: i64) -> RestoreAction {
    let mut wlan = org_action(order, "create", "wlans", "Corp", &format!("mist-{order}"));
    wlan.protected_configuration = doc! { "ssid": "Corp" };
    if let Some(template_id) = template_id {
        wlan.protected_configuration
            .insert("template_id", template_id);
    }
    wlan
}

fn live_org_wlan(template_id: Option<&str>) -> Value {
    let mut item = json!({ "id": "manual-uuid", "ssid": "Corp" });
    if let Some(template_id) = template_id {
        item["template_id"] = json!(template_id);
    }
    item
}

#[tokio::test]
async fn an_org_wlan_collides_only_with_the_same_ssid_in_its_own_template() {
    let Some(store) = store().await else { return };
    let organization = organization();
    for (restored, live) in [
        (Some("template-a"), Some("template-b")),
        (None, Some("template-a")),
        (Some("template-a"), None),
    ] {
        let mist = FakeMist::default().listing("wlans", None, vec![live_org_wlan(live)]);
        let entries = capture(&store, &mist, &organization, vec![org_wlan(restored, 0)])
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(mist.listed(), [("wlans".to_string(), None)]);
    }
    for template in [Some("template-a"), None] {
        let mist = FakeMist::default().listing("wlans", None, vec![live_org_wlan(template)]);
        let error = capture(&store, &mist, &organization, vec![org_wlan(template, 0)])
            .await
            .unwrap_err();
        assert_eq!(
            error,
            "Corp: a wlans named 'Corp' already exists in Mist; it may have been recreated manually. Rename or \
             remove it, then rebuild the plan"
        );
    }
    let mist = FakeMist::default().listing("wlans", None, vec![live_org_wlan(Some("template-c"))]);
    let entries = capture(
        &store,
        &mist,
        &organization,
        vec![
            org_wlan(Some("template-a"), 0),
            org_wlan(Some("template-b"), 1),
        ],
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(mist.listed(), [("wlans".to_string(), None)]);
}

#[tokio::test]
async fn a_site_wlan_collides_whatever_template_id_it_carries() {
    let Some(store) = store().await else { return };
    let organization = organization();
    let mut create = action(0, "create");
    create.protected_configuration = doc! { "name": "wlan-0", "template_id": "template-a" };
    let mist = FakeMist::default().listing(
        "wlans",
        Some("site-a"),
        vec![json!({ "id": "manual-uuid", "name": "wlan-0", "template_id": "template-b" })],
    );
    let error = capture(&store, &mist, &organization, vec![create])
        .await
        .unwrap_err();
    assert!(
        error.contains("named 'wlan-0' already exists in Mist"),
        "{error}"
    );
}

// ----------------------------------------------------------------- write guard

fn guard_action(kind: &str) -> RestoreAction {
    let mut action = action(0, kind);
    action.object_name = "Corp".into();
    action.protected_configuration = doc! { "name": "Corp" };
    action
}

fn entry(action: &RestoreAction, live: &Value) -> SafetySnapshotEntry {
    SafetySnapshotEntry {
        logical_object_id: action.logical_object_id,
        order: action.order,
        action: action.action,
        scope: action.scope,
        object_type: action.object_type.clone(),
        object_name: action.object_name.clone(),
        mist_object_id: action.current_mist_id.clone(),
        site_mist_id: action.site_mist_id.clone(),
        existed: true,
        configuration: bson_of(live),
        configuration_hash: Some(digest(wlans(), live)),
        pre_version_id: None,
    }
}

#[derive(Default)]
struct Guarded<'a> {
    site_id: Option<&'a str>,
    entry: Option<SafetySnapshotEntry>,
    deferred: bool,
    compensating: bool,
}

async fn check(
    store: &Store,
    mist: &FakeMist,
    action: &RestoreAction,
    guarded: Guarded<'_>,
) -> Result<WriteCheck, String> {
    let (vault, hash) = (vault(), hash());
    let definition = get_definition("site", &action.object_type).unwrap();
    check_before_write(
        mist,
        store,
        Keys {
            vault: &vault,
            hash: &hash,
        },
        &organization(),
        action,
        definition,
        WriteTarget {
            object_id: &action.current_mist_id,
            site_id: guarded.site_id.or(action.site_mist_id.as_deref()),
            entry: guarded.entry.as_ref(),
            deferred: guarded.deferred,
            compensating: guarded.compensating,
        },
    )
    .await
    .map_err(|error| error.to_string())
}

#[tokio::test]
async fn an_update_proceeds_only_while_live_state_still_matches_the_snapshot() {
    let Some(store) = store().await else { return };
    let update = guard_action("update");
    let snapshot = json!({ "name": "Corp", "enabled": true, "modified_time": 1 });
    let mist = FakeMist::with(&[(
        "mist-0",
        json!({ "name": "Corp", "enabled": true, "modified_time": 2 }),
    )]);
    let checked = check(
        &store,
        &mist,
        &update,
        Guarded {
            entry: Some(entry(&update, &snapshot)),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!checked.recorded && !checked.skip);
    assert_eq!(
        mist.reads(),
        [("mist-0".to_string(), Some("site-a".to_string()))]
    );
    let mist = FakeMist::with(&[("mist-0", json!({ "name": "Corp", "enabled": false }))]);
    let error = check(
        &store,
        &mist,
        &update,
        Guarded {
            entry: Some(entry(&update, &snapshot)),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        "Corp changed in Mist after the pre-restore safety snapshot"
    );
}

#[tokio::test]
async fn a_delete_of_an_object_that_is_already_gone_is_refused() {
    let Some(store) = store().await else { return };
    let delete = guard_action("delete");
    let error = check(
        &store,
        &FakeMist::default(),
        &delete,
        Guarded {
            entry: Some(entry(&delete, &json!({ "name": "Corp" }))),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error, "Corp no longer exists in Mist");
}

#[tokio::test]
async fn an_action_without_a_snapshot_entry_is_refused() {
    let Some(store) = store().await else { return };
    let mist = FakeMist::with(&[("mist-0", json!({ "name": "Corp" }))]);
    let error = check(&store, &mist, &guard_action("update"), Guarded::default())
        .await
        .unwrap_err();
    assert_eq!(error, "Corp has no pre-restore safety snapshot entry");
    assert!(mist.reads().is_empty());
}

#[tokio::test]
async fn a_drift_error_names_the_object_but_never_its_configuration() {
    let Some(store) = store().await else { return };
    let update = guard_action("update");
    let mist = FakeMist::with(&[("mist-0", json!({ "name": "Corp", "psk": "rotated-secret" }))]);
    let error = check(
        &store,
        &mist,
        &update,
        Guarded {
            entry: Some(entry(
                &update,
                &json!({ "name": "Corp", "psk": "stored-secret" }),
            )),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(error.contains("Corp"));
    assert!(!error.contains("secret"));
}

#[tokio::test]
async fn settings_under_a_recreated_site_are_read_at_the_new_site_and_recorded() {
    let Some(store) = store().await else { return };
    let mut settings = guard_action("update");
    settings.object_type = "settings".into();
    settings.current_mist_id = "site-old:settings".into();
    settings.site_mist_id = Some("site-old".into());
    let mist = FakeMist::with(&[("site-old:settings", json!({ "vlan": 1 }))]);
    let checked = check(
        &store,
        &mist,
        &settings,
        Guarded {
            site_id: Some("site-new"),
            deferred: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        mist.reads(),
        [(
            "site-old:settings".to_string(),
            Some("site-new".to_string())
        )]
    );
    assert!(checked.recorded && checked.entry.existed && !checked.skip);
    assert_eq!(checked.entry.site_mist_id.as_deref(), Some("site-new"));
    assert_eq!(checked.entry.mist_object_id, "site-old:settings");
    assert_eq!(checked.entry.configuration, doc! { "vlan": 1 });
}

#[tokio::test]
async fn a_create_under_a_recreated_site_records_absence_without_reading() {
    let Some(store) = store().await else { return };
    let mut create = guard_action("create");
    create.site_mist_id = Some("site-old".into());
    let mist = FakeMist::default();
    let checked = check(
        &store,
        &mist,
        &create,
        Guarded {
            site_id: Some("site-new"),
            deferred: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(mist.reads().is_empty());
    assert!(checked.recorded && !checked.entry.existed && !checked.skip);
    // A create the snapshot already covers is taken as it is.
    let covered = entry(&create, &json!({ "name": "Corp" }));
    let checked = check(
        &store,
        &mist,
        &create,
        Guarded {
            entry: Some(covered),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!checked.recorded && !checked.skip);
}

#[tokio::test]
async fn an_unconfirmed_create_under_a_deferred_site_still_looks_for_the_object() {
    let Some(store) = store().await else { return };
    let mut create = guard_action("create");
    create.site_mist_id = Some("site-old".into());
    create.outcome_unknown = true;
    let mist = FakeMist::with(&[("mist-0", json!({ "name": "Corp" }))]);
    let checked = check(
        &store,
        &mist,
        &create,
        Guarded {
            deferred: true,
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        mist.reads(),
        [("mist-0".to_string(), Some("site-old".to_string()))]
    );
    assert!(checked.recorded && checked.entry.existed && checked.skip);
    // Gone, it is created again.
    let checked = check(
        &store,
        &FakeMist::default(),
        &create,
        Guarded {
            deferred: true,
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(checked.recorded && !checked.entry.existed && !checked.skip);
}

fn reversal(kind: &str, expected: Option<String>, payload: Value) -> RestoreAction {
    let mut action = guard_action(kind);
    action.compensates_action_order = Some(3);
    action.expected_current_hash = expected;
    action.protected_configuration = bson_of(&payload);
    action
}

#[tokio::test]
async fn a_reversal_refuses_to_overwrite_a_fix_made_after_the_restore() {
    let Some(store) = store().await else { return };
    let written = json!({ "name": "Corp", "enabled": true });
    let undo = reversal(
        "update",
        Some(digest(wlans(), &written)),
        json!({ "name": "Corp", "enabled": false }),
    );
    let mist = FakeMist::with(&[(
        "mist-0",
        json!({ "name": "Corp", "enabled": true, "vlan": 9 }),
    )]);
    let error = check(
        &store,
        &mist,
        &undo,
        Guarded {
            entry: Some(entry(&undo, &written)),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error, "Corp changed after this plan was reviewed");
}

#[tokio::test]
async fn a_reversal_skips_an_object_already_back_in_its_earlier_state() {
    let Some(store) = store().await else { return };
    let earlier = json!({ "name": "Corp", "enabled": false });
    let undo = reversal("update", Some("applied-hash".into()), earlier.clone());
    let mist = FakeMist::with(&[("mist-0", earlier.clone())]);
    let checked = check(
        &store,
        &mist,
        &undo,
        Guarded {
            entry: Some(entry(&undo, &earlier)),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(checked.skip && !checked.recorded);
    // Under a recreated site, the skipped reversal still records where it found the object.
    let checked = check(
        &store,
        &mist,
        &undo,
        Guarded {
            deferred: true,
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(checked.skip && checked.recorded && checked.entry.existed);
}

#[tokio::test]
async fn a_reversal_behind_a_masked_secret_skips_only_when_the_rest_agrees() {
    let Some(store) = store().await else { return };
    let earlier = json!({ "name": "Corp", "enabled": false, "psk": "correct-horse" });
    let undo = reversal("update", Some("applied-hash".into()), earlier);
    let live = json!({ "name": "Corp", "enabled": false, "psk": "********", "modified_time": 4 });
    let checked = check(
        &store,
        &FakeMist::with(&[("mist-0", live.clone())]),
        &undo,
        Guarded {
            entry: Some(entry(&undo, &live)),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(checked.skip);
    let live = json!({ "name": "Corp", "enabled": true, "psk": "********" });
    let error = check(
        &store,
        &FakeMist::with(&[("mist-0", live.clone())]),
        &undo,
        Guarded {
            entry: Some(entry(&undo, &live)),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error, "Corp changed after this plan was reviewed");
}

#[tokio::test]
async fn a_reversal_skips_deleting_an_object_already_gone_and_recreating_one_never_removed() {
    let Some(store) = store().await else { return };
    let undo = reversal("delete", Some("applied-hash".into()), json!({}));
    let corp_entry = entry(&undo, &json!({ "name": "Corp" }));
    let checked = check(
        &store,
        &FakeMist::default(),
        &undo,
        Guarded {
            entry: Some(corp_entry.clone()),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(checked.skip);
    let mut recreate = reversal("create", None, json!({ "name": "Corp" }));
    recreate.outcome_unknown = true;
    let checked = check(
        &store,
        &FakeMist::default(),
        &recreate,
        Guarded {
            entry: Some(corp_entry.clone()),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(checked.skip);
    // Outside a compensation the same create is not skipped.
    let checked = check(
        &store,
        &FakeMist::default(),
        &recreate,
        Guarded {
            entry: Some(corp_entry),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!checked.skip);
}

#[tokio::test]
async fn the_reversal_of_an_unconfirmed_update_needs_no_expected_state_but_still_its_snapshot() {
    let Some(store) = store().await else { return };
    let mut undo = reversal("update", None, json!({ "name": "Corp", "enabled": false }));
    undo.outcome_unknown = true;
    let snapshot = json!({ "name": "Corp", "enabled": true });
    let checked = check(
        &store,
        &FakeMist::with(&[("mist-0", snapshot.clone())]),
        &undo,
        Guarded {
            entry: Some(entry(&undo, &snapshot)),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!checked.skip);
    let error = check(
        &store,
        &FakeMist::with(&[(
            "mist-0",
            json!({ "name": "Corp", "enabled": true, "vlan": 9 }),
        )]),
        &undo,
        Guarded {
            entry: Some(entry(&undo, &snapshot)),
            compensating: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        "Corp changed in Mist after the pre-restore safety snapshot"
    );
}

// ------------------------------------------------------- live-state judgement

#[test]
fn a_reversal_without_an_expected_hash_is_held_to_what_the_restore_wrote() {
    let (vault, hash) = (vault(), hash());
    let keys = Keys {
        vault: &vault,
        hash: &hash,
    };
    let written = json!({ "name": "Corp", "psk": "written-secret" });
    let mut undo = reversal("update", None, json!({ "name": "Corp", "enabled": false }));
    undo.written_configuration = Some(protect_configuration(
        &bson_of(&written),
        &vault,
        &wlans().sensitive_fields,
    ));
    let live = |value: Value| map(value);
    // What was written still shows, the mask and echoed fields aside.
    assert_eq!(
        assess_live_state(
            keys,
            &undo,
            Some(&live(json!({ "name": "Corp", "psk": "****", "vlan": 1 })))
        )
        .unwrap(),
        guardian_server::restore_safety::Assessment::Proceed
    );
    // Already where the reversal leaves it.
    assert_eq!(
        assess_live_state(
            keys,
            &undo,
            Some(&live(json!({ "name": "Corp", "enabled": false })))
        )
        .unwrap(),
        guardian_server::restore_safety::Assessment::AlreadyReversed
    );
    assert_eq!(
        assess_live_state(keys, &undo, Some(&live(json!({ "name": "Other" }))))
            .unwrap_err()
            .message,
        "Corp changed after this plan was reviewed"
    );
    // A written payload that no longer decrypts proves nothing.
    undo.written_configuration = Some(doc! { "psk": { "$encrypted": "not-a-ciphertext" } });
    assert_eq!(
        assess_live_state(keys, &undo, Some(&live(json!({ "name": "Corp" }))))
            .unwrap_err()
            .message,
        "Corp has no record of what the restore wrote, so its reversal cannot check for changes made since"
    );
    undo.written_configuration = None;
    assert!(assess_live_state(keys, &undo, Some(&live(json!({ "name": "Corp" })))).is_err());
    // A restore, not a reversal, with nothing to expect: the object came back.
    let mut update = guard_action("update");
    update.expected_current_hash = None;
    assert_eq!(
        assess_live_state(keys, &update, Some(&live(json!({ "name": "Corp" }))))
            .unwrap_err()
            .message,
        "Corp was recreated after this plan was reviewed"
    );
    let create = guard_action("create");
    assert_eq!(
        assess_live_state(keys, &create, Some(&live(json!({ "name": "Corp" }))))
            .unwrap_err()
            .message,
        "Corp was recreated after this plan was reviewed"
    );
    // An unsupported type is judged by nothing.
    let mut odd = guard_action("update");
    odd.object_type = "unknown".into();
    assert_eq!(
        assess_live_state(keys, &odd, None).unwrap_err().message,
        "Unsupported restore type: site:unknown"
    );
}

#[test]
fn only_a_reversal_of_an_update_takes_matching_live_state_as_already_reversed() {
    let (vault, hash) = (vault(), hash());
    let keys = Keys {
        vault: &vault,
        hash: &hash,
    };
    let live = map(json!({ "name": "Corp" }));
    // A restore whose object already holds what it would write still changed since the review.
    let mut update = guard_action("update");
    update.expected_current_hash = Some("v2:something-else".into());
    assert_eq!(
        assess_live_state(keys, &update, Some(&live))
            .unwrap_err()
            .message,
        "Corp changed after this plan was reviewed"
    );
    // So does the reversal of a delete: only an update is compared with its payload.
    let delete = reversal(
        "delete",
        Some("v2:something-else".into()),
        json!({ "name": "Corp" }),
    );
    assert_eq!(
        assess_live_state(keys, &delete, Some(&live))
            .unwrap_err()
            .message,
        "Corp changed after this plan was reviewed"
    );
    // A restore never consults what an earlier run wrote.
    let mut update = guard_action("update");
    update.expected_current_hash = None;
    update.written_configuration = Some(doc! { "name": "Corp" });
    assert_eq!(
        assess_live_state(keys, &update, Some(&live))
            .unwrap_err()
            .message,
        "Corp was recreated after this plan was reviewed"
    );
}

#[test]
fn only_a_recreated_site_defers_the_objects_under_it() {
    let network = org_action(0, "create", "networks", "Corp", "site-a");
    let site = org_action(1, "create", "sites", "Lab", "site-b");
    let updated_site = org_action(2, "update", "sites", "Branch", "site-c");
    assert_eq!(
        guardian_server::restore_safety::recreated_site_ids(&[network, site, updated_site]),
        std::collections::HashSet::from(["site-b".to_string()])
    );
}
