//! The restore executor against an in-memory Mist and a real MongoDB (`test_restore_verification.py`, its execution
//! section, and `test_restore_executor_mongo.py`, ported). Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a
//! reachable MongoDB.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use futures_util::TryStreamExt as _;
use futures_util::future::BoxFuture;
use guardian_core::canonical::{HashKey, canonical_json};
use guardian_core::fingerprint::restore_fingerprint;
use guardian_core::registry::{ObjectDefinition, get_definition};
use guardian_core::secrets::reveal_configuration;
use guardian_core::vault::{Vault, restore_context};
use guardian_server::mist_write::{Assignment, MistObjects, MistWriteError, WriteErrorKind};
use guardian_server::restore_executor::{
    Applied, ExecutionError, Executor, MistOpener, RestoreNotices, VerificationCheck,
    VerificationResult, Verify, insert_next_version, is_default_wxlan_rule,
};
use guardian_server::restores::{ANOTHER_RESTORE_RUNNING, acquire_lease};
use guardian_store::Store;
use guardian_store::documents::organization::{MistCloudRegion, Organization};
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionStatus, RestoreBundleRecord, RestoreLease, RestoreOperation,
    RestoreOperationStateRecord, RestoreStatus, SafetySnapshotEntry, SideContentStepRecord,
};
use guardian_store::documents::side_content::SideContentBlob;
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectIncarnation, ObjectVersion, VersionEvent,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY: &str = "test-key";
const TOKEN: &str = "delegated-token";

fn vault() -> Vault {
    Vault::new(KEY)
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn digest(definition: &ObjectDefinition, configuration: &Value) -> String {
    HashKey::derive(KEY).hash(&canonical_json(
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
    let name = format!("guardian_executor_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

// ------------------------------------------------------------------------------------------------ Mist

type Hook = Arc<dyn Fn(&'static str) -> BoxFuture<'static, ()> + Send + Sync>;

/// A piece of side content the fake was given: slot, object, site, content type and bytes.
type SideWrite = (String, String, Option<String>, String, Vec<u8>);

/// A Mist whose reads reflect its own writes. Settings are a singleton at their site, so they are found by site.
#[derive(Default)]
struct MistState {
    objects: HashMap<String, Map<String, Value>>,
    settings: HashMap<String, Map<String, Value>>,
    writes: Vec<(String, String)>,
    reads: Vec<(String, Option<String>)>,
    created_id: Option<String>,
    no_id_on_create: bool,
    forget_updates: bool,
    keep_deletes: bool,
    update_error: Option<MistWriteError>,
    /// Site WxLAN rules by id, with the default one Mist creates with each new site.
    site_rules: Vec<String>,
    /// A read of this object fails.
    read_error: Option<(String, MistWriteError)>,
    /// Unassigned devices by MAC, which an assignment puts on a site.
    inventory: HashMap<String, Map<String, Value>>,
    assign_refusal: Option<String>,
    assign_error: Option<MistWriteError>,
    /// Side content written: slot, object, site, content type and bytes.
    side_content: Vec<SideWrite>,
    side_content_error: Option<MistWriteError>,
    opened: usize,
    closed: usize,
}

#[derive(Clone, Default)]
struct Mist {
    state: Arc<Mutex<MistState>>,
    /// Runs after each write: what another writer does meanwhile.
    after_write: Option<Hook>,
}

impl Mist {
    fn sessions(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap();
        (state.opened, state.closed)
    }

    fn writes(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().writes.clone()
    }

    fn get(&self, id: &str) -> Option<Map<String, Value>> {
        self.state.lock().unwrap().objects.get(id).cloned()
    }

    async fn wrote(&self, kind: &'static str) {
        if let Some(hook) = &self.after_write {
            hook(kind).await;
        }
    }
}

impl MistObjects for Mist {
    async fn create(
        &self,
        definition: &ObjectDefinition,
        configuration: &Map<String, Value>,
        org_id: &str,
        site_id: Option<&str>,
    ) -> Result<Map<String, Value>, MistWriteError> {
        let created = {
            let mut state = self.state.lock().unwrap();
            let name = configuration
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            state.writes.push(("create".into(), name));
            let id = if definition.key == "wxrules" {
                format!("rule-{}", state.site_rules.len())
            } else {
                state
                    .created_id
                    .clone()
                    .unwrap_or_else(|| "new-uuid".into())
            };
            let mut created = configuration.clone();
            created.insert("id".into(), json!(id));
            if definition.key == "wxrules" {
                created.insert("site_id".into(), json!(site_id));
                state.site_rules.push(id.clone());
            }
            if definition.key == "sites" {
                created.insert("org_id".into(), json!(org_id));
                state
                    .settings
                    .insert(id.clone(), map(json!({ "site_id": id, "org_id": org_id })));
                // As Mist does: every new site comes with a default WxLAN rule.
                let rule = format!("{id}-default-rule");
                state.objects.insert(
                    rule.clone(),
                    map(json!({
                        "id": rule, "site_id": id, "org_id": org_id, "order": -1, "action": "allow",
                        "dst_allow_wxtags": [], "enabled": true,
                    })),
                );
                state.site_rules.push(rule);
            }
            state.objects.insert(id.clone(), created.clone());
            if state.no_id_on_create {
                created.remove("id");
            }
            created
        };
        self.wrote("create").await;
        Ok(created)
    }

    async fn get_current(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        _: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        let mut state = self.state.lock().unwrap();
        state
            .reads
            .push((object_id.into(), site_id.map(str::to_string)));
        if let Some((failing, error)) = &state.read_error
            && failing == object_id
        {
            return Err(error.clone());
        }
        Ok(if definition.key == "settings" {
            state.settings.get(site_id.unwrap_or_default()).cloned()
        } else {
            state.objects.get(object_id).cloned()
        })
    }

    async fn list_objects(
        &self,
        definition: &ObjectDefinition,
        _: &str,
        site_id: Option<&str>,
    ) -> Result<Vec<Map<String, Value>>, MistWriteError> {
        // Only site WxLAN rules are listed, whatever the type asked for, so a check of the type is seen; nothing
        // else in this Mist carries the name of an object a plan creates.
        let _ = definition;
        let state = self.state.lock().unwrap();
        Ok(state
            .site_rules
            .iter()
            .filter_map(|id| state.objects.get(id))
            .filter(|rule| rule.get("site_id").and_then(Value::as_str) == site_id)
            .cloned()
            .collect())
    }

    async fn update(
        &self,
        definition: &ObjectDefinition,
        object_id: &str,
        configuration: &Map<String, Value>,
        _: &str,
        site_id: Option<&str>,
    ) -> Result<Option<Map<String, Value>>, MistWriteError> {
        {
            let mut state = self.state.lock().unwrap();
            state.writes.push(("update".into(), object_id.into()));
            if let Some(error) = state.update_error.clone() {
                return Err(error);
            }
            if !state.forget_updates {
                // As Mist does: a PUT merges by top-level key, and only null removes a field.
                let site = site_id.unwrap_or_default().to_string();
                let settings = definition.key == "settings";
                let mut stored = if settings {
                    state.settings.get(&site).cloned()
                } else {
                    state.objects.get(object_id).cloned()
                }
                .unwrap_or_default();
                for (key, value) in configuration {
                    if value.is_null() {
                        stored.remove(key);
                    } else {
                        stored.insert(key.clone(), value.clone());
                    }
                }
                if settings {
                    stored.insert("site_id".into(), json!(site));
                    state.settings.insert(site, stored);
                } else {
                    stored.insert("id".into(), json!(object_id));
                    state.objects.insert(object_id.into(), stored);
                }
            }
        }
        self.wrote("update").await;
        Ok(Some(configuration.clone()))
    }

    async fn delete(
        &self,
        _: &ObjectDefinition,
        object_id: &str,
        _: &str,
        _: Option<&str>,
    ) -> Result<(), MistWriteError> {
        {
            let mut state = self.state.lock().unwrap();
            state.writes.push(("delete".into(), object_id.into()));
            if !state.keep_deletes {
                state.objects.remove(object_id);
            }
        }
        self.wrote("delete").await;
        Ok(())
    }

    async fn assign_to_site(
        &self,
        _: &str,
        site_id: &str,
        mac: &str,
    ) -> Result<Assignment, MistWriteError> {
        let mut state = self.state.lock().unwrap();
        state
            .writes
            .push(("assign".into(), format!("{mac}@{site_id}")));
        if let Some(error) = state.assign_error.clone() {
            return Err(error);
        }
        if let Some(reason) = state.assign_refusal.clone() {
            return Ok(Assignment::Refused(reason));
        }
        let Some(mut device) = state.inventory.remove(mac) else {
            return Ok(Assignment::Refused("not in the inventory".into()));
        };
        device.insert("site_id".into(), json!(site_id));
        let id = device["id"].as_str().unwrap().to_string();
        state.objects.insert(id, device);
        Ok(Assignment::Assigned)
    }

    async fn write_side_content(
        &self,
        slot: &'static guardian_server::side_content::Slot,
        object_id: &str,
        _: &str,
        site_id: Option<&str>,
        content_type: &str,
        data: &[u8],
    ) -> Result<(), MistWriteError> {
        let mut state = self.state.lock().unwrap();
        state
            .writes
            .push((format!("side:{}", slot.name), object_id.to_string()));
        if let Some(error) = state.side_content_error.clone() {
            return Err(error);
        }
        state.side_content.push((
            slot.name.to_string(),
            object_id.to_string(),
            site_id.map(str::to_string),
            content_type.to_string(),
            data.to_vec(),
        ));
        Ok(())
    }
}

struct Opener(Mist);

impl MistOpener for Opener {
    type Client = Mist;

    fn open(&self, credential: &str, _: MistCloudRegion) -> Result<Mist, MistWriteError> {
        assert_eq!(credential, TOKEN);
        self.0.state.lock().unwrap().opened += 1;
        Ok(self.0.clone())
    }

    async fn close(&self, client: Mist) {
        client.state.lock().unwrap().closed += 1;
    }
}

// ------------------------------------------------------------------------------ verifier and notices

/// The ids a run replaced and the orders it wrote, as the verifier was handed them.
type Seen = (HashMap<String, String>, Vec<i64>);

#[derive(Default)]
struct StubVerifier {
    failing: bool,
    /// Failed checks to report instead of the default one.
    checks: Vec<VerificationCheck>,
    /// Close the run as the janitor would, then fail: an error after another writer took the run over.
    janitor: Option<(Store, ObjectId)>,
    seen: Mutex<Option<Seen>>,
}

impl Verify for StubVerifier {
    async fn verify<M: MistObjects>(
        &self,
        _: &M,
        _: &Organization,
        _: &RestoreOperation,
        applied: &Applied,
    ) -> anyhow::Result<VerificationResult> {
        let mut orders: Vec<i64> = applied.payloads.keys().copied().collect();
        orders.sort();
        *self.seen.lock().unwrap() = Some((applied.id_map.clone(), orders));
        if let Some((store, id)) = &self.janitor {
            store
                .collection::<RestoreOperation>()
                .update_one(
                    doc! { "_id": id },
                    doc! { "$set": { "status": "compensation_available", "preflight_errors": ["closed by the janitor"] } },
                )
                .await?;
            anyhow::bail!("verification crashed");
        }
        let checks = if !self.checks.is_empty() {
            self.checks.clone()
        } else if self.failing {
            vec![VerificationCheck::new(
                "Read-after-write: wlan-0",
                "failed",
                "Mist stored different values for enabled",
            )]
        } else {
            Vec::new()
        };
        Ok(VerificationResult {
            verified: !self.failing,
            checks,
            ..Default::default()
        })
    }
}

#[derive(Default)]
struct Notices {
    failed: Mutex<Vec<String>>,
    completed: Mutex<Vec<usize>>,
    refuse: bool,
}

impl RestoreNotices for Notices {
    async fn failed(&self, _: ObjectId, _: ObjectId, reason: &str) -> anyhow::Result<()> {
        self.failed.lock().unwrap().push(reason.into());
        if self.refuse {
            anyhow::bail!("notification service down");
        }
        Ok(())
    }

    async fn completed(&self, _: ObjectId, _: ObjectId, applied: usize) -> anyhow::Result<()> {
        self.completed.lock().unwrap().push(applied);
        if self.refuse {
            anyhow::bail!("notification service down");
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------- fixtures

struct World {
    store: Store,
    organization: Organization,
}

async fn world() -> Option<World> {
    let store = store().await?;
    // Organizations are unique by Mist id, and every test shares the database.
    let id = ObjectId::new();
    let organization: Organization = bson::from_document(doc! {
        "_id": id, "mist_org_id": format!("org-{id}"), "name": "Lab", "status": "verified",
        "encrypted_service_token": "v1:encrypted-value", "service_token_last_four": "alue",
    })
    .unwrap();
    store
        .collection::<Organization>()
        .insert_one(&organization)
        .await
        .unwrap();
    Some(World {
        store,
        organization,
    })
}

fn action(order: i64, kind: &str) -> RestoreAction {
    bson::from_document(doc! {
        "logical_object_id": ObjectId::new(), "source_version_id": ObjectId::new(), "baseline_version_id": Bson::Null,
        "order": order, "action": kind, "scope": "site", "object_type": "wlans",
        "object_name": format!("wlan-{order}"), "current_mist_id": format!("mist-{order}"), "site_mist_id": "site-a",
        "protected_configuration": { "name": format!("wlan-{order}"), "enabled": true },
        "expected_current_hash": Bson::Null, "resulting_mist_id": Bson::Null, "error": Bson::Null,
        "applied_hash": Bson::Null, "written_configuration": Bson::Null, "resulting_site_mist_id": Bson::Null,
    })
    .unwrap()
}

/// An update expecting what [`seed_mist`] puts in Mist for it.
fn update(order: i64) -> RestoreAction {
    let mut update = action(order, "update");
    update.expected_current_hash = Some(digest(wlans(), &live_of(&update)));
    update
}

fn live_of(action: &RestoreAction) -> Value {
    json!({ "id": action.current_mist_id, "name": action.object_name, "enabled": false })
}

impl World {
    /// The history a planned action restores: a logical object with one live version, or a tombstone for a create.
    async fn seed(&self, action: &RestoreAction) {
        let create = action.action.as_str() == "create";
        let definition = get_definition(action.scope.as_str(), &action.object_type).unwrap();
        let logical: LogicalObject = bson::from_document(doc! {
            "_id": action.logical_object_id, "organization_id": self.organization.id, "scope": action.scope.as_str(),
            "object_type": &action.object_type,
            "source_key": format!("{}:{}:{}", action.site_mist_id.as_deref().unwrap_or("org"), definition.key, action.current_mist_id),
            "current_mist_id": &action.current_mist_id, "site_mist_id": action.site_mist_id.as_deref(),
            "name": &action.object_name, "is_deleted": create, "current_version": if create { 2 } else { 1 },
        })
        .unwrap();
        self.store
            .collection::<LogicalObject>()
            .insert_one(&logical)
            .await
            .unwrap();
        let incarnation = ObjectId::new();
        self.store
            .collection::<ObjectIncarnation>()
            .insert_one(
                bson::from_document::<ObjectIncarnation>(doc! {
                    "_id": incarnation, "organization_id": self.organization.id,
                    "logical_object_id": action.logical_object_id, "mist_object_id": &action.current_mist_id,
                    "site_mist_id": action.site_mist_id.as_deref(), "ordinal": 1, "ended_at": Bson::Null,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        let versions = if create {
            vec![(1, false), (2, true)]
        } else {
            vec![(1, false)]
        };
        for (number, deleted) in versions {
            self.store
                .collection::<ObjectVersion>()
                .insert_one(
                    bson::from_document::<ObjectVersion>(doc! {
                        "_id": ObjectId::new(), "organization_id": self.organization.id,
                        "logical_object_id": action.logical_object_id, "incarnation_id": incarnation,
                        "snapshot_id": Bson::Null, "version": number,
                        "event": if deleted { "deleted" } else { "initial" },
                        "configuration": { "name": &action.object_name }, "configuration_hash": format!("hash-{number}"),
                        "is_deleted": deleted, "actor": Bson::Null, "audit_id": Bson::Null,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        }
    }

    /// A queued operation with a live delegated credential, its history seeded.
    async fn queued(&self, actions: Vec<RestoreAction>) -> RestoreOperation {
        let id = ObjectId::new();
        for action in &actions {
            self.seed(action).await;
        }
        let mut operation: RestoreOperation = bson::from_document(doc! {
            "_id": id, "organization_id": self.organization.id, "requested_by": ObjectId::new(),
            "mode": "non_destructive", "baseline_snapshot_id": Bson::Null, "superseded_by": Bson::Null,
            "target_at": DateTime::now(), "status": "queued", "credential_actor": "admin@example.com",
            "encrypted_delegated_credential": vault().encrypt_for_context(TOKEN, &restore_context(&id.to_hex())).unwrap(),
            "delegated_credential_expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() + 600_000),
            "started_at": Bson::Null, "completed_at": Bson::Null, "task_id": "task-1",
        })
        .unwrap();
        operation.actions = actions;
        self.store
            .collection::<RestoreOperation>()
            .insert_one(&operation)
            .await
            .unwrap();
        operation
    }

    fn executor(
        &self,
        mist: &Mist,
        verifier: StubVerifier,
        notices: Notices,
    ) -> Executor<Opener, StubVerifier, Notices> {
        Executor {
            store: self.store.clone(),
            vault: vault(),
            hash: HashKey::derive(KEY),
            mist: Opener(mist.clone()),
            verifier,
            notices,
            heartbeat_interval: Duration::from_secs(60),
            lease_ttl: Duration::from_secs(15 * 60),
        }
    }

    async fn stored(&self, id: ObjectId) -> RestoreOperation {
        self.store
            .collection::<RestoreOperation>()
            .find_one(doc! { "_id": id })
            .await
            .unwrap()
            .unwrap()
    }

    async fn lease(&self) -> Option<RestoreLease> {
        self.store
            .collection::<RestoreLease>()
            .find_one(doc! { "organization_id": self.organization.id })
            .await
            .unwrap()
    }

    async fn versions(&self, logical: ObjectId) -> Vec<ObjectVersion> {
        self.store
            .collection::<ObjectVersion>()
            .find(doc! { "logical_object_id": logical })
            .sort(doc! { "version": 1 })
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    }

    async fn state(&self, operation: ObjectId) -> RestoreOperationStateRecord {
        self.store
            .collection::<RestoreOperationStateRecord>()
            .find_one(doc! { "operation_id": operation })
            .await
            .unwrap()
            .unwrap()
    }
}

/// Mist seeded with what each update expects, so the safety snapshot finds it unchanged.
fn seed_mist(actions: &[RestoreAction]) -> Mist {
    let mist = Mist::default();
    for action in actions.iter().filter(|a| a.action.as_str() != "create") {
        mist.state
            .lock()
            .unwrap()
            .objects
            .insert(action.current_mist_id.clone(), map(live_of(action)));
    }
    mist
}

fn statuses(operation: &RestoreOperation) -> Vec<&'static str> {
    operation
        .actions
        .iter()
        .map(|a| a.status.as_str())
        .collect()
}

// ---------------------------------------------------------------------------------------------- runs

#[tokio::test]
async fn a_verified_restore_completes_and_records_what_it_wrote() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), action(1, "create")];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let notices = Notices::default();
    let executor = world.executor(&mist, StubVerifier::default(), notices);
    let done = executor.execute(operation.id).await.unwrap();

    assert_eq!(done.status, RestoreStatus::Completed);
    assert!(done.completed_at.is_some() && done.started_at.is_some());
    assert_eq!(done.encrypted_delegated_credential, None);
    assert_eq!(*executor.notices.completed.lock().unwrap(), [2]);
    assert!(executor.notices.failed.lock().unwrap().is_empty());
    assert_eq!(
        mist.writes(),
        [
            ("update".to_string(), "mist-0".to_string()),
            ("create".into(), "wlan-1".into())
        ]
    );
    let (id_map, applied) = executor.verifier.seen.lock().unwrap().clone().unwrap();
    assert_eq!(
        id_map,
        HashMap::from([("mist-1".to_string(), "new-uuid".to_string())])
    );
    assert_eq!(applied, [0, 1]);
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::Completed);
    assert_eq!(statuses(&stored), ["completed", "completed"]);
    assert_eq!(
        stored.actions[1].resulting_mist_id.as_deref(),
        Some("new-uuid")
    );
    assert_eq!(
        stored.actions[0].resulting_mist_id.as_deref(),
        Some("mist-0")
    );
    assert_eq!(stored.encrypted_delegated_credential, None);
    assert_eq!(stored.delegated_credential_expires_at, None);
    // Each write is read back and its fingerprint kept, as the collector digests that read.
    let readback = json!({ "id": "mist-0", "name": "wlan-0", "enabled": true });
    assert_eq!(
        stored.actions[0].applied_hash,
        Some(digest(wlans(), &readback))
    );
    // The organization is free again; the client was opened once and closed.
    assert!(world.lease().await.is_none());
    assert_eq!(mist.sessions(), (1, 1));
    // The safety snapshot is stored beside the plan.
    let state = world.state(operation.id).await;
    let entries: Vec<SafetySnapshotEntry> = state
        .safety_snapshot
        .into_iter()
        .map(|entry| bson::from_document(entry).unwrap())
        .collect();
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.order, e.existed))
            .collect::<Vec<_>>(),
        [(0, true), (1, false)]
    );
    // A restored version tops each history, under the identity the next capture looks for.
    let updated = world.versions(operation.actions[0].logical_object_id).await;
    let restored = updated.last().unwrap();
    assert_eq!(
        (restored.version, restored.event),
        (2, VersionEvent::Restored)
    );
    assert_eq!(restored.configuration_hash, digest(wlans(), &readback));
    assert_eq!(restored.actor.as_deref(), Some("admin@example.com"));
    let created = world.versions(operation.actions[1].logical_object_id).await;
    assert_eq!(
        created
            .iter()
            .map(|v| (v.version, v.event))
            .collect::<Vec<_>>(),
        [
            (1, VersionEvent::Initial),
            (2, VersionEvent::Deleted),
            (3, VersionEvent::Restored)
        ]
    );
    let logical = world
        .store
        .collection::<LogicalObject>()
        .find_one(doc! { "_id": operation.actions[1].logical_object_id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            logical.source_key.as_str(),
            logical.current_mist_id.as_str(),
            logical.is_deleted,
            logical.current_version
        ),
        ("site-a:wlans:new-uuid", "new-uuid", false, 3)
    );
    let incarnations: Vec<ObjectIncarnation> = world
        .store
        .collection::<ObjectIncarnation>()
        .find(doc! { "logical_object_id": logical.id })
        .sort(doc! { "ordinal": 1 })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(
        incarnations
            .iter()
            .map(|i| i.mist_object_id.as_str())
            .collect::<Vec<_>>(),
        ["mist-1", "new-uuid"]
    );
    assert_eq!(created[2].incarnation_id, incarnations[1].id);
    // An update reuses the incarnation it already had.
    assert_eq!(restored.incarnation_id, updated[0].incarnation_id);
}

#[tokio::test]
async fn a_written_site_group_is_recorded_without_the_sites_mist_lists_in_it() {
    // A later write of the same restore may add a site to the group, which changes only its computed `site_ids`; the
    // digest its reversal will expect leaves that field out.
    let Some(world) = world().await else { return };
    let mut create = action(0, "create");
    create.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    create.object_type = "sitegroups".into();
    create.object_name = "Stores".into();
    create.current_mist_id = "group-1".into();
    create.site_mist_id = None;
    create.protected_configuration = doc! { "name": "Stores", "site_ids": [] };
    let mist = seed_mist(&[]);
    let operation = world.queued(vec![create]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    let groups = get_definition("org", "sitegroups").unwrap();
    let readback = json!({ "id": "new-uuid", "name": "Stores", "site_ids": [] });
    let stored = world.stored(operation.id).await;
    let hash = HashKey::derive(KEY);
    assert_eq!(
        stored.actions[0].applied_hash,
        Some(restore_fingerprint(groups, &hash, &map(readback.clone())))
    );
    assert_ne!(
        stored.actions[0].applied_hash,
        Some(digest(groups, &readback))
    );
}

#[tokio::test]
async fn an_update_clears_fields_added_since_the_restored_version() {
    let Some(world) = world().await else { return };
    let mut target = update(0);
    // Mist leaves a field at its default out of its answer, so the restored version has no `hide_ssid` at all.
    let live = json!({
        "id": "mist-0", "name": "wlan-0", "enabled": false, "hide_ssid": true, "vlan_id": 99,
        "modified_time": 1700000000, "portal_sso_url": "https://sso.example.com", "last_seen": 1700000001,
    });
    target.expected_current_hash = Some(digest(wlans(), &live));
    let actions = vec![target];
    let mist = Mist::default();
    mist.state
        .lock()
        .unwrap()
        .objects
        .insert("mist-0".into(), map(live));
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    let stored = mist.state.lock().unwrap().objects["mist-0"].clone();
    // The added fields are gone; what Mist manages and what a restore never writes are left to Mist.
    assert_eq!(
        Value::Object(stored),
        json!({
            "id": "mist-0", "name": "wlan-0", "enabled": true, "modified_time": 1700000000,
            "portal_sso_url": "https://sso.example.com", "last_seen": 1700000001,
        })
    );
}

#[tokio::test]
async fn a_failed_verification_never_reports_success() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let executor = world.executor(
        &mist,
        StubVerifier {
            failing: true,
            ..Default::default()
        },
        Notices::default(),
    );
    let done = executor.execute(operation.id).await.unwrap();
    let reason = "Post-restore verification failed: Mist stored different values for enabled";
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    assert_eq!(done.preflight_errors, [reason]);
    assert_eq!(*executor.notices.failed.lock().unwrap(), [reason]);
    assert!(executor.notices.completed.lock().unwrap().is_empty());
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::CompensationAvailable);
    assert_eq!(stored.encrypted_delegated_credential, None);
}

#[tokio::test]
async fn a_redelivered_task_refuses_to_apply_the_plan_twice_and_touches_nothing() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    world
        .store
        .collection::<RestoreOperation>()
        .update_one(
            doc! { "_id": operation.id },
            doc! { "$set": { "status": "running" } },
        )
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let error = executor.execute(operation.id).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<ExecutionError>().unwrap().0,
        "Restore operation is not ready to execute"
    );
    assert!(mist.writes().is_empty());
    assert!(executor.notices.failed.lock().unwrap().is_empty());
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::Running);
    assert!(stored.encrypted_delegated_credential.is_some());
    // An operation that does not exist is refused the same way.
    let error = executor.execute(ObjectId::new()).await.unwrap_err();
    assert_eq!(
        error.downcast_ref::<ExecutionError>().unwrap().0,
        "Restore operation not found"
    );
}

fn unavailable(outcome_unknown: bool, code: u16) -> MistWriteError {
    MistWriteError {
        kind: WriteErrorKind::Status,
        message: format!("Mist failed to update wlans ({code})"),
        outcome_unknown,
        status_code: Some(code),
    }
}

#[tokio::test]
async fn an_unconfirmed_write_leaves_the_restore_compensable() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1)];
    let mist = seed_mist(&actions);
    mist.state.lock().unwrap().update_error = Some(unavailable(true, 503));
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    assert_eq!(statuses(&done), ["failed", "pending"]);
    assert!(done.actions[0].outcome_unknown);
    assert_eq!(done.failure_action_order, Some(0));
    assert_eq!(mist.writes().len(), 1);
    assert_eq!(
        *executor.notices.failed.lock().unwrap(),
        ["wlan-0: Mist failed to update wlans (503)"]
    );
    assert_eq!(
        world.stored(operation.id).await.status,
        RestoreStatus::CompensationAvailable
    );
}

#[tokio::test]
async fn a_rejected_first_write_fails_the_restore() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    mist.state.lock().unwrap().update_error = Some(unavailable(false, 400));
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(statuses(&done), ["failed"]);
    assert!(!done.actions[0].outcome_unknown);
    assert_eq!(
        done.actions[0].error.as_deref(),
        Some("Mist failed to update wlans (400)")
    );
    assert!(world.lease().await.is_none());
    assert_eq!(
        world
            .stored(operation.id)
            .await
            .encrypted_delegated_credential,
        None
    );
}

#[tokio::test]
async fn a_create_answered_without_an_id_is_unconfirmed() {
    let Some(world) = world().await else { return };
    let mist = Mist::default();
    mist.state.lock().unwrap().no_id_on_create = true;
    let operation = world.queued(vec![action(0, "create")]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    assert!(done.actions[0].outcome_unknown);
    assert_eq!(done.actions[0].status, RestoreActionStatus::Failed);
    assert_eq!(
        done.actions[0].error.as_deref(),
        Some("Mist did not return an id for created wlans")
    );
}

#[tokio::test]
async fn a_write_mist_does_not_show_afterwards_stops_the_run_as_applied() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    {
        // Mist accepts the write and then shows nothing at all.
        let mut state = mist.state.lock().unwrap();
        state.forget_updates = true;
    }
    let hook_mist = mist.clone();
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let mist = hook_mist.clone();
            Box::pin(async move {
                mist.state.lock().unwrap().objects.remove("mist-0");
            })
        })),
        ..mist
    };
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    // The write is recorded as applied, so it stays compensable; the run stops there.
    assert_eq!(statuses(&done), ["completed", "pending"]);
    assert_eq!(
        done.actions[0].error.as_deref(),
        Some("wlan-0 was not found in Mist after the write")
    );
    assert_eq!(mist.writes().len(), 1);
}

#[tokio::test]
async fn a_delete_mist_still_shows_afterwards_is_left_unconfirmed() {
    let Some(world) = world().await else { return };
    let mut delete = action(0, "delete");
    delete.expected_current_hash = Some(digest(wlans(), &live_of(&delete)));
    let mist = seed_mist(std::slice::from_ref(&delete));
    mist.state.lock().unwrap().keep_deletes = true;
    let operation = world.queued(vec![delete]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    assert_eq!(done.actions[0].status, RestoreActionStatus::Failed);
    assert!(done.actions[0].outcome_unknown);
    assert_eq!(
        done.actions[0].error.as_deref(),
        Some("wlan-0 still exists in Mist after the delete")
    );
}

#[tokio::test]
async fn a_delete_is_recorded_as_a_tombstone() {
    let Some(world) = world().await else { return };
    let mut delete = action(0, "delete");
    delete.expected_current_hash = Some(digest(wlans(), &live_of(&delete)));
    let mist = seed_mist(std::slice::from_ref(&delete));
    let operation = world.queued(vec![delete.clone()]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    assert!(mist.get("mist-0").is_none());
    let versions = world.versions(delete.logical_object_id).await;
    let tombstone = versions.last().unwrap();
    assert!(tombstone.is_deleted);
    assert_eq!(tombstone.event, VersionEvent::Restored);
    // Nothing was read back, so the version keeps what the history last held.
    assert_eq!(tombstone.configuration_hash, versions[0].configuration_hash);
    assert_eq!(tombstone.incarnation_id, versions[0].incarnation_id);
    assert_eq!(done.actions[0].applied_hash, None);
}

#[tokio::test]
async fn an_object_changed_after_the_plan_aborts_before_any_write() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1), update(2)];
    let mist = seed_mist(&actions);
    mist.state.lock().unwrap().objects.insert(
        "mist-1".into(),
        map(json!({ "id": "mist-1", "name": "wlan-1", "enabled": true, "vlan": 9 })),
    );
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    let reason = "wlan-1 changed after this plan was reviewed";
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(done.preflight_errors, [reason]);
    assert_eq!(*executor.notices.failed.lock().unwrap(), [reason]);
    assert!(mist.writes().is_empty());
    // Nothing ran, and the restore names the action its check stopped at, with why.
    assert_eq!(statuses(&done), ["skipped", "skipped", "skipped"]);
    let errors: Vec<Option<&str>> = done.actions.iter().map(|a| a.error.as_deref()).collect();
    assert_eq!(errors, [None, Some(reason), None]);
    assert_eq!(done.failure_action_order, Some(1));
    let stored = world.stored(operation.id).await;
    assert_eq!(statuses(&stored), ["skipped", "skipped", "skipped"]);
    assert_eq!(
        (stored.status, stored.encrypted_delegated_credential),
        (RestoreStatus::Failed, None)
    );
    assert_eq!(stored.failure_action_order, Some(1));
    assert!(world.lease().await.is_none());
}

#[tokio::test]
async fn a_read_mist_fails_at_preflight_stops_the_restore_at_that_action() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1)];
    let mist = seed_mist(&actions);
    mist.state.lock().unwrap().read_error = Some(("mist-1".into(), unavailable(false, 503)));
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    let reason = unavailable(false, 503).message;
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(done.preflight_errors, [reason.as_str()]);
    assert_eq!(statuses(&done), ["skipped", "skipped"]);
    assert_eq!(done.actions[1].error.as_deref(), Some(reason.as_str()));
    assert_eq!(done.failure_action_order, Some(1));
    assert!(mist.writes().is_empty());
}

#[tokio::test]
async fn an_object_changed_after_the_safety_snapshot_is_not_overwritten() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1)];
    let mist = seed_mist(&actions);
    // The first write's moment is when someone edits the second object by hand.
    let hook_mist = mist.clone();
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let mist = hook_mist.clone();
            Box::pin(async move {
                mist.state.lock().unwrap().objects.insert(
                    "mist-1".into(),
                    map(json!({ "id": "mist-1", "name": "edited" })),
                );
            })
        })),
        ..mist
    };
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    assert_eq!(statuses(&done), ["completed", "failed"]);
    assert_eq!(
        done.actions[1].error.as_deref(),
        Some("wlan-1 changed in Mist after the pre-restore safety snapshot")
    );
    assert!(!done.actions[1].outcome_unknown);
    assert_eq!(mist.writes().len(), 1);
}

async fn closes_before_running(world: &World, operation: RestoreOperation, reason: &str) {
    let mist = seed_mist(&operation.actions);
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let error = executor.execute(operation.id).await.unwrap_err();
    assert_eq!(error.downcast_ref::<ExecutionError>().unwrap().0, reason);
    assert!(mist.writes().is_empty());
    assert_eq!(*executor.notices.failed.lock().unwrap(), [reason]);
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::Failed);
    assert_eq!(stored.preflight_errors, [reason]);
    assert!(stored.completed_at.is_some());
    assert_eq!(stored.encrypted_delegated_credential, None);
    assert_eq!(stored.delegated_credential_expires_at, None);
}

#[tokio::test]
async fn a_credential_that_expired_or_will_not_decrypt_fails_the_restore() {
    let Some(world) = world().await else { return };
    let mut operation = world.queued(vec![update(0)]).await;
    operation.delegated_credential_expires_at = Some(DateTime::from_millis(
        DateTime::now().timestamp_millis() - 1,
    ));
    world
        .store
        .collection::<RestoreOperation>()
        .replace_one(doc! { "_id": operation.id }, &operation)
        .await
        .unwrap();
    closes_before_running(
        &world,
        operation,
        "Delegated Mist administrator credential expired before execution",
    )
    .await;

    let Some(world) = self::world().await else {
        return;
    };
    let mut operation = world.queued(vec![update(0)]).await;
    operation.encrypted_delegated_credential = Some(
        vault()
            .encrypt_for_context(TOKEN, &restore_context(&ObjectId::new().to_hex()))
            .unwrap(),
    );
    world
        .store
        .collection::<RestoreOperation>()
        .replace_one(doc! { "_id": operation.id }, &operation)
        .await
        .unwrap();
    closes_before_running(
        &world,
        operation,
        "Delegated Mist administrator credential could not be decrypted",
    )
    .await;

    let Some(world) = self::world().await else {
        return;
    };
    let mut operation = world.queued(vec![update(0)]).await;
    operation.encrypted_delegated_credential = None;
    world
        .store
        .collection::<RestoreOperation>()
        .replace_one(doc! { "_id": operation.id }, &operation)
        .await
        .unwrap();
    closes_before_running(
        &world,
        operation,
        "Delegated Mist administrator credential expired before execution",
    )
    .await;
}

#[tokio::test]
async fn an_organization_deleted_after_authorization_fails_and_clears_the_credential() {
    let Some(world) = self::world().await else {
        return;
    };
    let operation = world.queued(vec![update(0)]).await;
    world
        .store
        .collection::<Organization>()
        .delete_one(doc! { "_id": world.organization.id })
        .await
        .unwrap();
    closes_before_running(&world, operation, "Restore organization not found").await;
}

#[tokio::test]
async fn a_payload_that_cannot_be_decrypted_stops_the_run_before_its_write_is_marked_in_flight() {
    let Some(world) = world().await else { return };
    let mut broken = update(0);
    broken
        .protected_configuration
        .insert("psk", doc! { "$encrypted": "not-a-ciphertext" });
    let mist = seed_mist(std::slice::from_ref(&broken));
    let operation = world.queued(vec![broken]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    let reason = "Restore worker error (CredentialDecryptionError)";
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(statuses(&done), ["pending"]);
    assert!(!done.actions[0].outcome_unknown);
    assert_eq!(done.preflight_errors, [reason]);
    assert_eq!(done.failure_action_order, Some(0));
    assert_eq!(*executor.notices.failed.lock().unwrap(), [reason]);
    assert!(mist.writes().is_empty());
    assert_eq!(
        world.stored(operation.id).await.status,
        RestoreStatus::Failed
    );
}

#[tokio::test]
async fn a_second_restore_for_the_organization_fails_without_writing() {
    let Some(world) = world().await else { return };
    let other = ObjectId::new();
    assert!(
        acquire_lease(
            &world.store,
            world.organization.id,
            other,
            Duration::from_secs(600)
        )
        .await
        .unwrap()
    );
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(done.preflight_errors, [ANOTHER_RESTORE_RUNNING]);
    assert_eq!(
        *executor.notices.failed.lock().unwrap(),
        [ANOTHER_RESTORE_RUNNING]
    );
    assert!(mist.writes().is_empty());
    assert!(mist.state.lock().unwrap().reads.is_empty());
    // The session it will never use is signed out; the other restore keeps its lease.
    assert_eq!(mist.sessions(), (1, 1));
    assert_eq!(world.lease().await.unwrap().holder_operation_id, other);
    assert_eq!(
        world
            .stored(operation.id)
            .await
            .encrypted_delegated_credential,
        None
    );
}

#[tokio::test]
async fn a_run_the_janitor_closed_stops_without_another_mist_write_or_notification() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let (store, id) = (world.store.clone(), operation.id);
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let store = store.clone();
            Box::pin(async move {
                store
                    .collection::<RestoreOperation>()
                    .update_one(
                        doc! { "_id": id },
                        doc! { "$set": { "status": "compensation_available", "preflight_errors": ["closed by the janitor"] } },
                    )
                    .await
                    .unwrap();
            })
        })),
        ..mist
    };
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    executor.execute(operation.id).await.unwrap();
    assert_eq!(mist.writes().len(), 1);
    assert!(executor.notices.failed.lock().unwrap().is_empty());
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::CompensationAvailable);
    assert_eq!(stored.preflight_errors, ["closed by the janitor"]);
    // The run still gives back what only it holds.
    assert_eq!(stored.encrypted_delegated_credential, None);
    assert!(world.lease().await.is_none());
}

#[tokio::test]
async fn a_lost_lease_stops_before_the_next_write_and_leaves_the_close_to_the_janitor() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0), update(1)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let (store, organization, other) =
        (world.store.clone(), world.organization.id, ObjectId::new());
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let store = store.clone();
            Box::pin(async move {
                store
                    .collection::<RestoreLease>()
                    .update_one(
                        doc! { "organization_id": organization },
                        doc! { "$set": { "holder_operation_id": other } },
                    )
                    .await
                    .unwrap();
            })
        })),
        ..mist
    };
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    executor.execute(operation.id).await.unwrap();
    assert_eq!(mist.writes().len(), 1);
    assert!(executor.notices.failed.lock().unwrap().is_empty());
    let stored = world.stored(operation.id).await;
    // Still running for the janitor to close; the new holder keeps its lease.
    assert_eq!(stored.status, RestoreStatus::Running);
    assert_eq!(world.lease().await.unwrap().holder_operation_id, other);
    assert_eq!(stored.encrypted_delegated_credential, None);
}

#[tokio::test]
async fn the_background_heartbeat_keeps_a_long_phase_alive() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let mist = Mist {
        after_write: Some(Arc::new(|_| {
            Box::pin(tokio::time::sleep(Duration::from_millis(300)))
        })),
        ..mist
    };
    let store = world.store.clone();
    let id = operation.id;
    let mut executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    executor.heartbeat_interval = Duration::from_millis(40);
    let watcher = tokio::spawn(async move {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(15)).await;
            if let Some(stored) = store
                .collection::<RestoreOperation>()
                .find_one(doc! { "_id": id })
                .await
                .unwrap()
                && stored.status == RestoreStatus::Running
            {
                seen.insert(stored.updated_at.timestamp_millis());
            }
        }
        seen.len()
    });
    executor.execute(operation.id).await.unwrap();
    // While the write's long wait ran, the stored run kept being touched.
    assert!(watcher.await.unwrap() >= 3);
}

#[tokio::test]
async fn a_lost_notification_never_reopens_a_completed_restore() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let executor = world.executor(
        &mist,
        StubVerifier::default(),
        Notices {
            refuse: true,
            ..Default::default()
        },
    );
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    assert_eq!(
        world.stored(operation.id).await.status,
        RestoreStatus::Completed
    );
}

#[tokio::test]
async fn a_verified_compensation_marks_both_operations_compensated() {
    let Some(world) = world().await else { return };
    let source = world.queued(vec![update(5)]).await;
    world
        .store
        .collection::<RestoreOperation>()
        .update_one(
            doc! { "_id": source.id },
            doc! { "$set": { "status": "compensation_available" } },
        )
        .await
        .unwrap();
    let mut reversal = update(0);
    reversal.compensates_action_order = Some(5);
    let mist = seed_mist(std::slice::from_ref(&reversal));
    let compensation = world.queued(vec![reversal]).await;
    world
        .store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(
            bson::from_document::<RestoreOperationStateRecord>(doc! {
                "_id": ObjectId::new(), "organization_id": world.organization.id, "operation_id": compensation.id,
                "plan_hash": "h", "verification": Bson::Null, "compensates_operation_id": source.id,
                "compensation_operation_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(compensation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Compensated);
    assert_eq!(
        world.stored(source.id).await.status,
        RestoreStatus::Compensated
    );
    // The stored state kept its link, and gained the snapshot.
    let state = world.state(compensation.id).await;
    assert_eq!(state.compensates_operation_id, Some(source.id));
    assert_eq!(state.plan_hash, "h");
    assert_eq!(state.safety_snapshot.len(), 1);
}

#[tokio::test]
async fn a_compensation_that_stops_fails_and_a_skipped_reversal_never_counts_as_applied() {
    let Some(world) = world().await else { return };
    // The first reversal finds its object already back where it would leave it; the second is refused.
    let mut back = action(0, "update");
    back.compensates_action_order = Some(0);
    back.expected_current_hash = Some("applied-hash".into());
    back.protected_configuration = doc! { "id": "mist-0", "name": "wlan-0", "enabled": false };
    let mut refused_write = update(1);
    refused_write.compensates_action_order = Some(1);
    let mist = seed_mist(&[back.clone(), refused_write.clone()]);
    mist.state.lock().unwrap().update_error = Some(unavailable(false, 400));
    let operation = world.queued(vec![back, refused_write]).await;
    world
        .store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(
            bson::from_document::<RestoreOperationStateRecord>(doc! {
                "_id": ObjectId::new(), "organization_id": world.organization.id, "operation_id": operation.id,
                "plan_hash": "h", "verification": Bson::Null, "compensates_operation_id": ObjectId::new(),
                "compensation_operation_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        statuses(&done),
        ["skipped", "failed"],
        "{:?}",
        done.preflight_errors
    );
    // A compensation that stops is simply failed.
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(
        mist.writes(),
        [("update".to_string(), "mist-1".to_string())]
    );
}

#[tokio::test]
async fn a_compensation_its_preflight_refuses_names_the_reversal_and_why() {
    let Some(world) = world().await else { return };
    // The object the second reversal would replace changed since the restore wrote it.
    let mut first = update(0);
    first.compensates_action_order = Some(1);
    let mut second = update(1);
    second.compensates_action_order = Some(0);
    second.expected_current_hash = Some("what-the-restore-wrote".into());
    let mist = seed_mist(&[first.clone(), second.clone()]);
    let operation = world.queued(vec![first, second]).await;
    world
        .store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(
            bson::from_document::<RestoreOperationStateRecord>(doc! {
                "_id": ObjectId::new(), "organization_id": world.organization.id, "operation_id": operation.id,
                "plan_hash": "h", "verification": Bson::Null, "compensates_operation_id": ObjectId::new(),
                "compensation_operation_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    let reason = "wlan-1 changed after this plan was reviewed";
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(done.preflight_errors, [reason]);
    assert_eq!(statuses(&done), ["skipped", "skipped"]);
    assert_eq!(done.actions[1].error.as_deref(), Some(reason));
    assert_eq!(done.failure_action_order, Some(1));
    assert!(mist.writes().is_empty());
}

#[tokio::test]
async fn a_deleted_site_is_restored_together_with_its_settings_at_the_new_site() {
    let Some(world) = world().await else { return };
    let mut site = action(0, "create");
    site.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    site.object_type = "sites".into();
    site.object_name = "Lab".into();
    site.current_mist_id = "site-old".into();
    site.site_mist_id = None;
    site.protected_configuration = doc! { "name": "Lab" };
    let mut settings = action(1, "update");
    settings.object_type = "settings".into();
    settings.object_name = "Lab settings".into();
    settings.current_mist_id = "site-old:settings".into();
    settings.site_mist_id = Some("site-old".into());
    settings.protected_configuration = doc! { "vlan": 5 };
    settings.expected_current_hash = Some("plan-time-hash-of-the-deleted-site".into());
    let mut wlan = action(2, "create");
    wlan.site_mist_id = Some("site-old".into());
    let mist = Mist::default();
    mist.state.lock().unwrap().created_id = Some("site-new".into());
    let operation = world.queued(vec![site, settings, wlan]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.status,
        RestoreStatus::Completed,
        "{:?}",
        done.actions.iter().map(|a| &a.error).collect::<Vec<_>>()
    );
    assert_eq!(
        done.actions[1].resulting_site_mist_id.as_deref(),
        Some("site-new")
    );
    assert_eq!(
        done.actions[2].resulting_site_mist_id.as_deref(),
        Some("site-new")
    );
    // Mist created the settings with the site; the restore wrote its own fields over them.
    let settings = mist
        .state
        .lock()
        .unwrap()
        .settings
        .get("site-new")
        .cloned()
        .unwrap();
    assert_eq!(
        (
            settings.get("vlan"),
            settings.get("site_id"),
            settings.len()
        ),
        (Some(&json!(5)), Some(&json!("site-new")), 3)
    );
    assert!(settings.contains_key("org_id"));
    // Objects under the recreated site are recorded in the snapshot right before their writes, at the new site.
    let state = world.state(operation.id).await;
    let entries: Vec<SafetySnapshotEntry> = state
        .safety_snapshot
        .into_iter()
        .map(|entry| bson::from_document(entry).unwrap())
        .collect();
    assert_eq!(
        entries
            .iter()
            .map(|e| (e.order, e.existed, e.site_mist_id.as_deref()))
            .collect::<Vec<_>>(),
        [
            (0, false, None),
            (1, true, Some("site-new")),
            (2, false, Some("site-new"))
        ]
    );
    // The settings move to the new site's key.
    let logical = world
        .store
        .collection::<LogicalObject>()
        .find_one(doc! { "_id": operation.actions[1].logical_object_id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(logical.source_key, "site-new:settings:site-new:settings");
    assert_eq!(logical.site_mist_id.as_deref(), Some("site-new"));
}

#[test]
fn a_sites_default_wxlan_rule_is_the_one_at_order_minus_one() {
    for (rule, default) in [
        (json!({ "order": -1 }), true),
        (json!({ "order": -1.0 }), true),
        (json!({ "order": 0 }), false),
        (json!({ "order": "-1" }), false),
        (json!({ "action": "allow" }), false),
    ] {
        assert_eq!(is_default_wxlan_rule(&map(rule.clone())), default, "{rule}");
    }
}

#[tokio::test]
async fn a_recreated_sites_default_wxlan_rule_is_written_over_the_one_mist_created() {
    let Some(world) = world().await else { return };
    let mut site = action(0, "create");
    site.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    site.object_type = "sites".into();
    site.object_name = "Lab".into();
    site.current_mist_id = "site-old".into();
    site.site_mist_id = None;
    site.protected_configuration = doc! { "name": "Lab" };
    let rule = |order: i64, name: &str, rule_order: i32, verdict: &str| {
        let mut rule = action(order, "create");
        rule.object_type = "wxrules".into();
        rule.object_name = name.into();
        rule.current_mist_id = format!("{name}-old");
        rule.site_mist_id = Some("site-old".into());
        rule.protected_configuration = doc! { "order": rule_order, "action": verdict };
        rule
    };
    let seeded = Mist::default();
    seeded.state.lock().unwrap().created_id = Some("site-new".into());
    // Mist lists another rule and one without an id ahead of its default.
    let hook_mist = seeded.clone();
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let mist = hook_mist.clone();
            Box::pin(async move {
                let mut state = mist.state.lock().unwrap();
                if state.site_rules.first().map(String::as_str) != Some("site-new-default-rule") {
                    return;
                }
                for (id, rule) in [
                    (
                        "listed-first",
                        json!({ "id": "listed-first", "site_id": "site-new", "order": 2 }),
                    ),
                    (
                        "no-id",
                        json!({ "id": "", "site_id": "site-new", "order": -1 }),
                    ),
                ] {
                    state.objects.insert(id.into(), map(rule));
                    state.site_rules.insert(0, id.into());
                }
            })
        })),
        ..seeded
    };
    let operation = world
        .queued(vec![
            site,
            rule(1, "default", -1, "block"),
            rule(2, "guests", 3, "allow"),
            {
                // Not a WxLAN rule, although it has an order of -1.
                let mut wlan = action(3, "create");
                wlan.site_mist_id = Some("site-old".into());
                wlan.protected_configuration = doc! { "name": "wlan-3", "order": -1 };
                wlan
            },
        ])
        .await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.status,
        RestoreStatus::Completed,
        "{:?}",
        done.preflight_errors
    );
    // The default is written over Mist's own; any other rule is created as usual.
    assert_eq!(
        mist.writes(),
        [
            ("create".to_string(), "Lab".to_string()),
            ("update".into(), "site-new-default-rule".into()),
            ("create".into(), String::new()),
            ("create".into(), "wlan-3".into()),
        ]
    );
    let resulting: Vec<Option<&str>> = done
        .actions
        .iter()
        .map(|a| a.resulting_mist_id.as_deref())
        .collect();
    assert_eq!(
        resulting,
        [
            Some("site-new"),
            Some("site-new-default-rule"),
            Some("rule-3"),
            Some("site-new"),
        ]
    );
    // One default rule on the site, holding the backed-up one; what Mist added and the backup lacks is cleared.
    let default = mist.get("site-new-default-rule").unwrap();
    assert_eq!(default.get("action"), Some(&json!("block")));
    assert_eq!(default.get("order"), Some(&json!(-1)));
    assert!(!default.contains_key("dst_allow_wxtags") && !default.contains_key("enabled"));
    assert_eq!(default.get("site_id"), Some(&json!("site-new")));
    let defaults = {
        let state = mist.state.lock().unwrap();
        state
            .site_rules
            .iter()
            .map(|id| &state.objects[id])
            .filter(|rule| rule["id"] != "" && rule.get("order") == Some(&json!(-1)))
            .count()
    };
    assert_eq!(defaults, 1);
    assert!(
        done.warnings.contains(
            &"default was written over the default WxLAN rule Mist created with the site".into()
        ),
        "{:?}",
        done.warnings
    );
}

#[tokio::test]
async fn a_backup_with_two_default_wxlan_rules_writes_one_over_mists_and_creates_the_other() {
    // A site can hold more than one rule at order -1, and Mist creates only one with a new site.
    let Some(world) = world().await else { return };
    let mut site = action(0, "create");
    site.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    site.object_type = "sites".into();
    site.object_name = "Lab".into();
    site.current_mist_id = "site-old".into();
    site.site_mist_id = None;
    site.protected_configuration = doc! { "name": "Lab" };
    let rule = |order: i64, name: &str, verdict: &str| {
        let mut rule = action(order, "create");
        rule.object_type = "wxrules".into();
        rule.object_name = name.into();
        rule.current_mist_id = format!("{name}-old");
        rule.site_mist_id = Some("site-old".into());
        rule.protected_configuration = doc! { "order": -1, "action": verdict };
        rule
    };
    let mist = Mist::default();
    mist.state.lock().unwrap().created_id = Some("site-new".into());
    let operation = world
        .queued(vec![
            site,
            rule(1, "default", "block"),
            rule(2, "duplicate", "allow"),
        ])
        .await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.status,
        RestoreStatus::Completed,
        "{:?} {:?}",
        done.preflight_errors,
        done.actions
            .iter()
            .map(|a| a.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        mist.writes(),
        [
            ("create".to_string(), "Lab".to_string()),
            ("update".into(), "site-new-default-rule".into()),
            ("create".into(), String::new()),
        ]
    );
    let resulting: Vec<Option<&str>> = done
        .actions
        .iter()
        .map(|a| a.resulting_mist_id.as_deref())
        .collect();
    assert_eq!(
        resulting,
        [
            Some("site-new"),
            Some("site-new-default-rule"),
            Some("rule-1")
        ]
    );
    assert_eq!(
        mist.get("site-new-default-rule").unwrap().get("action"),
        Some(&json!("block"))
    );
    assert_eq!(
        mist.get("rule-1").unwrap().get("action"),
        Some(&json!("allow"))
    );
}

#[tokio::test]
async fn a_default_wxlan_rule_of_a_site_that_stayed_is_created_as_planned() {
    // Only a site this restore recreates comes with a rule Mist made for it.
    let Some(world) = world().await else { return };
    let mut rule = action(0, "create");
    rule.object_type = "wxrules".into();
    rule.object_name = "default".into();
    rule.protected_configuration = doc! { "order": -1, "action": "block" };
    let mist = Mist::default();
    {
        let mut state = mist.state.lock().unwrap();
        state.objects.insert(
            "site-a-default-rule".into(),
            map(json!({ "id": "site-a-default-rule", "site_id": "site-a", "order": -1 })),
        );
        state.site_rules.push("site-a-default-rule".into());
    }
    let operation = world.queued(vec![rule]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.status,
        RestoreStatus::Completed,
        "{:?}",
        done.preflight_errors
    );
    assert_eq!(mist.writes(), [("create".to_string(), String::new())]);
}

#[tokio::test]
async fn an_older_version_referencing_a_recreated_object_is_written_with_the_new_uuid() {
    let Some(world) = world().await else { return };
    let mut network = action(0, "create");
    network.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    network.object_type = "networks".into();
    network.object_name = "Corp".into();
    network.current_mist_id = "00000000-0000-0000-0000-00000000000a".into();
    network.site_mist_id = None;
    network.protected_configuration = doc! { "name": "Corp" };
    let mut wlan = update(1);
    wlan.protected_configuration = doc! {
        "name": "wlan-1", "enabled": true, "network_id": "00000000-0000-0000-0000-00000000000a",
        "planned": "00000000-0000-0000-0000-00000000000b",
    };
    wlan.reference_remap.insert(
        "00000000-0000-0000-0000-00000000000b".into(),
        "00000000-0000-0000-0000-00000000000c".into(),
    );
    let mist = seed_mist(std::slice::from_ref(&wlan));
    mist.state.lock().unwrap().created_id = Some("00000000-0000-0000-0000-0000000000ff".into());
    let operation = world.queued(vec![network, wlan]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    let written = mist.get("mist-1").unwrap();
    assert_eq!(
        written["network_id"],
        "00000000-0000-0000-0000-0000000000ff"
    );
    assert_eq!(written["planned"], "00000000-0000-0000-0000-00000000000c");
    // Fields Mist manages are never sent.
    let created = mist.get("00000000-0000-0000-0000-0000000000ff").unwrap();
    assert_eq!(created.get("org_id"), None);
}

#[tokio::test]
async fn a_restored_version_keeps_the_secret_mist_masked_on_read_back() {
    let Some(world) = world().await else { return };
    let mut wlan = update(0);
    wlan.protected_configuration = guardian_core::secrets::protect_configuration(
        &doc! { "name": "wlan-0", "psk": "correct-horse" },
        &vault(),
        &wlans().sensitive_fields,
    );
    let mist = seed_mist(std::slice::from_ref(&wlan));
    // Mist masks the secret it holds.
    let masking = mist.clone();
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let mist = masking.clone();
            Box::pin(async move {
                let mut state = mist.state.lock().unwrap();
                if let Some(object) = state.objects.get_mut("mist-0") {
                    object.insert("psk".into(), json!("********"));
                }
            })
        })),
        ..mist
    };
    let operation = world.queued(vec![wlan.clone()]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    let restored = world.versions(wlan.logical_object_id).await.pop().unwrap();
    // The digest is the collector's of what Mist returned, mask included; the configuration keeps the real secret.
    assert_eq!(
        restored.configuration_hash,
        digest(
            wlans(),
            &json!({ "id": "mist-0", "name": "wlan-0", "psk": "********" })
        )
    );
    let revealed = reveal_configuration(&restored.configuration, &vault()).unwrap();
    assert_eq!(revealed.get_str("psk").unwrap(), "correct-horse");
    assert!(guardian_core::secrets::is_protected(
        restored.configuration.get("psk").unwrap()
    ));
}

// ------------------------------------------------------------------------------------------- identity

#[tokio::test]
async fn an_identity_older_than_the_restore_stops_the_run_as_compensable() {
    let Some(world) = world().await else { return };
    let create = action(0, "create");
    let mist = Mist::default();
    let operation = world.queued(vec![create.clone()]).await;
    // A separate identity already owns the key the restored object needs.
    let holder: LogicalObject = bson::from_document(doc! {
        "_id": ObjectId::new(), "created_at": DateTime::from_millis(DateTime::now().timestamp_millis() - 86_400_000),
        "organization_id": world.organization.id, "scope": "site", "object_type": "wlans",
        "source_key": "site-a:wlans:new-uuid", "current_mist_id": "new-uuid", "site_mist_id": "site-a",
        "name": "wlan-0", "current_version": 1,
    })
    .unwrap();
    world
        .store
        .collection::<LogicalObject>()
        .insert_one(&holder)
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    assert_eq!(done.actions[0].status, RestoreActionStatus::Completed);
    let error = done.actions[0].error.clone().unwrap();
    assert_eq!(
        error,
        "wlan-0: another recorded identity already owns this object; history needs manual review"
    );
    assert!(!error.contains("new-uuid"));
    // Refused before anything was recorded.
    let versions = world.versions(create.logical_object_id).await;
    assert_eq!(
        versions.iter().map(|v| v.event).collect::<Vec<_>>(),
        [VersionEvent::Initial, VersionEvent::Deleted]
    );
    let incarnations = world
        .store
        .collection::<ObjectIncarnation>()
        .count_documents(doc! { "logical_object_id": create.logical_object_id })
        .await
        .unwrap();
    assert_eq!(incarnations, 1);
    assert!(
        world
            .store
            .collection::<LogicalObject>()
            .find_one(doc! { "_id": holder.id })
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_capture_that_raced_the_restore_is_folded_into_the_restored_identity() {
    let Some(world) = world().await else { return };
    let create = action(0, "create");
    let operation = world.queued(vec![create.clone()]).await;
    let (store, organization) = (world.store.clone(), world.organization.id);
    let duplicate = ObjectId::new();
    // The webhook records the new object the moment Mist creates it, before the executor re-keys.
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let store = store.clone();
            Box::pin(async move {
                store
                    .collection::<LogicalObject>()
                    .insert_one(
                        bson::from_document::<LogicalObject>(doc! {
                            "_id": duplicate, "organization_id": organization, "scope": "site", "object_type": "wlans",
                            "source_key": "site-a:wlans:new-uuid", "current_mist_id": "new-uuid", "site_mist_id": "site-a",
                            "name": "wlan-0", "current_version": 1,
                        })
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                let incarnation = ObjectId::new();
                store
                    .collection::<ObjectIncarnation>()
                    .insert_one(
                        bson::from_document::<ObjectIncarnation>(doc! {
                            "_id": incarnation, "organization_id": organization, "logical_object_id": duplicate,
                            "mist_object_id": "new-uuid", "site_mist_id": "site-a", "ordinal": 1, "ended_at": Bson::Null,
                        })
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                store
                    .collection::<ObjectVersion>()
                    .insert_one(
                        bson::from_document::<ObjectVersion>(doc! {
                            "_id": ObjectId::new(), "organization_id": organization, "logical_object_id": duplicate,
                            "incarnation_id": incarnation, "snapshot_id": Bson::Null, "version": 1, "event": "created",
                            "configuration": { "id": "new-uuid", "name": "wlan-0" }, "configuration_hash": "captured",
                            "actor": Bson::Null, "audit_id": Bson::Null,
                        })
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            })
        })),
        ..Mist::default()
    };
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    assert!(
        world
            .store
            .collection::<LogicalObject>()
            .find_one(doc! { "_id": duplicate })
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        world
            .store
            .collection::<ObjectIncarnation>()
            .count_documents(doc! { "logical_object_id": duplicate })
            .await
            .unwrap(),
        0
    );
    let versions = world.versions(create.logical_object_id).await;
    // The capture is folded in first, so what the restore wrote is the latest version.
    assert_eq!(
        versions
            .iter()
            .map(|v| (v.version, v.event))
            .collect::<Vec<_>>(),
        [
            (1, VersionEvent::Initial),
            (2, VersionEvent::Deleted),
            (3, VersionEvent::Created),
            (4, VersionEvent::Restored)
        ]
    );
    assert_eq!(versions[3].incarnation_id, versions[2].incarnation_id);
    let logical = world
        .store
        .collection::<LogicalObject>()
        .find_one(doc! { "_id": create.logical_object_id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (logical.source_key.as_str(), logical.current_version),
        ("site-a:wlans:new-uuid", 4)
    );
}

#[tokio::test]
async fn an_update_restore_reuses_a_legacy_incarnation_recorded_without_its_site() {
    let Some(world) = world().await else { return };
    let wlan = update(0);
    let mist = seed_mist(std::slice::from_ref(&wlan));
    let operation = world.queued(vec![wlan.clone()]).await;
    world
        .store
        .collection::<ObjectIncarnation>()
        .update_many(
            doc! { "logical_object_id": wlan.logical_object_id },
            doc! { "$set": { "site_mist_id": Bson::Null } },
        )
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    executor.execute(operation.id).await.unwrap();
    let incarnations: Vec<ObjectIncarnation> = world
        .store
        .collection::<ObjectIncarnation>()
        .find(doc! { "logical_object_id": wlan.logical_object_id })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(incarnations.len(), 1);
    let restored = world.versions(wlan.logical_object_id).await.pop().unwrap();
    assert_eq!(restored.incarnation_id, incarnations[0].id);
}

#[tokio::test]
async fn a_version_number_taken_by_a_concurrent_writer_is_retried_then_given_up() {
    let Some(world) = world().await else { return };
    let create = action(0, "create");
    world.seed(&create).await;
    let logical = create.logical_object_id;
    let build = |latest: &ObjectVersion| {
        let mut version = latest.clone();
        version.id = ObjectId::new();
        version.version = latest.version + 1;
        version.event = VersionEvent::Restored;
        version
    };
    // The first attempt builds a number another writer has just taken.
    let raced = Mutex::new(0);
    let racing = |latest: &ObjectVersion| {
        let mut count = raced.lock().unwrap();
        *count += 1;
        let mut version = build(latest);
        if *count == 1 {
            version.version = latest.version;
        }
        version
    };
    let version = insert_next_version(&world.store, logical, racing)
        .await
        .unwrap();
    assert_eq!((version.version, *raced.lock().unwrap()), (3, 2));
    assert_eq!(
        world
            .versions(logical)
            .await
            .iter()
            .map(|v| (v.version, v.event))
            .collect::<Vec<_>>(),
        [
            (1, VersionEvent::Initial),
            (2, VersionEvent::Deleted),
            (3, VersionEvent::Restored)
        ]
    );
    // A number that stays taken is given up after bounded attempts.
    let attempts = Arc::new(Mutex::new(0));
    let stuck = |latest: &ObjectVersion| {
        *attempts.lock().unwrap() += 1;
        let mut version = build(latest);
        version.version = 1;
        version
    };
    assert!(
        insert_next_version(&world.store, logical, stuck)
            .await
            .is_err()
    );
    assert_eq!(*attempts.lock().unwrap(), 3);
}

// ------------------------------------------------------------------------------------------- survivors

#[tokio::test]
async fn a_write_the_registry_does_not_support_fails_the_restore_before_reaching_mist() {
    let Some(world) = world().await else { return };
    let devices = get_definition("site", "devices").unwrap();
    let mut delete = action(0, "delete");
    delete.object_type = "devices".into();
    delete.object_name = "AP-1".into();
    let live = json!({ "id": "mist-0", "name": "AP-1" });
    delete.expected_current_hash = Some(digest(devices, &live));
    let mist = Mist::default();
    mist.state
        .lock()
        .unwrap()
        .objects
        .insert("mist-0".into(), map(live));
    let operation = world.queued(vec![delete]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Failed);
    assert_eq!(
        done.actions[0].error.as_deref(),
        Some("Unsupported delete for site:devices")
    );
    assert!(mist.writes().is_empty());
}

#[tokio::test]
async fn a_create_answered_with_an_empty_id_is_unconfirmed() {
    let Some(world) = world().await else { return };
    let mist = Mist::default();
    mist.state.lock().unwrap().created_id = Some(String::new());
    let operation = world.queued(vec![action(0, "create")]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert!(done.actions[0].outcome_unknown);
    assert_eq!(
        done.actions[0].error.as_deref(),
        Some("Mist did not return an id for created wlans")
    );
}

#[tokio::test]
async fn a_completed_compensation_counts_only_what_it_wrote() {
    let Some(world) = world().await else { return };
    let mut back = action(0, "update");
    back.compensates_action_order = Some(0);
    back.expected_current_hash = Some("applied-hash".into());
    back.protected_configuration = doc! { "id": "mist-0", "name": "wlan-0", "enabled": false };
    let mut reversal = update(1);
    reversal.compensates_action_order = Some(1);
    let mist = seed_mist(&[back.clone(), reversal.clone()]);
    let operation = world.queued(vec![back, reversal]).await;
    world
        .store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(
            bson::from_document::<RestoreOperationStateRecord>(doc! {
                "_id": ObjectId::new(), "organization_id": world.organization.id, "operation_id": operation.id,
                "plan_hash": "h", "verification": Bson::Null, "compensates_operation_id": ObjectId::new(),
                "compensation_operation_id": Bson::Null,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(statuses(&done), ["skipped", "completed"]);
    assert_eq!(done.status, RestoreStatus::Compensated);
    assert_eq!(*executor.notices.completed.lock().unwrap(), [1]);
}

#[tokio::test]
async fn a_failed_verification_lists_at_most_three_checks_by_detail_or_label() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let checks = vec![
        VerificationCheck::new("Read-after-write: a", "failed", ""),
        VerificationCheck::new("Read-after-write: b", "ok", "fine"),
        VerificationCheck::new("Read-after-write: c", "failed", "c differs"),
        VerificationCheck::new("Read-after-write: d", "failed", "d differs"),
        VerificationCheck::new("Read-after-write: e", "failed", "e differs"),
        VerificationCheck::new("Read-after-write: f", "failed", "f differs"),
    ];
    let verifier = StubVerifier {
        failing: true,
        checks,
        ..Default::default()
    };
    let executor = world.executor(&mist, verifier, Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.preflight_errors,
        ["Post-restore verification failed: Read-after-write: a; c differs; d differs; +2 more"]
    );
}

#[tokio::test]
async fn an_error_after_the_janitor_closed_the_run_neither_closes_it_again_nor_notifies() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let verifier = StubVerifier {
        janitor: Some((world.store.clone(), operation.id)),
        ..Default::default()
    };
    let executor = world.executor(&mist, verifier, Notices::default());
    executor.execute(operation.id).await.unwrap();
    assert!(executor.notices.failed.lock().unwrap().is_empty());
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::CompensationAvailable);
    assert_eq!(stored.preflight_errors, ["closed by the janitor"]);
}

#[tokio::test]
async fn the_heartbeat_never_touches_a_run_the_janitor_closed() {
    let Some(world) = world().await else { return };
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    let (store, id) = (world.store.clone(), operation.id);
    let closed_at = DateTime::from_millis(1_000_000);
    let mist = Mist {
        after_write: Some(Arc::new(move |_| {
            let store = store.clone();
            Box::pin(async move {
                store
                    .collection::<RestoreOperation>()
                    .update_one(
                        doc! { "_id": id },
                        doc! { "$set": { "status": "compensation_available", "updated_at": closed_at } },
                    )
                    .await
                    .unwrap();
                // Long enough for several background beats.
                tokio::time::sleep(Duration::from_millis(200)).await;
            })
        })),
        ..mist
    };
    let mut executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    executor.heartbeat_interval = Duration::from_millis(20);
    executor.execute(operation.id).await.unwrap();
    let stored = world.stored(operation.id).await;
    assert_eq!(stored.status, RestoreStatus::CompensationAvailable);
    assert_eq!(stored.updated_at, closed_at);
}

/// A deleted site recreated with one of its devices, which waits in the inventory.
fn site_with_device(configuration: bson::Document) -> (Vec<RestoreAction>, Mist) {
    let mut site = action(0, "create");
    site.scope = bson::from_bson(Bson::String("org".into())).unwrap();
    site.object_type = "sites".into();
    site.object_name = "Lab".into();
    site.current_mist_id = "site-old".into();
    site.site_mist_id = None;
    site.protected_configuration = doc! { "name": "Lab" };
    let mut device = action(1, "update");
    device.object_type = "devices".into();
    device.object_name = "AP 1".into();
    device.current_mist_id = "device-1".into();
    device.site_mist_id = Some("site-old".into());
    device.protected_configuration = configuration;
    let mist = Mist::default();
    {
        let mut state = mist.state.lock().unwrap();
        state.created_id = Some("site-new".into());
        state.inventory.insert(
            "5c5b35000001".into(),
            map(json!({ "id": "device-1", "mac": "5c5b35000001", "name": "" })),
        );
    }
    (vec![site, device], mist)
}

#[tokio::test]
async fn a_device_of_a_recreated_site_is_assigned_through_the_inventory_then_configured() {
    let Some(world) = world().await else { return };
    let (actions, mist) =
        site_with_device(doc! { "name": "AP 1", "mac": "5c5b35000001", "height": 3 });
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.status,
        RestoreStatus::Completed,
        "{:?}",
        done.actions.iter().map(|a| &a.error).collect::<Vec<_>>()
    );
    assert_eq!(
        mist.writes(),
        vec![
            ("create".to_string(), "Lab".to_string()),
            ("assign".to_string(), "5c5b35000001@site-new".to_string()),
            ("update".to_string(), "device-1".to_string()),
        ]
    );
    assert_eq!(mist.get("device-1").unwrap()["height"], json!(3));
    assert_eq!(
        done.actions[1].resulting_site_mist_id.as_deref(),
        Some("site-new")
    );
    assert!(done.warnings.is_empty(), "{:?}", done.warnings);
    // Its snapshot entry is the device Mist assigned, taken right before its configuration was written.
    let entries: Vec<SafetySnapshotEntry> = world
        .state(operation.id)
        .await
        .safety_snapshot
        .into_iter()
        .map(|entry| bson::from_document(entry).unwrap())
        .collect();
    let entry = entries.iter().find(|e| e.order == 1).unwrap();
    assert_eq!(
        (entry.existed, entry.site_mist_id.as_deref()),
        (true, Some("site-new"))
    );
}

#[tokio::test]
async fn a_device_now_on_another_site_is_left_there_and_the_restore_goes_on() {
    let Some(world) = world().await else { return };
    let (mut actions, mist) = site_with_device(doc! { "name": "AP 1", "mac": "5c5b35000001" });
    mist.state.lock().unwrap().assign_refusal = Some("already assigned".into());
    let mut wlan = action(2, "create");
    wlan.site_mist_id = Some("site-old".into());
    actions.push(wlan);
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    assert_eq!(statuses(&done), vec!["completed", "skipped", "completed"]);
    let note = "AP 1 was not assigned to the recreated site and was left alone: already assigned";
    assert_eq!(done.actions[1].error.as_deref(), Some(note));
    assert_eq!(done.warnings, vec![note.to_string()]);
    assert!(
        !mist
            .writes()
            .iter()
            .any(|(kind, id)| kind == "update" && id == "device-1")
    );
    // A skipped device was never written, so nothing of it is recorded to undo.
    let state = world.state(operation.id).await;
    let orders: Vec<i64> = state
        .safety_snapshot
        .into_iter()
        .map(|entry| {
            bson::from_document::<SafetySnapshotEntry>(entry)
                .unwrap()
                .order
        })
        .collect();
    assert_eq!(orders, vec![0, 2]);
}

#[tokio::test]
async fn a_device_assignment_that_fails_stops_the_run_without_marking_the_device_applied() {
    let Some(world) = world().await else { return };
    let (actions, mist) = site_with_device(doc! { "name": "AP 1", "mac": "5c5b35000001" });
    mist.state.lock().unwrap().assign_error = Some(unavailable(true, 503));
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(done.status, RestoreStatus::CompensationAvailable);
    let device = &done.actions[1];
    assert_eq!(
        (device.status.as_str(), device.outcome_unknown),
        ("failed", false)
    );
    assert!(
        device
            .error
            .as_deref()
            .unwrap()
            .starts_with("Mist could not assign AP 1 to the recreated site: ")
            && device
                .error
                .as_deref()
                .unwrap()
                .ends_with("; deleting that site releases it if it was assigned"),
        "{:?}",
        device.error
    );
    assert!(!mist.writes().iter().any(|(kind, _)| kind == "update"));
}

#[tokio::test]
async fn a_device_without_a_recorded_mac_address_is_never_sent_to_the_inventory() {
    let Some(world) = world().await else { return };
    let (actions, mist) = site_with_device(doc! { "name": "AP 1", "mac": "" });
    let operation = world.queued(actions).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.actions[1].error.as_deref(),
        Some("AP 1 has no MAC address recorded, so the inventory cannot assign it"),
        "{:?} {:?} {:?}",
        done.status,
        statuses(&done),
        done.warnings
    );
    assert!(!mist.writes().iter().any(|(kind, _)| kind == "assign"));
}

#[tokio::test]
async fn a_device_on_a_live_site_is_written_without_the_inventory() {
    let Some(world) = world().await else { return };
    let mut device = update(0);
    device.object_type = "devices".into();
    device.protected_configuration = doc! { "name": "wlan-0", "mac": "5c5b35000001" };
    device.expected_current_hash = Some(digest(
        get_definition("site", "devices").unwrap(),
        &live_of(&device),
    ));
    let mist = seed_mist(std::slice::from_ref(&device));
    let operation = world.queued(vec![device]).await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();
    assert_eq!(
        done.status,
        RestoreStatus::Completed,
        "{:?}",
        done.actions[0].error
    );
    assert_eq!(
        mist.writes(),
        vec![("update".to_string(), "mist-0".to_string())]
    );
}

// ---------------------------------------------------------------------------------------------- side content

fn step(
    logical: ObjectId,
    slot: &str,
    sha: &str,
    after_order: Option<i64>,
) -> SideContentStepRecord {
    SideContentStepRecord {
        logical_object_id: logical,
        slot: slot.into(),
        sha256: sha.into(),
        content_type: "image/png".into(),
        size: 5,
        after_order,
        status: RestoreActionStatus::Pending,
        error: None,
    }
}

impl World {
    /// The plan's state record, with the side content steps a bundle planned.
    async fn plan_side_content(
        &self,
        operation: &RestoreOperation,
        steps: Vec<SideContentStepRecord>,
    ) {
        let record: RestoreBundleRecord = bson::from_document(doc! {
            "logical_object_id": operation.actions[0].logical_object_id, "at": Bson::Null,
            "instant": DateTime::now(),
        })
        .unwrap();
        let record = RestoreBundleRecord {
            side_content: steps,
            ..record
        };
        let state = RestoreOperationStateRecord {
            id: ObjectId::new(),
            created_at: DateTime::now(),
            updated_at: DateTime::now(),
            organization_id: self.organization.id,
            operation_id: operation.id,
            plan_hash: guardian_server::approvals::plan_hash(&operation.actions).unwrap(),
            triggered_rules: Vec::new(),
            safety_snapshot: Vec::new(),
            verification: None,
            compensates_operation_id: None,
            compensation_operation_id: None,
            bundle: Some(record),
        };
        self.store
            .collection::<RestoreOperationStateRecord>()
            .insert_one(&state)
            .await
            .unwrap();
    }

    async fn blob(&self, sha: &str, data: &[u8]) {
        self.store
            .collection::<SideContentBlob>()
            .insert_one(SideContentBlob {
                id: sha.into(),
                content_type: "image/png".into(),
                size: data.len() as i64,
                data: bson::Binary {
                    subtype: bson::spec::BinarySubtype::Generic,
                    bytes: data.to_vec(),
                },
                created_at: DateTime::now(),
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn side_content_is_written_back_after_every_action_and_a_failed_piece_only_warns() {
    let Some(other) = world().await else { return };
    let Some(world) = world().await else { return };
    let actions = vec![update(0), action(1, "create")];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    // A live object the plan does not write, and a deleted one it does not recreate.
    let (live, gone) = (update(5), action(6, "create"));
    world.seed(&live).await;
    world.seed(&gone).await;
    // A live object of another organization, which this restore cannot reach.
    let foreign = update(7);
    other.seed(&foreign).await;
    // Unique digests: blobs are shared by id across the tests' database.
    let sha = |name: &str| format!("{name}-{}", operation.id.to_hex());
    world.blob(&sha("recreated"), b"PNG-1").await;
    world.blob(&sha("updated"), b"PNG-0").await;
    world.blob(&sha("live"), b"PNG-5").await;
    let [recreated, updated, live_id] = [
        operation.actions[1].logical_object_id,
        operation.actions[0].logical_object_id,
        live.logical_object_id,
    ];
    world
        .plan_side_content(
            &operation,
            vec![
                step(recreated, "portal_image", &sha("recreated"), Some(1)),
                step(updated, "portal_image", &sha("updated"), Some(0)),
                step(live_id, "portal_image", &sha("live"), None),
                step(gone.logical_object_id, "portal_image", &sha("live"), None),
                step(updated, "portal_image", &sha("missing"), Some(0)),
                step(updated, "image", &sha("updated"), Some(0)),
                // Another organization's object, and a piece an earlier run already wrote.
                step(
                    foreign.logical_object_id,
                    "portal_image",
                    &sha("live"),
                    None,
                ),
                SideContentStepRecord {
                    status: RestoreActionStatus::Completed,
                    ..step(live_id, "portal_image", &sha("live"), None)
                },
            ],
        )
        .await;
    let executor = world.executor(&mist, StubVerifier::default(), Notices::default());
    let done = executor.execute(operation.id).await.unwrap();

    // The restore completes; the pieces are written once every action is, to where each object is now.
    assert_eq!(done.status, RestoreStatus::Completed);
    let writes = mist.writes();
    assert_eq!(
        writes
            .iter()
            .map(|(kind, id)| format!("{kind} {id}"))
            .collect::<Vec<_>>(),
        [
            "update mist-0",
            "create wlan-1",
            "side:portal_image new-uuid",
            "side:portal_image mist-0",
            "side:portal_image mist-5",
        ]
    );
    let written = mist.state.lock().unwrap().side_content.clone();
    assert_eq!(
        written[0],
        (
            "portal_image".to_string(),
            "new-uuid".to_string(),
            Some("site-a".to_string()),
            "image/png".to_string(),
            b"PNG-1".to_vec()
        )
    );
    assert_eq!(written[2].4, b"PNG-5".to_vec());
    // What could not be written is recorded on its step and warned about, by name.
    let stored = world.stored(operation.id).await;
    for warning in [
        "The portal image of wlan-6 was not written back: its object is deleted",
        "The portal image of wlan-0 was not written back: its content is no longer stored",
        "The image of wlan-0 was not written back: this kind of content cannot be written back",
        "The portal image of an object not recorded here was not written back: it is not in this organization's history",
    ] {
        assert!(
            stored.warnings.contains(&warning.to_string()),
            "{:?}",
            stored.warnings
        );
    }
    let steps = world.state(operation.id).await.bundle.unwrap().side_content;
    assert_eq!(
        steps
            .iter()
            .map(|s| (s.status.as_str(), s.error.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("completed", None),
            ("completed", None),
            ("completed", None),
            ("failed", Some("its object is deleted")),
            ("failed", Some("its content is no longer stored")),
            (
                "failed",
                Some("this kind of content cannot be written back")
            ),
            ("failed", Some("it is not in this organization's history")),
            ("completed", None),
        ]
    );
    assert_eq!(
        written.len(),
        3,
        "a piece already written is not written again"
    );
}

#[tokio::test]
async fn side_content_mist_refuses_only_warns() {
    let Some(world) = world().await else { return };
    // Mist refuses the piece: the restore still completes, with a warning.
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    mist.state.lock().unwrap().side_content_error = Some(unavailable(false, 400));
    let operation = world.queued(actions).await;
    let sha = format!("refused-{}", operation.id.to_hex());
    world.blob(&sha, b"PNG-0").await;
    world
        .plan_side_content(
            &operation,
            vec![step(
                operation.actions[0].logical_object_id,
                "portal_image",
                &sha,
                Some(0),
            )],
        )
        .await;
    let done = world
        .executor(&mist, StubVerifier::default(), Notices::default())
        .execute(operation.id)
        .await
        .unwrap();
    assert_eq!(done.status, RestoreStatus::Completed);
    assert!(
        done.warnings.contains(
            &"The portal image of wlan-0 was not written back: Mist failed to update wlans (400)"
                .to_string()
        ),
        "{:?}",
        done.warnings
    );
}

#[tokio::test]
async fn a_failed_restore_writes_no_side_content() {
    let Some(world) = world().await else { return };
    let sha = "never-read".to_string();
    // A restore that fails writes no side content, and its steps stay pending.
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    mist.state.lock().unwrap().update_error = Some(unavailable(false, 400));
    let operation = world.queued(actions).await;
    world
        .plan_side_content(
            &operation,
            vec![step(
                operation.actions[0].logical_object_id,
                "portal_image",
                &sha,
                Some(0),
            )],
        )
        .await;
    let done = world
        .executor(&mist, StubVerifier::default(), Notices::default())
        .execute(operation.id)
        .await
        .unwrap();
    assert_eq!(done.status, RestoreStatus::Failed);
    assert!(
        mist.writes()
            .iter()
            .all(|(kind, _)| !kind.starts_with("side:"))
    );
    let steps = world.state(operation.id).await.bundle.unwrap().side_content;
    assert_eq!(steps[0].status, RestoreActionStatus::Pending);
}

#[tokio::test]
async fn a_restore_that_fails_verification_writes_no_side_content() {
    let Some(world) = world().await else { return };
    let sha = "never-read".to_string();
    // A failed verification writes none either: the pieces wait for a restore that holds.
    let actions = vec![update(0)];
    let mist = seed_mist(&actions);
    let operation = world.queued(actions).await;
    world
        .plan_side_content(
            &operation,
            vec![step(
                operation.actions[0].logical_object_id,
                "portal_image",
                &sha,
                Some(0),
            )],
        )
        .await;
    world
        .executor(
            &mist,
            StubVerifier {
                failing: true,
                ..Default::default()
            },
            Notices::default(),
        )
        .execute(operation.id)
        .await
        .unwrap();
    assert!(
        mist.writes()
            .iter()
            .all(|(kind, _)| !kind.starts_with("side:"))
    );
    let steps = world.state(operation.id).await.bundle.unwrap().side_content;
    assert_eq!(steps[0].status, RestoreActionStatus::Pending);
}

#[tokio::test]
async fn a_device_photo_goes_to_the_recreated_site_once_its_device_is_assigned() {
    for refused in [false, true] {
        let Some(world) = world().await else { return };
        let (actions, mist) =
            site_with_device(doc! { "name": "AP 1", "mac": "5c5b35000001", "height": 3 });
        if refused {
            mist.state.lock().unwrap().assign_refusal = Some("already assigned".into());
        }
        let operation = world.queued(actions).await;
        let sha = format!("photo-{}", operation.id.to_hex());
        world.blob(&sha, b"PNG-photo").await;
        let device = operation.actions[1].logical_object_id;
        world
            .plan_side_content(&operation, vec![step(device, "image1", &sha, Some(1))])
            .await;
        let done = world
            .executor(&mist, StubVerifier::default(), Notices::default())
            .execute(operation.id)
            .await
            .unwrap();
        assert_eq!(done.status, RestoreStatus::Completed);
        let written: Vec<(String, String, Option<String>)> = mist
            .state
            .lock()
            .unwrap()
            .side_content
            .iter()
            .map(|(slot, id, site, _, _)| (slot.clone(), id.clone(), site.clone()))
            .collect();
        if refused {
            // A device left on another site was not written, so neither is its photo.
            assert!(written.is_empty(), "{written:?}");
            let warning = "The image1 of AP 1 was not written back: its object was not written";
            assert!(
                done.warnings.contains(&warning.to_string()),
                "{:?}",
                done.warnings
            );
        } else {
            assert_eq!(
                written,
                [(
                    "image1".to_string(),
                    "device-1".to_string(),
                    Some("site-new".to_string())
                )]
            );
        }
    }
}
