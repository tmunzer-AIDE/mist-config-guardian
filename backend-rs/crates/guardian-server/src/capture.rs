//! Recording configuration versions: `SnapshotService.capture_configuration` (`services/snapshots.py`) and
//! `AuditVersioningService` (`services/audit_versioning.py`).
//!
//! Every write is the one Python makes, in the same order, with the same conditions: a webhook and a snapshot can
//! capture the same object at once, and whichever loses a race on a unique index reads what the other recorded.

use crate::mist::{MistClient, MistEndpoint};
use bson::oid::ObjectId;
use bson::{Document, doc};
use guardian_core::audits::{AuditTarget, resolve_audit_target};
use guardian_core::canonical::{HashKey, canonical_json};
use guardian_core::capture::{
    PyError, bson_to_json, canonical_eq, changed_top_level_fields, first_string, json_to_bson,
    object_id, object_name, source_key, uuid_references,
};
use guardian_core::registry::{ObjectDefinition, Scope};
use guardian_core::secrets::{protect_configuration, reveal_configuration};
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::common::{StoredDocument, now};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectIncarnation, ObjectReference, ObjectScope, ObjectVersion, VersionEvent,
};
use guardian_store::documents::webhook::WebhookReceipt;
use mongodb::options::{FindOneOptions, ReplaceOptions};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

/// Attempts at appending a version when concurrent captures keep taking the number first.
const RECORD_ATTEMPTS: usize = 3;
/// Attempts at appending a deletion after re-reading the history.
const TOMBSTONE_ATTEMPTS: usize = 3;

/// A database failure, under the PyMongo class name Python's `processing_error` would show.
pub fn db_error(error: mongodb::error::Error) -> PyError {
    if is_duplicate_key(&error) {
        PyError::new("DuplicateKeyError", error.to_string())
    } else {
        PyError::new("PyMongoError", error.to_string())
    }
}

pub fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    match &*error.kind {
        ErrorKind::Write(WriteFailure::WriteError(e)) => e.code == 11000,
        ErrorKind::Command(e) => e.code == 11000,
        _ => false,
    }
}

fn scope_of(definition: &ObjectDefinition) -> ObjectScope {
    match definition.scope {
        Scope::Org => ObjectScope::Org,
        Scope::Site => ObjectScope::Site,
    }
}

/// Version metadata for one authoritative capture (`CaptureContext`).
#[derive(Debug, Clone)]
pub struct CaptureContext<'a> {
    pub snapshot_id: Option<ObjectId>,
    pub site_id: Option<&'a str>,
    pub new_event: VersionEvent,
    pub actor: Option<&'a str>,
    pub audit_id: Option<&'a str>,
}

/// Writes versions for one service instance.
pub struct Recorder<'a> {
    pub store: &'a Store,
    pub vault: &'a Vault,
    pub hash_key: &'a HashKey,
    /// `DELETION_TRACKING`: deletions beyond Python's site cascade, for dependency-aware restore. Deleting a parent
    /// the relationship catalog names (a WLAN template, a map) tombstones its children; a delete audit without an
    /// id that names no single object re-reads its collection; a snapshot tombstones what a complete read no longer
    /// returns. Off while the shadow run compares this backend's history with Python's.
    pub track_deletions: bool,
}

/// How deep a cascade follows children of children.
const MAX_CASCADE_DEPTH: usize = 8;

impl Recorder<'_> {
    async fn find_one<T: StoredDocument + DeserializeOwned + Send + Sync>(
        &self,
        filter: Document,
    ) -> Result<Option<T>, PyError> {
        self.store
            .collection::<T>()
            .find_one(filter)
            .await
            .map_err(db_error)
    }

    /// Find a document by its unique identity, or insert `new`; the loser of an insert race reads the winner's.
    async fn find_or_insert<T: StoredDocument + Serialize + DeserializeOwned + Send + Sync>(
        &self,
        identity: Document,
        new: T,
    ) -> Result<T, PyError> {
        if let Some(existing) = self.find_one::<T>(identity.clone()).await? {
            return Ok(existing);
        }
        match self.store.collection::<T>().insert_one(&new).await {
            Ok(_) => Ok(new),
            Err(error) if is_duplicate_key(&error) => match self.find_one::<T>(identity).await? {
                Some(existing) => Ok(existing),
                None => Err(db_error(error)),
            },
            Err(error) => Err(db_error(error)),
        }
    }

    /// Beanie's `save()`: replace the whole document, inserting it if it is gone.
    async fn save<T: StoredDocument + Serialize + DeserializeOwned + Send + Sync>(
        &self,
        id: ObjectId,
        document: &T,
    ) -> Result<(), PyError> {
        self.store
            .collection::<T>()
            .replace_one(doc! { "_id": id }, document)
            .with_options(ReplaceOptions::builder().upsert(true).build())
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    async fn latest_version(&self, filter: Document) -> Result<Option<ObjectVersion>, PyError> {
        self.store
            .collection::<ObjectVersion>()
            .find_one(filter)
            .with_options(
                FindOneOptions::builder()
                    .sort(doc! { "version": -1 })
                    .build(),
            )
            .await
            .map_err(db_error)
    }

    /// Append a version when the authoritative configuration changed; `false` when it did not.
    pub async fn capture_configuration(
        &self,
        organization_id: ObjectId,
        definition: &ObjectDefinition,
        configuration: &Map<String, Value>,
        context: &CaptureContext<'_>,
    ) -> Result<bool, PyError> {
        let mist_object_id = object_id(configuration, definition, context.site_id);
        let key = source_key(definition, context.site_id, &mist_object_id);
        let scope = scope_of(definition);
        let mut logical = self
            .find_or_insert(
                doc! { "organization_id": organization_id, "scope": scope.as_str(), "object_type": &definition.key, "source_key": &key },
                LogicalObject {
                    id: ObjectId::new(),
                    created_at: now(),
                    updated_at: now(),
                    organization_id,
                    scope,
                    object_type: definition.key.clone(),
                    source_key: key.clone(),
                    current_mist_id: mist_object_id.clone(),
                    site_mist_id: context.site_id.map(str::to_string),
                    name: object_name(configuration, definition),
                    is_deleted: false,
                    current_version: 0,
                },
            )
            .await?;
        let incarnation = self
            .find_or_insert(
                doc! { "logical_object_id": logical.id, "mist_object_id": &mist_object_id },
                ObjectIncarnation {
                    id: ObjectId::new(),
                    organization_id,
                    logical_object_id: logical.id,
                    mist_object_id: mist_object_id.clone(),
                    site_mist_id: context.site_id.map(str::to_string),
                    ordinal: 1,
                    started_at: now(),
                    ended_at: None,
                },
            )
            .await?;

        let canonical = canonical_json(configuration, &definition.ignored_fields);
        let canonical_hash = self.hash_key.hash(&canonical);
        let mut recorded = None;
        for attempt in 1..=RECORD_ATTEMPTS {
            let latest = self
                .latest_version(
                    doc! { "organization_id": organization_id, "logical_object_id": logical.id },
                )
                .await?;
            // A tombstone carries the configuration the object was deleted with, so an object seen again after a
            // deletion is live again even when it came back exactly as it was.
            let live = latest.as_ref().filter(|v| !v.is_deleted);
            if let Some(live) = live
                && self.hash_key.matches(&live.configuration_hash, &canonical)
            {
                self.upgrade_stored_hash(live, &canonical_hash).await?;
                return Ok(false);
            }
            let previous = match live {
                Some(live) => Some(bson_to_json(
                    &reveal_configuration(&live.configuration, self.vault).map_err(|e| {
                        PyError::new("CredentialDecryptionError", e.error.python_message())
                    })?,
                )),
                None => None,
            };
            if let (Some(live), Some(previous)) = (live, &previous)
                && canonical_eq(
                    &Value::Object(previous.clone()),
                    &Value::Object(configuration.clone()),
                    &definition.ignored_fields,
                )
            {
                // Unchanged under the current field policy, digested under an older one.
                self.upgrade_stored_hash(live, &canonical_hash).await?;
                return Ok(false);
            }
            let event = match (&latest, live) {
                (None, _) => context.new_event,
                (Some(_), None) => VersionEvent::Created,
                (Some(_), Some(_)) => VersionEvent::Updated,
            };
            let stored = json_to_bson(configuration)
                .map_err(|e| PyError::new("OverflowError", e.to_string()))?;
            let version = ObjectVersion {
                id: ObjectId::new(),
                organization_id,
                logical_object_id: logical.id,
                incarnation_id: incarnation.id,
                snapshot_id: context.snapshot_id,
                version: latest.as_ref().map_or(1, |v| v.version + 1),
                event,
                configuration: protect_configuration(
                    &stored,
                    self.vault,
                    &definition.sensitive_fields,
                ),
                configuration_hash: canonical_hash.clone(),
                changed_fields: previous
                    .as_ref()
                    .map(|p| changed_top_level_fields(p, configuration, &definition.ignored_fields))
                    .unwrap_or_default(),
                references: references(configuration),
                is_deleted: false,
                observed_at: now(),
                actor: context.actor.map(str::to_string),
                audit_id: context.audit_id.map(str::to_string),
            };
            match self
                .store
                .collection::<ObjectVersion>()
                .insert_one(&version)
                .await
            {
                Ok(_) => {
                    recorded = Some(version);
                    break;
                }
                Err(error) if is_duplicate_key(&error) && attempt < RECORD_ATTEMPTS => continue,
                Err(error) => return Err(db_error(error)),
            }
        }
        let Some(version) = recorded else {
            return Err(PyError::new(
                "RuntimeError",
                "Object history could not be extended",
            ));
        };
        logical.current_mist_id = mist_object_id;
        logical.name = object_name(configuration, definition);
        logical.current_version = version.version;
        logical.is_deleted = false;
        logical.updated_at = now();
        self.save(logical.id, &logical).await?;
        Ok(true)
    }

    /// Rewrite one version's digest in the current generation and policy, only if it is still the one read.
    async fn upgrade_stored_hash(
        &self,
        version: &ObjectVersion,
        canonical_hash: &str,
    ) -> Result<(), PyError> {
        if version.configuration_hash == canonical_hash {
            return Ok(());
        }
        self.store
            .collection::<ObjectVersion>()
            .update_one(
                doc! { "_id": version.id, "configuration_hash": &version.configuration_hash },
                doc! { "$set": { "configuration_hash": canonical_hash } },
            )
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    /// `AuditVersioningService.apply`: fetch what an audit changed and capture it, or record its deletion.
    pub async fn apply_audit(
        &self,
        receipt: &WebhookReceipt,
        payload: &Map<String, Value>,
        organization: &Organization,
        endpoint: &MistEndpoint,
    ) -> Result<(), PyError> {
        if receipt.topic != "audits" {
            return Ok(());
        }
        let Some(target) = resolve_audit_target(payload) else {
            return Ok(());
        };
        let actor = first_string(payload, &["admin_name", "admin_id", "user"]);
        let audit_id = receipt.audit_id.as_deref();
        if target.deleted {
            let deleted = self
                .tombstone(receipt.organization_id, &target, actor, audit_id)
                .await?;
            if self.track_deletions {
                match deleted {
                    Some(logical) => {
                        self.cascade(&logical, actor, audit_id, 0).await?;
                    }
                    None if target.object_id.is_none() => {
                        self.reconcile_audited_collection(
                            receipt,
                            &target,
                            organization,
                            endpoint,
                            actor,
                            audit_id,
                        )
                        .await?;
                    }
                    None => {}
                }
            } else if target.definition.key == "sites"
                && let Some(site_id) = deleted
                    .map(|logical| logical.current_mist_id)
                    .filter(|s| !s.is_empty())
            {
                self.tombstone_site_children(receipt.organization_id, &site_id, actor, audit_id)
                    .await?;
            }
            return Ok(());
        }

        let token = service_token(self.store, self.vault, organization).await?;
        let client =
            MistClient::new(&token, organization.cloud_region, endpoint)?.for_org(organization.id);
        let site_id = target.site_id.as_deref();
        let mut matches: Vec<(&ObjectDefinition, Map<String, Value>)> = Vec::new();
        for definition in target.definitions() {
            let configurations = client
                .fetch(definition, &organization.mist_org_id, site_id)
                .await?;
            matches.extend(
                configurations
                    .into_iter()
                    .filter(|c| {
                        target
                            .object_id
                            .as_ref()
                            .is_none_or(|id| object_id(c, definition, site_id) == *id)
                    })
                    .map(|c| (definition, c)),
            );
            if !matches.is_empty() && target.object_id.is_some() {
                // An identified object is held by one definition only.
                break;
            }
        }
        let context = CaptureContext {
            snapshot_id: None,
            site_id,
            new_event: VersionEvent::Created,
            actor,
            audit_id,
        };
        for (definition, configuration) in &matches {
            self.capture_configuration(
                receipt.organization_id,
                definition,
                configuration,
                &context,
            )
            .await?;
        }
        Ok(())
    }

    /// The live logical object a deletion audit names, tombstoned; that object as it was read, when one was.
    async fn tombstone(
        &self,
        organization_id: ObjectId,
        target: &AuditTarget,
        actor: Option<&str>,
        audit_id: Option<&str>,
    ) -> Result<Option<LogicalObject>, PyError> {
        let types: Vec<&str> = target
            .definitions()
            .iter()
            .map(|d| d.key.as_str())
            .collect();
        let mut filter = doc! {
            "organization_id": organization_id,
            "scope": target.definition.scope.as_str(),
            "object_type": { "$in": types },
            "is_deleted": false,
        };
        let logical =
            if let Some(object_id) = target.object_id.as_deref().filter(|id| !id.is_empty()) {
                filter.insert("current_mist_id", object_id);
                self.find_one::<LogicalObject>(filter).await?
            } else if let Some(name) = target.object_name.as_deref().filter(|n| !n.is_empty()) {
                // Mist reports some deleted objects' id as "None", leaving only the name. Names repeat, so the match is
                // confined to the audit's site and must be unique.
                filter.insert("name", name);
                if target.definition.scope == Scope::Site {
                    filter.insert("site_mist_id", target.site_id.as_deref());
                }
                let named = self.find_limited::<LogicalObject>(filter, 2).await?;
                if named.len() > 1 {
                    tracing::warn!(
                        audit_id,
                        object_type = %target.definition.key,
                        "delete audit names more than one live object; none was tombstoned"
                    );
                    return Ok(None);
                }
                named.into_iter().next()
            } else {
                return Ok(None);
            };
        let Some(logical) = logical else {
            return Ok(None);
        };
        self.tombstone_logical(logical.clone(), actor, audit_id)
            .await?;
        Ok(Some(logical))
    }

    /// What a deleted object takes with it: a site's objects, then each child the relationship catalog names, the
    /// children of those in turn. The parent is already tombstoned.
    fn cascade<'s>(
        &'s self,
        parent: &'s LogicalObject,
        actor: Option<&'s str>,
        audit_id: Option<&'s str>,
        depth: usize,
    ) -> futures_util::future::BoxFuture<'s, Result<u64, PyError>> {
        use futures_util::FutureExt as _;
        async move {
            let mut tombstoned = 0;
            if parent.scope == ObjectScope::Org
                && parent.object_type == "sites"
                && !parent.current_mist_id.is_empty()
            {
                tombstoned += self
                    .tombstone_site_children(
                        parent.organization_id,
                        &parent.current_mist_id,
                        actor,
                        audit_id,
                    )
                    .await?;
            }
            if depth >= MAX_CASCADE_DEPTH || parent.current_mist_id.is_empty() {
                return Ok(tombstoned);
            }
            let catalog = guardian_core::relationships::catalog();
            for link in catalog.children_of(parent.scope.as_str(), &parent.object_type) {
                for child_type in &link.from {
                    let mut filter = doc! {
                        "organization_id": parent.organization_id,
                        "scope": child_type.scope.as_str(),
                        "object_type": child_type.key,
                        "is_deleted": false,
                    };
                    if child_type.scope == Scope::Site {
                        // A site object's parent in the same scope is in the same site.
                        filter.insert("site_mist_id", parent.site_mist_id.as_deref());
                    }
                    for child in self.find_limited::<LogicalObject>(filter, 0).await? {
                        let Some(latest) = self
                            .latest_version(doc! { "logical_object_id": child.id })
                            .await?
                            .filter(|version| !version.is_deleted)
                        else {
                            continue;
                        };
                        let configuration = bson_to_json(&latest.configuration);
                        let named = catalog
                            .extract(child_type.scope.as_str(), child_type.key, &configuration)
                            .iter()
                            .any(|found| {
                                std::ptr::eq(found.link, link) && found.id == parent.current_mist_id
                            });
                        if !named {
                            continue;
                        }
                        self.tombstone_logical(child.clone(), actor, audit_id)
                            .await?;
                        tombstoned += 1 + self.cascade(&child, actor, audit_id, depth + 1).await?;
                    }
                }
            }
            Ok(tombstoned)
        }
        .boxed()
    }

    /// Tombstone the live objects of one type, in one site for a site type, that a complete read of their
    /// collection no longer returned, and what each takes with it. How many were tombstoned. Singletons are never
    /// missing.
    #[allow(clippy::too_many_arguments)]
    pub async fn tombstone_missing(
        &self,
        organization_id: ObjectId,
        definition: &ObjectDefinition,
        site_id: Option<&str>,
        present: &[Map<String, Value>],
        actor: Option<&str>,
        audit_id: Option<&str>,
    ) -> Result<u64, PyError> {
        if !self.track_deletions || !definition.is_list {
            return Ok(0);
        }
        let ids: std::collections::HashSet<String> = present
            .iter()
            .map(|configuration| object_id(configuration, definition, site_id))
            .collect();
        let mut filter = doc! {
            "organization_id": organization_id,
            "scope": definition.scope.as_str(),
            "object_type": &definition.key,
            "is_deleted": false,
        };
        if definition.scope == Scope::Site {
            let Some(site_id) = site_id.filter(|id| !id.is_empty()) else {
                return Ok(0);
            };
            filter.insert("site_mist_id", site_id);
        }
        let mut tombstoned = 0;
        for logical in self.find_limited::<LogicalObject>(filter, 0).await? {
            if ids.contains(&logical.current_mist_id) {
                continue;
            }
            self.tombstone_logical(logical.clone(), actor, audit_id)
                .await?;
            tombstoned += 1 + self.cascade(&logical, actor, audit_id, 0).await?;
        }
        Ok(tombstoned)
    }

    /// A delete audit without an id whose name matched no single object: read the audited collection again and
    /// tombstone what is gone from it. A failed read tombstones nothing.
    async fn reconcile_audited_collection(
        &self,
        receipt: &WebhookReceipt,
        target: &AuditTarget,
        organization: &Organization,
        endpoint: &MistEndpoint,
        actor: Option<&str>,
        audit_id: Option<&str>,
    ) -> Result<(), PyError> {
        let client = match service_token(self.store, self.vault, organization)
            .await
            .and_then(|token| MistClient::new(&token, organization.cloud_region, endpoint))
        {
            Ok(client) => client.for_org(organization.id),
            Err(error)
                if error.kind == "CredentialDecryptionError"
                    || error.kind == "LocalProtocolError" =>
            {
                tracing::warn!(audit_id, error = %error.kind,
                    "delete audit: no Mist client to read the collection again; nothing was tombstoned");
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let site_id = target.site_id.as_deref();
        for definition in target.definitions() {
            match client
                .fetch(definition, &organization.mist_org_id, site_id)
                .await
            {
                Ok(present) => {
                    self.tombstone_missing(
                        receipt.organization_id,
                        definition,
                        site_id,
                        &present,
                        actor,
                        audit_id,
                    )
                    .await?;
                }
                Err(error) if error.kind == "MistReadError" => {
                    tracing::warn!(audit_id, object_type = %definition.key, error = %error.message,
                        "delete audit: the collection could not be read again; nothing was tombstoned");
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn find_limited<T: StoredDocument + DeserializeOwned + Send + Sync>(
        &self,
        filter: Document,
        limit: i64,
    ) -> Result<Vec<T>, PyError> {
        use futures_util::TryStreamExt;
        let collection = self.store.collection::<T>();
        let mut find = collection.find(filter);
        if limit > 0 {
            find = find.limit(limit);
        }
        find.await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)
    }

    async fn tombstone_site_children(
        &self,
        organization_id: ObjectId,
        site_id: &str,
        actor: Option<&str>,
        audit_id: Option<&str>,
    ) -> Result<u64, PyError> {
        let children = self
            .find_limited::<LogicalObject>(
                doc! { "organization_id": organization_id, "site_mist_id": site_id, "is_deleted": false },
                0,
            )
            .await?;
        let count = children.len() as u64;
        for child in children {
            self.tombstone_logical(child, actor, audit_id).await?;
        }
        Ok(count)
    }

    async fn tombstone_logical(
        &self,
        mut logical: LogicalObject,
        actor: Option<&str>,
        audit_id: Option<&str>,
    ) -> Result<(), PyError> {
        if logical.is_deleted {
            return Ok(());
        }
        let Some(tombstone) = self.append_tombstone(&logical, actor, audit_id).await? else {
            return Ok(());
        };
        if let Some(mut incarnation) = self
            .find_one::<ObjectIncarnation>(doc! { "_id": tombstone.incarnation_id })
            .await?
            && incarnation.ended_at.is_none()
        {
            incarnation.ended_at = Some(now());
            self.save(incarnation.id, &incarnation).await?;
        }
        logical.current_version = tombstone.version;
        logical.is_deleted = true;
        logical.updated_at = now();
        self.save(logical.id, &logical).await
    }

    /// Append a deletion after the newest version; when that already is a deletion, it is returned instead.
    async fn append_tombstone(
        &self,
        logical: &LogicalObject,
        actor: Option<&str>,
        audit_id: Option<&str>,
    ) -> Result<Option<ObjectVersion>, PyError> {
        for attempt in 1..=TOMBSTONE_ATTEMPTS {
            let Some(latest) = self
                .latest_version(doc! { "logical_object_id": logical.id })
                .await?
            else {
                return Ok(None);
            };
            if latest.is_deleted {
                return Ok(Some(latest));
            }
            let tombstone = ObjectVersion {
                id: ObjectId::new(),
                organization_id: logical.organization_id,
                logical_object_id: latest.logical_object_id,
                incarnation_id: latest.incarnation_id,
                snapshot_id: None,
                version: latest.version + 1,
                event: VersionEvent::Deleted,
                configuration: latest.configuration.clone(),
                configuration_hash: latest.configuration_hash.clone(),
                changed_fields: Vec::new(),
                references: latest.references.clone(),
                is_deleted: true,
                observed_at: now(),
                actor: actor.map(str::to_string),
                audit_id: audit_id.map(str::to_string),
            };
            match self
                .store
                .collection::<ObjectVersion>()
                .insert_one(&tombstone)
                .await
            {
                Ok(_) => return Ok(Some(tombstone)),
                Err(error) if is_duplicate_key(&error) && attempt < TOMBSTONE_ATTEMPTS => continue,
                Err(error) => return Err(db_error(error)),
            }
        }
        Err(PyError::new(
            "RuntimeError",
            "Deletion could not be appended to the object history",
        ))
    }
}

fn references(configuration: &Map<String, Value>) -> Vec<ObjectReference> {
    uuid_references(configuration)
        .into_iter()
        .map(|(target_mist_id, field_path)| ObjectReference {
            target_mist_id,
            target_type: None,
            target_logical_object_id: None,
            field_path,
        })
        .collect()
}

/// `service_token`: decrypt the organization's Mist token, rewriting a legacy ciphertext under the current context
/// only if it is still the one read.
pub async fn service_token(
    store: &Store,
    vault: &Vault,
    organization: &Organization,
) -> Result<String, PyError> {
    let (plaintext, replacement) = vault
        .decrypt_with_migration(&organization.encrypted_service_token)
        .map_err(|e| PyError::new("CredentialDecryptionError", e.python_message()))?;
    if let Some(replacement) = replacement {
        store
            .collection::<Organization>()
            .update_one(
                doc! { "_id": organization.id, "encrypted_service_token": &organization.encrypted_service_token },
                doc! { "$set": { "encrypted_service_token": replacement, "updated_at": now() } },
            )
            .await
            .map_err(db_error)?;
    }
    Ok(plaintext)
}
