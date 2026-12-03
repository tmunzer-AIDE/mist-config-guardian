//! The dependency-aware restore bundle: "this object, at this instant", and everything that takes with it
//! (design doc "Dependency-aware restore: analysis and design", proposed design sections 2 to 4 and 6). It has no
//! Python counterpart; Python's planner treats every UUID a configuration holds the same way.
//!
//! [`build`] reads history and sorts what the restore touches into four groups:
//!
//! - **Required**, always written: the target, the deleted objects it requires, and the children of a deleted
//!   parent (a site's objects, a WLAN template's WLANs and WxLAN rules, a map's zones and beacons).
//! - **Recommended**, ticked: the live objects that were assigned to a deleted target when it was deleted (the WLAN
//!   templates that applied to a site), each with the target's id added back. Devices of a deleted site go here too.
//! - **Optional**, unticked: live objects the restored versions require that changed since the instant.
//! - **Not restorable**: what the registry cannot write, with the reason.
//!
//! [`Bundle::plan`] turns a selection into the ordered actions the executor runs: tiers first (design section 6),
//! dependencies within them, ids of objects that stay deleted dropped where they are only assigned.
//!
//! Side content (`src/side_content.rs`) comes with its object: what a slot held at the instant is written back after
//! the object when the object is recreated, or when the slot holds something else since. Each piece can be left out.

use crate::approvals::{evaluate_policy, plan_hash};
use crate::capture::db_error;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt as _;
use guardian_core::capture::{PyError, bson_to_json};
use guardian_core::registry::{ObjectDefinition, Scope, get_definition};
use guardian_core::relationships::{Kind, Link, catalog};
use guardian_core::secrets::{protect_configuration, reveal_configuration};
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionReason, RestoreActionStatus, RestoreActionType, RestoreMode,
    RestoreOperation, RestoreOperationStateRecord, RestoreStatus, SideContentKey,
    SideContentStepRecord,
};
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectIncarnation, ObjectScope, ObjectVersion,
};
use indexmap::IndexMap;
use mongodb::options::FindOneOptions;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// What to restore: one object, at one instant. Without an instant a deleted object is restored as it was just
/// before its deletion; a live object needs one.
#[derive(Debug, Clone)]
pub struct BundleRequest {
    pub logical_object_id: ObjectId,
    pub at: Option<DateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    Required,
    Recommended,
    Optional,
    NotRestorable,
}

/// Why an object is in the bundle.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Why {
    Target,
    /// Deleted with its parent: a site's object, or a child the catalog names.
    ChildOf {
        parent: ObjectId,
    },
    /// A deleted object a restored one requires, at `path`.
    RequiredBy {
        by: ObjectId,
        path: String,
    },
    /// A live object a restored one requires, changed since the instant.
    ChangedSince {
        by: ObjectId,
        path: String,
    },
    /// A live object that named a deleted one at `path` when it was deleted.
    AssignedAtDeletion {
        to: ObjectId,
        path: String,
    },
}

/// One id a configuration to write holds.
#[derive(Debug, Clone)]
struct Reference {
    location: String,
    mist_id: String,
    /// The catalog link's kind; `None` for a UUID the catalog does not explain.
    kind: Option<Kind>,
    /// The object it names, when history knows it.
    target: Option<ObjectId>,
}

#[derive(Debug, Clone)]
pub struct Item {
    pub logical: LogicalObject,
    pub group: Group,
    /// Ticked by default.
    pub selected: bool,
    /// What the restore writes; `None` when the object already matches.
    pub action: Option<RestoreActionType>,
    /// The version written: the one at the instant, or the current one for an assignment added back.
    pub source: ObjectVersion,
    /// The newest version.
    pub current: ObjectVersion,
    /// The configuration to write, still protected.
    pub payload: Document,
    pub reason: RestoreActionReason,
    pub why: Why,
    pub notes: Vec<String>,
    references: Vec<Reference>,
}

impl Item {
    fn definition(&self) -> Option<&'static ObjectDefinition> {
        get_definition(self.logical.scope.as_str(), &self.logical.object_type)
    }

    /// Recreated: written while it is deleted, so Mist gives it a new id.
    fn recreates(&self) -> bool {
        self.action == Some(RestoreActionType::Create)
    }
}

#[derive(Debug, Clone)]
pub struct Bundle {
    pub organization_id: ObjectId,
    pub target: ObjectId,
    /// Every object is judged as it was at this instant (inclusive).
    pub instant: DateTime,
    pub items: Vec<Item>,
    pub notes: Vec<String>,
    /// Side content that can be written back, object by object in bundle order.
    pub side_content: Vec<SideContentPiece>,
    /// Every object a configuration in the bundle names, as history knows it now.
    objects: HashMap<ObjectId, LogicalObject>,
}

/// What one slot of a bundle's object held at the instant, which differs from what it holds now.
#[derive(Debug, Clone, PartialEq)]
pub struct SideContentPiece {
    pub logical_object_id: ObjectId,
    pub slot: &'static str,
    pub sha256: String,
    pub content_type: String,
    pub size: i64,
    /// When the snapshot that read it ran.
    pub captured_at: DateTime,
}

/// A piece of side content the plan writes back.
#[derive(Debug, Clone, PartialEq)]
pub struct SideContentStep {
    pub piece: SideContentPiece,
    pub name: String,
    /// The order of the object's own action, which runs first; none when the object is not written.
    pub after_order: Option<i64>,
}

impl SideContentStep {
    pub fn record(&self) -> SideContentStepRecord {
        SideContentStepRecord {
            logical_object_id: self.piece.logical_object_id,
            slot: self.piece.slot.to_string(),
            sha256: self.piece.sha256.clone(),
            content_type: self.piece.content_type.clone(),
            size: self.piece.size,
            after_order: self.after_order,
            status: RestoreActionStatus::Pending,
            error: None,
        }
    }
}

/// The plan's warning when it writes side content back.
pub const SIDE_CONTENT_WARNING: &str =
    "Side content is written back after its object, and a compensation does not undo it";

#[derive(Debug)]
pub enum BundleError {
    NotFound,
    Invalid(String),
    Store(PyError),
}

impl From<PyError> for BundleError {
    fn from(error: PyError) -> Self {
        Self::Store(error)
    }
}

/// The administrator's changes to the default ticks, and the secrets they typed for values Mist masked.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    /// Optional objects ticked.
    pub include: HashSet<ObjectId>,
    /// Recommended objects unticked.
    pub exclude: HashSet<ObjectId>,
    /// By object and the masked value's path, as a plan's preflight error names it.
    pub secrets: BTreeMap<(ObjectId, String), TypedSecret>,
    /// Side content left out, by object and slot.
    pub exclude_side_content: BTreeSet<(ObjectId, String)>,
}

/// A secret typed at review. It never shows in a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct TypedSecret(pub String);

impl std::fmt::Debug for TypedSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TypedSecret(**********)")
    }
}

/// The storage context a typed secret is encrypted for.
pub fn typed_secret_context(logical_object_id: ObjectId, path: &str) -> String {
    format!("restore-secret:{}:{path}", logical_object_id.to_hex())
}

/// A masked value the plan still needs typed, as review shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretNeeded {
    pub logical_object_id: ObjectId,
    pub name: String,
    pub path: String,
}

/// Ordered actions, ready to store on a restore operation.
#[derive(Debug, Clone)]
pub struct Plan {
    pub actions: Vec<RestoreAction>,
    pub warnings: Vec<String>,
    pub preflight_errors: Vec<String>,
    /// Masked values no typed secret replaced.
    pub secrets_needed: Vec<SecretNeeded>,
    /// Typed secrets no masked value of a written object took, by object and path.
    pub secrets_unused: Vec<(ObjectId, String)>,
    /// Side content written back, in order.
    pub side_content: Vec<SideContentStep>,
}

/// The plan for one selection, with the warning the organization's approval policy adds when it applies.
pub fn reviewed_plan(
    organization: &Organization,
    bundle: &Bundle,
    selection: &Selection,
    vault: &Vault,
) -> Result<Plan, BundleError> {
    let mut plan = bundle.plan(selection, vault)?;
    let triggered = evaluate_policy(
        &organization.approval_policy,
        &plan.actions,
        RestoreMode::NonDestructive,
    );
    if !triggered.is_empty() {
        let rules: Vec<&str> = triggered.iter().map(|rule| rule.detail.as_str()).collect();
        plan.warnings.push(format!(
            "Approval by a second administrator is required before execution: {}",
            rules.join(", ")
        ));
    }
    Ok(plan)
}

/// Store a plan as a planned restore operation, with the state record that holds its reviewed hash, the approval
/// rules it triggers and the bundle it came from. A prepared plan names the backup its baselines were read in.
#[allow(clippy::too_many_arguments)]
pub async fn store_plan(
    store: &Store,
    organization: &Organization,
    requested_by: ObjectId,
    bundle: &Bundle,
    plan: Plan,
    request: &BundleRequest,
    selection: &Selection,
    baseline_snapshot_id: Option<ObjectId>,
    vault: &Vault,
) -> anyhow::Result<RestoreOperation> {
    let triggered = evaluate_policy(
        &organization.approval_policy,
        &plan.actions,
        RestoreMode::NonDestructive,
    );
    let side_content = plan.side_content.clone();
    let now = DateTime::now();
    let operation = RestoreOperation {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        organization_id: organization.id,
        requested_by,
        mode: RestoreMode::NonDestructive,
        include_dependencies: true,
        requested_version_ids: bundle
            .item(bundle.target)
            .map(|item| item.source.id)
            .into_iter()
            .collect(),
        baseline_snapshot_id,
        superseded_by: None,
        target_at: bundle.instant,
        status: RestoreStatus::Planned,
        actions: plan.actions,
        warnings: plan.warnings,
        preflight_errors: plan.preflight_errors,
        credential_actor: None,
        encrypted_delegated_credential: None,
        delegated_credential_expires_at: None,
        started_at: None,
        completed_at: None,
        failure_action_order: None,
        task_id: None,
        dismissed_at: None,
        dismissed_by: None,
    };
    store
        .collection::<RestoreOperation>()
        .insert_one(&operation)
        .await?;
    let record = RestoreOperationStateRecord {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        organization_id: organization.id,
        operation_id: operation.id,
        plan_hash: plan_hash(&operation.actions)?,
        triggered_rules: triggered
            .iter()
            .map(bson::to_document)
            .collect::<Result<_, _>>()?,
        safety_snapshot: Vec::new(),
        verification: None,
        compensates_operation_id: None,
        compensation_operation_id: None,
        bundle: Some(bundle.record(request.at, selection, &side_content, vault)?),
    };
    store
        .collection::<RestoreOperationStateRecord>()
        .insert_one(&record)
        .await?;
    Ok(operation)
}

/// The tier an object is written in (design section 6), then its place within the tier.
pub fn tier(scope: ObjectScope, object_type: &str, reason: RestoreActionReason) -> (u8, u8) {
    if reason == RestoreActionReason::ReferenceRewrite {
        return (9, 0);
    }
    match (scope, object_type) {
        (ObjectScope::Org, "sitegroups" | "alarmtemplates" | "rftemplates" | "aptemplates")
        | (ObjectScope::Org, "networktemplates" | "secpolicies" | "avprofiles" | "idpprofiles")
        | (ObjectScope::Org, "secintelprofiles" | "networks" | "services" | "vpns")
        | (ObjectScope::Org, "mxclusters" | "assetfilters" | "nacportals" | "settings")
        | (ObjectScope::Org, "aamwprofiles") => (1, 0),
        (
            ObjectScope::Org,
            "servicepolicies" | "mxtunnels" | "deviceprofiles" | "switchprofiles",
        )
        | (ObjectScope::Org, "nactags" | "ssos" | "mxedges") => (2, 0),
        (ObjectScope::Org, "gatewaytemplates" | "hubprofiles" | "sitetemplates") => (3, 0),
        (ObjectScope::Org, "sites") => (4, 0),
        (ObjectScope::Site, "info" | "settings") => (4, 1),
        (ObjectScope::Site, "maps") => (4, 2),
        (ObjectScope::Site, "zones" | "rssizones" | "beacons" | "vbeacons") => (4, 3),
        (ObjectScope::Site, "wxtags" | "wxtunnels" | "assetfilters") => (4, 4),
        (ObjectScope::Site, "wlans") => (4, 5),
        (ObjectScope::Site, "devices") => (8, 0),
        // A topology names its switches, which come back with their site first.
        (_, "evpn_topologies") => (8, 1),
        (ObjectScope::Site, _) => (4, 6),
        (ObjectScope::Org, "templates" | "wxtags" | "wxtunnels") => (5, 0),
        (ObjectScope::Org, "wlans") => (6, 0),
        (ObjectScope::Org, "wxrules" | "psks" | "pskportals" | "nacrules") => (7, 0),
        (ObjectScope::Org, _) => (9, 0),
    }
}

/// One second is the smallest step a stored instant has; a deletion is judged just before it.
const JUST_BEFORE_MS: i64 = 1;

struct Builder<'a> {
    store: &'a Store,
    organization_id: ObjectId,
    instant: DateTime,
    items: Vec<Item>,
    index: HashMap<ObjectId, usize>,
    notes: Vec<String>,
    logicals: HashMap<String, Option<LogicalObject>>,
}

/// Read history and sort what restoring `request` touches into its groups.
pub async fn build(
    store: &Store,
    organization_id: ObjectId,
    request: &BundleRequest,
) -> Result<Bundle, BundleError> {
    let target = store
        .collection::<LogicalObject>()
        .find_one(doc! { "_id": request.logical_object_id, "organization_id": organization_id })
        .await
        .map_err(db_error)?
        .ok_or(BundleError::NotFound)?;
    let mut builder = Builder {
        store,
        organization_id,
        instant: DateTime::now(),
        items: Vec::new(),
        index: HashMap::new(),
        notes: Vec::new(),
        logicals: HashMap::new(),
    };
    let source = match request.at {
        Some(at) => {
            builder.instant = at;
            builder
                .version_at(target.id)
                .await?
                .filter(|version| !version.is_deleted)
                .ok_or_else(|| {
                    BundleError::Invalid(format!("{} did not exist at that instant", target.name))
                })?
        }
        None => {
            let current = builder.latest(target.id).await?;
            let deletion = current
                .filter(|version| version.is_deleted)
                .ok_or_else(|| {
                    BundleError::Invalid(format!(
                        "{} still exists; choose the instant to restore it to",
                        target.name
                    ))
                })?;
            builder.instant =
                DateTime::from_millis(deletion.observed_at.timestamp_millis() - JUST_BEFORE_MS);
            builder.last_live(&target).await?.ok_or_else(|| {
                BundleError::Invalid(format!("No live version of {} was recorded", target.name))
            })?
        }
    };
    let target_id = target.id;
    builder
        .add(target, source, Group::Required, Why::Target)
        .await?;
    builder.expand().await?;
    let side_content = builder.side_content().await?;
    Ok(Bundle {
        organization_id,
        target: target_id,
        instant: builder.instant,
        items: builder.items,
        notes: builder.notes,
        side_content,
        objects: builder
            .logicals
            .into_values()
            .flatten()
            .map(|logical| (logical.id, logical))
            .collect(),
    })
}

impl Builder<'_> {
    /// Each slot of each object whose content at the instant should come back: all of it for an object recreated,
    /// what differs from the last snapshot's for one that lives. A slot filled only since is noted and left.
    async fn side_content(&mut self) -> Result<Vec<SideContentPiece>, PyError> {
        let mut pieces = Vec::new();
        for item in &mut self.items {
            let Some(definition) = item.definition() else {
                continue;
            };
            for slot in crate::side_content::slots_of(definition) {
                let logical_id = item.logical.id;
                let then = crate::side_content::capture_at(
                    self.store,
                    logical_id,
                    slot.name,
                    Some(self.instant),
                )
                .await?;
                let now = crate::side_content::capture_at(self.store, logical_id, slot.name, None)
                    .await?;
                let held = |c: &Option<
                    guardian_store::documents::side_content::SideContentCapture,
                >| { c.as_ref().and_then(|c| c.sha256.clone()) };
                match then {
                    Some(then) if then.sha256.is_some() => {
                        if item.logical.is_deleted || held(&now) != then.sha256 {
                            pieces.push(SideContentPiece {
                                logical_object_id: logical_id,
                                slot: slot.name,
                                sha256: then.sha256.clone().unwrap_or_default(),
                                content_type: then.content_type.clone().unwrap_or_default(),
                                size: then.size.unwrap_or_default(),
                                captured_at: then.captured_at,
                            });
                        }
                    }
                    _ => {
                        if !item.logical.is_deleted && held(&now).is_some() {
                            item.notes.push(format!(
                                "Its {} was added after that instant and is left as it is",
                                slot.name.replace('_', " ")
                            ));
                        }
                    }
                }
            }
        }
        Ok(pieces)
    }

    async fn one_version(
        &self,
        filter: Document,
        sort: Document,
    ) -> Result<Option<ObjectVersion>, PyError> {
        self.store
            .collection::<ObjectVersion>()
            .find_one(filter)
            .with_options(FindOneOptions::builder().sort(sort).build())
            .await
            .map_err(db_error)
    }

    /// The version in effect at the instant, deleted or not.
    async fn version_at(&self, logical_id: ObjectId) -> Result<Option<ObjectVersion>, PyError> {
        self.one_version(
            doc! { "logical_object_id": logical_id, "observed_at": { "$lte": self.instant } },
            doc! { "observed_at": -1, "version": -1 },
        )
        .await
    }

    async fn latest(&self, logical_id: ObjectId) -> Result<Option<ObjectVersion>, PyError> {
        self.one_version(
            doc! { "logical_object_id": logical_id },
            doc! { "version": -1 },
        )
        .await
    }

    /// The version a deleted object comes back as: the one live at the instant, or else its last live one.
    async fn last_live(&self, logical: &LogicalObject) -> Result<Option<ObjectVersion>, PyError> {
        if let Some(version) = self
            .version_at(logical.id)
            .await?
            .filter(|version| !version.is_deleted)
        {
            return Ok(Some(version));
        }
        self.one_version(
            doc! { "logical_object_id": logical.id, "is_deleted": false },
            doc! { "version": -1 },
        )
        .await
    }

    /// The logical object a Mist id names, through any incarnation of it.
    async fn resolve(&mut self, mist_id: &str) -> Result<Option<LogicalObject>, PyError> {
        if let Some(known) = self.logicals.get(mist_id) {
            return Ok(known.clone());
        }
        let incarnation = self
            .store
            .collection::<ObjectIncarnation>()
            .find_one(doc! { "organization_id": self.organization_id, "mist_object_id": mist_id })
            .await
            .map_err(db_error)?;
        let logical = match incarnation {
            Some(incarnation) => self
                .store
                .collection::<LogicalObject>()
                .find_one(doc! { "_id": incarnation.logical_object_id })
                .await
                .map_err(db_error)?,
            None => None,
        };
        self.logicals.insert(mist_id.to_string(), logical.clone());
        Ok(logical)
    }

    async fn find_logicals(&self, filter: Document) -> Result<Vec<LogicalObject>, PyError> {
        let mut found: Vec<LogicalObject> = self
            .store
            .collection::<LogicalObject>()
            .find(filter)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        found.sort_by(|a, b| (&a.object_type, &a.name, a.id).cmp(&(&b.object_type, &b.name, b.id)));
        Ok(found)
    }

    /// Every id `configuration` holds, catalogued or not, with the object each names.
    async fn references(
        &mut self,
        logical: &LogicalObject,
        configuration: &Document,
    ) -> Result<Vec<Reference>, PyError> {
        let json = bson_to_json(configuration);
        let scope = logical.scope.as_str();
        let catalog = catalog();
        let mut found: Vec<(String, String, Option<Kind>)> = catalog
            .extract(scope, &logical.object_type, &json)
            .into_iter()
            .map(|found| (found.location, found.id, Some(found.link.kind)))
            .collect();
        found.extend(
            catalog
                .unclassified(scope, &logical.object_type, &json)
                .into_iter()
                .map(|(id, location)| (location, id, None)),
        );
        let mut references = Vec::new();
        for (location, mist_id, kind) in found {
            let target = self.resolve(&mist_id).await?.map(|target| target.id);
            references.push(Reference {
                location,
                mist_id,
                kind,
                target,
            });
        }
        Ok(references)
    }

    /// Put an object in the bundle, unless it is there already. `false` when it was.
    async fn add(
        &mut self,
        logical: LogicalObject,
        source: ObjectVersion,
        group: Group,
        why: Why,
    ) -> Result<bool, PyError> {
        if self.index.contains_key(&logical.id) {
            return Ok(false);
        }
        let current = self
            .latest(logical.id)
            .await?
            .unwrap_or_else(|| source.clone());
        let definition = get_definition(logical.scope.as_str(), &logical.object_type);
        let device_of_deleted_site = logical.scope == ObjectScope::Site
            && logical.object_type == "devices"
            && matches!(why, Why::ChildOf { .. });
        let action = if logical.is_deleted {
            // A device is never created: it went back to the inventory with its site, and is assigned again.
            if device_of_deleted_site || definition.is_some_and(|d| !d.is_list) {
                Some(RestoreActionType::Update)
            } else {
                Some(RestoreActionType::Create)
            }
        } else if source.configuration_hash == current.configuration_hash {
            None
        } else {
            Some(RestoreActionType::Update)
        };
        let references = self.references(&logical, &source.configuration).await?;
        let mut item = Item {
            payload: source.configuration.clone(),
            logical,
            group,
            selected: group != Group::Optional,
            action,
            source,
            current,
            reason: RestoreActionReason::Restore,
            why,
            notes: Vec::new(),
            references,
        };
        if action.is_none() && matches!(item.why, Why::Target) {
            item.notes
                .push("Already matches the chosen version".to_string());
        }
        if let Some(reason) = unwritable(&item) {
            if group == Group::Required {
                item.notes.push(reason);
            } else {
                item.group = Group::NotRestorable;
                item.selected = false;
                item.notes.push(reason);
            }
        } else if device_of_deleted_site {
            item.notes.push(
                "Assigned to the recreated site through the inventory, unless it is now on another site, where it is left"
                    .into(),
            );
        }
        self.index.insert(item.logical.id, self.items.len());
        self.items.push(item);
        Ok(true)
    }

    /// Follow the required objects until nothing new is reached.
    async fn expand(&mut self) -> Result<(), PyError> {
        let mut queue: VecDeque<usize> = VecDeque::from([0]);
        while let Some(position) = queue.pop_front() {
            let item = self.items[position].clone();
            let before = self.items.len();
            if item.logical.is_deleted && item.group == Group::Required {
                self.add_children(&item).await?;
                self.add_assignments(&item).await?;
            }
            for reference in &item.references {
                if matches!(reference.kind, Some(Kind::Requires | Kind::Contains)) {
                    self.add_requirement(&item, reference).await?;
                }
            }
            queue.extend(
                (before..self.items.len()).filter(|&i| self.items[i].group == Group::Required),
            );
        }
        Ok(())
    }

    /// The children a deleted parent takes with it, as they were at the instant.
    async fn add_children(&mut self, parent: &Item) -> Result<(), PyError> {
        let logical = &parent.logical;
        let why = Why::ChildOf { parent: logical.id };
        if logical.scope == ObjectScope::Org && logical.object_type == "sites" {
            let children = self
                .find_logicals(doc! {
                    "organization_id": self.organization_id,
                    "scope": "site",
                    "site_mist_id": &logical.current_mist_id,
                })
                .await?;
            for child in children {
                self.add_child(child, why.clone()).await?;
            }
        }
        let catalog = catalog();
        for link in catalog.children_of(logical.scope.as_str(), &logical.object_type) {
            for child_type in &link.from {
                let mut filter = doc! {
                    "organization_id": self.organization_id,
                    "scope": child_type.scope.as_str(),
                    "object_type": child_type.key,
                };
                if child_type.scope == Scope::Site {
                    filter.insert("site_mist_id", logical.site_mist_id.as_deref());
                }
                for child in self.find_logicals(filter).await? {
                    if self.index.contains_key(&child.id) {
                        continue;
                    }
                    let Some(version) = self
                        .version_at(child.id)
                        .await?
                        .filter(|version| !version.is_deleted)
                    else {
                        continue;
                    };
                    let names_parent = catalog
                        .extract(
                            child_type.scope.as_str(),
                            child_type.key,
                            &bson_to_json(&version.configuration),
                        )
                        .iter()
                        .any(|found| {
                            std::ptr::eq(found.link, link) && found.id == logical.current_mist_id
                        });
                    if names_parent {
                        self.add_child(child, why.clone()).await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// A child live at the instant and deleted since comes back with its parent; devices are only recommended.
    async fn add_child(&mut self, child: LogicalObject, why: Why) -> Result<(), PyError> {
        if !child.is_deleted || self.index.contains_key(&child.id) {
            return Ok(());
        }
        let Some(version) = self
            .version_at(child.id)
            .await?
            .filter(|version| !version.is_deleted)
        else {
            return Ok(());
        };
        let group = if child.scope == ObjectScope::Site && child.object_type == "devices" {
            Group::Recommended
        } else {
            Group::Required
        };
        self.add(child, version, group, why).await?;
        Ok(())
    }

    /// What a restored object requires: recreated when deleted, offered when it changed since the instant.
    async fn add_requirement(&mut self, by: &Item, reference: &Reference) -> Result<(), PyError> {
        let Some(target_id) = reference.target else {
            return Ok(());
        };
        if self.index.contains_key(&target_id) {
            return Ok(());
        }
        let Some(logical) = self.resolve(&reference.mist_id).await? else {
            return Ok(());
        };
        if logical.is_deleted {
            let Some(version) = self.last_live(&logical).await? else {
                self.notes.push(format!(
                    "{} requires {} at {}, which has no live version recorded",
                    by.logical.name, logical.name, reference.location
                ));
                return Ok(());
            };
            self.add(
                logical,
                version,
                Group::Required,
                Why::RequiredBy {
                    by: by.logical.id,
                    path: reference.location.clone(),
                },
            )
            .await?;
            return Ok(());
        }
        let Some(version) = self
            .version_at(logical.id)
            .await?
            .filter(|version| !version.is_deleted)
        else {
            return Ok(());
        };
        let current = self.latest(logical.id).await?;
        if current.is_some_and(|current| current.configuration_hash == version.configuration_hash) {
            return Ok(());
        }
        self.add(
            logical,
            version,
            Group::Optional,
            Why::ChangedSince {
                by: by.logical.id,
                path: reference.location.clone(),
            },
        )
        .await?;
        Ok(())
    }

    /// The live objects a deleted target was assigned to when it was deleted, each with the target's id added
    /// back to its current configuration where it was then.
    async fn add_assignments(&mut self, target: &Item) -> Result<(), PyError> {
        let old_id = target.logical.current_mist_id.clone();
        let catalog = catalog();
        let scope = target.logical.scope.as_str();
        let links: Vec<&'static Link> = catalog
            .links
            .iter()
            .filter(|link| {
                link.kind == Kind::Assigned
                    && link
                        .to
                        .iter()
                        .any(|t| t.matches(scope, &target.logical.object_type))
            })
            .collect();
        for link in links {
            for from in &link.from {
                let mut filter = doc! {
                    "organization_id": self.organization_id,
                    "scope": from.scope.as_str(),
                    "object_type": from.key,
                    "is_deleted": false,
                };
                if from.scope == Scope::Site && target.logical.scope == ObjectScope::Site {
                    filter.insert("site_mist_id", target.logical.site_mist_id.as_deref());
                }
                for candidate in self.find_logicals(filter).await? {
                    let Some(then) = self
                        .version_at(candidate.id)
                        .await?
                        .filter(|version| !version.is_deleted)
                    else {
                        continue;
                    };
                    let locations: Vec<String> = catalog
                        .extract(
                            from.scope.as_str(),
                            from.key,
                            &bson_to_json(&then.configuration),
                        )
                        .into_iter()
                        .filter(|found| std::ptr::eq(found.link, link) && found.id == old_id)
                        .map(|found| found.location)
                        .collect();
                    for location in locations {
                        self.add_back(&candidate, target, &location, link).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn add_back(
        &mut self,
        candidate: &LogicalObject,
        target: &Item,
        location: &str,
        link: &'static Link,
    ) -> Result<(), PyError> {
        let old_id = &target.logical.current_mist_id;
        let position = match self.index.get(&candidate.id) {
            Some(&position) => {
                if self.items[position].reason != RestoreActionReason::ReferenceRewrite {
                    // Restored from its own version, which already names the target where it did then.
                    return Ok(());
                }
                position
            }
            None => {
                let Some(current) = self
                    .latest(candidate.id)
                    .await?
                    .filter(|version| !version.is_deleted)
                else {
                    return Ok(());
                };
                let references = self.references(candidate, &current.configuration).await?;
                let item = Item {
                    logical: candidate.clone(),
                    group: Group::Recommended,
                    selected: true,
                    action: None,
                    source: current.clone(),
                    payload: current.configuration.clone(),
                    current,
                    reason: RestoreActionReason::ReferenceRewrite,
                    why: Why::AssignedAtDeletion {
                        to: target.logical.id,
                        path: location.to_string(),
                    },
                    notes: Vec::new(),
                    references,
                };
                self.index.insert(item.logical.id, self.items.len());
                self.items.push(item);
                self.items.len() - 1
            }
        };
        let item = &mut self.items[position];
        let already = catalog()
            .extract(
                item.logical.scope.as_str(),
                &item.logical.object_type,
                &bson_to_json(&item.payload),
            )
            .iter()
            .any(|found| std::ptr::eq(found.link, link) && &found.id == old_id);
        let outcome = if already {
            // Mist kept the old id: it is pointed at the recreated object's new one.
            Ok(format!(
                "now points at the recreated {}",
                target.logical.name
            ))
        } else {
            put_back(&mut item.payload, location, old_id).map(|()| {
                item.references.push(Reference {
                    location: location.to_string(),
                    mist_id: old_id.clone(),
                    kind: Some(Kind::Assigned),
                    target: Some(target.logical.id),
                });
                format!("{} is added back at {location}", target.logical.name)
            })
        };
        match outcome {
            Ok(note) => {
                let first = item.action.is_none();
                item.action = Some(RestoreActionType::Update);
                item.notes.push(note);
                if first && let Some(reason) = unwritable(item) {
                    item.group = Group::NotRestorable;
                    item.selected = false;
                    item.notes.push(reason);
                }
            }
            Err(why) => {
                let name = item.logical.name.clone();
                if item.action.is_none() {
                    // Nothing else to write: it is not offered at all. It was the last one added.
                    let id = item.logical.id;
                    self.items.pop();
                    self.index.remove(&id);
                }
                self.notes.push(format!(
                    "{name} named {} at {location} when it was deleted; {why}, so it is left alone",
                    target.logical.name
                ));
            }
        }
        Ok(())
    }
}

/// Why the registry cannot write an item, if it cannot.
fn unwritable(item: &Item) -> Option<String> {
    let action = item.action?;
    let Some(definition) = item.definition() else {
        return Some(format!(
            "{}:{} is not a restorable type",
            item.logical.scope.as_str(),
            item.logical.object_type
        ));
    };
    if item.logical.scope == ObjectScope::Site
        && item.logical.object_type == "devices"
        && action == RestoreActionType::Create
    {
        return Some(
            "A device comes back with its site, which assigns it through the inventory; restore the site instead"
                .into(),
        );
    }
    if item.logical.scope == ObjectScope::Site
        && item.logical.object_type == "devices"
        && action == RestoreActionType::Update
        && item.logical.is_deleted
        && !matches!(item.payload.get("mac"), Some(Bson::String(mac)) if !mac.is_empty())
    {
        return Some(
            "No MAC address was recorded for it, so the inventory cannot assign it".into(),
        );
    }
    let supported = match action {
        RestoreActionType::Create => definition.create_supported,
        RestoreActionType::Update => definition.update_supported,
        RestoreActionType::Delete => definition.delete_supported,
    };
    (!supported).then(|| {
        format!(
            "{} is not supported for {}",
            action.as_str(),
            definition.label
        )
    })
}

/// A path step: a field, or a list position.
fn steps(location: &str) -> Vec<&str> {
    location.split('.').collect()
}

/// Add `id` back where a configuration held it: appended to the list it was in, or set on the field it was, when
/// that field is empty now. The reason when it cannot be.
fn put_back(configuration: &mut Document, location: &str, id: &str) -> Result<(), &'static str> {
    let steps = steps(location);
    let (last, parents) = steps.split_last().ok_or("the place is empty")?;
    let is_position = last.parse::<usize>().is_ok();
    let (container_steps, field) = if is_position {
        let (field, parents) = parents
            .split_last()
            .ok_or("the list is the whole configuration")?;
        (parents, *field)
    } else {
        (parents, *last)
    };
    let mut cursor = configuration;
    let mut rest = container_steps;
    while let Some((step, tail)) = rest.split_first() {
        let child = cursor.get_mut(*step).ok_or("that place no longer exists")?;
        // List positions inside the path: walk into the entry, which must still be an object.
        let mut child = child;
        let mut tail = tail;
        while let Bson::Array(list) = child {
            let (position, after) = tail.split_first().ok_or("that place no longer exists")?;
            let position: usize = position
                .parse()
                .map_err(|_| "that place no longer exists")?;
            child = list
                .get_mut(position)
                .ok_or("that place no longer exists")?;
            tail = after;
        }
        cursor = match child {
            Bson::Document(document) => document,
            _ => return Err("that place no longer exists"),
        };
        rest = tail;
    }
    let container = cursor;
    if is_position {
        match container.get_mut(field) {
            Some(Bson::Array(list)) => {
                list.push(Bson::String(id.to_string()));
                Ok(())
            }
            None | Some(Bson::Null) => {
                container.insert(field, Bson::Array(vec![Bson::String(id.to_string())]));
                Ok(())
            }
            _ => Err("that place is no longer a list"),
        }
    } else {
        match container.get(field) {
            None | Some(Bson::Null) => {
                container.insert(field, id);
                Ok(())
            }
            Some(Bson::String(value)) if value.is_empty() => {
                container.insert(field, id);
                Ok(())
            }
            _ => Err("it names another object now"),
        }
    }
}

/// Remove the ids at `locations` from a configuration: list entries leave their list, fields are removed.
fn remove_at(configuration: &mut Document, locations: &[String]) {
    // Highest positions first, so the earlier ones stay where they were.
    let mut ordered: Vec<Vec<&str>> = locations.iter().map(|l| steps(l)).collect();
    ordered.sort_by(|a, b| {
        let key = |s: &Vec<&str>| {
            s.iter()
                .map(|p| p.parse::<usize>().ok())
                .collect::<Vec<_>>()
        };
        key(b).cmp(&key(a)).then_with(|| b.cmp(a))
    });
    for path in ordered {
        remove_one(configuration, &path);
    }
}

fn remove_one(configuration: &mut Document, path: &[&str]) {
    fn in_bson(value: &mut Bson, path: &[&str]) {
        let Some((first, rest)) = path.split_first() else {
            return;
        };
        match value {
            Bson::Document(document) => in_document(document, path),
            Bson::Array(list) => {
                let Ok(position) = first.parse::<usize>() else {
                    return;
                };
                if rest.is_empty() {
                    if position < list.len() {
                        list.remove(position);
                    }
                } else if let Some(child) = list.get_mut(position) {
                    in_bson(child, rest);
                }
            }
            _ => {}
        }
    }
    fn in_document(document: &mut Document, path: &[&str]) {
        let Some((first, rest)) = path.split_first() else {
            return;
        };
        if rest.is_empty() {
            document.remove(*first);
        } else if let Some(child) = document.get_mut(*first) {
            in_bson(child, rest);
        }
    }
    in_document(configuration, path);
}

/// Replace each masked secret `typed` has a value for, at the same dotted path `masked_secrets` names it by.
fn fill_masked(
    value: &mut Bson,
    sensitive: &[String],
    path: &str,
    typed: &mut impl FnMut(&str) -> Option<String>,
) {
    let join = |step: &str| {
        if path.is_empty() {
            step.to_string()
        } else {
            format!("{path}.{step}")
        }
    };
    match value {
        Bson::Document(document) => {
            for (key, child) in document.iter_mut() {
                let child_path = join(key);
                match child {
                    Bson::String(s)
                        if sensitive.contains(&key.to_lowercase())
                            && !s.is_empty()
                            && s.chars().all(|c| c == '*') =>
                    {
                        if let Some(secret) = typed(&child_path) {
                            *child = Bson::String(secret);
                        }
                    }
                    _ => fill_masked(child, sensitive, &child_path, typed),
                }
            }
        }
        Bson::Array(items) => {
            for (position, child) in items.iter_mut().enumerate() {
                fill_masked(child, sensitive, &join(&position.to_string()), typed);
            }
        }
        _ => {}
    }
}

/// Masked secrets (`****`) that the configuration would replay, as dotted paths.
fn masked_secrets(value: &Bson, sensitive: &[String], path: &str, out: &mut Vec<String>) {
    let join = |step: &str| {
        if path.is_empty() {
            step.to_string()
        } else {
            format!("{path}.{step}")
        }
    };
    match value {
        Bson::Document(document) => {
            for (key, child) in document {
                let child_path = join(key);
                match child {
                    Bson::String(s)
                        if sensitive.contains(&key.to_lowercase())
                            && !s.is_empty()
                            && s.chars().all(|c| c == '*') =>
                    {
                        out.push(child_path)
                    }
                    _ => masked_secrets(child, sensitive, &child_path, out),
                }
            }
        }
        Bson::Array(items) => {
            for (position, child) in items.iter().enumerate() {
                masked_secrets(child, sensitive, &join(&position.to_string()), out);
            }
        }
        _ => {}
    }
}

impl Group {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Recommended => "recommended",
            Self::Optional => "optional",
            Self::NotRestorable => "not_restorable",
        }
    }
}

impl Why {
    /// As the API shows it.
    pub fn view(&self) -> serde_json::Value {
        use serde_json::json;
        match self {
            Self::Target => json!({ "kind": "target" }),
            Self::ChildOf { parent } => json!({ "kind": "child_of", "parent": parent.to_hex() }),
            Self::RequiredBy { by, path } => {
                json!({ "kind": "required_by", "by": by.to_hex(), "path": path })
            }
            Self::ChangedSince { by, path } => {
                json!({ "kind": "changed_since", "by": by.to_hex(), "path": path })
            }
            Self::AssignedAtDeletion { to, path } => {
                json!({ "kind": "assigned_at_deletion", "to": to.to_hex(), "path": path })
            }
        }
    }
}

impl Item {
    /// Whether a selection writes it.
    pub fn ticked(&self, selection: &Selection) -> bool {
        match self.group {
            Group::Required => true,
            Group::Recommended => !selection.exclude.contains(&self.logical.id),
            Group::Optional => selection.include.contains(&self.logical.id),
            Group::NotRestorable => false,
        }
    }

    /// As the API shows it for review.
    pub fn view(&self, selection: &Selection) -> serde_json::Value {
        serde_json::json!({
            "logical_object_id": self.logical.id.to_hex(),
            "scope": self.logical.scope.as_str(),
            "object_type": self.logical.object_type,
            "name": self.logical.name,
            "site_mist_id": self.logical.site_mist_id,
            "group": self.group.as_str(),
            "selected_by_default": self.selected,
            "selected": self.action.is_some() && self.ticked(selection),
            "action": self.action.map(RestoreActionType::as_str),
            "source_version_id": self.source.id.to_hex(),
            "why": self.why.view(),
            "notes": self.notes,
        })
    }
}

impl Bundle {
    /// The bundle's objects for review, group by group.
    pub fn view(&self, selection: &Selection) -> serde_json::Value {
        let mut groups = serde_json::Map::new();
        for group in [
            Group::Required,
            Group::Recommended,
            Group::Optional,
            Group::NotRestorable,
        ] {
            groups.insert(
                group.as_str().to_string(),
                self.items
                    .iter()
                    .filter(|item| item.group == group)
                    .map(|item| item.view(selection))
                    .collect(),
            );
        }
        let side_content: Vec<serde_json::Value> = self
            .side_content
            .iter()
            .map(|piece| {
                serde_json::json!({
                    "logical_object_id": piece.logical_object_id.to_hex(),
                    "name": self.object(piece.logical_object_id).map(|l| l.name.clone()),
                    "slot": piece.slot,
                    "content_type": piece.content_type,
                    "size": piece.size,
                    "captured_at": crate::api::iso(piece.captured_at),
                    "selected": self.writes_back(piece, selection),
                })
            })
            .collect();
        serde_json::json!({
            "target": self.target.to_hex(),
            "instant": crate::api::iso(self.instant),
            "groups": groups,
            "side_content": side_content,
            "notes": self.notes,
        })
    }

    /// What to keep beside a plan built from this bundle.
    pub fn record(
        &self,
        at: Option<DateTime>,
        selection: &Selection,
        side_content: &[SideContentStep],
        vault: &Vault,
    ) -> anyhow::Result<guardian_store::documents::restore::RestoreBundleRecord> {
        let sorted = |ids: &HashSet<ObjectId>| {
            let mut ids: Vec<ObjectId> = ids.iter().copied().collect();
            ids.sort();
            ids
        };
        Ok(guardian_store::documents::restore::RestoreBundleRecord {
            logical_object_id: self.target,
            at,
            instant: self.instant,
            include: sorted(&selection.include),
            exclude: sorted(&selection.exclude),
            items: self
                .items
                .iter()
                .map(|item| {
                    bson::to_document(&item.view(selection)).expect("a JSON object is a document")
                })
                .collect(),
            notes: self.notes.clone(),
            secrets: selection
                .secrets
                .iter()
                .map(|((logical_object_id, path), TypedSecret(value))| {
                    Ok(guardian_store::documents::restore::TypedSecretRecord {
                        logical_object_id: *logical_object_id,
                        path: path.clone(),
                        encrypted: vault
                            .encrypt_for_context(
                                value,
                                &typed_secret_context(*logical_object_id, path),
                            )
                            .map_err(|_| anyhow::anyhow!("a typed secret is empty"))?,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
            exclude_side_content: selection
                .exclude_side_content
                .iter()
                .map(|(logical_object_id, slot)| SideContentKey {
                    logical_object_id: *logical_object_id,
                    slot: slot.clone(),
                })
                .collect(),
            side_content: side_content.iter().map(SideContentStep::record).collect(),
        })
    }

    /// Whether a selection writes a piece back: its object is ticked, and either written or live.
    fn writes_back(&self, piece: &SideContentPiece, selection: &Selection) -> bool {
        !selection
            .exclude_side_content
            .contains(&(piece.logical_object_id, piece.slot.to_string()))
            && self.item(piece.logical_object_id).is_some_and(|item| {
                item.ticked(selection) && (item.action.is_some() || !item.logical.is_deleted)
            })
    }

    pub fn item(&self, logical_id: ObjectId) -> Option<&Item> {
        self.items.iter().find(|item| item.logical.id == logical_id)
    }

    /// The ordered actions for a selection. Required objects cannot be unticked, and what cannot be written cannot
    /// be ticked; both are refused rather than ignored.
    pub fn plan(&self, selection: &Selection, vault: &Vault) -> Result<Plan, BundleError> {
        for id in &selection.exclude {
            match self.item(*id) {
                Some(item) if item.group == Group::Required => {
                    return Err(BundleError::Invalid(format!(
                        "{} is required by this restore and cannot be left out",
                        item.logical.name
                    )));
                }
                Some(_) => {}
                None => {
                    return Err(BundleError::Invalid(
                        "An unticked object is not in this restore".into(),
                    ));
                }
            }
        }
        for id in &selection.include {
            match self.item(*id) {
                Some(item) if item.group == Group::NotRestorable => {
                    return Err(BundleError::Invalid(format!(
                        "{} cannot be restored: {}",
                        item.logical.name,
                        item.notes
                            .last()
                            .map(String::as_str)
                            .unwrap_or("not supported")
                    )));
                }
                Some(_) => {}
                None => {
                    return Err(BundleError::Invalid(
                        "A ticked object is not in this restore".into(),
                    ));
                }
            }
        }
        for (id, slot) in &selection.exclude_side_content {
            if !self
                .side_content
                .iter()
                .any(|piece| piece.logical_object_id == *id && piece.slot == slot)
            {
                return Err(BundleError::Invalid(
                    "Side content left out is not in this restore".into(),
                ));
            }
        }
        let chosen: Vec<&Item> = self
            .items
            .iter()
            .filter(|item| item.action.is_some() && item.ticked(selection))
            .collect();
        let recreated: HashMap<ObjectId, &Item> = chosen
            .iter()
            .filter(|item| item.recreates())
            .map(|item| (item.logical.id, *item))
            .collect();
        let mut warnings: Vec<String> = Vec::new();
        let mut preflight_errors: Vec<String> = Vec::new();
        let mut secrets_needed: Vec<SecretNeeded> = Vec::new();
        let mut secrets_used: HashSet<(ObjectId, String)> = HashSet::new();
        let mut actions: Vec<RestoreAction> = Vec::new();
        let mut assigned_to_recreated: Vec<(ObjectId, ObjectId)> = Vec::new();
        for item in &chosen {
            let mut payload = item.payload.clone();
            let mut dropped = Vec::new();
            let mut depends_on = BTreeSet::new();
            let mut remap = IndexMap::new();
            for reference in &item.references {
                let Some(target_id) = reference.target else {
                    continue;
                };
                if target_id == item.logical.id {
                    continue;
                }
                let stays_deleted = !recreated.contains_key(&target_id) && self.deleted(target_id);
                // An assignment added back is written over the configuration as it is now, which Mist holds already.
                if stays_deleted
                    && reference.kind.is_some()
                    && item.reason == RestoreActionReason::Restore
                {
                    let name = self
                        .object(target_id)
                        .map_or(reference.mist_id.as_str(), |t| t.name.as_str());
                    if matches!(reference.kind, Some(Kind::Requires | Kind::Contains)) {
                        preflight_errors.push(format!(
                            "{} requires {name} at {}, which stays deleted",
                            item.logical.name, reference.location
                        ));
                    } else {
                        dropped.push(reference.location.clone());
                        warnings.push(format!(
                            "{}: {name} stays deleted, so it is removed from {}",
                            item.logical.name, reference.location
                        ));
                    }
                    continue;
                }
                if let Some(target) = recreated.get(&target_id) {
                    match reference.kind {
                        Some(Kind::Requires | Kind::Contains) => {
                            depends_on.insert(target_id);
                        }
                        Some(Kind::Assigned) => {
                            if item.reason == RestoreActionReason::ReferenceRewrite {
                                depends_on.insert(target_id);
                            } else {
                                assigned_to_recreated.push((item.logical.id, target_id));
                            }
                        }
                        None => {}
                    }
                    if target.logical.current_mist_id != reference.mist_id {
                        remap.insert(
                            reference.mist_id.clone(),
                            target.logical.current_mist_id.clone(),
                        );
                    }
                } else if let Some(current_id) = self.live_id(target_id)
                    && current_id != reference.mist_id
                {
                    remap.insert(reference.mist_id.clone(), current_id);
                }
            }
            remove_at(&mut payload, &dropped);
            if item.logical.scope == ObjectScope::Site
                && let Some(site) = recreated.values().find(|candidate| {
                    candidate.logical.scope == ObjectScope::Org
                        && candidate.logical.object_type == "sites"
                        && item.logical.site_mist_id.as_deref()
                            == Some(candidate.logical.current_mist_id.as_str())
                })
            {
                depends_on.insert(site.logical.id);
            }
            depends_on.remove(&item.logical.id);
            let definition = item.definition();
            let action = item.action.expect("chosen items write");
            if let Some(reason) = unwritable(item) {
                preflight_errors.push(format!("{}: {reason}", item.logical.name));
            }
            if let Some(definition) = definition {
                match reveal_configuration(&payload, vault) {
                    Ok(revealed) => {
                        // A value Mist masked takes the secret the administrator typed for it; the payload is then
                        // protected again below, as any.
                        let mut revealed = Bson::Document(revealed);
                        let mut typed_any = false;
                        fill_masked(
                            &mut revealed,
                            &definition.sensitive_fields,
                            "",
                            &mut |path| {
                                let key = (item.logical.id, path.to_string());
                                let typed = selection.secrets.get(&key)?.0.clone();
                                secrets_used.insert(key);
                                typed_any = true;
                                Some(typed)
                            },
                        );
                        if typed_any && let Bson::Document(filled) = &revealed {
                            payload = filled.clone();
                        }
                        let mut masked = Vec::new();
                        masked_secrets(&revealed, &definition.sensitive_fields, "", &mut masked);
                        if !masked.is_empty() {
                            masked.sort();
                            secrets_needed.extend(masked.iter().map(|path| SecretNeeded {
                                logical_object_id: item.logical.id,
                                name: item.logical.name.clone(),
                                path: path.clone(),
                            }));
                            preflight_errors.push(format!(
                                "{} requires unavailable secret values: {}",
                                item.logical.name,
                                masked.join(", ")
                            ));
                        }
                    }
                    Err(_) => preflight_errors.push(format!(
                        "{} has secrets that cannot be decrypted with the current key",
                        item.logical.name
                    )),
                }
                payload = protect_configuration(&payload, vault, &definition.sensitive_fields);
            }
            actions.push(RestoreAction {
                logical_object_id: item.logical.id,
                source_version_id: item.source.id,
                baseline_version_id: None,
                order: 0,
                action,
                scope: item.logical.scope,
                object_type: item.logical.object_type.clone(),
                object_name: item.logical.name.clone(),
                current_mist_id: item.logical.current_mist_id.clone(),
                site_mist_id: item.logical.site_mist_id.clone(),
                protected_configuration: payload,
                expected_current_hash: (!item.logical.is_deleted)
                    .then(|| item.current.configuration_hash.clone()),
                depends_on: depends_on.into_iter().collect(),
                reference_remap: remap,
                reason: item.reason,
                status: RestoreActionStatus::Pending,
                resulting_mist_id: None,
                error: None,
                outcome_unknown: false,
                compensates_action_order: None,
                applied_hash: None,
                written_configuration: None,
                resulting_site_mist_id: None,
            });
        }
        let merged = write_each_site_once(&mut actions, &mut warnings, &mut preflight_errors);
        let actions = order(actions)?;
        let position: HashMap<ObjectId, i64> = actions
            .iter()
            .map(|action| (action.logical_object_id, action.order))
            .collect();
        for (holder, target) in assigned_to_recreated {
            let holder = merged.get(&holder).copied().unwrap_or(holder);
            if position[&holder] < position[&target] {
                let name = |id: ObjectId| {
                    self.object(id)
                        .map_or_else(String::new, |logical| logical.name.clone())
                };
                preflight_errors.push(format!(
                    "{} names {}, which is recreated after it; writing it in two steps is not supported yet",
                    name(holder),
                    name(target)
                ));
            }
        }
        let side_content: Vec<SideContentStep> = self
            .side_content
            .iter()
            .filter(|piece| self.writes_back(piece, selection))
            .map(|piece| SideContentStep {
                piece: piece.clone(),
                name: self
                    .object(piece.logical_object_id)
                    .map_or_else(String::new, |logical| logical.name.clone()),
                after_order: position.get(&piece.logical_object_id).copied(),
            })
            .collect();
        if actions.is_empty() && side_content.is_empty() {
            warnings.push("The chosen versions already match the recorded current state".into());
        }
        if !side_content.is_empty() {
            warnings.push(SIDE_CONTENT_WARNING.into());
        }
        warnings.extend(self.notes.iter().cloned());
        let secrets_unused = selection
            .secrets
            .keys()
            .filter(|key| !secrets_used.contains(*key))
            .cloned()
            .collect();
        Ok(Plan {
            actions,
            warnings,
            preflight_errors,
            secrets_needed,
            secrets_unused,
            side_content,
        })
    }

    fn object(&self, logical_id: ObjectId) -> Option<&LogicalObject> {
        self.item(logical_id)
            .map(|item| &item.logical)
            .or_else(|| self.objects.get(&logical_id))
    }

    /// Whether an object is deleted now, as far as history knows.
    fn deleted(&self, logical_id: ObjectId) -> bool {
        self.object(logical_id)
            .is_some_and(|logical| logical.is_deleted)
    }

    /// The id a live object has now.
    fn live_id(&self, logical_id: ObjectId) -> Option<String> {
        self.object(logical_id)
            .filter(|logical| !logical.is_deleted)
            .map(|logical| logical.current_mist_id.clone())
    }
}

/// A site and its information (`sites` and `info`) are one Mist object. Two updates of it would each be checked
/// against the state the other replaced, so the second is refused as drift; one is written instead. A restore of a
/// version wins over a reference rewrite; between two of the same kind, the site's is kept, unless two restores
/// would write different configurations, which is refused. Returns the object left out, mapped to the one written.
pub fn write_each_site_once(
    actions: &mut Vec<RestoreAction>,
    warnings: &mut Vec<String>,
    preflight_errors: &mut Vec<String>,
) -> HashMap<ObjectId, ObjectId> {
    let mut merged = HashMap::new();
    let pairs: Vec<(usize, usize)> = actions
        .iter()
        .enumerate()
        .filter(|(_, site)| {
            site.scope == ObjectScope::Org
                && site.object_type == "sites"
                && site.action == RestoreActionType::Update
        })
        .filter_map(|(site_index, site)| {
            let info_index = actions.iter().position(|info| {
                info.scope == ObjectScope::Site
                    && info.object_type == "info"
                    && info.action == RestoreActionType::Update
                    && info.site_mist_id.as_deref() == Some(site.current_mist_id.as_str())
            })?;
            Some((site_index, info_index))
        })
        .collect();
    let mut left_out = Vec::new();
    for (site_index, info_index) in pairs {
        let (site, info) = (&actions[site_index], &actions[info_index]);
        let both_restore = site.reason == RestoreActionReason::Restore
            && info.reason == RestoreActionReason::Restore;
        if both_restore && site.protected_configuration != info.protected_configuration {
            preflight_errors.push(format!(
                "{}: the site and its information are one Mist object; restore only one of them",
                site.object_name
            ));
            continue;
        }
        let (kept, dropped) = if info.reason == RestoreActionReason::Restore
            && site.reason != RestoreActionReason::Restore
        {
            (info_index, site_index)
        } else {
            (site_index, info_index)
        };
        warnings.push(format!(
            "{}: the site and its information are one Mist object, so it is written once",
            site.object_name
        ));
        let (kept_id, dropped_id) = (
            actions[kept].logical_object_id,
            actions[dropped].logical_object_id,
        );
        let inherited = actions[dropped].depends_on.clone();
        let depends_on = &mut actions[kept].depends_on;
        for id in inherited {
            if id != kept_id && !depends_on.contains(&id) {
                depends_on.push(id);
            }
        }
        depends_on.sort();
        merged.insert(dropped_id, kept_id);
        left_out.push(dropped);
    }
    left_out.sort_unstable();
    for index in left_out.into_iter().rev() {
        actions.remove(index);
    }
    merged
}

/// Dependencies first; among the objects ready, by tier, then type and name. A cycle is refused.
fn order(actions: Vec<RestoreAction>) -> Result<Vec<RestoreAction>, BundleError> {
    let mut pending: HashMap<ObjectId, HashSet<ObjectId>> = actions
        .iter()
        .map(|action| {
            (
                action.logical_object_id,
                action.depends_on.iter().copied().collect(),
            )
        })
        .collect();
    let present: HashSet<ObjectId> = pending.keys().copied().collect();
    for dependencies in pending.values_mut() {
        dependencies.retain(|id| present.contains(id));
    }
    let mut by_id: HashMap<ObjectId, RestoreAction> = actions
        .into_iter()
        .map(|action| (action.logical_object_id, action))
        .collect();
    let mut ordered = Vec::new();
    while !pending.is_empty() {
        let mut ready: Vec<ObjectId> = pending
            .iter()
            .filter(|(_, dependencies)| dependencies.is_empty())
            .map(|(id, _)| *id)
            .collect();
        if ready.is_empty() {
            return Err(BundleError::Invalid(
                "Restore dependency graph contains a cycle".into(),
            ));
        }
        ready.sort_by_key(|id| {
            let action = &by_id[id];
            (
                tier(action.scope, &action.object_type, action.reason),
                action.object_type.clone(),
                action.object_name.clone(),
                *id,
            )
        });
        // One at a time: the first ready object may unblock one of a lower tier than the others.
        let next = ready[0];
        pending.remove(&next);
        for dependencies in pending.values_mut() {
            dependencies.remove(&next);
        }
        let mut action = by_id.remove(&next).expect("pending actions are known");
        action.order = ordered.len() as i64;
        ordered.push(action);
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_goes_back_into_its_list_or_onto_its_empty_field() {
        let mut configuration = doc! {
            "applies": { "site_ids": ["a"] },
            "privileges": [{ "scope": "site" }, { "scope": "site", "site_id": "b" }],
            "rftemplate_id": "",
            "taken_id": "c",
            "scalar": 1,
        };
        assert_eq!(
            put_back(&mut configuration, "applies.site_ids.3", "x"),
            Ok(())
        );
        assert_eq!(
            put_back(&mut configuration, "exceptions.site_ids.0", "x"),
            Err("that place no longer exists")
        );
        assert_eq!(
            put_back(&mut configuration, "applies.sitegroup_ids.0", "x"),
            Ok(())
        );
        assert_eq!(
            put_back(&mut configuration, "privileges.0.site_id", "x"),
            Ok(())
        );
        assert_eq!(
            put_back(&mut configuration, "privileges.1.site_id", "x"),
            Err("it names another object now")
        );
        assert_eq!(
            put_back(&mut configuration, "privileges.5.site_id", "x"),
            Err("that place no longer exists")
        );
        assert_eq!(put_back(&mut configuration, "rftemplate_id", "x"), Ok(()));
        assert_eq!(
            put_back(&mut configuration, "taken_id", "x"),
            Err("it names another object now")
        );
        assert_eq!(
            put_back(&mut configuration, "scalar.0", "x"),
            Err("that place is no longer a list")
        );
        assert_eq!(put_back(&mut configuration, "gateway_id", "x"), Ok(()));
        assert_eq!(
            configuration,
            doc! {
                "applies": { "site_ids": ["a", "x"], "sitegroup_ids": ["x"] },
                "privileges": [{ "scope": "site", "site_id": "x" }, { "scope": "site", "site_id": "b" }],
                "rftemplate_id": "x",
                "taken_id": "c",
                "scalar": 1,
                "gateway_id": "x",
            }
        );
    }

    #[test]
    fn ids_leave_their_lists_from_the_end() {
        let mut configuration = doc! {
            "site_ids": ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"],
            "rules": [{ "id": "r" }, { "id": "s" }],
            "rftemplate_id": "t",
        };
        remove_at(
            &mut configuration,
            &[
                "site_ids.1".into(),
                "site_ids.10".into(),
                "site_ids.2".into(),
                "rules.1.id".into(),
                "rftemplate_id".into(),
                "missing.0".into(),
            ],
        );
        assert_eq!(
            configuration,
            doc! {
                "site_ids": ["a", "d", "e", "f", "g", "h", "i", "j"],
                "rules": [{ "id": "r" }, {}],
            }
        );
    }

    #[test]
    fn only_secrets_masked_with_asterisks_are_missing() {
        let configuration = doc! {
            "auth": { "PSK": "****", "type": "psk" },
            "radius": [{ "secret": "real" }, { "secret": "*" }, { "secret": "" }],
            "note": "****",
        };
        let mut masked = Vec::new();
        masked_secrets(
            &Bson::Document(configuration),
            &["psk".to_string(), "secret".to_string()],
            "",
            &mut masked,
        );
        assert_eq!(masked, vec!["auth.PSK", "radius.1.secret"]);
    }

    #[test]
    fn tiers_follow_the_design() {
        let restore = RestoreActionReason::Restore;
        let rewrite = RestoreActionReason::ReferenceRewrite;
        let order = [
            tier(ObjectScope::Org, "sitegroups", restore),
            tier(ObjectScope::Org, "deviceprofiles", restore),
            tier(ObjectScope::Org, "sitetemplates", restore),
            tier(ObjectScope::Org, "sites", restore),
            tier(ObjectScope::Site, "settings", restore),
            tier(ObjectScope::Site, "maps", restore),
            tier(ObjectScope::Site, "zones", restore),
            tier(ObjectScope::Site, "wxtags", restore),
            tier(ObjectScope::Site, "wlans", restore),
            tier(ObjectScope::Site, "psks", restore),
            tier(ObjectScope::Org, "templates", restore),
            tier(ObjectScope::Org, "wlans", restore),
            tier(ObjectScope::Org, "nacrules", restore),
            tier(ObjectScope::Site, "devices", restore),
            tier(ObjectScope::Org, "ssoroles", restore),
        ];
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
        assert_eq!(tier(ObjectScope::Org, "sitegroups", rewrite), (9, 0));
        // The types only extended coverage backs up: anti-malware profiles with the other security profiles,
        // organization tags and tunnels before the WLANs that name them, site ones with the site's content, and
        // topologies after the switches they name.
        let extended = [
            tier(ObjectScope::Org, "aamwprofiles", restore),
            tier(ObjectScope::Site, "wxtunnels", restore),
            tier(ObjectScope::Org, "wxtunnels", restore),
            tier(ObjectScope::Org, "wlans", restore),
            tier(ObjectScope::Site, "devices", restore),
            tier(ObjectScope::Site, "evpn_topologies", restore),
            tier(ObjectScope::Org, "ssoroles", restore),
        ];
        assert!(
            extended.windows(2).all(|pair| pair[0] < pair[1]),
            "{extended:?}"
        );
        assert_eq!(tier(ObjectScope::Org, "aamwprofiles", restore), (1, 0));
        assert_eq!(tier(ObjectScope::Org, "wxtags", restore), (5, 0));
        assert_eq!(tier(ObjectScope::Site, "assetfilters", restore), (4, 4));
        assert_eq!(tier(ObjectScope::Site, "wxtunnels", restore), (4, 4));
        assert_eq!(tier(ObjectScope::Org, "evpn_topologies", restore), (8, 1));
    }

    fn action(
        name: &str,
        scope: ObjectScope,
        object_type: &str,
        depends_on: &[ObjectId],
    ) -> (ObjectId, RestoreAction) {
        let id = ObjectId::new();
        let action: RestoreAction = bson::from_document(doc! {
            "logical_object_id": id, "source_version_id": ObjectId::new(), "order": 0, "action": "create",
            "scope": scope.as_str(), "object_type": object_type, "object_name": name, "current_mist_id": name,
            "protected_configuration": {}, "depends_on": depends_on.to_vec(),
        })
        .unwrap();
        (id, action)
    }

    #[test]
    fn dependencies_come_before_tiers_and_a_cycle_is_refused() {
        // A site group that requires a site (tier 1 after tier 4): the dependency wins, and what it unblocks is
        // taken before the rest of the higher tiers.
        let (site, site_action) = action("Paris", ObjectScope::Org, "sites", &[]);
        let (_, group_action) = action("Group", ObjectScope::Org, "sitegroups", &[site]);
        let (_, template_action) = action("Corp", ObjectScope::Org, "templates", &[]);
        let (_, rf_action) = action("RF", ObjectScope::Org, "rftemplates", &[ObjectId::new()]);
        let ordered = order(vec![template_action, group_action, site_action, rf_action]).unwrap();
        let names: Vec<(&str, i64)> = ordered
            .iter()
            .map(|a| (a.object_name.as_str(), a.order))
            .collect();
        assert_eq!(
            names,
            vec![("RF", 0), ("Paris", 1), ("Group", 2), ("Corp", 3)]
        );

        let (a, mut first) = action("A", ObjectScope::Org, "networks", &[]);
        let (b, second) = action("B", ObjectScope::Org, "networks", &[a]);
        first.depends_on = vec![b];
        assert!(matches!(
            order(vec![first, second]),
            Err(BundleError::Invalid(message)) if message == "Restore dependency graph contains a cycle"
        ));
    }

    /// An update of a site (`sites`) or of its information (`info`), for the merge below.
    fn site_write(
        object_type: &str,
        reason: RestoreActionReason,
        name: &str,
        depends_on: &[ObjectId],
    ) -> RestoreAction {
        let (scope, site) = if object_type == "sites" {
            (ObjectScope::Org, None)
        } else {
            (ObjectScope::Site, Some("site-1"))
        };
        let (_, mut written) = action(name, scope, object_type, depends_on);
        written.action = RestoreActionType::Update;
        written.reason = reason;
        written.current_mist_id = "site-1".into();
        written.site_mist_id = site.map(String::from);
        written.protected_configuration = doc! { "name": name };
        written
    }

    fn merge(
        actions: &mut Vec<RestoreAction>,
    ) -> (HashMap<ObjectId, ObjectId>, Vec<String>, Vec<String>) {
        let (mut warnings, mut errors) = (Vec::new(), Vec::new());
        let merged = write_each_site_once(actions, &mut warnings, &mut errors);
        (merged, warnings, errors)
    }

    #[test]
    fn a_site_and_its_information_are_written_once() {
        use RestoreActionReason::{ReferenceRewrite, Restore};
        let once = "Paris: the site and its information are one Mist object, so it is written once";
        let (group, map) = (ObjectId::new(), ObjectId::new());
        // Two rewrites: the site's is kept and takes over what the other waited for.
        let (site, info) = (
            site_write("sites", ReferenceRewrite, "Paris", &[group]),
            site_write("info", ReferenceRewrite, "Paris", &[map, group]),
        );
        let (site_id, info_id) = (site.logical_object_id, info.logical_object_id);
        let mut actions = vec![info, site];
        let (merged, warnings, errors) = merge(&mut actions);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].logical_object_id, site_id);
        let mut expected = vec![group, map];
        expected.sort();
        assert_eq!(actions[0].depends_on, expected);
        assert_eq!(merged, HashMap::from([(info_id, site_id)]));
        assert_eq!((warnings, errors), (vec![once.to_string()], vec![]));

        // A restore of the information wins over a rewrite of the site.
        let (site, info) = (
            site_write("sites", ReferenceRewrite, "Paris", &[]),
            site_write("info", Restore, "Paris", &[]),
        );
        let info_id = info.logical_object_id;
        let mut actions = vec![site, info];
        merge(&mut actions);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].logical_object_id, info_id);

        // Two restores of the same configuration: the site's is kept.
        let (site, info) = (
            site_write("sites", Restore, "Paris", &[]),
            site_write("info", Restore, "Paris", &[]),
        );
        let site_id = site.logical_object_id;
        let mut actions = vec![info, site];
        merge(&mut actions);
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].logical_object_id, site_id);

        // Two restores that would write different configurations are refused, and both stay in the plan.
        let (site, mut info) = (
            site_write("sites", Restore, "Paris", &[]),
            site_write("info", Restore, "Paris", &[]),
        );
        info.protected_configuration = doc! { "name": "Lyon" };
        let mut actions = vec![site, info];
        let (merged, warnings, errors) = merge(&mut actions);
        assert_eq!((actions.len(), merged.len(), warnings.len()), (2, 0, 0));
        assert_eq!(
            errors,
            ["Paris: the site and its information are one Mist object; restore only one of them"]
        );

        // Another site's information, a recreated site, or no information at all: nothing to merge.
        let site = site_write("sites", ReferenceRewrite, "Paris", &[]);
        let mut elsewhere = site_write("info", ReferenceRewrite, "Paris", &[]);
        elsewhere.site_mist_id = Some("site-2".into());
        let mut created = site_write("sites", Restore, "Paris", &[]);
        created.action = RestoreActionType::Create;
        let info = site_write("info", ReferenceRewrite, "Paris", &[]);
        for mut actions in [
            vec![site.clone(), elsewhere],
            vec![created, info],
            vec![site],
        ] {
            let count = actions.len();
            let (merged, warnings, errors) = merge(&mut actions);
            assert_eq!(actions.len(), count);
            assert!(merged.is_empty() && warnings.is_empty() && errors.is_empty());
        }
    }
}
