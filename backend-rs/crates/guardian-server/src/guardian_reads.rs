//! `services/guardian_reads.py`: Guardian's read path, bounded root projections for current views, and detailed reads
//! that prove tenancy first.
//!
//! 1. **Summaries.** One bounded batch per page projects the small roots behind the audits a page returned, and,
//!    when a caller needs device rows, the exact runs those roots published. A failed read reports `unavailable`
//!    rather than a clean result.
//! 2. **Details.** The investigation and one run. Both walk the whole chain before answering: the organization, the
//!    change group inside it, the root for that group's audit, and the run's own tenant and investigation. Every
//!    filter comes from [`guardian_core::guardian::repository`].
//!
//! A stored document this build cannot read never breaks the page it appears on: the batch degrades that audit alone
//! to `unavailable`, the investigation counts the attempts it could not read, and a detailed read of an unreadable
//! group, root or run answers not found. Only a read that fails outright degrades a whole batch, or, for a detail,
//! fails the request as Python's does.
//!
//! The summaries are not shown on any page yet: Python reads them only with `GUARDIAN_ENABLED`, on the change list,
//! the overview's feed and site impact, which come with the rest of Guardian's worker.

use bson::Document;
use bson::oid::ObjectId;
use futures_util::TryStreamExt;
use guardian_core::guardian::reads::{
    ImpactedDevices, InvestigationResponse, MAX_PROJECTED_AUDITS, MAX_RUNS, RunResponse,
    StoredRoot, StoredRun, Summary, published_pointer,
};
use guardian_core::guardian::repository as repo;
use guardian_store::documents::guardian::{GuardianInvestigation, GuardianRun};
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A summary batch larger than one page: a bug in the caller, as Python's `ValueError` is.
#[derive(Debug, thiserror::Error)]
#[error("Guardian projection batch exceeds the page limit")]
pub struct BatchTooLarge;

/// `PublishedGuardianReader.summaries`: each audit's projected root, keyed by audit, with each published run's own
/// device rows when `include_devices` asks for them. An audit without a root is absent.
pub async fn summaries(
    store: &Store,
    organization_id: ObjectId,
    audit_ids: &[String],
    include_devices: bool,
) -> Result<BTreeMap<String, Summary>, BatchTooLarge> {
    let identities: Vec<String> = audit_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if identities.len() > MAX_PROJECTED_AUDITS {
        return Err(BatchTooLarge);
    }
    if identities.is_empty() {
        return Ok(BTreeMap::new());
    }
    match project(store, organization_id, &identities, include_devices).await {
        Ok(summaries) => Ok(summaries),
        Err(error) => {
            // A failing Guardian read cannot break a page, and cannot look like a clean assessment.
            tracing::warn!(%organization_id, %error, "Guardian projection unavailable");
            Ok(identities
                .into_iter()
                .map(|audit_id| (audit_id, Summary::unavailable()))
                .collect())
        }
    }
}

async fn find(
    store: &Store,
    collection: &str,
    read: repo::Read,
    limit: usize,
) -> mongodb::error::Result<Vec<Document>> {
    let collection = store.raw(collection);
    let mut found = collection.find(read.filter);
    if let Some(projection) = read.projection {
        found = found.projection(projection);
    }
    if !read.sort.is_empty() {
        found = found.sort(read.sort);
    }
    let documents: Vec<Document> = found.limit(limit as i64).await?.try_collect().await?;
    Ok(documents)
}

async fn project(
    store: &Store,
    organization_id: ObjectId,
    audit_ids: &[String],
    include_devices: bool,
) -> mongodb::error::Result<BTreeMap<String, Summary>> {
    let roots = find(
        store,
        GuardianInvestigation::COLLECTION,
        repo::investigations_for_audits(organization_id, audit_ids),
        MAX_PROJECTED_AUDITS,
    )
    .await?;
    let mut summaries = BTreeMap::new();
    let mut readable = Vec::new();
    for root in &roots {
        let Ok(audit_id) = root.get_str("audit_id") else {
            // Nothing attributes this document to an audit, so no row on any page can be told about it.
            tracing::warn!(root = ?root.get("_id"), "Guardian root carries no audit identity");
            continue;
        };
        match Summary::read(root) {
            Some(summary) => {
                summaries.insert(audit_id.to_string(), summary);
                readable.push(root);
            }
            None => {
                tracing::warn!(audit_id, "Guardian root could not be projected");
                summaries.insert(audit_id.to_string(), Summary::unavailable());
            }
        }
    }
    if include_devices {
        overlay_devices(store, organization_id, &readable, &mut summaries).await?;
    }
    Ok(summaries)
}

/// `_overlay_devices`: each published run's own compact rows, which the capped list on the root cannot stand in for.
async fn overlay_devices(
    store: &Store,
    organization_id: ObjectId,
    roots: &[&Document],
    summaries: &mut BTreeMap<String, Summary>,
) -> mongodb::error::Result<()> {
    let mut pointers = Vec::new();
    let mut by_root = HashMap::new();
    for root in roots {
        let (Ok(root_id), Ok(audit_id)) = (root.get_object_id("_id"), root.get_str("audit_id"))
        else {
            continue;
        };
        if let Some(pointer) = published_pointer(root) {
            pointers.push((pointer, root_id));
            by_root.insert(root_id, audit_id.to_string());
        }
    }
    if pointers.is_empty() {
        return Ok(());
    }
    let runs = find(
        store,
        GuardianRun::COLLECTION,
        repo::published_runs(&pointers, organization_id),
        MAX_PROJECTED_AUDITS,
    )
    .await?;
    for run in &runs {
        let Some(audit_id) = run
            .get_object_id("investigation_id")
            .ok()
            .and_then(|root| by_root.get(&root))
        else {
            continue;
        };
        let Some(summary) = summaries.get_mut(audit_id) else {
            continue;
        };
        let verdict = run.get_document("verdict").cloned().unwrap_or_default();
        match ImpactedDevices::read(&verdict) {
            Some(rows) => summary.impacted = Some(rows),
            None => {
                // The caller asked for the rows an overlay renders. A result kept without them would read as
                // nothing impacted here, which is a claim this read cannot make.
                tracing::warn!(audit_id, "Guardian device rows could not be projected");
                *summary = Summary::unavailable();
            }
        }
    }
    Ok(())
}

/// `guardian_investigation`: one audit's root, the runs it published with their rendered reports, and every attempt
/// it consumed. `None` is not found.
pub async fn investigation(
    store: &Store,
    organization_id: ObjectId,
    change_group_id: ObjectId,
) -> mongodb::error::Result<Option<InvestigationResponse>> {
    let Some(root) = root(store, organization_id, change_group_id).await? else {
        return Ok(None);
    };
    let Ok(root_id) = ObjectId::parse_str(&root.id) else {
        return Ok(None);
    };
    let documents = find(
        store,
        GuardianRun::COLLECTION,
        repo::investigation_runs(root_id, organization_id),
        MAX_RUNS as usize,
    )
    .await?;
    Ok(Some(InvestigationResponse::of(&root, &documents)))
}

/// `guardian_run`: one full run, published or not, and only through the change group whose investigation owns it.
pub async fn run(
    store: &Store,
    organization_id: ObjectId,
    change_group_id: ObjectId,
    run_id: ObjectId,
) -> mongodb::error::Result<Option<RunResponse>> {
    let Some(root) = root(store, organization_id, change_group_id).await? else {
        return Ok(None);
    };
    let Ok(root_id) = ObjectId::parse_str(&root.id) else {
        return Ok(None);
    };
    let read = repo::run_in_investigation(run_id, root_id, organization_id);
    let document = store
        .raw(GuardianRun::COLLECTION)
        .find_one(read.filter)
        .await?;
    let Some(run) = document.as_ref().and_then(StoredRun::read) else {
        if document.is_some() {
            tracing::warn!(%run_id, "Guardian run could not be read");
        }
        return Ok(None);
    };
    let published = root.publishes(&run);
    Ok(Some(RunResponse::of(run, published)))
}

/// `_root`: the root for one change group's audit, reached only through a change group inside the organization.
async fn root(
    store: &Store,
    organization_id: ObjectId,
    change_group_id: ObjectId,
) -> mongodb::error::Result<Option<StoredRoot>> {
    let group = store
        .raw(AuditChangeGroup::COLLECTION)
        .find_one(bson::doc! { "_id": change_group_id, "organization_id": organization_id })
        .await?;
    let Some(group) = group else {
        return Ok(None);
    };
    // Python loads the whole group: one this build cannot read is not found, as its root would be.
    let Ok(audit_id) = bson::from_document::<AuditChangeGroup>(group).map(|group| group.audit_id)
    else {
        tracing::warn!(%change_group_id, "change group could not be read");
        return Ok(None);
    };
    let read = repo::investigation_identity(organization_id, &audit_id);
    let Some(document) = store
        .raw(GuardianInvestigation::COLLECTION)
        .find_one(read.filter)
        .await?
    else {
        return Ok(None);
    };
    let root = StoredRoot::read(&document);
    if root.is_none() {
        // Nothing can be rendered from a root this build cannot read, and a partial one would be a worse answer.
        tracing::warn!(%change_group_id, "Guardian root could not be read");
    }
    Ok(root)
}
