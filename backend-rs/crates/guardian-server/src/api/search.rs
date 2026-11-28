//! Global search (`api/routes/search.py`, `services/search.py`): a case-insensitive literal substring over indexed,
//! organization-scoped fields, capped per kind, and one page shared fairly between the kinds.

use super::user_admin::{query, regex_escape};
use super::validate::{Model, object_id};
use super::{ApiError, ApiResult, Viewer, services};
use crate::change_groups::{build_title, object_type_label};
use crate::http::AppState;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use bson::{Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::py_strip;
use guardian_store::documents::restore::RestoreOperation;
use guardian_store::documents::snapshot::LogicalObject;
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const MINIMUM_QUERY_LENGTH: usize = 2;
const DEFAULT_LIMIT: i64 = 25;
/// Each kind is capped on its own, so one very common term cannot crowd the others out.
const PER_KIND_LIMIT: i64 = 10;

/// `SearchResultResponse`.
#[derive(Debug, Clone, Serialize)]
struct SearchResult {
    kind: &'static str,
    id: String,
    title: String,
    subtitle: String,
    meta: String,
    target: &'static str,
    target_params: BTreeMap<&'static str, String>,
}

fn link(name: &'static str, value: String) -> BTreeMap<&'static str, String> {
    BTreeMap::from([(name, value)])
}

fn matching(field: &str, pattern: &str) -> Document {
    doc! { field: { "$regex": pattern, "$options": "i" } }
}

async fn objects(
    store: &Store,
    organization_id: bson::oid::ObjectId,
    pattern: &str,
) -> ApiResult<Vec<LogicalObject>> {
    Ok(store
        .collection::<LogicalObject>()
        .find(doc! {
            "organization_id": organization_id,
            "$or": [matching("name", pattern), matching("object_type", pattern)],
        })
        .sort(doc! { "object_type": 1, "name": 1 })
        .limit(PER_KIND_LIMIT)
        .await?
        .try_collect()
        .await?)
}

async fn change_groups(
    store: &Store,
    organization_id: bson::oid::ObjectId,
    pattern: &str,
) -> ApiResult<Vec<AuditChangeGroup>> {
    Ok(store
        .collection::<AuditChangeGroup>()
        .find(doc! {
            "organization_id": organization_id,
            "changed_objects.0": { "$exists": true },
            "$or": [
                matching("audit_id", pattern),
                matching("actor", pattern),
                matching("changed_objects.object_name", pattern),
            ],
        })
        .sort(doc! { "occurred_at": -1 })
        .limit(PER_KIND_LIMIT)
        .await?
        .try_collect()
        .await?)
}

async fn sites(
    store: &Store,
    organization_id: bson::oid::ObjectId,
    pattern: &str,
) -> ApiResult<Vec<LogicalObject>> {
    Ok(store
        .collection::<LogicalObject>()
        .find(doc! {
            "organization_id": organization_id,
            "object_type": "sites",
            "$or": [matching("name", pattern), matching("current_mist_id", pattern)],
        })
        .sort(doc! { "name": 1 })
        .limit(PER_KIND_LIMIT)
        .await?
        .try_collect()
        .await?)
}

/// Restores by their identifier, newest first: the identifier is matched as text.
async fn restores(
    store: &Store,
    organization_id: bson::oid::ObjectId,
    pattern: &str,
) -> ApiResult<Vec<RestoreOperation>> {
    let rows: Vec<Document> = store
        .raw(RestoreOperation::COLLECTION)
        .aggregate(vec![
            doc! { "$match": { "organization_id": organization_id } },
            doc! { "$sort": { "created_at": -1 } },
            doc! { "$addFields": { "identifier": { "$toString": "$_id" } } },
            doc! { "$match": { "identifier": { "$regex": pattern, "$options": "i" } } },
            doc! { "$limit": PER_KIND_LIMIT },
        ])
        .await?
        .try_collect()
        .await?;
    rows.into_iter()
        .map(|row| bson::from_document(row).map_err(|e| ApiError::from(anyhow::Error::from(e))))
        .collect()
}

fn object_results(objects: &[LogicalObject]) -> Vec<SearchResult> {
    objects
        .iter()
        .map(|logical| SearchResult {
            kind: "object",
            id: logical.id.to_hex(),
            title: if logical.name.is_empty() {
                logical.current_mist_id.clone()
            } else {
                logical.name.clone()
            },
            subtitle: object_type_label(&logical.object_type, logical.scope.as_str()),
            meta: format!(
                "v{}{}",
                logical.current_version,
                if logical.is_deleted {
                    " · deleted"
                } else {
                    ""
                }
            ),
            target: "history",
            target_params: link("object", logical.id.to_hex()),
        })
        .collect()
}

fn change_group_results(groups: &[AuditChangeGroup], term: &str) -> Vec<SearchResult> {
    let lowered = term.to_lowercase();
    groups
        .iter()
        .map(|group| {
            let matched_audit = group.audit_id.to_lowercase().contains(&lowered);
            SearchResult {
                kind: if matched_audit {
                    "audit_id"
                } else {
                    "change_group"
                },
                id: group.id.to_hex(),
                title: build_title(&group.changed_objects, group.message.as_deref()),
                subtitle: if matched_audit {
                    group.audit_id.clone()
                } else {
                    group
                        .actor
                        .clone()
                        .filter(|actor| !actor.is_empty())
                        .unwrap_or_else(|| "Unattributed".into())
                },
                meta: group.impact_severity.as_str().to_uppercase(),
                target: "changes",
                target_params: link("group", group.id.to_hex()),
            }
        })
        .collect()
}

fn actor_results(groups: &[AuditChangeGroup], term: &str) -> Vec<SearchResult> {
    let lowered = term.to_lowercase();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for group in groups {
        if let Some(actor) = group.actor.as_deref()
            && !actor.is_empty()
            && actor.to_lowercase().contains(&lowered)
        {
            *counts.entry(actor).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .map(|(actor, count)| SearchResult {
            kind: "actor",
            id: actor.to_string(),
            title: actor.to_string(),
            subtitle: "Administrator".into(),
            meta: format!("{count} change group{}", if count == 1 { "" } else { "s" }),
            target: "changes",
            target_params: link("actor", actor.to_string()),
        })
        .collect()
}

/// A site opens in History as any other object does, by its logical object.
fn site_results(sites: &[LogicalObject]) -> Vec<SearchResult> {
    sites
        .iter()
        .map(|site| SearchResult {
            kind: "site",
            id: site.id.to_hex(),
            title: if site.name.is_empty() {
                site.current_mist_id.clone()
            } else {
                site.name.clone()
            },
            subtitle: "Site".into(),
            meta: site.current_mist_id.clone(),
            target: "history",
            target_params: link("object", site.id.to_hex()),
        })
        .collect()
}

fn restore_results(operations: &[RestoreOperation]) -> Vec<SearchResult> {
    operations
        .iter()
        .map(|operation| {
            let id = operation.id.to_hex();
            SearchResult {
                kind: "restore",
                title: format!("Restore {}", &id[id.len() - 6..]),
                subtitle: operation.mode.as_str().replace('_', " "),
                meta: operation.status.as_str().to_uppercase(),
                target: "restore",
                target_params: link("operation", id.clone()),
                id,
            }
        })
        .collect()
}

/// `_fair_page`: one result per kind at a time until the page is full, each kind's results kept together.
fn fair_page(sections: Vec<Vec<SearchResult>>, limit: usize) -> Vec<SearchResult> {
    let mut shares = vec![0usize; sections.len()];
    loop {
        let room = limit.saturating_sub(shares.iter().sum());
        if room == 0 {
            break;
        }
        let growing: Vec<usize> = (0..sections.len())
            .filter(|&index| shares[index] < sections[index].len())
            .collect();
        if growing.is_empty() {
            break;
        }
        for index in growing.into_iter().take(room) {
            shares[index] += 1;
        }
    }
    sections
        .into_iter()
        .zip(shares)
        .flat_map(|(section, share)| section.into_iter().take(share))
        .collect()
}

/// `GET /organizations/{organization_id}/search`: objects, change groups, actors, sites and restores matching a
/// term, in that order.
pub async fn search(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let q = model.string("q", MINIMUM_QUERY_LENGTH, usize::MAX);
    let limit = model.query_int("limit", DEFAULT_LIMIT, 1, Some(100));
    let services = services(&state)?;
    let store = &services.store;
    // `require_organization` is solved first: its path error leads, and its 404 comes before the query is read.
    let organization_id = match object_id("organization_id", &organization_id) {
        Ok(id) => {
            super::history::organization_exists(store, id).await?;
            model.finish()?;
            id
        }
        Err(error) => {
            let mut errors = vec![error];
            if let Err(ApiError::Validation(more)) = model.finish() {
                errors.extend(more);
            }
            return Err(ApiError::Validation(errors));
        }
    };
    let (Some(q), Some(limit)) = (q, limit) else {
        unreachable!("a valid query yields its parameters");
    };
    let term = py_strip(&q);
    if term.chars().count() < MINIMUM_QUERY_LENGTH {
        return Ok(Json(json!({ "items": [], "total": 0 })));
    }
    let pattern = regex_escape(term);
    let objects = objects(store, organization_id, &pattern).await?;
    let groups = change_groups(store, organization_id, &pattern).await?;
    let sites = sites(store, organization_id, &pattern).await?;
    let restores = restores(store, organization_id, &pattern).await?;
    let sections = vec![
        object_results(&objects),
        change_group_results(&groups, term),
        actor_results(&groups, term),
        site_results(&sites),
        restore_results(&restores),
    ];
    let total: usize = sections.iter().map(Vec::len).sum();
    let items = fair_page(sections, usize::try_from(limit).unwrap_or(0));
    Ok(Json(json!({ "items": items, "total": total })))
}

#[cfg(test)]
mod tests {
    use super::{SearchResult, fair_page};
    use std::collections::BTreeMap;

    fn section(kind: &'static str, count: usize) -> Vec<SearchResult> {
        (0..count)
            .map(|i| SearchResult {
                kind,
                id: i.to_string(),
                title: String::new(),
                subtitle: String::new(),
                meta: String::new(),
                target: "history",
                target_params: BTreeMap::new(),
            })
            .collect()
    }

    #[test]
    fn a_short_page_is_shared_between_kinds() {
        let page = fair_page(
            vec![
                section("object", 10),
                section("site", 2),
                section("restore", 0),
            ],
            5,
        );
        let kinds: Vec<&str> = page.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, ["object", "object", "object", "site", "site"]);
        let page = fair_page(vec![section("object", 3), section("site", 3)], 3);
        let kinds: Vec<&str> = page.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, ["object", "object", "site"]);
    }
}
