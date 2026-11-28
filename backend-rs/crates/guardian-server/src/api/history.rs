//! Configuration object and version history (`api/routes/history.py`, `schemas/history.py`): the catalogue of
//! stable objects with its filters and facets, one object's identity, and its versions newest first with their
//! secrets redacted.

use super::user_admin::{query, regex_escape};
use super::validate::{Choice, Model, object_id};
use super::{ApiError, ApiResult, Viewer, iso, services};
use crate::http::AppState;
use axum::Json;
use axum::extract::{Path, RawQuery, State};
use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::bson_to_json;
use guardian_core::secrets::redact_configuration;
use guardian_store::Store;
use guardian_store::StoredDocument;
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

pub(super) const ORGANIZATION_NOT_FOUND: &str = "Organization not found";
const OBJECT_NOT_FOUND: &str = "Object not found";
const SORTS: &[&str] = &[
    "updated_at",
    "name",
    "object_type",
    "site_mist_id",
    "current_version",
];

/// `organizations.get`: a 404 for an organization that does not exist.
pub(super) async fn organization_exists(store: &Store, id: ObjectId) -> ApiResult<()> {
    let found = store
        .raw("organizations")
        .find_one(doc! { "_id": id })
        .projection(doc! { "_id": 1 })
        .await?;
    match found {
        Some(_) => Ok(()),
        None => Err(ApiError::not_found(ORGANIZATION_NOT_FOUND)),
    }
}

/// Path parameters, each as `PydanticObjectId` checks it, with the route's query errors after them.
fn path_ids<const N: usize>(
    ids: [(&str, &str); N],
    query: Result<(), ApiError>,
) -> ApiResult<[ObjectId; N]> {
    let mut errors = Vec::new();
    let mut parsed = Vec::new();
    for (name, text) in ids {
        match object_id(name, text) {
            Ok(id) => parsed.push(id),
            Err(error) => errors.push(error),
        }
    }
    match query {
        Err(ApiError::Validation(more)) => errors.extend(more),
        Err(other) => return Err(other),
        Ok(()) => {}
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    Ok(parsed.try_into().unwrap_or_else(|_| unreachable!()))
}

/// `LogicalObjectResponse`.
fn object_response(logical: &LogicalObject) -> Value {
    json!({
        "id": logical.id.to_hex(),
        "scope": logical.scope.as_str(),
        "object_type": logical.object_type,
        "current_mist_id": logical.current_mist_id,
        "site_mist_id": logical.site_mist_id,
        "name": logical.name,
        "is_deleted": logical.is_deleted,
        "current_version": logical.current_version,
        "updated_at": iso(logical.updated_at),
    })
}

/// `ObjectVersionResponse`: the configuration with every protected secret redacted, and no digest.
pub(super) fn version_response(version: &ObjectVersion) -> Value {
    json!({
        "id": version.id.to_hex(),
        "version": version.version,
        "event": version.event.as_str(),
        "configuration": Value::Object(bson_to_json(&redact_configuration(&version.configuration))),
        "changed_fields": version.changed_fields,
        "is_deleted": version.is_deleted,
        "observed_at": iso(version.observed_at),
        "actor": version.actor,
        "audit_id": version.audit_id,
    })
}

/// `ObjectListFilters`, read from the query.
struct Filters {
    object_type: Option<String>,
    site_id: Option<String>,
    scope: Option<String>,
    include_deleted: bool,
    q: Option<String>,
    sort: String,
    direction: String,
    skip: i64,
    limit: i64,
}

fn filters(model: &mut Model<'_>) -> Option<Filters> {
    let object_type = model.optional_string("object_type", 0, usize::MAX);
    let site_id = model.optional_string("site_id", 0, usize::MAX);
    let scope = model.optional_choice("scope", &["org", "site"], Choice::Literal);
    let include_deleted = model.boolean("include_deleted", false);
    let q = model.optional_string("q", 0, usize::MAX);
    let sort = model.defaulted_choice("sort", SORTS, Choice::Literal);
    let direction = model.defaulted_choice("direction", &["asc", "desc"], Choice::Literal);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 100, 1, Some(500));
    Some(Filters {
        object_type: object_type?,
        site_id: site_id?,
        scope: scope?,
        include_deleted: include_deleted?,
        q: q?,
        sort: sort?.unwrap_or_else(|| "updated_at".into()),
        direction: direction?.unwrap_or_else(|| "desc".into()),
        skip: skip?,
        limit: limit?,
    })
}

/// `object_list_criteria`. Free text matches a name, a type or either Mist id, escaped first.
fn criteria(organization_id: ObjectId, filters: &Filters) -> Document {
    let mut criteria = doc! { "organization_id": organization_id };
    if let Some(scope) = filters.scope.as_deref().filter(|s| !s.is_empty()) {
        criteria.insert("scope", scope);
    }
    if let Some(object_type) = filters.object_type.as_deref().filter(|s| !s.is_empty()) {
        criteria.insert("object_type", object_type);
    }
    if let Some(site_id) = filters.site_id.as_deref().filter(|s| !s.is_empty()) {
        criteria.insert("site_mist_id", site_id);
    }
    if !filters.include_deleted {
        criteria.insert("is_deleted", false);
    }
    let term = filters.q.as_deref().unwrap_or_default().trim().to_string();
    if !term.is_empty() {
        let pattern = regex_escape(&term);
        let matches = |field: &str| doc! { field: { "$regex": &pattern, "$options": "i" } };
        criteria.insert(
            "$or",
            vec![
                matches("name"),
                matches("object_type"),
                matches("current_mist_id"),
                matches("site_mist_id"),
            ],
        );
    }
    criteria
}

/// `GET /organizations/{organization_id}/objects`: the catalogue, filtered, sorted with the id as tie-breaker.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let filters = filters(&mut model);
    let [organization_id] = path_ids([("organization_id", &organization_id)], model.finish())?;
    let filters = filters.unwrap_or_else(|| unreachable!("a valid query yields its filters"));
    let services = services(&state)?;
    let store = &services.store;
    organization_exists(store, organization_id).await?;
    let criteria = criteria(organization_id, &filters);
    let collection = store.collection::<LogicalObject>();
    let total = collection.count_documents(criteria.clone()).await?;
    let order = if filters.direction == "desc" { -1 } else { 1 };
    let mut sort = Document::new();
    sort.insert(filters.sort.as_str(), order);
    sort.insert("_id", 1);
    let items: Vec<LogicalObject> = collection
        .find(criteria)
        .sort(sort)
        .skip(u64::try_from(filters.skip).unwrap_or(0))
        .limit(filters.limit)
        .await?
        .try_collect()
        .await?;
    Ok(Json(json!({
        "items": items.iter().map(object_response).collect::<Vec<_>>(),
        "total": total,
    })))
}

/// `str.title()`: each run of cased letters starts upper case and continues lower case.
fn py_title(text: &str) -> String {
    let mut out = String::new();
    let mut previous_cased = false;
    for c in text.chars() {
        let cased = c.is_lowercase() || c.is_uppercase();
        if cased && !previous_cased {
            out.extend(c.to_uppercase());
        } else if cased {
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
        previous_cased = cased;
    }
    out
}

/// `str.casefold()`, for sorting: lower case, with the folds that differ from it.
fn casefold(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// `GET /organizations/{organization_id}/objects/facets`: every type and site in the stored catalogue, counted.
pub async fn facets(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let include_deleted = model.boolean("include_deleted", false);
    let [organization_id] = path_ids([("organization_id", &organization_id)], model.finish())?;
    let include_deleted = include_deleted.unwrap_or_default();
    let services = services(&state)?;
    let store = &services.store;
    organization_exists(store, organization_id).await?;
    let mut match_criteria = doc! { "organization_id": organization_id };
    if !include_deleted {
        match_criteria.insert("is_deleted", false);
    }
    let collection = store.raw(LogicalObject::COLLECTION);
    let groups: Vec<Document> = collection
        .aggregate([
            doc! { "$match": match_criteria },
            doc! { "$group": {
                "_id": { "type": "$object_type", "site": "$site_mist_id" },
                "count": { "$sum": 1 },
            } },
        ])
        .await?
        .try_collect()
        .await?;
    let sites: Vec<Document> = collection
        .find(doc! { "organization_id": organization_id, "object_type": "sites" })
        .projection(doc! { "current_mist_id": 1, "name": 1 })
        .await?
        .try_collect()
        .await?;
    let mut names: HashMap<String, String> = HashMap::new();
    for site in &sites {
        if let (Ok(id), Ok(name)) = (site.get_str("current_mist_id"), site.get_str("name")) {
            names.insert(id.to_string(), name.to_string());
        }
    }
    let mut types: BTreeMap<String, i64> = BTreeMap::new();
    // Sites in the order the groups first name them, as a Python dict keeps them.
    let mut counts: Vec<(String, i64)> = Vec::new();
    for row in &groups {
        let key = row.get_document("_id").cloned().unwrap_or_default();
        let count = match row.get("count") {
            Some(Bson::Int32(n)) => i64::from(*n),
            Some(Bson::Int64(n)) => *n,
            _ => 0,
        };
        let object_type = key.get_str("type").unwrap_or_default().to_string();
        *types.entry(object_type).or_default() += count;
        if let Ok(site) = key.get_str("site").map(str::to_string)
            && !site.is_empty()
        {
            match counts.iter_mut().find(|(s, _)| *s == site) {
                Some((_, total)) => *total += count,
                None => counts.push((site, count)),
            }
        }
    }
    let name_of = |key: &str| names.get(key).cloned().unwrap_or_else(|| key.to_string());
    // Python sorts the keys of a dict by casefolded name; `sort_by` is stable as `sorted` is.
    counts.sort_by_key(|a| casefold(&name_of(&a.0)));
    Ok(Json(json!({
        "types": types.iter().map(|(key, count)| json!({
            "id": key, "name": py_title(&key.replace('_', " ")), "count": count,
        })).collect::<Vec<_>>(),
        "sites": counts.iter().map(|(key, count)| json!({
            "id": key, "name": name_of(key), "count": count,
        })).collect::<Vec<_>>(),
    })))
}

async fn logical_object(
    store: &Store,
    organization_id: ObjectId,
    logical_object_id: ObjectId,
) -> ApiResult<LogicalObject> {
    organization_exists(store, organization_id).await?;
    store
        .collection::<LogicalObject>()
        .find_one(doc! { "_id": logical_object_id, "organization_id": organization_id })
        .await?
        .ok_or_else(|| ApiError::not_found(OBJECT_NOT_FOUND))
}

/// `GET /organizations/{organization_id}/objects/{logical_object_id}`: one object's identity.
pub async fn get(
    State(state): State<AppState>,
    Path((organization_id, logical_object_id)): Path<(String, String)>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let [organization_id, logical_object_id] = path_ids(
        [
            ("organization_id", &organization_id),
            ("logical_object_id", &logical_object_id),
        ],
        Ok(()),
    )?;
    let services = services(&state)?;
    let logical = logical_object(&services.store, organization_id, logical_object_id).await?;
    Ok(Json(object_response(&logical)))
}

/// `GET /organizations/{organization_id}/objects/{logical_object_id}/versions`: the whole timeline, newest first.
pub async fn versions(
    State(state): State<AppState>,
    Path((organization_id, logical_object_id)): Path<(String, String)>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let [organization_id, logical_object_id] = path_ids(
        [
            ("organization_id", &organization_id),
            ("logical_object_id", &logical_object_id),
        ],
        Ok(()),
    )?;
    let services = services(&state)?;
    let store = &services.store;
    logical_object(store, organization_id, logical_object_id).await?;
    let versions: Vec<ObjectVersion> = store
        .collection::<ObjectVersion>()
        .find(doc! { "organization_id": organization_id, "logical_object_id": logical_object_id })
        .sort(doc! { "version": -1 })
        .await?
        .try_collect()
        .await?;
    let items: Vec<Value> = versions.iter().map(version_response).collect();
    let total = items.len();
    Ok(Json(json!({ "items": items, "total": total })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_names_are_title_cased_as_python_does() {
        assert_eq!(py_title("wlan templates"), "Wlan Templates");
        assert_eq!(py_title("8021x profiles"), "8021X Profiles");
        assert_eq!(py_title("rfTEMPLATES"), "Rftemplates");
        assert_eq!(casefold("Straße"), "strasse");
    }
}
