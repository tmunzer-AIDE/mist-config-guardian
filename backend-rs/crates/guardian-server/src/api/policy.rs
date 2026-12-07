//! This backend's own: an organization's configuration checks (`crate::policy`). Everyone reads the findings;
//! operators accept one or have the checks run now; administrators switch a rule off for the organization.

use super::configuration::refused;
use super::validate::{Body, parse_body};
use super::{Administrator, ApiError, ApiResult, Operator, Viewer, iso, iso_opt, services};
use crate::http::AppState;
use crate::policy as checks;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::TryStreamExt;
use guardian_core::policy::{RULES, Scope, Severity, rule};
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::policy::{PolicyFinding, PolicyState};
use guardian_store::documents::snapshot::{LogicalObject, ObjectScope};
use guardian_store::documents::user::User;
use serde_json::{Value, json};
use std::collections::HashMap;

const ORGANIZATION_NOT_FOUND: &str = "Organization not found";
const RULE_NOT_FOUND: &str = "Rule not found";
const FINDING_NOT_FOUND: &str = "Finding not found";
const MAX_NOTE: usize = 500;

async fn organization(store: &Store, id: &str) -> ApiResult<Organization> {
    let id = ObjectId::parse_str(id).map_err(|_| ApiError::not_found(ORGANIZATION_NOT_FOUND))?;
    store
        .collection::<Organization>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found(ORGANIZATION_NOT_FOUND))
}

fn failed(error: anyhow::Error) -> ApiError {
    tracing::error!(error = format!("{error:#}"), "configuration checks failed");
    ApiError::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "The configuration checks could not be run",
    )
}

/// The organization's rules and its findings that are not resolved, the most serious first and the accepted last.
async fn view(store: &Store, organization: &Organization) -> ApiResult<Value> {
    let state = checks::state(store, organization.id)
        .await
        .map_err(failed)?;
    let mut findings: Vec<PolicyFinding> = store
        .collection::<PolicyFinding>()
        .find(doc! { "organization_id": organization.id, "resolved_at": null })
        .await?
        .try_collect()
        .await?;
    findings.retain(|f| rule(&f.rule_id).is_some());

    let object_ids: Vec<ObjectId> = findings.iter().map(|f| f.logical_object_id).collect();
    let objects: HashMap<ObjectId, LogicalObject> = store
        .collection::<LogicalObject>()
        .find(doc! { "organization_id": organization.id, "_id": { "$in": object_ids } })
        .await?
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .map(|o| (o.id, o))
        .collect();
    let site_ids: Vec<&str> = objects
        .values()
        .filter_map(|o| o.site_mist_id.as_deref())
        .collect();
    let sites: HashMap<String, String> = if site_ids.is_empty() {
        HashMap::new()
    } else {
        store
            .collection::<LogicalObject>()
            .find(doc! {
                "organization_id": organization.id, "object_type": "sites",
                "current_mist_id": { "$in": site_ids },
            })
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|site| (site.current_mist_id, site.name))
            .collect()
    };
    let people: Vec<ObjectId> = findings.iter().filter_map(|f| f.accepted_by).collect();
    let names: HashMap<ObjectId, String> = if people.is_empty() {
        HashMap::new()
    } else {
        store
            .collection::<User>()
            .find(doc! { "_id": { "$in": people } })
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|user| (user.id, user.display_name))
            .collect()
    };

    let severity = |f: &PolicyFinding| rule(&f.rule_id).map_or(Severity::Info, |r| r.severity);
    findings.sort_by(|a, b| {
        (a.accepted_at.is_some(), std::cmp::Reverse(severity(a)))
            .cmp(&(b.accepted_at.is_some(), std::cmp::Reverse(severity(b))))
            .then(b.first_seen_at.cmp(&a.first_seen_at))
            .then(a.id.cmp(&b.id))
    });

    let mut counts = [0usize; 3];
    let mut accepted = 0;
    let mut open_by_rule: HashMap<&str, usize> = HashMap::new();
    let items: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let found = rule(&finding.rule_id).expect("unknown rules were left out");
            if finding.accepted_at.is_some() {
                accepted += 1;
            } else {
                counts[found.severity as usize] += 1;
                *open_by_rule.entry(found.id).or_default() += 1;
            }
            let object = objects.get(&finding.logical_object_id);
            let site = object
                .and_then(|o| o.site_mist_id.as_ref())
                .and_then(|id| sites.get(id));
            json!({
                "id": finding.id.to_hex(),
                "rule_id": found.id,
                "severity": found.severity.as_str(),
                "detail": finding.detail,
                "object": {
                    "id": finding.logical_object_id.to_hex(),
                    "type": object.map(|o| o.object_type.as_str()),
                    "scope": object.map(|o| match o.scope { ObjectScope::Org => "org", ObjectScope::Site => "site" }),
                    "name": object.map(|o| o.name.as_str()),
                    "site_name": site,
                },
                "first_seen_at": iso(finding.first_seen_at),
                "baseline": finding.baseline,
                "changed_by": finding.actor,
                "accepted": finding.accepted_at.map(|at| json!({
                    "at": iso(at),
                    "by": finding.accepted_by.and_then(|id| names.get(&id)),
                    "note": finding.accepted_note,
                })),
            })
        })
        .collect();
    let rules: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "title": r.title,
                "severity": r.severity.as_str(),
                "why": r.why,
                "fix": r.fix,
                "object_type": r.object_type,
                "scope": r.scope.map(|scope| match scope { Scope::Org => "org", Scope::Site => "site" }),
                "enabled": !state.disabled_rules.iter().any(|id| id == r.id),
                "open": open_by_rule.get(r.id).copied().unwrap_or(0),
            })
        })
        .collect();
    Ok(json!({
        "evaluated_at": iso_opt(state.evaluated_at),
        "counts": {
            "critical": counts[Severity::Critical as usize],
            "warning": counts[Severity::Warning as usize],
            "info": counts[Severity::Info as usize],
            "accepted": accepted,
        },
        "rules": rules,
        "findings": items,
    }))
}

/// `GET /organizations/{organization_id}/policy`: the rules, and the findings that are not resolved.
pub async fn read(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let organization = organization(store, &organization_id).await?;
    Ok(Json(view(store, &organization).await?))
}

/// `POST /organizations/{organization_id}/policy/evaluate`: read the configuration against the rules now.
pub async fn evaluate(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_operator): Operator,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let organization = organization(store, &organization_id).await?;
    checks::evaluate(store, &organization, checks::Run::Forced)
        .await
        .map_err(failed)?;
    Ok(Json(view(store, &organization).await?))
}

fn object_of(body: &Body) -> ApiResult<&serde_json::Map<String, Value>> {
    match body {
        Body::Json(Value::Object(object)) => Ok(object),
        _ => Err(refused("The body must be a JSON object")),
    }
}

/// `PUT /organizations/{organization_id}/policy/rules/{rule_id}`: switch a rule on or off for the organization.
/// Its findings are resolved, or found again, at once.
pub async fn set_rule(
    State(state): State<AppState>,
    Path((organization_id, rule_id)): Path<(String, String)>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let super::Authorized(administrator) =
        Administrator::from_request_parts(&mut parts, &state).await?;
    let store = &services(&state)?.store;
    let organization = organization(store, &organization_id).await?;
    let found = rule(&rule_id).ok_or_else(|| ApiError::not_found(RULE_NOT_FOUND))?;
    let Some(Value::Bool(enabled)) = object_of(&body)?.get("enabled") else {
        return Err(refused("enabled must be true or false"));
    };
    let now = DateTime::now();
    let change = if *enabled {
        doc! { "$pull": { "disabled_rules": found.id }, "$set": { "updated_at": now } }
    } else {
        doc! { "$addToSet": { "disabled_rules": found.id }, "$set": { "updated_at": now } }
    };
    let mut update = change;
    update.insert(
        "$setOnInsert",
        doc! { "_id": ObjectId::new(), "created_at": now, "catalog_version": 0_i64 },
    );
    store
        .collection::<PolicyState>()
        .update_one(doc! { "organization_id": organization.id }, update)
        .upsert(true)
        .await?;
    tracing::info!(organization = %organization.id, rule = found.id, enabled, by = %administrator.user.id, "configuration check switched");
    // An organization that was never evaluated keeps its baseline for the job; otherwise read again now.
    let evaluated = checks::state(store, organization.id)
        .await
        .map_err(failed)?
        .evaluated_at
        .is_some();
    if evaluated {
        checks::evaluate(store, &organization, checks::Run::Quiet)
            .await
            .map_err(failed)?;
    }
    Ok(Json(view(store, &organization).await?))
}

async fn finding(store: &Store, organization: &Organization, id: &str) -> ApiResult<PolicyFinding> {
    let id = ObjectId::parse_str(id).map_err(|_| ApiError::not_found(FINDING_NOT_FOUND))?;
    store
        .collection::<PolicyFinding>()
        .find_one(doc! { "_id": id, "organization_id": organization.id, "resolved_at": null })
        .await?
        .ok_or_else(|| ApiError::not_found(FINDING_NOT_FOUND))
}

/// `PUT /organizations/{organization_id}/policy/findings/{finding_id}/acceptance`: decide to live with a finding,
/// with an optional note saying why. It is listed apart from then on.
pub async fn accept(
    State(state): State<AppState>,
    Path((organization_id, finding_id)): Path<(String, String)>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let super::Authorized(operator) = Operator::from_request_parts(&mut parts, &state).await?;
    let store = &services(&state)?.store;
    let organization = organization(store, &organization_id).await?;
    let found = finding(store, &organization, &finding_id).await?;
    let note = match &body {
        Body::Missing => None,
        body => match object_of(body)?.get("note") {
            None | Some(Value::Null) => None,
            Some(Value::String(note)) if note.chars().count() <= MAX_NOTE => {
                Some(note.trim().to_string()).filter(|note| !note.is_empty())
            }
            Some(Value::String(_)) => return Err(refused("note is too long")),
            Some(_) => return Err(refused("note must be a string")),
        },
    };
    store
        .collection::<PolicyFinding>()
        .update_one(
            doc! { "_id": found.id },
            doc! { "$set": {
                "accepted_at": DateTime::now(), "accepted_by": operator.user.id, "accepted_note": note,
            } },
        )
        .await?;
    Ok(Json(view(store, &organization).await?))
}

/// `DELETE /organizations/{organization_id}/policy/findings/{finding_id}/acceptance`: list the finding as open
/// again.
pub async fn reopen(
    State(state): State<AppState>,
    Path((organization_id, finding_id)): Path<(String, String)>,
    super::Authorized(_operator): Operator,
) -> ApiResult<Json<Value>> {
    let store = &services(&state)?.store;
    let organization = organization(store, &organization_id).await?;
    let found = finding(store, &organization, &finding_id).await?;
    store
        .collection::<PolicyFinding>()
        .update_one(
            doc! { "_id": found.id },
            doc! { "$set": { "accepted_at": null, "accepted_by": null, "accepted_note": null } },
        )
        .await?;
    Ok(Json(view(store, &organization).await?))
}
