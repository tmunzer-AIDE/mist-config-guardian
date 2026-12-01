//! Managed Mist organizations (`api/routes/organizations.py`, `services/organizations.py`): onboarding with a
//! service token Mist vouches for (read-only, or able to write so that restores may use it), listing, settings,
//! token replacement and reverification, and webhook secret rotation.
//!
//! Every write names its fields, as `_write_fields` does: a call to Mist can take thirty seconds, and a change
//! completed meanwhile, such as a secret rotation, is not this request's to revert.

use super::mist_identity::{self, Access, MistError};
use super::user_admin::query;
use super::validate::{Choice, Model, object_id, parse_body};
use super::{
    Administrator, ApiError, ApiResult, Authenticated, Viewer, iso, iso_opt, services, tokens,
};
use crate::capture::is_duplicate_key;
use crate::http::{AppState, Services};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::capture::py_strip;
use guardian_store::Store;
use guardian_store::documents::organization::{MistCloudRegion, Organization, OrganizationStatus};
use serde_json::{Value, json};

const NOT_FOUND: &str = "Organization not found";
const ALREADY_MANAGED: &str = "This Mist organization is already managed";
const UNDECRYPTABLE: &str = "The stored service token could not be decrypted; replace it";
pub const REGIONS: &[&str] = &[
    "global_01",
    "global_02",
    "global_03",
    "global_04",
    "global_05",
    "emea_01",
    "emea_02",
    "emea_03",
    "emea_04",
    "apac_01",
    "apac_02",
    "apac_03",
];

async fn administrator(parts: &mut Parts, state: &AppState) -> ApiResult<Authenticated> {
    Ok(Administrator::from_request_parts(parts, state).await?.0)
}

/// `MistVerificationError` as the organization routes answer it.
fn unverified(error: MistError) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, error.message())
}

pub fn region(name: &str) -> MistCloudRegion {
    bson::from_bson(Bson::String(name.to_string())).unwrap_or_default()
}

fn region_name(region: MistCloudRegion) -> String {
    match bson::to_bson(&region) {
        Ok(Bson::String(name)) => name,
        _ => String::new(),
    }
}

fn last_four(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(4)..].iter().collect();
    format!("{}{tail}", "*".repeat(4 - tail.chars().count()))
}

/// `OrganizationResponse`: no encrypted material, only whether it is set.
fn response(organization: &Organization) -> Value {
    json!({
        "id": organization.id.to_hex(),
        "mist_org_id": organization.mist_org_id,
        "name": organization.name,
        "cloud_region": region_name(organization.cloud_region),
        "status": organization.status.as_str(),
        "service_token_set": !organization.encrypted_service_token.is_empty(),
        "service_token_last_four": organization.service_token_last_four,
        "credential_verified_at": iso_opt(organization.credential_verified_at),
        "credential_error": organization.credential_error,
        "discovered_privileges": organization.discovered_privileges,
        "webhook_secret_set": organization.encrypted_webhook_secret.as_deref().is_some_and(|s| !s.is_empty()),
        "webhook_secret_last_four": organization.webhook_secret_last_four,
        "webhook_secret_rotated_at": iso_opt(organization.webhook_secret_rotated_at),
        "webhook_last_received_at": iso_opt(organization.webhook_last_received_at),
        "webhook_last_signature_valid": organization.webhook_last_signature_valid,
        "initial_snapshot_completed_at": iso_opt(organization.initial_snapshot_completed_at),
        "reconciliation_cron": organization.reconciliation_cron,
        "configuration_retention_days": organization.configuration_retention_days,
        "monitoring_retention_days": organization.monitoring_retention_days,
        "created_at": iso(organization.created_at),
        "updated_at": iso(organization.updated_at),
    })
}

async fn find(store: &Store, id: ObjectId) -> ApiResult<Organization> {
    store
        .collection::<Organization>()
        .find_one(doc! { "_id": id })
        .await?
        .ok_or_else(|| ApiError::not_found(NOT_FOUND))
}

/// `_write_fields`: a targeted `$set` with `updated_at`, only while the document still matches `criteria`, and
/// the same values on the copy in hand.
async fn write_fields(
    store: &Store,
    organization: &mut Organization,
    criteria: Document,
    fields: Document,
) -> ApiResult<()> {
    let now = DateTime::now();
    let mut set = fields.clone();
    set.insert("updated_at", now);
    let mut filter = doc! { "_id": organization.id };
    filter.extend(criteria);
    store
        .collection::<Organization>()
        .update_one(filter, doc! { "$set": &set })
        .await?;
    let mut stored = bson::to_document(&*organization)?;
    stored.extend(set);
    *organization = bson::from_document(stored)?;
    Ok(())
}

/// `_header_safe`: printable ASCII only, so the token can be sent in a header as typed.
fn service_token(model: &mut Model) -> Option<String> {
    let token = model.secret("service_token", 1, 2048)?;
    if !token.chars().all(|c| (' '..='~').contains(&c)) {
        model.value_error(
            "service_token",
            "The service token must contain only printable ASCII characters",
            json!("**********"),
        );
        return None;
    }
    Some(token)
}

/// Path and body errors together, the path's first.
fn refuse(path: Result<ObjectId, Value>, body: ApiResult<()>) -> ApiResult<ObjectId> {
    match (path, body) {
        (Ok(id), Ok(())) => Ok(id),
        (path, body) => {
            let mut errors: Vec<Value> = path.err().into_iter().collect();
            match body {
                Err(ApiError::Validation(more)) => errors.extend(more),
                Err(other) => return Err(other),
                Ok(()) => {}
            }
            Err(ApiError::Validation(errors))
        }
    }
}

fn path_id(text: &str) -> ApiResult<ObjectId> {
    object_id("organization_id", text).map_err(|error| ApiError::Validation(vec![error]))
}

/// `POST /organizations`: verify the token with Mist and onboard the organization it reaches.
pub async fn create(
    State(state): State<AppState>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let mut model = Model::body(&body);
    let cloud_region = model.defaulted_choice("cloud_region", REGIONS, Choice::Enum);
    let token = service_token(&mut model);
    let cron = model.defaulted_string("reconciliation_cron", "0 2 * * *", 1, 120);
    let configuration_days = model.integer("configuration_retention_days", 365, 1, 3650);
    let monitoring_days = model.integer("monitoring_retention_days", 90, 1, 3650);
    model.finish()?;
    let (
        Some(cloud_region),
        Some(token),
        Some(cron),
        Some(configuration_days),
        Some(monitoring_days),
    ) = (
        cloud_region,
        token,
        cron,
        configuration_days,
        monitoring_days,
    )
    else {
        unreachable!("a valid model yields its fields");
    };
    let cloud_region = region(cloud_region.as_deref().unwrap_or("global_01"));
    let services = services(&state)?;
    let access = mist_identity::verify_service_token(&token, cloud_region, &services.mist)
        .await
        .map_err(unverified)?;
    let now = DateTime::now();
    let organization = Organization {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        mist_org_id: access.org_id,
        name: access.org_name,
        cloud_region,
        status: OrganizationStatus::Verified,
        encrypted_service_token: services.vault.encrypt(&token).map_err(|_| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
        })?,
        service_token_last_four: last_four(&token),
        credential_key_version: 1,
        credential_verified_at: Some(now),
        credential_error: None,
        discovered_privileges: access.privileges,
        encrypted_webhook_secret: None,
        webhook_secret_last_four: None,
        webhook_secret_rotated_at: None,
        webhook_last_received_at: None,
        webhook_last_signature_valid: None,
        initial_snapshot_completed_at: None,
        reconciliation_cron: cron,
        configuration_retention_days: configuration_days,
        monitoring_retention_days: monitoring_days,
        approval_policy: Default::default(),
    };
    match services
        .store
        .collection::<Organization>()
        .insert_one(&organization)
        .await
    {
        Ok(_) => {}
        Err(error) if is_duplicate_key(&error) => return Err(ApiError::conflict(ALREADY_MANAGED)),
        Err(error) => return Err(error.into()),
    }
    Ok((StatusCode::CREATED, Json(response(&organization))).into_response())
}

/// `GET /organizations`: by name, with the total.
pub async fn list(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
    super::Authorized(_current): Viewer,
) -> ApiResult<Json<Value>> {
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 50, 1, Some(200));
    model.finish()?;
    let services = services(&state)?;
    let collection = services.store.collection::<Organization>();
    let total = collection.count_documents(doc! {}).await?;
    let items: Vec<Organization> = collection
        .find(doc! {})
        .sort(doc! { "name": 1 })
        .skip(skip.unwrap_or_default() as u64)
        .limit(limit.unwrap_or(50))
        .await?
        .try_collect()
        .await?;
    Ok(Json(json!({
        "items": items.iter().map(response).collect::<Vec<_>>(),
        "total": total,
    })))
}

/// `GET /organizations/{organization_id}`.
pub async fn get(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_current): Viewer,
) -> ApiResult<Json<Value>> {
    let id = path_id(&organization_id)?;
    let services = services(&state)?;
    Ok(Json(response(&find(&services.store, id).await?)))
}

/// `PATCH /organizations/{organization_id}`: name, schedule and retention; what is sent and not `null`.
pub async fn update(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let path = object_id("organization_id", &organization_id);
    let mut model = Model::body(&body);
    let name = model.optional_string("name", 1, 160);
    let cron = model.optional_string("reconciliation_cron", 1, 120);
    let configuration_days = model.optional_integer("configuration_retention_days", 1, 3650);
    let monitoring_days = model.optional_integer("monitoring_retention_days", 1, 3650);
    let id = refuse(path, model.finish())?;
    let services = services(&state)?;
    let store = &services.store;
    let mut organization = find(store, id).await?;
    let mut fields = Document::new();
    if let Some(name) = name.flatten() {
        fields.insert("name", py_strip(&name));
    }
    if let Some(cron) = cron.flatten() {
        fields.insert("reconciliation_cron", py_strip(&cron));
    }
    // Bounded to 1..=3650, so stored as the 32-bit integers PyMongo writes.
    if let Some(days) = configuration_days.flatten() {
        fields.insert("configuration_retention_days", days as i32);
    }
    if let Some(days) = monitoring_days.flatten() {
        fields.insert("monitoring_retention_days", days as i32);
    }
    write_fields(store, &mut organization, Document::new(), fields).await?;
    Ok(Json(response(&organization)))
}

/// The token's organization must be the one on record.
fn same_organization(
    access: &Access,
    organization: &Organization,
    message: &str,
) -> Result<(), MistError> {
    if access.org_id == organization.mist_org_id {
        Ok(())
    } else {
        Err(MistError::Verification(message.into()))
    }
}

/// `PUT /organizations/{organization_id}/service-token`: verify a replacement token, then store it.
pub async fn replace_service_token(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    administrator(&mut parts, &state).await?;
    let path = object_id("organization_id", &organization_id);
    let mut model = Model::body(&body);
    let token = service_token(&mut model);
    let id = refuse(path, model.finish())?;
    let token = token.expect("a valid model yields its fields");
    let services = services(&state)?;
    let store = &services.store;
    let mut organization = find(store, id).await?;
    let access =
        mist_identity::verify_service_token(&token, organization.cloud_region, &services.mist)
            .await
            .and_then(|access| {
                same_organization(
                    &access,
                    &organization,
                    "The replacement token belongs to a different organization",
                )
                .map(|()| access)
            })
            .map_err(unverified)?;
    let sealed = services
        .vault
        .encrypt(&token)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"))?;
    let fields = doc! {
        "encrypted_service_token": sealed,
        "service_token_last_four": last_four(&token),
        "credential_verified_at": DateTime::now(),
        "credential_error": Bson::Null,
        "discovered_privileges": &access.privileges,
        "status": OrganizationStatus::Verified.as_str(),
    };
    write_fields(store, &mut organization, Document::new(), fields).await?;
    Ok(Json(response(&organization)))
}

/// `_stored_token`: the stored token, moved to the current context when it was sealed under the legacy one.
pub(crate) async fn stored_token(
    services: &Services,
    organization: &mut Organization,
) -> ApiResult<Result<String, MistError>> {
    let (plaintext, replacement) = match services
        .vault
        .decrypt_with_migration(&organization.encrypted_service_token)
    {
        Ok(opened) => opened,
        Err(_) => return Ok(Err(MistError::Verification(UNDECRYPTABLE.into()))),
    };
    if let Some(replacement) = replacement {
        services
            .store
            .collection::<Organization>()
            .update_one(
                doc! { "_id": organization.id, "encrypted_service_token": &organization.encrypted_service_token },
                doc! { "$set": { "encrypted_service_token": &replacement, "updated_at": DateTime::now() } },
            )
            .await?;
        organization.encrypted_service_token = replacement;
    }
    Ok(Ok(plaintext))
}

/// `POST /organizations/{organization_id}/verify`: verify the stored token again and record the verdict, unless
/// the token was replaced meanwhile.
pub async fn verify(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&organization_id)?;
    let services = services(&state)?;
    let store = &services.store;
    let mut organization = find(store, id).await?;
    let verdict = match stored_token(&services, &mut organization).await? {
        Err(error) => Err(error),
        Ok(token) => {
            mist_identity::verify_service_token(&token, organization.cloud_region, &services.mist)
                .await
                .and_then(|access| {
                    same_organization(
                        &access,
                        &organization,
                        "The stored token belongs to a different organization",
                    )
                    .map(|()| access)
                })
        }
    };
    let verified = doc! { "encrypted_service_token": &organization.encrypted_service_token };
    match verdict {
        Err(error) => {
            let fields = doc! {
                "status": OrganizationStatus::Error.as_str(),
                "credential_error": error.message(),
            };
            write_fields(store, &mut organization, verified, fields).await?;
            Err(unverified(error))
        }
        Ok(access) => {
            let fields = doc! {
                "status": OrganizationStatus::Verified.as_str(),
                "credential_verified_at": DateTime::now(),
                "credential_error": Bson::Null,
                "discovered_privileges": &access.privileges,
            };
            write_fields(store, &mut organization, verified, fields).await?;
            Ok(Json(response(&organization)))
        }
    }
}

/// `POST /organizations/{organization_id}/webhook-secret/rotate`: a new signing secret, shown this once.
pub async fn rotate_webhook_secret(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    super::Authorized(_current): Administrator,
) -> ApiResult<Json<Value>> {
    let id = path_id(&organization_id)?;
    let services = services(&state)?;
    let store = &services.store;
    let mut organization = find(store, id).await?;
    let secret = tokens::token_urlsafe(32);
    let context = guardian_core::vault::webhook_signature_context(&organization.mist_org_id);
    let sealed = services
        .vault
        .encrypt_for_context(&secret, &context)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"))?;
    let tail: String = {
        let chars: Vec<char> = secret.chars().collect();
        chars[chars.len().saturating_sub(4)..].iter().collect()
    };
    let fields = doc! {
        "encrypted_webhook_secret": sealed,
        "webhook_secret_last_four": tail,
        "webhook_secret_rotated_at": DateTime::now(),
    };
    write_fields(store, &mut organization, Document::new(), fields).await?;
    Ok(Json(json!({
        "endpoint": format!("/api/v1/webhooks/mist/{}", organization.id.to_hex()),
        "secret": secret,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_region_reads_back_under_its_own_name() {
        for name in REGIONS {
            assert_eq!(region_name(region(name)), *name);
        }
    }
}
