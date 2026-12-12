//! Webhook intake (`api/routes/webhooks.py` and `services/webhooks.py`): authenticate a Mist delivery, split it into
//! events, keep only the audits that changed configuration, and store each event encrypted and deduplicated before
//! handing it to the job queue.
//!
//! The stored receipt is the one Python writes, field for field, so either backend can process it.

use crate::http::{AppState, detail};
use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::spec::BinarySubtype;
use bson::{Binary, Bson, doc};
use guardian_core::audits::is_configuration_change;
use guardian_core::deployment::normalize_deployment;
use guardian_core::vault::{Vault, webhook_payload_context, webhook_signature_context};
use guardian_core::webhook::{SignatureVersion, payload_hash, serialize_event, verify_signature};
use guardian_jobs::{Enqueued, JobQueue, NewJob};
use guardian_store::Store;
use guardian_store::common::now;
use guardian_store::documents::organization::{Organization, OrganizationStatus};
use guardian_store::documents::webhook::{
    DeploymentDeviceType, DeploymentOutcome, DeploymentSignal, WebhookProcessingStatus,
    WebhookReceipt,
};
use serde::Serialize;
use serde_json::{Map, Value};

/// The job that processes one receipt. Python's Celery task has the same name.
pub const PROCESS_JOB: &str = "webhooks.process";

/// Why a delivery was refused. The messages are Python's.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("Webhook endpoint is not configured")]
    NotConfigured,
    #[error("Invalid webhook signature")]
    Signature,
    #[error("{0}")]
    Payload(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// What one delivery produced.
#[derive(Debug, Default)]
pub struct Ingested {
    pub receipt_ids: Vec<ObjectId>,
    pub duplicates: u64,
    pub ignored: u64,
}

/// The 202 body, as `WebhookAcceptedResponse`.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Accepted {
    pub accepted: usize,
    pub duplicates: u64,
    pub ignored: u64,
    pub queued: usize,
}

/// `POST {prefix}/webhooks/mist/{organization_id}`.
pub async fn receive(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    request: Request,
) -> Response {
    let peer = crate::api::client_ip(request.extensions());
    let (parts, body) = request.into_parts();
    let headers = parts.headers;
    let Some(services) = state.services.clone() else {
        return detail(StatusCode::SERVICE_UNAVAILABLE, "Database is not ready");
    };
    let Ok(organization_id) = ObjectId::parse_str(&organization_id) else {
        return detail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Id must be of type PydanticObjectId",
        );
    };
    let limit = state.settings.webhook_max_body_bytes;
    let Ok(body) = axum::body::to_bytes(body, limit.saturating_add(1)).await else {
        return detail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Webhook body exceeds the configured limit",
        );
    };
    if body.len() > limit {
        return detail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Webhook body exceeds the configured limit",
        );
    }
    // Starlette reads header values as Latin-1, and a v2 header wins even when empty.
    let header = |name: &str| {
        headers
            .get(name)
            .map(|v| v.as_bytes().iter().map(|b| *b as char).collect::<String>())
    };
    let (version, signature) = match header("x-mist-signature-v2") {
        Some(v2) => (SignatureVersion::V2, Some(v2)),
        None => (SignatureVersion::V1, header("x-mist-signature")),
    };
    let result = ingest(
        &services.store,
        &services.vault,
        organization_id,
        &body,
        signature.as_deref(),
        version,
        peer,
    )
    .await;
    let ingested = match result {
        Ok(ingested) => ingested,
        Err(IngestError::NotConfigured) => {
            return detail(
                StatusCode::NOT_FOUND,
                &IngestError::NotConfigured.to_string(),
            );
        }
        Err(IngestError::Signature) => {
            return detail(
                StatusCode::UNAUTHORIZED,
                &IngestError::Signature.to_string(),
            );
        }
        Err(IngestError::Payload(message)) => {
            return detail(StatusCode::UNPROCESSABLE_ENTITY, &message);
        }
        Err(IngestError::Internal(error)) => {
            tracing::error!(error = format!("{error:#}"), "webhook ingestion failed");
            return detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
        }
    };
    let mut queued = 0;
    for id in &ingested.receipt_ids {
        // A receipt the queue refuses stays stored and is retried by the sweep.
        if queue_receipt(&services.store, &services.queue, *id).await {
            queued += 1;
        }
    }
    let accepted = Accepted {
        accepted: ingested.receipt_ids.len(),
        duplicates: ingested.duplicates,
        ignored: ingested.ignored,
        queued,
    };
    (StatusCode::ACCEPTED, Json(accepted)).into_response()
}

/// Authenticate one delivery and store each of its events once.
pub async fn ingest(
    store: &Store,
    vault: &Vault,
    organization_id: ObjectId,
    body: &[u8],
    signature: Option<&str>,
    version: SignatureVersion,
    source_ip: Option<String>,
) -> Result<Ingested, IngestError> {
    let organization = store
        .collection::<Organization>()
        .find_one(doc! { "_id": organization_id })
        .await
        .map_err(anyhow::Error::from)?;
    let Some(organization) = organization else {
        return Err(IngestError::NotConfigured);
    };
    let Some(encrypted_secret) = organization.encrypted_webhook_secret.as_deref() else {
        return Err(IngestError::NotConfigured);
    };
    if organization.status == OrganizationStatus::Disabled {
        return Err(IngestError::NotConfigured);
    }
    let secret = vault
        .decrypt_for_context(
            encrypted_secret,
            &webhook_signature_context(&organization.mist_org_id),
        )
        .map_err(|e| anyhow::anyhow!("webhook secret does not decrypt: {e}"))?;
    match signature {
        Some(signature) if verify_signature(body, signature, &secret, version) => {}
        _ => {
            crate::api::diagnostics::record(store, organization_id, doc! {"rejected":1_i64}).await;
            return Err(IngestError::Signature);
        }
    }

    let payload = decode_payload(body)?;
    validate_organization(&payload, &organization.mist_org_id)?;
    let topic = match payload.get("topic") {
        Some(Value::String(t)) if !t.is_empty() => t.clone(),
        _ => return Err(IngestError::Payload("Webhook topic is required".into())),
    };
    let events: Vec<Value> = match payload.get("events") {
        Some(Value::Array(items)) if !items.is_empty() => items.clone(),
        _ => vec![Value::Object(payload.clone())],
    };

    let receipts = store.collection::<WebhookReceipt>();
    let payload_context = webhook_payload_context(&organization.mist_org_id);
    let mut result = Ingested::default();
    let (mut delayed, mut unmapped) = (0_i64, 0_i64);
    for (index, raw) in events.into_iter().enumerate() {
        let Value::Object(raw) = raw else {
            return Err(IngestError::Payload(format!(
                "Webhook event {index} must be an object"
            )));
        };
        // `{**payload, **event}`: the delivery's fields, overridden in place by the event's.
        let mut event = payload.clone();
        for (k, v) in raw {
            event.insert(k, v);
        }
        event.shift_remove("events");
        validate_organization(&event, &organization.mist_org_id)?;
        // Mist audits every administrator action; only configuration changes are stored. Other topics carry the
        // impact evidence a change is measured from and are never filtered.
        if topic == "audits" && !is_configuration_change(&event) {
            result.ignored += 1;
            continue;
        }
        let event = Value::Object(event);
        let serialized = serialize_event(&event);
        let hash = payload_hash(&serialized);
        let Value::Object(event) = event else {
            unreachable!()
        };
        let event_id =
            event_id(&event).unwrap_or_else(|| format!("generated-{index}-{}", &hash[..24]));
        let audit_id = audit_id(&topic, &event);
        let at = now();
        let receipt = WebhookReceipt {
            id: ObjectId::new(),
            created_at: at,
            updated_at: at,
            organization_id,
            topic: topic.clone(),
            event_id,
            audit_id,
            payload_hash: hash,
            encrypted_payload: vault
                .encrypt_for_context(&serialized, &payload_context)
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            signature_version: version.as_str().to_string(),
            signature_valid: true,
            source_ip: source_ip.clone(),
            status: WebhookProcessingStatus::Queued,
            processing_attempts: 0,
            processing_error: None,
            processed_at: None,
            deployment_normalized: true,
            deployment: normalize_deployment(&topic, &event).map(stored_signal),
        };
        match receipts.insert_one(&receipt).await {
            Ok(_) => {
                result.receipt_ids.push(receipt.id);
                if topic == "audits" {
                    if guardian_core::audits::resolve_audit_target(&event).is_none() {
                        unmapped += 1;
                    }
                    if guardian_core::capture::event_time(&event)
                        .ok()
                        .flatten()
                        .is_some_and(|t| at.timestamp_millis().saturating_sub(t) > 300_000)
                    {
                        delayed += 1;
                    }
                }
            }
            Err(error) if is_duplicate(&error) => result.duplicates += 1,
            Err(error) => return Err(anyhow::Error::from(error).into()),
        }
    }

    // Name only the health fields: rewriting the organization would carry back the webhook secret read above over
    // a rotation finished since.
    let at = now();
    store
        .raw(Organization::COLLECTION)
        .update_one(
            doc! { "_id": organization_id },
            doc! { "$set": { "webhook_last_received_at": at, "webhook_last_signature_valid": true, "updated_at": at } },
        )
        .await
        .map_err(anyhow::Error::from)?;
    if topic == "audits" {
        crate::api::diagnostics::record(
            store,
            organization_id,
            doc! {
                "audits":result.receipt_ids.len() as i64,"duplicates":result.duplicates as i64,
                "ignored":result.ignored as i64,"delayed":delayed,"unmapped":unmapped
            },
        )
        .await;
    }
    Ok(result)
}

fn non_empty(event: &Map<String, Value>, key: &str) -> Option<String> {
    match event.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// The event's own identifier, if it carries one. Without one, ingestion generates `generated-{index}-{hash}`.
pub fn event_id(event: &Map<String, Value>) -> Option<String> {
    ["id", "event_id", "audit_id"]
        .iter()
        .find_map(|k| non_empty(event, k))
}

/// The administrator action an event belongs to: Mist audit deliveries name it `id`, device events refer back to it
/// as `audit_id`.
pub fn audit_id(topic: &str, event: &Map<String, Value>) -> Option<String> {
    non_empty(event, "audit_id").or_else(|| {
        if topic == "audits" {
            non_empty(event, "id")
        } else {
            None
        }
    })
}

/// Hand one receipt to the job queue, or mark it for the retry sweep as Python does when Celery is unreachable.
pub async fn queue_receipt(store: &Store, queue: &JobQueue, receipt_id: ObjectId) -> bool {
    // One attempt: a failure is recorded on the receipt, and the retry sweep decides when to try again.
    let job = NewJob::new(PROCESS_JOB, doc! { "receipt_id": receipt_id })
        .key(format!("webhook:{receipt_id}"))
        .max_attempts(1);
    match queue.enqueue(job).await {
        Ok(Enqueued::Created(_) | Enqueued::Duplicate) => true,
        Err(error) => {
            tracing::error!(%error, %receipt_id, "unable to queue webhook receipt");
            let _ = store
                .raw(WebhookReceipt::COLLECTION)
                .update_one(
                    doc! { "_id": receipt_id, "status": "queued" },
                    doc! { "$set": { "status": "received", "processing_error": "Worker queue is unavailable" } },
                )
                .await;
            false
        }
    }
}

use guardian_store::common::StoredDocument as _;

/// `json.loads(body)`, which also accepts a UTF-8 byte order mark.
fn decode_payload(body: &[u8]) -> Result<Map<String, Value>, IngestError> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    match guardian_core::pyjson::loads_slice(body) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(IngestError::Payload(
            "Webhook body must be a JSON object".into(),
        )),
        Err(_) => Err(IngestError::Payload(
            "Webhook body must be valid JSON".into(),
        )),
    }
}

/// An `org_id` that is present and not null must be the endpoint's organization.
fn validate_organization(payload: &Map<String, Value>, expected: &str) -> Result<(), IngestError> {
    match payload.get("org_id") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s == expected => Ok(()),
        Some(_) => Err(IngestError::Payload(
            "Webhook organization does not match endpoint".into(),
        )),
    }
}

/// The stored form of a deployment signal.
pub fn stored_signal(s: guardian_core::deployment::Signal) -> DeploymentSignal {
    DeploymentSignal {
        outcome: match s.outcome {
            "pending" => DeploymentOutcome::Pending,
            "configured" => DeploymentOutcome::Configured,
            "failed" => DeploymentOutcome::Failed,
            "reverted" => DeploymentOutcome::Reverted,
            _ => DeploymentOutcome::Unknown,
        },
        device_type: match s.device_type {
            "ap" => DeploymentDeviceType::Ap,
            "switch" => DeploymentDeviceType::Switch,
            _ => DeploymentDeviceType::Gateway,
        },
        event_type: s.event_type,
        device_mac: s.device_mac,
        // Beanie stores a UUID as binary subtype 4.
        site_id: s.site_id.map(|u| {
            Bson::Binary(Binary {
                subtype: BinarySubtype::Uuid,
                bytes: u.as_bytes().to_vec(),
            })
        }),
        occurred_at: s.occurred_at_ms.map(bson::DateTime::from_millis),
        gaps: s.gaps.into_iter().map(str::to_string).collect(),
    }
}

fn is_duplicate(error: &mongodb::error::Error) -> bool {
    use mongodb::error::{ErrorKind, WriteFailure};
    match error.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(e)) => e.code == 11000,
        ErrorKind::Command(e) => e.code == 11000,
        _ => false,
    }
}
