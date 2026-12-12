//! Operator-only checks. Never return captured payloads, planner errors, or credentials.
use super::{
    ApiError, ApiResult, Operator,
    approvals::{organization, settle},
    iso, iso_opt, services,
};
use crate::{
    bundle::{self, BundleRequest, Selection},
    http::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
};
use bson::{DateTime, Document, doc, oid::ObjectId};
use futures_util::TryStreamExt;
use guardian_core::{
    canonical::{HashKey, canonical_json_bson},
    registry::get_definition,
    secrets::reveal_configuration,
    vault::Vault,
};
use guardian_store::{
    Store,
    documents::{
        restore::RestoreActionType,
        snapshot::{LogicalObject, SnapshotManifest},
    },
};
use serde_json::{Value, json};

pub(crate) const COLLECTION: &str = "organization_diagnostics";
const SAMPLE: i64 = 25;

/// One bounded document per organization. Counters are also the revision signal
/// shared by the API replicas and independent job workers.
pub(crate) async fn record(store: &Store, org: ObjectId, increments: Document) {
    if store
        .raw(COLLECTION)
        .update_one(
            doc! {"_id":org},
            doc! {
                "$inc":increments, "$setOnInsert":{"since":DateTime::now()}
            },
        )
        .upsert(true)
        .await
        .is_err()
    {
        tracing::warn!(organization=%org,"diagnostic counters unavailable");
    }
}

/// Check an in-memory update, even when the current object still matches its
/// backup. No stored plan, write credential, Mist client, or execution path.
async fn simulate(
    store: &Store,
    vault: &Vault,
    hash: &HashKey,
    logical: &LogicalObject,
    at: DateTime,
) -> Result<usize, &'static str> {
    let mut bundle = bundle::build(
        store,
        logical.organization_id,
        &BundleRequest {
            logical_object_id: logical.id,
            at: Some(at),
        },
    )
    .await
    .map_err(|_| "Version or dependencies unavailable")?;
    let target = bundle
        .items
        .iter_mut()
        .find(|i| i.logical.id == logical.id)
        .ok_or("Missing version")?;
    let definition = get_definition(logical.scope.as_str(), &logical.object_type)
        .ok_or("Unknown object type")?;
    let source = &target.source;
    if source.version != logical.current_version && logical.updated_at <= at {
        return Err("Version mismatch");
    }
    let revealed =
        reveal_configuration(&source.configuration, vault).map_err(|_| "Cannot decrypt backup")?;
    let canonical = canonical_json_bson(&revealed, &definition.ignored_fields)
        .map_err(|_| "Cannot verify backup")?;
    if !hash.matches(&source.configuration_hash, &canonical)
        && !crate::verify::matches_older_policy(
            hash,
            &source.configuration_hash,
            &revealed,
            definition,
        )
    {
        return Err("Hash mismatch");
    }
    if target.action.is_none() {
        target.action = Some(RestoreActionType::Update);
    }
    if !definition.update_supported && target.action == Some(RestoreActionType::Update) {
        return Err("Update unsupported");
    }
    let plan = bundle
        .plan(&Selection::default(), vault)
        .map_err(|_| "Plan unavailable")?;
    if !plan.secrets_needed.is_empty() {
        return Err("Manual secret required");
    }
    if !plan.preflight_errors.is_empty() || plan.actions.is_empty() {
        return Err("Plan blocked");
    }
    Ok(plan.warnings.len())
}

pub(crate) async fn rehearse(
    store: &Store,
    vault: &Vault,
    hash: &HashKey,
    run: &SnapshotManifest,
) -> ApiResult<Value> {
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        sample(store, vault, hash, run),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            axum::http::StatusCode::GATEWAY_TIMEOUT,
            "Restore check timed out",
        )
    })?
}

async fn sample(
    store: &Store,
    vault: &Vault,
    hash: &HashKey,
    run: &SnapshotManifest,
) -> ApiResult<Value> {
    let at = run
        .completed_at
        .ok_or_else(|| ApiError::conflict("Missing completion time"))?;
    let org = run.organization_id;
    let criteria = doc! {"organization_id":org,"is_deleted":false,"created_at":{"$lte":at}};
    let total = store
        .collection::<LogicalObject>()
        .count_documents(criteria.clone())
        .await?;
    let mut cursor = store
        .collection::<LogicalObject>()
        .aggregate([doc! {"$match":criteria}, doc! {"$sample":{"size":SAMPLE}}])
        .await?;
    let mut passed = 0;
    let mut warnings = 0;
    let mut issues = Vec::new();
    while let Some(row) = cursor.try_next().await? {
        let Ok(logical) = bson::from_document::<LogicalObject>(row) else {
            issues.push(json!({"object":"Unknown","reason":"Unreadable object"}));
            continue;
        };
        match simulate(store, vault, hash, &logical, at).await {
            Ok(n) => {
                passed += 1;
                warnings += n;
            }
            Err(reason) => issues
                .push(json!({"object":logical.name,"kind":logical.object_type,"reason":reason})),
        }
    }
    let report = json!({"snapshot_id":run.id.to_hex(),"snapshot_at":iso(at),"checked_at":iso(DateTime::now()),
        "eligible":total,"planned":passed,"issues":issues,"warnings":warnings,"side_content_errors":run.side_content_errors.len()});
    // A slow check of an older backup must not replace a more recent report.
    let stored = bson::to_document(&report).map_err(|e| ApiError::Internal(e.into()))?;
    store
        .raw(COLLECTION)
        .update_one(
            doc! {"_id":org},
            vec![doc! {"$set":{
                "restore":{"$cond":[{"$gt":["$restore_at",at]},"$restore",{"$literal":stored}]},
                "restore_at":{"$max":[at,"$restore_at"]},
                "since":{"$ifNull":["$since",DateTime::now()]}
            }}],
        )
        .upsert(true)
        .await?;
    Ok(report)
}

async fn latest(store: &Store, org: ObjectId) -> ApiResult<Option<SnapshotManifest>> {
    Ok(store
        .collection::<SnapshotManifest>()
        .find_one(doc! {"organization_id":org,"status":"completed",
        "kind":{"$in":["manual","initial","reconciliation"]}})
        .sort(doc! {"created_at":-1})
        .await?)
}

pub async fn check(
    State(state): State<AppState>,
    Path(id): Path<String>,
    _operator: Operator,
) -> ApiResult<Json<Value>> {
    let svc = services(&state)?;
    let org = settle(organization(&svc.store, &id).await?, vec![])?;
    let run = latest(&svc.store, org.id)
        .await?
        .ok_or_else(|| ApiError::conflict("No completed backup"))?;
    Ok(Json(
        rehearse(
            &svc.store,
            &svc.vault,
            &HashKey::derive(&state.settings.credential_encryption_key),
            &run,
        )
        .await?,
    ))
}

pub async fn audit(
    State(state): State<AppState>,
    Path((id, audit)): Path<(String, String)>,
    _operator: Operator,
) -> ApiResult<Json<Value>> {
    let svc = services(&state)?;
    let org = settle(organization(&svc.store, &id).await?, vec![])?;
    if audit.len() > 256 {
        return Err(ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "Invalid audit ID",
        ));
    }
    let receipt = svc
        .store
        .raw("webhook_receipts")
        .find_one(doc! {
            "organization_id":org.id,"topic":"audits","audit_id":audit
        })
        .projection(doc! {"created_at":1,"status":1})
        .sort(doc! {"created_at":1})
        .await?;
    Ok(Json(match receipt {
        Some(r) => {
            json!({"received_at":iso_opt(r.get_datetime("created_at").copied().ok()),"status":r.get_str("status").unwrap_or("unknown")})
        }
        None => json!({"status":"no_receipt"}),
    }))
}

pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    _operator: Operator,
) -> ApiResult<Json<Value>> {
    let svc = services(&state)?;
    let store = &svc.store;
    let org = settle(organization(store, &id).await?, vec![])?;
    let data = store
        .raw(COLLECTION)
        .find_one(doc! {"_id":org.id})
        .await?
        .unwrap_or_default();
    let number = |key: &str| data.get_i64(key).unwrap_or_default();
    let run = latest(store, org.id).await?;
    let failed = store
        .raw("webhook_receipts")
        .count_documents(doc! {"organization_id":org.id,"status":"failed"})
        .await?;
    let pending = store
        .raw("webhook_receipts")
        .count_documents(doc! {"organization_id":org.id,
        "status":{"$in":["received","queued","processing"]}})
        .await?;
    let report = data
        .get_document("restore")
        .ok()
        .map(|d| bson::Bson::Document(d.clone()).into_relaxed_extjson());
    Ok(Json(json!({
        "latest":run.map(|r|r.id.to_hex()),"restore":report,
        "since":iso_opt(data.get_datetime("since").copied().ok()),
        "webhook":{"received_at":iso_opt(org.webhook_last_received_at),"rejected":number("rejected"),
          "audits":number("audits"),"delayed":number("delayed"),"unmapped":number("unmapped"),
          "ignored":number("ignored"),"duplicates":number("duplicates"),"failed":failed,"pending":pending},
        "retention_days":if state.settings.outage_detection {state.settings.outage_evidence_days} else {0}
    })))
}
