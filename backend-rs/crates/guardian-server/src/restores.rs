//! The restore lifecycle around the executor: the organization lease (`services/restore_lease.py`), the terminal
//! outcomes a stopped run takes (`services/restore_outcome.py`), and the two janitors Celery beat runs every minute:
//! delegated credentials that expired before their restore ran (`RestoreAuthorizationService
//! .expire_stale_credentials`) and running restores whose worker went silent (`services/restore_recovery.py`).

use crate::mist::{MistEndpoint, region_base_url};
use crate::notifications::{self, Emit};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use futures_util::TryStreamExt as _;
use guardian_core::vault::{Vault, restore_context};
use guardian_store::documents::notification::{
    NotificationKind, NotificationSeverity, NotificationTarget,
};
use guardian_store::documents::organization::MistCloudRegion;
use guardian_store::documents::restore::{
    RestoreAction, RestoreActionStatus, RestoreLease, RestoreOperation,
    RestoreOperationStateRecord, RestoreStatus,
};
use guardian_store::{Store, StoredDocument};
use mongodb::options::ReturnDocument;
use std::time::Duration;

pub const ANOTHER_RESTORE_RUNNING: &str = "Another restore is running for this organization";
pub const CREDENTIAL_EXPIRED: &str =
    "Delegated Mist administrator credential expired before execution";
pub const INTERRUPTED_REASON: &str =
    "Restore worker interrupted before the run finished; writes in progress are unconfirmed";
/// A delegated credential that is a Mist login session rather than an API token.
pub const SESSION_PREFIX: &str = "mist-session:";
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(10);

pub const EXPIRE_CREDENTIALS_JOB: &str = "restores.expire_credentials";
pub const RECOVER_JOB: &str = "restores.recover_interrupted";

fn after(moment: DateTime, by: Duration) -> DateTime {
    DateTime::from_millis(
        moment.timestamp_millis() + i64::try_from(by.as_millis()).unwrap_or(i64::MAX),
    )
}

// ------------------------------------------------------------------------------------------------- the lease

/// `MongoRestoreLeaseStore.acquire`: take or re-enter the organization's lease in one conditional upsert that the
/// unique index arbitrates; `false` while another live holder has it.
pub async fn acquire_lease(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
    ttl: Duration,
) -> anyhow::Result<bool> {
    let now = DateTime::now();
    let result = store
        .raw(RestoreLease::COLLECTION)
        .update_one(
            doc! {
                "organization_id": organization_id,
                "$or": [{ "holder_operation_id": operation_id }, { "expires_at": { "$lte": now } }],
            },
            doc! { "$set": {
                "holder_operation_id": operation_id, "acquired_at": now, "expires_at": after(now, ttl),
            } },
        )
        .upsert(true)
        .await;
    match result {
        Ok(_) => Ok(true),
        Err(error) if crate::capture::is_duplicate_key(&error) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// `renew`: extend the lease only while this operation still holds it.
pub async fn renew_lease(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
    ttl: Duration,
) -> anyhow::Result<bool> {
    let result = store
        .raw(RestoreLease::COLLECTION)
        .update_one(
            doc! { "organization_id": organization_id, "holder_operation_id": operation_id },
            doc! { "$set": { "expires_at": after(DateTime::now(), ttl) } },
        )
        .await?;
    Ok(result.matched_count == 1)
}

/// `release`: remove the lease if this operation holds it, never one another restore took over.
pub async fn release_lease(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
) -> anyhow::Result<()> {
    store
        .raw(RestoreLease::COLLECTION)
        .delete_one(
            doc! { "organization_id": organization_id, "holder_operation_id": operation_id },
        )
        .await?;
    Ok(())
}

/// `held_by_another`: whether a live lease belongs to a different operation. Expiry is judged by the timestamp, as
/// `acquire` judges it, because MongoDB's TTL monitor removes a lapsed lease only when it next runs.
pub async fn lease_held_by_another(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
) -> anyhow::Result<bool> {
    let lease = store
        .raw(RestoreLease::COLLECTION)
        .find_one(doc! {
            "organization_id": organization_id,
            "holder_operation_id": { "$ne": operation_id },
            "expires_at": { "$gt": DateTime::now() },
        })
        .projection(doc! { "_id": 1 })
        .await?;
    Ok(lease.is_some())
}

/// `has_active_restore`: another restore of the organization is queued, running, or still holds the lease. The
/// operation asking never blocks itself.
pub async fn has_active_restore(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
) -> anyhow::Result<bool> {
    let count = store
        .raw(RestoreOperation::COLLECTION)
        .count_documents(doc! {
            "organization_id": organization_id,
            "_id": { "$ne": operation_id },
            "status": { "$in": [RestoreStatus::Queued.as_str(), RestoreStatus::Running.as_str()] },
        })
        .await?;
    if count > 0 {
        return Ok(true);
    }
    lease_held_by_another(store, organization_id, operation_id).await
}

// ----------------------------------------------------------------------------------------------- outcomes

/// `unconfirmed_write`: Mist may have applied this failed action's write without confirming it.
pub fn unconfirmed_write(action: &RestoreAction) -> bool {
    action.status == RestoreActionStatus::Failed && action.outcome_unknown
}

/// `possibly_applied`: this action's write reached Mist, or may have.
pub fn possibly_applied(action: &RestoreAction) -> bool {
    action.status == RestoreActionStatus::Completed || unconfirmed_write(action)
}

/// `terminal_failure_status`: anything that reached Mist keeps compensation available; a stopped compensation is
/// simply failed.
pub fn terminal_failure_status(actions: &[RestoreAction], compensating: bool) -> RestoreStatus {
    if compensating {
        return RestoreStatus::Failed;
    }
    if actions.iter().any(possibly_applied) {
        RestoreStatus::CompensationAvailable
    } else {
        RestoreStatus::Failed
    }
}

/// `mark_unconfirmed`: every write still in flight closed as possibly applied; the first order marked.
pub fn mark_unconfirmed(actions: &mut [RestoreAction], reason: &str) -> Option<i64> {
    let mut first = None;
    for action in actions.iter_mut() {
        if action.status != RestoreActionStatus::Executing {
            continue;
        }
        action.status = RestoreActionStatus::Failed;
        action.outcome_unknown = true;
        action.error = Some(reason.to_string());
        first.get_or_insert(action.order);
    }
    first
}

// ------------------------------------------------------------------------------------- the Mist session logout

/// The headers a `mist-session:` credential signs in with (`credential_headers`), or `None` when it is malformed.
fn session_headers(credential: &str) -> Option<Vec<(&'static str, String)>> {
    let data: serde_json::Value =
        guardian_core::pyjson::loads(credential.strip_prefix(SESSION_PREFIX)?).ok()?;
    let field = |name: &str| {
        data.get(name)
            .and_then(|value| value.as_str().map(str::to_string))
    };
    Some(vec![
        ("Cookie", field("cookie")?),
        ("X-CSRFToken", field("csrf")?),
        ("Referer", format!("{}/", field("origin")?)),
    ])
}

/// `logout_session`: sign a retained Mist session out. Best effort: an API token, a session that does not parse, and
/// a failed request are all left alone, and an unreachable Mist leaves the session to lapse.
pub async fn logout_session(credential: &str, region: MistCloudRegion, endpoint: &MistEndpoint) {
    let Some(headers) = session_headers(credential) else {
        return;
    };
    let origin = endpoint
        .base_url_override
        .clone()
        .unwrap_or_else(|| region_base_url(region).to_string());
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LOGOUT_TIMEOUT);
    if !endpoint.use_proxy {
        builder = builder.no_proxy();
    }
    let Ok(http) = builder.build() else {
        return;
    };
    let mut request = http.post(format!("{}/api/v1/logout", origin.trim_end_matches('/')));
    for (name, value) in headers {
        request = request.header(name, value);
    }
    // httpx's `HTTPError` is suppressed by `logout_session`.
    let _ = request.send().await;
}

/// `logout_unused_credential`: sign out the Mist session a restore captured and never used. Best effort: a
/// credential that does not open, is not a session, or is malformed is left alone, and a failed request is ignored.
pub async fn logout_unused_credential(
    store: &Store,
    vault: &Vault,
    endpoint: &MistEndpoint,
    operation_id: ObjectId,
    organization_id: Option<&Bson>,
    encrypted: Option<&str>,
) -> anyhow::Result<()> {
    let Some(encrypted) = encrypted.filter(|text| !text.is_empty()) else {
        return Ok(());
    };
    let Ok(credential) =
        vault.decrypt_for_context(encrypted, &restore_context(&operation_id.to_hex()))
    else {
        tracing::warn!(operation = %operation_id, "restore session logout: credential invalid");
        return Ok(());
    };
    if !credential.starts_with(SESSION_PREFIX) {
        return Ok(());
    }
    let organization = match organization_id {
        Some(id) => {
            store
                .raw("organizations")
                .find_one(doc! { "_id": id.clone() })
                .projection(doc! { "cloud_region": 1 })
                .await?
        }
        None => None,
    };
    let Some(organization) = organization else {
        tracing::warn!(operation = %operation_id, "restore session logout: organization missing");
        return Ok(());
    };
    // A document without a region reads as the model's default, as `Organization.get` reads it.
    let region = match organization.get("cloud_region") {
        None => Some(MistCloudRegion::default()),
        Some(value) => bson::from_bson::<MistCloudRegion>(value.clone()).ok(),
    };
    let Some(region) = region.filter(|_| session_headers(&credential).is_some()) else {
        tracing::warn!(operation = %operation_id, "restore session logout: credential invalid");
        return Ok(());
    };
    logout_session(&credential, region, endpoint).await;
    Ok(())
}

// --------------------------------------------------------------------------------------------- the janitors

/// `expire_stale_credentials`: fail every planned or queued restore whose delegated credential expired, and sign
/// out each captured Mist session. How many were failed.
pub async fn expire_stale_credentials(
    store: &Store,
    vault: &Vault,
    endpoint: &MistEndpoint,
) -> anyhow::Result<u64> {
    let now = DateTime::now();
    let operations = store.raw(RestoreOperation::COLLECTION);
    let mut count = 0;
    while let Some(operation) = operations
        .find_one_and_update(
            doc! {
                "status": { "$in": [RestoreStatus::Planned.as_str(), RestoreStatus::Queued.as_str()] },
                "delegated_credential_expires_at": { "$lte": now },
            },
            doc! {
                "$set": {
                    "status": RestoreStatus::Failed.as_str(),
                    "encrypted_delegated_credential": Bson::Null,
                    "delegated_credential_expires_at": Bson::Null,
                    "completed_at": now,
                    "updated_at": now,
                },
                "$push": { "preflight_errors": CREDENTIAL_EXPIRED },
            },
        )
        .return_document(ReturnDocument::Before)
        .projection(doc! { "encrypted_delegated_credential": 1, "organization_id": 1 })
        .await?
    {
        count += 1;
        let Ok(id) = operation.get_object_id("_id") else {
            continue;
        };
        logout_unused_credential(
            store,
            vault,
            endpoint,
            id,
            operation.get("organization_id"),
            operation.get_str("encrypted_delegated_credential").ok(),
        )
        .await?;
    }
    Ok(count)
}

/// `RestoreRecoveryService.recover_interrupted`: close every running restore whose last progress write is older
/// than the heartbeat timeout, as a crash inside the executor would. How many were closed.
pub async fn recover_interrupted(
    store: &Store,
    vault: &Vault,
    endpoint: &MistEndpoint,
    heartbeat_timeout: Duration,
) -> anyhow::Result<u64> {
    let now = DateTime::now();
    let cutoff = DateTime::from_millis(
        now.timestamp_millis() - i64::try_from(heartbeat_timeout.as_millis()).unwrap_or(i64::MAX),
    );
    let stale: Vec<RestoreOperation> = store
        .collection::<RestoreOperation>()
        .find(doc! { "status": RestoreStatus::Running.as_str(), "updated_at": { "$lte": cutoff } })
        .await?
        .try_collect()
        .await?;
    let mut recovered = 0;
    for operation in stale {
        let id = operation.id;
        match interrupt(store, vault, endpoint, operation, now).await {
            Ok(true) => recovered += 1,
            Ok(false) => {}
            // One operation must not hold up the others' recovery.
            Err(error) => tracing::error!(operation = %id, %error, "restore interrupt failed"),
        }
    }
    Ok(recovered)
}

/// `_compensating`: whether the silent run is a compensation. Plan state that cannot be read must not keep the run
/// open, so the close goes ahead as for a restore.
async fn compensating(store: &Store, operation: &RestoreOperation) -> bool {
    match store
        .collection::<RestoreOperationStateRecord>()
        .find_one(
            doc! { "organization_id": operation.organization_id, "operation_id": operation.id },
        )
        .await
    {
        Ok(state) => state.is_some_and(|state| state.compensates_operation_id.is_some()),
        Err(error) => {
            tracing::error!(operation = %operation.id, %error, "restore interrupt: plan state unavailable");
            false
        }
    }
}

/// `_interrupt`: close one operation, as read at some earlier moment, unless its worker wrote progress since.
pub async fn interrupt(
    store: &Store,
    vault: &Vault,
    endpoint: &MistEndpoint,
    mut operation: RestoreOperation,
    now: DateTime,
) -> anyhow::Result<bool> {
    let encrypted = operation.encrypted_delegated_credential.clone();
    let observed = operation.updated_at;
    let compensating = compensating(store, &operation).await;
    let first = mark_unconfirmed(&mut operation.actions, INTERRUPTED_REASON);
    let status = terminal_failure_status(&operation.actions, compensating);
    let actions = operation
        .actions
        .iter()
        .map(bson::to_bson)
        .collect::<Result<Vec<Bson>, _>>()?;
    let mut changes = doc! {
        "status": status.as_str(),
        "actions": actions,
        "encrypted_delegated_credential": Bson::Null,
        "delegated_credential_expires_at": Bson::Null,
        "completed_at": now,
        "updated_at": now,
    };
    if let Some(first) = first {
        changes.insert("failure_action_order", py_int(first));
    }
    // Matching the observed heartbeat is the compare-and-set: a worker that wrote progress since keeps its run.
    let result = store
        .raw(RestoreOperation::COLLECTION)
        .update_one(
            doc! { "_id": operation.id, "status": RestoreStatus::Running.as_str(), "updated_at": observed },
            doc! { "$set": changes, "$push": { "preflight_errors": INTERRUPTED_REASON } },
        )
        .await?;
    if result.modified_count != 1 {
        return Ok(false);
    }
    tracing::warn!(operation = %operation.id, status = status.as_str(), "restore interrupted");
    // The close is committed: no follow-up may stop another, or the alert would be lost for good.
    if let Err(error) = release_lease(store, operation.organization_id, operation.id).await {
        tracing::error!(operation = %operation.id, %error, "restore interrupt: lease release failed");
    }
    if let Err(error) = logout_unused_credential(
        store,
        vault,
        endpoint,
        operation.id,
        Some(&Bson::ObjectId(operation.organization_id)),
        encrypted.as_deref(),
    )
    .await
    {
        tracing::error!(operation = %operation.id, %error, "restore interrupt: logout failed");
    }
    if let Err(error) = notify_restore_failed(
        store,
        operation.organization_id,
        operation.id,
        INTERRUPTED_REASON,
    )
    .await
    {
        tracing::error!(operation = %operation.id, %error, "restore interrupt: notification lost");
    }
    Ok(true)
}

/// An integer as PyMongo encodes a Python `int`: 32 bits when it fits.
fn py_int(value: i64) -> Bson {
    i32::try_from(value).map_or(Bson::Int64(value), Bson::Int32)
}

/// `notify_restore_failed`: the mandatory alert for a failed restore.
pub async fn notify_restore_failed(
    store: &Store,
    organization_id: ObjectId,
    operation_id: ObjectId,
    reason: &str,
) -> anyhow::Result<()> {
    let restore_id = operation_id.to_hex();
    notifications::emit(
        store,
        Emit {
            organization_id,
            user_id: None,
            kind: NotificationKind::Restore,
            severity: NotificationSeverity::Critical,
            title: "Restore failed".into(),
            body: reason.to_string(),
            target: NotificationTarget::Restore,
            target_params: vec![("operation", restore_id.clone())],
            dedupe_key: Some(format!("restore-failed:{restore_id}")),
        },
    )
    .await?;
    Ok(())
}

/// What the two janitor jobs need.
#[derive(Clone)]
pub struct Janitor {
    pub store: Store,
    pub vault: Vault,
    pub endpoint: MistEndpoint,
    pub heartbeat_timeout: Duration,
}

fn failed(error: anyhow::Error) -> guardian_jobs::HandlerError {
    guardian_jobs::HandlerError::new(error.to_string())
}

/// The `restores.expire_credentials` job.
pub fn expire_credentials_handler(janitor: Janitor) -> guardian_jobs::Handler {
    use futures_util::FutureExt as _;
    std::sync::Arc::new(move |_job, _cancel| {
        let janitor = janitor.clone();
        async move {
            let expired =
                expire_stale_credentials(&janitor.store, &janitor.vault, &janitor.endpoint)
                    .await
                    .map_err(failed)?;
            if expired > 0 {
                tracing::info!(expired, "restores failed: delegated credential expired");
            }
            Ok(())
        }
        .boxed()
    })
}

/// The `restores.recover_interrupted` job.
pub fn recover_handler(janitor: Janitor) -> guardian_jobs::Handler {
    use futures_util::FutureExt as _;
    std::sync::Arc::new(move |_job, _cancel| {
        let janitor = janitor.clone();
        async move {
            let recovered = recover_interrupted(
                &janitor.store,
                &janitor.vault,
                &janitor.endpoint,
                janitor.heartbeat_timeout,
            )
            .await
            .map_err(failed)?;
            if recovered > 0 {
                tracing::warn!(recovered, "interrupted restores closed");
            }
            Ok(())
        }
        .boxed()
    })
}
