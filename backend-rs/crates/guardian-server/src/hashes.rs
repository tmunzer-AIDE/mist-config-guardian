//! The configuration-digest migration: `hashes.backfill_configuration_hashes` (`tasks/hashes.py`).
//!
//! Digests written before the hash was keyed are rewritten in batches. Comparison already tolerates both generations,
//! so this only decides how long the unkeyed ones linger. A rewrite is proved first: the stored unkeyed digest must come
//! back from the stored configuration under the object's current field policy or the policy from before type-specific
//! fields. Anything else is reported and left alone, never stamped with a digest that describes something unchecked.

use crate::capture::db_error;
use crate::processing::Processor;
use bson::doc;
use bson::oid::ObjectId;
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::canonical::{
    CURRENT_HASH_GENERATION, HashKey, canonical_json_bson, is_legacy_hash,
    legacy_configuration_hash,
};
use guardian_core::capture::PyError;
use guardian_core::registry::{DEFAULT_IGNORED_FIELDS, get_definition};
use guardian_core::secrets::reveal_configuration;
use guardian_jobs::{Handler, HandlerError};
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use mongodb::options::FindOptions;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

/// The Celery task name, reused as the job kind.
pub const BACKFILL_JOB: &str = "hashes.backfill_configuration_hashes";
const BACKFILL_BATCH_SIZE: i64 = 200;

/// `upgraded_hash`: the keyed digest that replaces `stored`, or `None` when it must not be replaced. The replacement
/// always uses the object's current policy.
pub fn upgraded_hash(
    plaintext: &bson::Document,
    stored: &str,
    ignored_fields: &[String],
    compatible_ignored_fields: &[&[String]],
    key: &HashKey,
) -> Result<Option<String>, PyError> {
    if !is_legacy_hash(stored) {
        return Ok(None);
    }
    let canonical = |fields: &[String]| {
        canonical_json_bson(plaintext, fields).map_err(|e| PyError::new("TypeError", e.to_string()))
    };
    let mut reproduced = false;
    for fields in std::iter::once(ignored_fields).chain(compatible_ignored_fields.iter().copied()) {
        if legacy_configuration_hash(&canonical(fields)?) == stored {
            reproduced = true;
            break;
        }
    }
    if !reproduced {
        return Ok(None);
    }
    Ok(Some(key.hash(&canonical(ignored_fields)?)))
}

impl Processor {
    /// `_backfill_configuration_hashes`: migrate a bounded batch of unkeyed digests; the number rewritten.
    pub async fn backfill_configuration_hashes(&self) -> Result<i64, PyError> {
        let versions = self.store.collection::<ObjectVersion>();
        let pending: Vec<ObjectVersion> = versions
            .find(doc! { "configuration_hash": {
                "$not": { "$regex": format!("^{CURRENT_HASH_GENERATION}:") },
            } })
            .with_options(FindOptions::builder().limit(BACKFILL_BATCH_SIZE).build())
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let compatible: Vec<String> = DEFAULT_IGNORED_FIELDS
            .iter()
            .map(|f| f.to_string())
            .collect();
        let mut ignored: HashMap<ObjectId, Vec<String>> = HashMap::new();
        let mut migrated = 0;
        for version in pending {
            let fields = match ignored.entry(version.logical_object_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    entry.insert(self.ignored_fields(version.logical_object_id).await?)
                }
            };
            let Ok(plaintext) = reveal_configuration(&version.configuration, &self.vault) else {
                tracing::warn!(version = %version.id, "cannot re-hash object version: its secrets do not decrypt");
                continue;
            };
            let Some(replacement) = upgraded_hash(
                &plaintext,
                &version.configuration_hash,
                fields,
                &[&compatible],
                &self.hash_key,
            )?
            else {
                tracing::warn!(
                    version = %version.id,
                    "leaving object version alone: its stored digest does not describe its configuration"
                );
                continue;
            };
            let result = versions
                .update_one(
                    doc! { "_id": version.id, "configuration_hash": &version.configuration_hash },
                    doc! { "$set": { "configuration_hash": replacement } },
                )
                .await
                .map_err(db_error)?;
            if result.modified_count > 0 {
                migrated += 1;
            }
        }
        Ok(migrated)
    }

    /// The fields the object's digest is taken without; none when the object or its type is unknown.
    async fn ignored_fields(&self, logical_object_id: ObjectId) -> Result<Vec<String>, PyError> {
        let logical = self
            .store
            .collection::<LogicalObject>()
            .find_one(doc! { "_id": logical_object_id })
            .await
            .map_err(db_error)?;
        Ok(logical
            .and_then(|l| get_definition(l.scope.as_str(), &l.object_type))
            .map(|d| d.ignored_fields.clone())
            .unwrap_or_default())
    }
}

/// `hashes.backfill_configuration_hashes`, every 15 minutes.
pub fn backfill_handler(processor: Arc<Processor>) -> Handler {
    Arc::new(move |_job, _cancel| {
        let processor = processor.clone();
        async move {
            let migrated = processor
                .backfill_configuration_hashes()
                .await
                .map_err(|e| HandlerError::new(e.to_string()))?;
            tracing::info!(migrated, "configuration digests migrated");
            Ok(())
        }
        .boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_reproduced_legacy_digest_is_replaced() {
        let key = HashKey::derive("test-key-not-a-secret");
        let config = doc! { "name": "corp", "modified_time": 5, "vlan_id": 7 };
        let current = vec!["modified_time".to_string()];
        let older = vec!["vlan_id".to_string()];
        let legacy = |fields: &[String]| {
            legacy_configuration_hash(&canonical_json_bson(&config, fields).unwrap())
        };
        let keyed = key.hash(&canonical_json_bson(&config, &current).unwrap());

        let upgrade =
            |stored: &str| upgraded_hash(&config, stored, &current, &[&older], &key).unwrap();
        assert_eq!(upgrade(&legacy(&current)), Some(keyed.clone()));
        // Under the older policy it is proved too, and replaced under the current one.
        assert_eq!(upgrade(&legacy(&older)), Some(keyed.clone()));
        assert_eq!(upgrade(&legacy(&[])), None);
        assert_eq!(upgrade(&keyed), None);
    }
}
