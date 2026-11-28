//! Canonical configuration form and the configuration hash (`snapshots/canonical.py`).
//!
//! The canonical form keeps list order, sorts mapping keys by code point and drops ignored field names at every
//! depth. The digest is either the keyed `v2:` generation or the unkeyed legacy one still present on old versions.

use crate::pyjson::{KeyOrder, UnsupportedValue, write_bson, write_json};
use bson::{Bson, Document};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// The generation marker every keyed digest carries.
pub const CURRENT_HASH_GENERATION: &str = "v2";
const HASH_CONTEXT: &[u8] = b"mist-config-guardian/configuration-hash/v2";

/// Canonical JSON of a stored (BSON) configuration.
pub fn canonical_json_bson(
    value: &Document,
    ignored_fields: &[String],
) -> Result<String, UnsupportedValue> {
    let mut out = String::new();
    let skip = |key: &str| ignored_fields.iter().any(|f| f == key);
    write_bson(
        &Bson::Document(value.clone()),
        KeyOrder::Sorted,
        &skip,
        &mut out,
    )?;
    Ok(out)
}

/// Canonical JSON of a configuration as read from the Mist API.
pub fn canonical_json(value: &Map<String, Value>, ignored_fields: &[String]) -> String {
    let mut out = String::new();
    let skip = |key: &str| ignored_fields.iter().any(|f| f == key);
    write_json(
        &Value::Object(value.clone()),
        KeyOrder::Sorted,
        &skip,
        &mut out,
    );
    out
}

/// The subkey that hashes configuration and nothing else, derived from `CREDENTIAL_ENCRYPTION_KEY`.
#[derive(Clone)]
pub struct HashKey([u8; 32]);

impl HashKey {
    /// Derive the subkey as `HMAC-SHA256(secret, "mist-config-guardian/configuration-hash/v2")`.
    pub fn derive(secret: &str) -> Self {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(HASH_CONTEXT);
        Self(mac.finalize().into_bytes().into())
    }

    /// The keyed `v2:` digest of canonical JSON.
    pub fn hash(&self, canonical: &str) -> String {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(canonical.as_bytes());
        format!(
            "{CURRENT_HASH_GENERATION}:{}",
            hex::encode(mac.finalize().into_bytes())
        )
    }

    /// Whether a stored digest of either generation describes this canonical JSON.
    pub fn matches(&self, stored: &str, canonical: &str) -> bool {
        let expected = if is_legacy_hash(stored) {
            legacy_configuration_hash(canonical)
        } else {
            self.hash(canonical)
        };
        stored.as_bytes().ct_eq(expected.as_bytes()).into()
    }
}

impl std::fmt::Debug for HashKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HashKey(..)")
    }
}

/// The unkeyed digest written before the hash was keyed.
pub fn legacy_configuration_hash(canonical: &str) -> String {
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// Whether a stored digest predates the keyed generation.
pub fn is_legacy_hash(stored: &str) -> bool {
    !stored.starts_with("v2:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_fields_are_dropped_at_every_depth() {
        let value: Value = serde_json::from_str(
            r#"{"b":1,"modified_time":2,"a":{"modified_time":3,"z":[{"modified_time":4,"y":5}]}}"#,
        )
        .unwrap();
        let canonical = canonical_json(value.as_object().unwrap(), &["modified_time".to_string()]);
        assert_eq!(canonical, r#"{"a":{"z":[{"y":5}]},"b":1}"#);
    }

    #[test]
    fn bson_and_json_agree() {
        let value: Value =
            serde_json::from_str(r#"{"n":1,"f":1.5,"s":"é","l":[true,null]}"#).unwrap();
        let doc = bson::to_document(&value).unwrap();
        assert_eq!(
            canonical_json(value.as_object().unwrap(), &[]),
            canonical_json_bson(&doc, &[]).unwrap()
        );
    }
}
