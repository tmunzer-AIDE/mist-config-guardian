//! Webhook digests (`services/webhooks.py`, `webhooks/signatures.py`).

use crate::pyjson::{KeyOrder, dumps_json};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// The serialized event that is both encrypted onto a receipt and hashed: `json.dumps(event, sort_keys=True,
/// separators=(",", ":"))`.
pub fn serialize_event(event: &Value) -> String {
    dumps_json(event, KeyOrder::Sorted)
}

/// The receipt's `payload_hash`, which backs the duplicate-detection unique index.
pub fn payload_hash(serialized_event: &str) -> String {
    hex::encode(Sha256::digest(serialized_event.as_bytes()))
}

/// Mist signature header generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVersion {
    /// `X-Mist-Signature`, HMAC-SHA1.
    V1,
    /// `X-Mist-Signature-v2`, HMAC-SHA256.
    V2,
}

impl SignatureVersion {
    /// The value stored on a receipt.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }
}

/// Compare a Mist HMAC signature of the raw body in constant time.
pub fn verify_signature(
    body: &[u8],
    signature: &str,
    secret: &str,
    version: SignatureVersion,
) -> bool {
    if signature.is_empty() || secret.is_empty() {
        return false;
    }
    let expected = match version {
        SignatureVersion::V2 => {
            let mut mac =
                <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("any key length");
            mac.update(body);
            hex::encode(mac.finalize().into_bytes())
        }
        SignatureVersion::V1 => {
            let mut mac =
                <Hmac<Sha1> as Mac>::new_from_slice(secret.as_bytes()).expect("any key length");
            mac.update(body);
            hex::encode(mac.finalize().into_bytes())
        }
    };
    signature
        .trim()
        .to_lowercase()
        .as_bytes()
        .ct_eq(expected.as_bytes())
        .into()
}
