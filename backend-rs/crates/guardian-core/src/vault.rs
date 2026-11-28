//! The credential vault (`security/credentials.py`).
//!
//! AES-256-GCM with the key `SHA-256(CREDENTIAL_ENCRYPTION_KEY)`, a random 12-byte nonce, and the associated data
//! `mist-config-guardian:{context}:v1`, which binds every value to the place it was stored. The stored text is
//! `v1:` followed by URL-safe base64 of nonce, ciphertext and tag.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};

const FORMAT_VERSION: &str = "v1";
const NONCE_BYTES: usize = 12;
/// Context of an organization's Mist API token.
pub const MIST_CREDENTIAL_CONTEXT: &str = "mist-api-credential";
/// Context the Mist API token used before it was renamed.
pub const LEGACY_MIST_CREDENTIAL_CONTEXT: &str = "service-token";
/// Context of a confirmed or pending TOTP secret.
pub const TOTP_SECRET_CONTEXT: &str = "totp-secret";
/// Context of the AI provider key.
pub const AI_PROVIDER_KEY_CONTEXT: &str = "ai-provider-key";
/// Context the AI provider key used before it was renamed.
pub const LEGACY_IMPACT_AI_KEY_CONTEXT: &str = "impact-ai-api-key";
/// Context of the SMTP password.
pub const SMTP_PASSWORD_CONTEXT: &str = "smtp-password";

/// Context of an organization's webhook signing secret.
pub fn webhook_signature_context(mist_org_id: &str) -> String {
    format!("webhook-signature:{mist_org_id}")
}

/// Context of a stored webhook event.
pub fn webhook_payload_context(mist_org_id: &str) -> String {
    format!("webhook-payload:{mist_org_id}")
}

/// Context of a restore's delegated credential.
pub fn restore_context(operation_id: &str) -> String {
    format!("restore:{operation_id}")
}

/// Context of a secret inside a stored configuration, by its dotted path.
pub fn snapshot_context(path: &str) -> String {
    format!("snapshot:{path}")
}

/// Why a stored value could not be decrypted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecryptError {
    #[error("unsupported credential format: {0}")]
    Format(String),
    #[error("encrypted credential is not valid base64")]
    Base64,
    #[error("encrypted credential payload is incomplete")]
    Incomplete,
    #[error("encrypted credential could not be authenticated")]
    Authentication,
}

impl DecryptError {
    /// The message Python's `CredentialDecryptionError` carries, as `processing_error` records it. The format
    /// version is cut to 8 characters here, where Python keeps it whole.
    pub fn python_message(&self) -> String {
        match self {
            Self::Format(version) => format!("Unsupported credential format: {version}"),
            Self::Base64 => "Encrypted credential is not valid base64".into(),
            Self::Incomplete => "Encrypted credential payload is incomplete".into(),
            Self::Authentication => "Encrypted credential could not be authenticated".into(),
        }
    }
}

/// Python's `base64.urlsafe_b64decode` accepts input with or without padding.
const URL_SAFE_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Encrypts and decrypts stored credentials.
#[derive(Clone)]
pub struct Vault {
    key: [u8; 32],
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault(..)")
    }
}

impl Vault {
    /// A vault for the configured `CREDENTIAL_ENCRYPTION_KEY`.
    pub fn new(secret: &str) -> Self {
        Self {
            key: Sha256::digest(secret.as_bytes()).into(),
        }
    }

    /// The 32-character keyed fingerprint used to compare protected values without decrypting them.
    pub fn fingerprint(&self, plaintext: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(plaintext.as_bytes());
        let mut digest = hex::encode(mac.finalize().into_bytes());
        digest.truncate(32);
        digest
    }

    /// Encrypt a non-empty secret for one storage context.
    pub fn encrypt_for_context(
        &self,
        plaintext: &str,
        context: &str,
    ) -> Result<String, EmptySecret> {
        if plaintext.is_empty() {
            return Err(EmptySecret);
        }
        let mut nonce = [0u8; NONCE_BYTES];
        rand::rng().fill_bytes(&mut nonce);
        let aad = associated_data(context);
        let ciphertext = self
            .cipher()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .expect("AES-GCM encryption does not fail for in-memory buffers");
        let mut raw = nonce.to_vec();
        raw.extend_from_slice(&ciphertext);
        Ok(format!("{FORMAT_VERSION}:{}", URL_SAFE_LENIENT.encode(raw)))
    }

    /// Encrypt an organization's Mist API token.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, EmptySecret> {
        self.encrypt_for_context(plaintext, MIST_CREDENTIAL_CONTEXT)
    }

    /// Decrypt a value only in the context it was encrypted for.
    pub fn decrypt_for_context(
        &self,
        encrypted: &str,
        context: &str,
    ) -> Result<String, DecryptError> {
        // The error names the version prefix only, never the stored value.
        let payload = match encrypted.split_once(':') {
            Some((v, p)) if v == FORMAT_VERSION => p,
            Some((v, _)) if !v.is_empty() => {
                return Err(DecryptError::Format(v.chars().take(8).collect()));
            }
            _ => return Err(DecryptError::Format("missing".into())),
        };
        let raw = URL_SAFE_LENIENT
            .decode(payload.as_bytes())
            .map_err(|_| DecryptError::Base64)?;
        if raw.len() <= NONCE_BYTES {
            return Err(DecryptError::Incomplete);
        }
        let (nonce, ciphertext) = raw.split_at(NONCE_BYTES);
        let aad = associated_data(context);
        let plaintext = self
            .cipher()
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| DecryptError::Authentication)?;
        String::from_utf8(plaintext).map_err(|_| DecryptError::Authentication)
    }

    /// Decrypt a Mist API token under its current or legacy context.
    ///
    /// Returns the plaintext and, when the legacy context matched, a replacement ciphertext under the current one.
    pub fn decrypt_with_migration(
        &self,
        encrypted: &str,
    ) -> Result<(String, Option<String>), DecryptError> {
        match self.decrypt_for_context(encrypted, MIST_CREDENTIAL_CONTEXT) {
            Ok(plaintext) => Ok((plaintext, None)),
            Err(current) => {
                match self.decrypt_for_context(encrypted, LEGACY_MIST_CREDENTIAL_CONTEXT) {
                    Ok(plaintext) => {
                        let replacement = self
                            .encrypt(&plaintext)
                            .expect("a decrypted credential is never empty");
                        Ok((plaintext, Some(replacement)))
                    }
                    Err(_) => Err(current),
                }
            }
        }
    }

    /// Decrypt under the first of several contexts that authenticates.
    pub fn decrypt_any(&self, encrypted: &str, contexts: &[&str]) -> Result<String, DecryptError> {
        let mut first = None;
        for context in contexts {
            match self.decrypt_for_context(encrypted, context) {
                Ok(plaintext) => return Ok(plaintext),
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        Err(first.unwrap_or(DecryptError::Authentication))
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key).expect("the key is 32 bytes")
    }
}

/// An empty secret is never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("credential must not be empty")]
pub struct EmptySecret;

fn associated_data(context: &str) -> String {
    format!("mist-config-guardian:{context}:v1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_is_bound_to_its_context() {
        let vault = Vault::new("test-key");
        let encrypted = vault.encrypt_for_context("s3cret", "totp-secret").unwrap();
        assert!(encrypted.starts_with("v1:"));
        assert_eq!(
            vault
                .decrypt_for_context(&encrypted, "totp-secret")
                .unwrap(),
            "s3cret"
        );
        assert_eq!(
            vault.decrypt_for_context(&encrypted, "smtp-password"),
            Err(DecryptError::Authentication)
        );
        assert_eq!(
            Vault::new("other").decrypt_for_context(&encrypted, "totp-secret"),
            Err(DecryptError::Authentication)
        );
    }

    #[test]
    fn legacy_token_context_migrates() {
        let vault = Vault::new("test-key");
        let legacy = vault
            .encrypt_for_context("token", LEGACY_MIST_CREDENTIAL_CONTEXT)
            .unwrap();
        let (plaintext, replacement) = vault.decrypt_with_migration(&legacy).unwrap();
        assert_eq!(plaintext, "token");
        assert_eq!(
            vault
                .decrypt_for_context(&replacement.unwrap(), MIST_CREDENTIAL_CONTEXT)
                .unwrap(),
            "token"
        );
    }

    #[test]
    fn malformed_values_are_refused() {
        let vault = Vault::new("k");
        assert!(matches!(
            vault.decrypt_for_context("v2:abc", "x"),
            Err(DecryptError::Format(_))
        ));
        assert!(matches!(
            vault.decrypt_for_context("nocolon", "x"),
            Err(DecryptError::Format(_))
        ));
        assert_eq!(
            vault.decrypt_for_context("v1:!!!", "x"),
            Err(DecryptError::Base64)
        );
        assert_eq!(
            vault.decrypt_for_context("v1:AAAA", "x"),
            Err(DecryptError::Incomplete)
        );
        assert_eq!(vault.encrypt_for_context("", "x"), Err(EmptySecret));
    }
}
