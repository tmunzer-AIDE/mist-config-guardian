//! Account passwords (`security/auth.py`): Argon2id with the parameters of pwdlib's `PasswordHash.recommended()`
//! (argon2-cffi's defaults), in the PHC string format both backends read.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use std::sync::OnceLock;

fn hasher() -> Argon2<'static> {
    // memory 64 MiB, 3 passes, 4 lanes, 32-byte hash: argon2-cffi's RFC 9106 low-memory profile.
    let params = Params::new(65_536, 3, 4, Some(32)).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash a password with a fresh 16-byte salt.
pub fn hash(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    hasher()
        .hash_password(password.as_bytes(), &salt)
        .expect("Argon2 hashing cannot fail with valid parameters")
        .to_string()
}

/// Check a password against a stored hash, whatever parameters it was made with. A hash that cannot be read
/// matches nothing.
pub fn verify(password: &str, stored: &str) -> bool {
    match PasswordHash::new(stored) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Whether a stored hash is an Argon2 hash `verify` can check a password against.
pub fn readable(stored: &str) -> bool {
    PasswordHash::new(stored).is_ok_and(|parsed| {
        matches!(
            parsed.algorithm.as_str(),
            "argon2id" | "argon2i" | "argon2d"
        )
    })
}

/// Spend one verification on an address that has no account, so timing does not tell them apart.
pub fn verify_decoy(password: &str) {
    static DECOY: OnceLock<String> = OnceLock::new();
    let decoy = DECOY.get_or_init(|| hash(&super::tokens::token_urlsafe(32)));
    let _ = verify(password, decoy);
}

/// Run a blocking hash or verification off the async workers.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work)
        .await
        .expect("password work does not panic")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_like_pwdlib_and_reads_its_hashes() {
        let stored = hash("correct horse battery staple");
        assert!(stored.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"));
        assert!(verify("correct horse battery staple", &stored));
        assert!(!verify("wrong", &stored));
        assert!(!verify("anything", "not a hash"));
        // Written by the Python backend's `hash_password` for the same password.
        let python = "$argon2id$v=19$m=65536,t=3,p=4$pQt7MjOs9MzSfRCFWcYftQ$UENPW4hzT0xvseb6DPF9JtL0Ws+9jIoZFe6QK878c2k";
        assert!(verify("correct horse battery staple", python));
        assert!(!verify("correct horse battery stapler", python));
    }
}
