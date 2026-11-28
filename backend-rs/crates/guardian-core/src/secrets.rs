//! Field-level protection of secrets inside stored configurations (`snapshots/secrets.py`).
//!
//! A sensitive field holding a non-empty string is stored as `{"$encrypted": ..., "$fingerprint": ...}`, encrypted
//! under the context `snapshot:{dotted path}`. A sensitive field holding anything else is stored as it came, without
//! descending into it, exactly as the Python code does.

use crate::vault::{DecryptError, Vault, snapshot_context};
use bson::{Bson, Document, doc};

const ENCRYPTED_MARKER: &str = "$encrypted";
const FINGERPRINT_MARKER: &str = "$fingerprint";
/// What the API shows in place of a protected value.
pub const REDACTED: &str = "********";

/// Whether a value is a protected-secret marker. The presence of a string `$encrypted` key is what counts.
pub fn is_protected(value: &Bson) -> bool {
    matches!(value, Bson::Document(d) if matches!(d.get(ENCRYPTED_MARKER), Some(Bson::String(_))))
}

/// A protected value's comparison fingerprint, when it carries one.
pub fn protected_fingerprint(value: &Bson) -> Option<&str> {
    match value {
        Bson::Document(d) => match d.get(FINGERPRINT_MARKER) {
            Some(Bson::String(s)) => Some(s),
            _ => None,
        },
        _ => None,
    }
}

fn join(path: &str, step: &str) -> String {
    if path.is_empty() {
        step.to_string()
    } else {
        format!("{path}.{step}")
    }
}

/// Encrypt registry-declared sensitive values before persistence. Field names are compared in lower case.
pub fn protect_configuration(
    configuration: &Document,
    vault: &Vault,
    sensitive_fields: &[String],
) -> Document {
    fn protect(
        value: &Bson,
        path: &str,
        field_name: Option<&str>,
        vault: &Vault,
        sensitive: &[String],
    ) -> Bson {
        if let Some(name) = field_name {
            let lowered = name.to_lowercase();
            if sensitive.contains(&lowered) {
                if let Bson::String(s) = value
                    && !s.is_empty()
                {
                    let encrypted = vault
                        .encrypt_for_context(s, &snapshot_context(path))
                        .expect("the value was checked to be non-empty");
                    return Bson::Document(
                        doc! { ENCRYPTED_MARKER: encrypted, FINGERPRINT_MARKER: vault.fingerprint(s) },
                    );
                }
                return value.clone();
            }
        }
        match value {
            Bson::Document(d) => Bson::Document(
                d.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            protect(v, &join(path, k), Some(k), vault, sensitive),
                        )
                    })
                    .collect(),
            ),
            Bson::Array(items) => Bson::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, v)| protect(v, &join(path, &i.to_string()), None, vault, sensitive))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    configuration
        .iter()
        .map(|(k, v)| (k.clone(), protect(v, k, Some(k), vault, sensitive_fields)))
        .collect()
}

/// Decrypt protected fields, for hashing, diffing or a delegated restore.
pub fn reveal_configuration(
    configuration: &Document,
    vault: &Vault,
) -> Result<Document, RevealError> {
    fn reveal(value: &Bson, path: &str, vault: &Vault) -> Result<Bson, RevealError> {
        match value {
            Bson::Document(d) => {
                if let Some(Bson::String(encrypted)) = d.get(ENCRYPTED_MARKER) {
                    return vault
                        .decrypt_for_context(encrypted, &snapshot_context(path))
                        .map(Bson::String)
                        .map_err(|error| RevealError {
                            path: path.to_string(),
                            error,
                        });
                }
                let mut out = Document::new();
                for (k, v) in d {
                    out.insert(k.clone(), reveal(v, &join(path, k), vault)?);
                }
                Ok(Bson::Document(out))
            }
            Bson::Array(items) => Ok(Bson::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(i, v)| reveal(v, &join(path, &i.to_string()), vault))
                    .collect::<Result<_, _>>()?,
            )),
            other => Ok(other.clone()),
        }
    }
    let mut out = Document::new();
    for (k, v) in configuration {
        out.insert(k.clone(), reveal(v, k, vault)?);
    }
    Ok(out)
}

/// Replace protected values with the API placeholder.
pub fn redact_configuration(configuration: &Document) -> Document {
    fn redact(value: &Bson) -> Bson {
        match value {
            v if is_protected(v) => Bson::String(REDACTED.to_string()),
            Bson::Document(d) => {
                Bson::Document(d.iter().map(|(k, v)| (k.clone(), redact(v))).collect())
            }
            Bson::Array(items) => Bson::Array(items.iter().map(redact).collect()),
            other => other.clone(),
        }
    }
    configuration
        .iter()
        .map(|(k, v)| (k.clone(), redact(v)))
        .collect()
}

/// Every protected value in a configuration, with its path, for checks that must decrypt them all.
pub fn protected_paths(configuration: &Document) -> Vec<(String, String)> {
    fn walk(value: &Bson, path: &str, out: &mut Vec<(String, String)>) {
        match value {
            Bson::Document(d) => {
                if let Some(Bson::String(encrypted)) = d.get(ENCRYPTED_MARKER) {
                    out.push((path.to_string(), encrypted.clone()));
                    return;
                }
                for (k, v) in d {
                    walk(v, &join(path, k), out);
                }
            }
            Bson::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    walk(v, &join(path, &i.to_string()), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (k, v) in configuration {
        walk(v, k, &mut out);
    }
    out
}

/// A protected value that did not decrypt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("protected value at {path}: {error}")]
pub struct RevealError {
    pub path: String,
    pub error: DecryptError,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_reveal_redact() {
        let vault = Vault::new("k");
        let sensitive = vec!["psk".to_string(), "password".to_string()];
        let config = doc! { "name": "w", "PSK": "abc", "radius": [{ "password": "p1" }, { "password": "" }], "psk_list": ["x"], "password": ["kept"] };
        let protected = protect_configuration(&config, &vault, &sensitive);
        assert!(is_protected(protected.get("PSK").unwrap()));
        assert!(is_protected(
            &protected.get_array("radius").unwrap()[0]
                .as_document()
                .unwrap()
                .get("password")
                .unwrap()
                .clone()
        ));
        assert_eq!(
            protected.get_array("radius").unwrap()[1]
                .as_document()
                .unwrap()
                .get_str("password")
                .unwrap(),
            ""
        );
        assert_eq!(
            protected.get_array("password").unwrap()[0]
                .as_str()
                .unwrap(),
            "kept"
        );
        let paths: Vec<String> = protected_paths(&protected)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(paths, vec!["PSK", "radius.0.password"]);
        assert_eq!(reveal_configuration(&protected, &vault).unwrap(), config);
        assert_eq!(
            redact_configuration(&protected).get_str("PSK").unwrap(),
            REDACTED
        );
        assert_eq!(
            protected_fingerprint(protected.get("PSK").unwrap()),
            Some(vault.fingerprint("abc").as_str())
        );
    }
}
