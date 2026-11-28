//! Values written by the Python backend itself (`tools/gen_golden.py`), checked byte for byte.

use base64::Engine as _;
use guardian_core::canonical::{HashKey, canonical_json, canonical_json_bson, legacy_configuration_hash};
use guardian_core::registry::get_definition;
use guardian_core::secrets::{protected_paths, reveal_configuration};
use guardian_core::vault::Vault;
use guardian_core::webhook::{SignatureVersion, payload_hash, serialize_event, verify_signature};
use serde_json::Value;

const TEST_KEY: &str = "golden-test-key-not-a-secret";

fn rows(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

#[test]
fn configuration_hashes_match_python() {
    let key = HashKey::derive(TEST_KEY);
    let rows = rows("hash.jsonl");
    assert!(rows.len() >= 3000);
    for (i, row) in rows.iter().enumerate() {
        let ignored = strings(&row["ignored"]);
        let config = row["config"].as_object().unwrap();
        let canonical = canonical_json(config, &ignored);
        assert_eq!(key.hash(&canonical), row["v2"].as_str().unwrap(), "row {i}: {canonical}");
        assert_eq!(legacy_configuration_hash(&canonical), row["legacy"].as_str().unwrap(), "row {i}");
        assert!(key.matches(row["v2"].as_str().unwrap(), &canonical));
        assert!(key.matches(row["legacy"].as_str().unwrap(), &canonical));
        // The same configuration read back from MongoDB hashes the same.
        let stored = bson::to_document(&row["config"]).unwrap();
        assert_eq!(canonical_json_bson(&stored, &ignored).unwrap(), canonical, "row {i} as BSON");
    }
}

#[test]
fn vault_reads_python_ciphertext() {
    let vault = Vault::new(TEST_KEY);
    for (i, row) in rows("vault.jsonl").iter().enumerate() {
        let plain = row["plain"].as_str().unwrap();
        let ctx = row["ctx"].as_str().unwrap();
        assert_eq!(vault.decrypt_for_context(row["enc"].as_str().unwrap(), ctx).unwrap(), plain, "row {i}");
        assert_eq!(vault.fingerprint(plain), row["fingerprint"].as_str().unwrap(), "row {i}");
    }
}

#[test]
fn protected_configurations_reveal_and_hash_like_python() {
    let key = HashKey::derive(TEST_KEY);
    let vault = Vault::new(TEST_KEY);
    let mut with_secrets = 0;
    for (i, row) in rows("protect.jsonl").iter().enumerate() {
        let definition = get_definition(row["scope"].as_str().unwrap(), row["object_type"].as_str().unwrap()).unwrap();
        let protected = bson::to_document(&row["protected"]).unwrap();
        let plain = bson::to_document(&row["plain"]).unwrap();
        if !protected_paths(&protected).is_empty() {
            with_secrets += 1;
        }
        let revealed = reveal_configuration(&protected, &vault).unwrap();
        assert_eq!(revealed, plain, "row {i}");
        let canonical = canonical_json_bson(&revealed, &definition.ignored_fields).unwrap();
        assert_eq!(key.hash(&canonical), row["v2"].as_str().unwrap(), "row {i}");
        // What Rust protects, Python's layout reads back the same way.
        let again = guardian_core::secrets::protect_configuration(&plain, &vault, &definition.sensitive_fields);
        let python_paths: Vec<String> = protected_paths(&protected).into_iter().map(|(p, _)| p).collect();
        let rust_paths: Vec<String> = protected_paths(&again).into_iter().map(|(p, _)| p).collect();
        assert_eq!(rust_paths, python_paths, "row {i}");
    }
    assert!(with_secrets > 300, "most rows carry at least one protected value ({with_secrets})");
}

#[test]
fn webhook_payload_hashes_match_python() {
    for (i, row) in rows("payload.jsonl").iter().enumerate() {
        let event: Value = serde_json::from_str(row["body"].as_str().unwrap()).unwrap();
        let serialized = serialize_event(&event);
        assert_eq!(serialized, row["serialized"].as_str().unwrap(), "row {i}");
        assert_eq!(payload_hash(&serialized), row["hash"].as_str().unwrap(), "row {i}");
    }
}

#[test]
fn webhook_signatures_match_python() {
    for (i, row) in rows("signature.jsonl").iter().enumerate() {
        let body = base64::engine::general_purpose::STANDARD.decode(row["body_b64"].as_str().unwrap()).unwrap();
        let secret = row["secret"].as_str().unwrap();
        assert!(verify_signature(&body, row["v1"].as_str().unwrap(), secret, SignatureVersion::V1), "row {i}");
        assert!(verify_signature(&body, &format!(" {} ", row["v2"].as_str().unwrap().to_uppercase()), secret, SignatureVersion::V2), "row {i}");
        assert!(!verify_signature(&body, row["v1"].as_str().unwrap(), secret, SignatureVersion::V2), "row {i}");
    }
}
