//! `guardian verify-db`: the phase 0 gate.
//!
//! Reads a whole database written by the Python backend and checks, without writing anything:
//!
//! 1. every document of the 24 collections decodes into its Rust type and encodes back without losing or changing a
//!    field;
//! 2. the indexes MongoDB holds are the ones the Rust code declares;
//! 3. every stored credential decrypts under its context;
//! 4. every configuration hash recomputes to the stored value, after the protected secrets are decrypted;
//! 5. every webhook receipt decrypts, and its event serializes back to the bytes that were hashed.

use crate::config::Settings;
use anyhow::Result;
use bson::{Bson, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::canonical::{HashKey, canonical_json_bson, is_legacy_hash};
use guardian_core::registry::{DEFAULT_IGNORED_FIELDS, get_definition};
use guardian_core::secrets::{protected_paths, reveal_configuration};
use guardian_core::vault::{self, Vault};
use guardian_core::webhook::{payload_hash, serialize_event};
use guardian_store::Store;
use guardian_store::documents::{COLLECTIONS, RUST_COLLECTIONS};
use guardian_store::roundtrip::{Difference, round_trip_collection};
use guardian_store::store::declared_indexes;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

/// How many examples each finding keeps.
const EXAMPLES: usize = 5;

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub database: String,
    pub collections: Vec<CollectionReport>,
    pub unknown_collections: Vec<String>,
    pub indexes: Vec<IndexReport>,
    pub credentials: BTreeMap<String, Tally>,
    pub hashes: HashReport,
    pub receipts: ReceiptReport,
    pub seconds: f64,
}

#[derive(Debug, Default, Serialize)]
pub struct CollectionReport {
    pub name: String,
    pub documents: u64,
    pub exact: u64,
    pub defaults_filled: u64,
    pub lossy: u64,
    pub decode_errors: u64,
    /// Path and kind of every lossy difference, with how many documents had it.
    pub lossy_paths: BTreeMap<String, u64>,
    pub filled_paths: BTreeMap<String, u64>,
    pub examples: Vec<String>,
    pub seconds: f64,
}

#[derive(Debug, Default, Serialize)]
pub struct IndexReport {
    pub collection: String,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub different: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Tally {
    pub checked: u64,
    pub ok: u64,
    pub failed: u64,
    pub examples: Vec<String>,
}

impl Tally {
    fn pass(&mut self) {
        self.checked += 1;
        self.ok += 1;
    }

    fn fail(&mut self, example: String) {
        self.checked += 1;
        self.failed += 1;
        if self.examples.len() < EXAMPLES {
            self.examples.push(example);
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct HashReport {
    pub checked: u64,
    pub matched_v2: u64,
    pub matched_legacy: u64,
    /// Versions whose stored hash matches only the field policy from before type-specific ignored fields, by object
    /// type. Python's current code does not reproduce these either; they are history, not an incompatibility.
    pub matched_older_policy: BTreeMap<String, u64>,
    /// Mismatches by version event. Restored versions hash Mist's read-back with its masks, so a mismatch there can
    /// be by design; any other event is a failure.
    pub mismatched: BTreeMap<String, u64>,
    pub no_definition: u64,
    pub not_revealed: u64,
    pub protected_values: u64,
    pub examples: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ReceiptReport {
    pub checked: u64,
    pub decrypted: u64,
    pub hash_matched: u64,
    pub reserialized_identical: u64,
    /// Receipts whose `event_id`, `audit_id` and deployment signal ingestion derives again from the stored event.
    pub derived_matched: u64,
    pub derived_differ: u64,
    /// Stored audits that today's filter would not keep: stored before the filter existed. Informational.
    pub audits_before_filter: u64,
    pub examples: Vec<String>,
}

impl Report {
    /// Whether the gate passes.
    pub fn passed(&self) -> bool {
        self.collections
            .iter()
            .all(|c| c.lossy == 0 && c.decode_errors == 0)
            && self
                .indexes
                .iter()
                .all(|i| i.missing.is_empty() && i.different.is_empty())
            && self.credentials.values().all(|t| t.failed == 0)
            && self
                .hashes
                .mismatched
                .iter()
                .all(|(event, n)| event == "restored" || *n == 0)
            && self.hashes.no_definition == 0
            && self.hashes.not_revealed == 0
            && self.receipts.decrypted == self.receipts.checked
            && self.receipts.hash_matched == self.receipts.checked
            && self.receipts.reserialized_identical == self.receipts.checked
            && self.receipts.derived_differ == 0
    }

    /// A plain-text summary for the terminal.
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        let _ = writeln!(
            s,
            "Database {} checked in {:.1} s\n",
            self.database, self.seconds
        );
        let _ = writeln!(
            s,
            "{:<28} {:>9} {:>9} {:>8} {:>6} {:>7} {:>7}",
            "collection", "documents", "exact", "filled", "lossy", "errors", "seconds"
        );
        for c in &self.collections {
            let _ = writeln!(
                s,
                "{:<28} {:>9} {:>9} {:>8} {:>6} {:>7} {:>7.1}",
                c.name,
                c.documents,
                c.exact,
                c.defaults_filled,
                c.lossy,
                c.decode_errors,
                c.seconds
            );
            for (path, n) in &c.lossy_paths {
                let _ = writeln!(s, "    lossy  {path} ({n})");
            }
            for (path, n) in &c.filled_paths {
                let _ = writeln!(s, "    filled {path} ({n})");
            }
            for example in &c.examples {
                let _ = writeln!(s, "    e.g.   {example}");
            }
        }
        if !self.unknown_collections.is_empty() {
            let _ = writeln!(
                s,
                "\nOther collections, not checked: {}",
                self.unknown_collections.join(", ")
            );
        }
        let _ = writeln!(s, "\nIndexes");
        let mut clean = true;
        for i in &self.indexes {
            for (label, names) in [
                ("missing", &i.missing),
                ("different", &i.different),
                ("unexpected", &i.unexpected),
            ] {
                for name in names {
                    clean = false;
                    let _ = writeln!(s, "    {label:<10} {}.{name}", i.collection);
                }
            }
        }
        if clean {
            let _ = writeln!(s, "    all declared indexes present, none unexpected");
        }
        let _ = writeln!(s, "\nCredentials");
        for (field, t) in &self.credentials {
            let _ = writeln!(
                s,
                "    {field:<62} {:>6} checked {:>6} ok {:>4} failed",
                t.checked, t.ok, t.failed
            );
            for example in &t.examples {
                let _ = writeln!(s, "        e.g. {example}");
            }
        }
        let h = &self.hashes;
        let _ = writeln!(
            s,
            "\nConfiguration hashes: {} checked, {} match (v2), {} match (legacy), {} protected values decrypted",
            h.checked, h.matched_v2, h.matched_legacy, h.protected_values
        );
        if !h.matched_older_policy.is_empty() {
            let total: u64 = h.matched_older_policy.values().sum();
            let _ = writeln!(
                s,
                "    {total} match the field policy from before type-specific ignored fields (Python's code reproduces them the same way):"
            );
            for (kind, n) in &h.matched_older_policy {
                let _ = writeln!(s, "        {kind:<20} {n}");
            }
        }
        for (event, n) in &h.mismatched {
            let _ = writeln!(s, "    mismatch on {event} versions: {n}");
        }
        if h.no_definition > 0 {
            let _ = writeln!(s, "    no registry definition: {}", h.no_definition);
        }
        if h.not_revealed > 0 {
            let _ = writeln!(
                s,
                "    protected values that did not decrypt: {}",
                h.not_revealed
            );
        }
        for example in &h.examples {
            let _ = writeln!(s, "        e.g. {example}");
        }
        let r = &self.receipts;
        let _ = writeln!(
            s,
            "\nWebhook receipts: {} checked, {} decrypted, {} payload hashes match, {} re-serialize identically",
            r.checked, r.decrypted, r.hash_matched, r.reserialized_identical
        );
        let _ = writeln!(
            s,
            "    event id, audit id and deployment signal derived again: {} match, {} differ",
            r.derived_matched, r.derived_differ
        );
        if r.audits_before_filter > 0 {
            let _ = writeln!(
                s,
                "    {} audits stored before the configuration-change filter existed (today's filter would skip them)",
                r.audits_before_filter
            );
        }
        for example in &r.examples {
            let _ = writeln!(s, "        e.g. {example}");
        }
        let _ = writeln!(
            s,
            "\nGate: {}",
            if self.passed() { "PASSED" } else { "FAILED" }
        );
        s
    }
}

fn example(list: &mut Vec<String>, text: String) {
    if list.len() < EXAMPLES {
        list.push(text);
    }
}

/// Run every check against the connected database.
/// The collections neither Python's nor this backend's own, sorted.
fn unknown_collections(existing: &[String]) -> Vec<String> {
    let mut unknown: Vec<String> = existing
        .iter()
        .filter(|n| !COLLECTIONS.contains(&n.as_str()) && !RUST_COLLECTIONS.contains(&n.as_str()))
        .cloned()
        .collect();
    unknown.sort();
    unknown
}

pub async fn verify(store: &Store, settings: &Settings, limit: Option<i64>) -> Result<Report> {
    let started = Instant::now();
    let vault = Vault::new(&settings.credential_encryption_key);
    let hash_key = HashKey::derive(&settings.credential_encryption_key);
    let mut report = Report {
        database: store.database().name().to_string(),
        ..Default::default()
    };

    let existing = store.database().list_collection_names().await?;
    report.unknown_collections = unknown_collections(&existing);

    // Lookups the per-document checks need.
    let mut org_mist_ids: HashMap<bson::oid::ObjectId, String> = HashMap::new();
    let mut cursor = store
        .raw("organizations")
        .find(doc! {})
        .projection(doc! { "mist_org_id": 1 })
        .await?;
    while let Some(d) = cursor.try_next().await? {
        if let (Ok(id), Ok(mist)) = (d.get_object_id("_id"), d.get_str("mist_org_id")) {
            org_mist_ids.insert(id, mist.to_string());
        }
    }
    let mut object_kinds: HashMap<bson::oid::ObjectId, (String, String)> = HashMap::new();
    let mut cursor = store
        .raw("logical_objects")
        .find(doc! {})
        .projection(doc! { "scope": 1, "object_type": 1 })
        .await?;
    while let Some(d) = cursor.try_next().await? {
        if let (Ok(id), Ok(scope), Ok(kind)) = (
            d.get_object_id("_id"),
            d.get_str("scope"),
            d.get_str("object_type"),
        ) {
            object_kinds.insert(id, (scope.to_string(), kind.to_string()));
        }
    }

    for name in COLLECTIONS {
        let collection_started = Instant::now();
        let mut c = CollectionReport {
            name: name.to_string(),
            ..Default::default()
        };
        let raw = store.raw(name);
        let mut find = raw.find(doc! {}).batch_size(500);
        if let Some(limit) = limit {
            find = find.limit(limit);
        }
        let mut cursor = find.await?;
        while let Some(stored) = cursor.try_next().await? {
            c.documents += 1;
            let id = stored
                .get("_id")
                .map(ToString::to_string)
                .unwrap_or_default();
            match round_trip_collection(name, &stored).expect("every listed collection has a type")
            {
                Err(error) => {
                    c.decode_errors += 1;
                    example(&mut c.examples, format!("{id}: {error}"));
                }
                Ok(diffs) => {
                    let lossy: Vec<&Difference> = diffs.iter().filter(|d| d.is_failure()).collect();
                    if !lossy.is_empty() {
                        c.lossy += 1;
                        example(&mut c.examples, format!("{id}: {}", lossy[0]));
                    } else if diffs.is_empty() {
                        c.exact += 1;
                    } else {
                        c.defaults_filled += 1;
                    }
                    for d in &diffs {
                        let key = generalize(d.path());
                        let target = if d.is_failure() {
                            &mut c.lossy_paths
                        } else {
                            &mut c.filled_paths
                        };
                        let kind = match d {
                            Difference::Lost { .. } => " (not written back)",
                            Difference::Changed { .. } => " (changed)",
                            Difference::Filled { .. } => "",
                            Difference::Migrated { .. } => " (legacy value read as current)",
                        };
                        *target.entry(format!("{key}{kind}")).or_default() += 1;
                    }
                }
            }
            check_document(
                name,
                &stored,
                &vault,
                &hash_key,
                &org_mist_ids,
                &object_kinds,
                &mut report,
            );
        }
        c.seconds = collection_started.elapsed().as_secs_f64();
        report.collections.push(c);
    }

    report.indexes = check_indexes(store, &existing).await?;
    report.seconds = started.elapsed().as_secs_f64();
    Ok(report)
}

/// Replace array positions with `[]`, so the same field in every element counts once.
fn generalize(path: &str) -> String {
    path.split('.')
        .map(|step| {
            if step.chars().all(|c| c.is_ascii_digit()) {
                "[]"
            } else {
                step
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn credential(
    report: &mut Report,
    field: &str,
    id: &str,
    result: Result<String, vault::DecryptError>,
) {
    let tally = report.credentials.entry(field.to_string()).or_default();
    match result {
        Ok(_) => tally.pass(),
        Err(error) => tally.fail(format!("{id}: {error}")),
    }
}

fn string_at<'a>(d: &'a Document, key: &str) -> Option<&'a str> {
    match d.get(key) {
        Some(Bson::String(s)) => Some(s),
        _ => None,
    }
}

fn check_document(
    collection: &str,
    d: &Document,
    vault: &Vault,
    hash_key: &HashKey,
    org_mist_ids: &HashMap<bson::oid::ObjectId, String>,
    object_kinds: &HashMap<bson::oid::ObjectId, (String, String)>,
    report: &mut Report,
) {
    let id = d.get("_id").map(ToString::to_string).unwrap_or_default();
    match collection {
        "organizations" => {
            if let Some(token) = string_at(d, "encrypted_service_token") {
                credential(
                    report,
                    "organizations.encrypted_service_token",
                    &id,
                    vault.decrypt_with_migration(token).map(|(p, _)| p),
                );
            }
            if let (Some(secret), Some(mist)) = (
                string_at(d, "encrypted_webhook_secret"),
                string_at(d, "mist_org_id"),
            ) {
                credential(
                    report,
                    "organizations.encrypted_webhook_secret",
                    &id,
                    vault.decrypt_for_context(secret, &vault::webhook_signature_context(mist)),
                );
            }
        }
        "users" => {
            if let Ok(totp) = d.get_document("totp")
                && let Some(secret) = string_at(totp, "encrypted_secret")
            {
                credential(
                    report,
                    "users.totp.encrypted_secret",
                    &id,
                    vault.decrypt_for_context(secret, vault::TOTP_SECRET_CONTEXT),
                );
            }
        }
        "pending_totp_enrollments" => {
            if let Some(secret) = string_at(d, "encrypted_secret") {
                credential(
                    report,
                    "pending_totp_enrollments.encrypted_secret",
                    &id,
                    vault.decrypt_for_context(secret, vault::TOTP_SECRET_CONTEXT),
                );
            }
        }
        "application_configuration" => {
            if let Some(key) = string_at(d, "encrypted_impact_ai_api_key") {
                credential(
                    report,
                    "application_configuration.encrypted_impact_ai_api_key",
                    &id,
                    vault.decrypt_any(
                        key,
                        &[
                            vault::AI_PROVIDER_KEY_CONTEXT,
                            vault::LEGACY_IMPACT_AI_KEY_CONTEXT,
                        ],
                    ),
                );
            }
            if let Some(password) = string_at(d, "encrypted_smtp_password") {
                credential(
                    report,
                    "application_configuration.encrypted_smtp_password",
                    &id,
                    vault.decrypt_for_context(password, vault::SMTP_PASSWORD_CONTEXT),
                );
            }
        }
        "restore_operations" => {
            if let (Some(secret), Ok(oid)) = (
                string_at(d, "encrypted_delegated_credential"),
                d.get_object_id("_id"),
            ) {
                credential(
                    report,
                    "restore_operations.encrypted_delegated_credential",
                    &id,
                    vault.decrypt_for_context(secret, &vault::restore_context(&oid.to_hex())),
                );
            }
            if let Ok(actions) = d.get_array("actions") {
                for action in actions.iter().filter_map(Bson::as_document) {
                    for field in ["protected_configuration", "written_configuration"] {
                        if let Ok(config) = action.get_document(field) {
                            for (path, encrypted) in protected_paths(config) {
                                credential(
                                    report,
                                    &format!(
                                        "restore_operations.actions.{field} (protected values)"
                                    ),
                                    &format!("{id} {path}"),
                                    vault.decrypt_for_context(
                                        &encrypted,
                                        &vault::snapshot_context(&path),
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
        "object_versions" => {
            check_version(&id, d, vault, hash_key, object_kinds, &mut report.hashes)
        }
        "webhook_receipts" => check_receipt(&id, d, vault, org_mist_ids, &mut report.receipts),
        _ => {}
    }
}

fn check_version(
    id: &str,
    d: &Document,
    vault: &Vault,
    hash_key: &HashKey,
    object_kinds: &HashMap<bson::oid::ObjectId, (String, String)>,
    h: &mut HashReport,
) {
    let (Ok(config), Some(stored), Ok(logical)) = (
        d.get_document("configuration"),
        string_at(d, "configuration_hash"),
        d.get_object_id("logical_object_id"),
    ) else {
        return;
    };
    h.checked += 1;
    let Some(definition) = object_kinds
        .get(&logical)
        .and_then(|(scope, kind)| get_definition(scope, kind))
    else {
        h.no_definition += 1;
        example(
            &mut h.examples,
            format!("{id}: no registry definition for its logical object"),
        );
        return;
    };
    let protected = protected_paths(config).len() as u64;
    let plaintext = match reveal_configuration(config, vault) {
        Ok(p) => p,
        Err(error) => {
            h.not_revealed += 1;
            example(&mut h.examples, format!("{id}: {error}"));
            return;
        }
    };
    h.protected_values += protected;
    let canonical = match canonical_json_bson(&plaintext, &definition.ignored_fields) {
        Ok(c) => c,
        Err(error) => {
            *h.mismatched.entry("unserializable".into()).or_default() += 1;
            example(&mut h.examples, format!("{id}: {error}"));
            return;
        }
    };
    if hash_key.matches(stored, &canonical) {
        if is_legacy_hash(stored) {
            h.matched_legacy += 1
        } else {
            h.matched_v2 += 1
        }
    } else if matches_older_policy(hash_key, stored, &plaintext, definition) {
        let kind = format!("{}.{}", definition.scope.as_str(), definition.key);
        *h.matched_older_policy.entry(kind).or_default() += 1;
    } else {
        let event = string_at(d, "event").unwrap_or("unknown").to_string();
        example(
            &mut h.examples,
            format!(
                "{id} ({event}, {}.{})",
                definition.scope.as_str(),
                definition.key
            ),
        );
        *h.mismatched.entry(event).or_default() += 1;
    }
}

/// Whether the stored hash was taken under the policy from before type-specific ignored fields.
pub(crate) fn matches_older_policy(
    hash_key: &HashKey,
    stored: &str,
    plaintext: &Document,
    definition: &guardian_core::registry::ObjectDefinition,
) -> bool {
    let defaults: Vec<String> = DEFAULT_IGNORED_FIELDS
        .iter()
        .map(|f| f.to_string())
        .collect();
    if definition
        .ignored_fields
        .iter()
        .all(|f| defaults.contains(f))
    {
        return false;
    }
    canonical_json_bson(plaintext, &defaults).is_ok_and(|c| hash_key.matches(stored, &c))
}

fn check_receipt(
    id: &str,
    d: &Document,
    vault: &Vault,
    org_mist_ids: &HashMap<bson::oid::ObjectId, String>,
    r: &mut ReceiptReport,
) {
    let (Some(encrypted), Some(stored_hash)) = (
        string_at(d, "encrypted_payload"),
        string_at(d, "payload_hash"),
    ) else {
        return;
    };
    r.checked += 1;
    let Some(mist) = d
        .get_object_id("organization_id")
        .ok()
        .and_then(|o| org_mist_ids.get(&o))
    else {
        example(&mut r.examples, format!("{id}: organization not found"));
        return;
    };
    let serialized =
        match vault.decrypt_for_context(encrypted, &vault::webhook_payload_context(mist)) {
            Ok(s) => s,
            Err(error) => {
                example(&mut r.examples, format!("{id}: {error}"));
                return;
            }
        };
    r.decrypted += 1;
    if payload_hash(&serialized) == stored_hash {
        r.hash_matched += 1;
    } else {
        example(&mut r.examples, format!("{id}: payload hash differs"));
    }
    if let Ok(serde_json::Value::Object(event)) = serde_json::from_str(&serialized) {
        check_derived(id, d, &event, stored_hash, r);
    }
    match serde_json::from_str(&serialized) {
        Ok(event) if serialize_event(&event) == serialized => r.reserialized_identical += 1,
        Ok(_) => example(
            &mut r.examples,
            format!("{id}: event re-serializes to different bytes"),
        ),
        Err(error) => example(
            &mut r.examples,
            format!("{id}: event is not JSON Rust can read: {error}"),
        ),
    }
}

/// Derive what ingestion stores beside the event again, from the stored event.
fn check_derived(
    id: &str,
    d: &Document,
    event: &serde_json::Map<String, serde_json::Value>,
    stored_hash: &str,
    r: &mut ReceiptReport,
) {
    use crate::webhooks::{audit_id, event_id, stored_signal};
    use guardian_store::documents::webhook::DeploymentSignal;
    let topic = string_at(d, "topic").unwrap_or("");
    let stored_event_id = string_at(d, "event_id").unwrap_or("");
    let event_id_ok = match event_id(event) {
        Some(expected) => expected == stored_event_id,
        None => stored_event_id
            .strip_prefix("generated-")
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(index, hash)| {
                index.parse::<usize>().is_ok() && stored_hash.starts_with(hash) && hash.len() == 24
            }),
    };
    let audit_id_ok = audit_id(topic, event).as_deref() == string_at(d, "audit_id");
    let deployment_ok = !d.get_bool("deployment_normalized").unwrap_or(false) || {
        let expected =
            guardian_core::deployment::normalize_deployment(topic, event).map(stored_signal);
        let stored = match d.get("deployment") {
            None | Some(Bson::Null) => None,
            Some(Bson::Document(doc)) => bson::from_document::<DeploymentSignal>(doc.clone()).ok(),
            Some(_) => return derived_differs(id, "deployment is not a document", r),
        };
        expected == stored
    };
    if topic == "audits" && !guardian_core::audits::is_configuration_change(event) {
        r.audits_before_filter += 1;
    }
    match (event_id_ok, audit_id_ok, deployment_ok) {
        (true, true, true) => r.derived_matched += 1,
        (false, _, _) => derived_differs(id, "event_id differs", r),
        (_, false, _) => derived_differs(id, "audit_id differs", r),
        (_, _, false) => derived_differs(id, "deployment signal differs", r),
    }
}

fn derived_differs(id: &str, what: &str, r: &mut ReceiptReport) {
    r.derived_differ += 1;
    example(&mut r.examples, format!("{id}: {what}"));
}

async fn check_indexes(store: &Store, existing: &[String]) -> Result<Vec<IndexReport>> {
    let mut out = Vec::new();
    for (collection, declared) in declared_indexes() {
        let mut r = IndexReport {
            collection: collection.to_string(),
            ..Default::default()
        };
        let mut actual: HashMap<String, Document> = HashMap::new();
        if existing.iter().any(|n| n == collection) {
            let mut cursor = store.raw(collection).list_indexes().await?;
            while let Some(index) = cursor.try_next().await? {
                let name = index
                    .options
                    .as_ref()
                    .and_then(|o| o.name.clone())
                    .unwrap_or_default();
                actual.insert(name, describe_index(&index));
            }
        }
        for index in &declared {
            let name = index
                .options
                .as_ref()
                .and_then(|o| o.name.clone())
                .unwrap_or_default();
            match actual.remove(&name) {
                None => r.missing.push(name),
                Some(found) if found != describe_index(index) => r.different.push(format!(
                    "{name}: stored {found}, declared {}",
                    describe_index(index)
                )),
                Some(_) => {}
            }
        }
        actual.remove("_id_");
        r.unexpected = actual.into_keys().collect();
        r.unexpected.sort();
        out.push(r);
    }
    Ok(out)
}

/// The parts of an index definition that matter: keys in order, uniqueness, TTL and partial filter.
fn describe_index(index: &mongodb::IndexModel) -> Document {
    let options = index.options.as_ref();
    let mut keys = Document::new();
    for (k, v) in &index.keys {
        let direction = match v {
            Bson::Int32(i) => Some(*i as i64),
            Bson::Int64(i) => Some(*i),
            Bson::Double(f) => Some(*f as i64),
            _ => None,
        };
        keys.insert(
            k.clone(),
            direction.map(Bson::Int64).unwrap_or_else(|| v.clone()),
        );
    }
    doc! {
        "keys": keys,
        "unique": options.and_then(|o| o.unique).unwrap_or(false),
        "ttl": options.and_then(|o| o.expire_after).map(|d| d.as_secs() as i64),
        "partial": options.and_then(|o| o.partial_filter_expression.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_backends_own_collections_are_not_unknown() {
        let existing: Vec<String> = [
            "zebra",
            "side_content_captures",
            "users",
            "apple",
            "side_content_blobs",
        ]
        .map(str::to_string)
        .to_vec();
        assert_eq!(unknown_collections(&existing), ["apple", "zebra"]);
    }
}
