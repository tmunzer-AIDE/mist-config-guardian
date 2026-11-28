//! The phase 2 gate: existing accounts sign in to the Rust service, and its routes answer as Python's do.
//!
//! `copy_accounts` copies the accounts, their passkeys and the application settings from the Python database into
//! the shadow database, where people then sign in for real. `check_accounts` reads every copied account the way a
//! sign-in would: its password hash, its authenticator secret and each passkey's public key. `compare` asks both
//! services the same read-only questions, as each active account, and reports every answer that differs.

use crate::api::{passwords, tokens, totp, webauthn};
use anyhow::{Context, Result, bail};
use bson::oid::ObjectId;
use bson::{Bson, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::vault::Vault;
use guardian_store::Store;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Duration;

/// What `copy_accounts` copies. Sessions, throttle counts and sign-in challenges are not: they belong to the service
/// that issued them.
pub const ACCOUNT_COLLECTIONS: &[&str] =
    &["users", "webauthn_credentials", "application_configuration"];

/// Replace the copied collections in `shadow` with what `primary` holds now. Reads `primary` only. Returns how many
/// documents each collection received.
pub async fn copy_accounts(primary: &Store, shadow: &Store) -> Result<Vec<(String, usize)>> {
    if primary.database().name() == shadow.database().name() {
        bail!("the shadow database must not be the Python backend's database");
    }
    let mut copied = Vec::new();
    for name in ACCOUNT_COLLECTIONS {
        let documents: Vec<Document> = primary
            .raw(name)
            .find(doc! {})
            .await?
            .try_collect()
            .await
            .with_context(|| format!("reading {name}"))?;
        let target = shadow.raw(name);
        target.delete_many(doc! {}).await?;
        if !documents.is_empty() {
            target
                .insert_many(&documents)
                .await
                .with_context(|| format!("writing {name}"))?;
        }
        copied.push(((*name).to_string(), documents.len()));
    }
    Ok(copied)
}

/// One account or passkey a sign-in could not use.
#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    /// The user's or the passkey's database id: never an email, a hash or a key.
    pub id: String,
    pub reason: String,
}

/// What `check_accounts` found.
#[derive(Debug, Default, Serialize)]
pub struct AccountReport {
    pub users: usize,
    pub passwords: usize,
    pub authenticators: usize,
    pub passkeys: usize,
    /// Passkeys by COSE algorithm (-7 ES256, -8 EdDSA, -257 RS256).
    pub algorithms: Vec<(i64, usize)>,
    pub problems: Vec<Problem>,
}

impl AccountReport {
    pub fn passed(&self) -> bool {
        self.problems.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Accounts: {} checked", self.users);
        let _ = writeln!(out, "    password hashes readable       {}", self.passwords);
        let _ = writeln!(
            out,
            "    authenticator secrets usable   {}",
            self.authenticators
        );
        let _ = writeln!(out, "    passkeys verifiable            {}", self.passkeys);
        for (alg, count) in &self.algorithms {
            let _ = writeln!(out, "        COSE algorithm {alg:<6} {count}");
        }
        if self.problems.is_empty() {
            let _ = writeln!(out, "\nAccounts: PASSED");
        } else {
            let _ = writeln!(out, "\n{} problems:", self.problems.len());
            for problem in &self.problems {
                let _ = writeln!(out, "    {}: {}", problem.id, problem.reason);
            }
            let _ = writeln!(out, "\nAccounts: FAILED");
        }
        out
    }
}

/// Read every account as a sign-in would, without signing anyone in: the password hash parses as an Argon2 hash,
/// the authenticator secret decrypts under its context and yields codes, and each passkey's stored key is one this
/// service verifies signatures with, for an account that exists. Writes nothing.
pub async fn check_accounts(store: &Store, vault: &Vault) -> Result<AccountReport> {
    let mut report = AccountReport::default();
    let users: Vec<Document> = store
        .raw("users")
        .find(doc! {})
        .await?
        .try_collect()
        .await?;
    let mut known = HashMap::new();
    for user in &users {
        report.users += 1;
        let id = user
            .get_object_id("_id")
            .map(|id| id.to_hex())
            .unwrap_or_default();
        known.insert(id.clone(), ());
        let mut problem = |reason: &str| {
            report.problems.push(Problem {
                id: id.clone(),
                reason: reason.to_string(),
            });
        };
        match user.get("password_hash") {
            // Python stores a hash for every account, an unusable one for an invitation not yet accepted.
            Some(Bson::String(hash)) if passwords::readable(hash) => report.passwords += 1,
            _ => problem("the password hash is not an Argon2 hash this service reads"),
        }
        if let Ok(second_factor) = user.get_document("totp") {
            let opened = second_factor
                .get_str("encrypted_secret")
                .ok()
                .and_then(|sealed| {
                    vault
                        .decrypt_for_context(sealed, crate::api::mfa::TOTP_SECRET_CONTEXT)
                        .ok()
                });
            match opened {
                Some(secret) if totp::code_at(&secret, totp::current_step()).is_some() => {
                    report.authenticators += 1;
                }
                Some(_) => problem("the authenticator secret decrypts but is not base32"),
                None => problem("the authenticator secret does not decrypt"),
            }
        }
    }
    let mut algorithms: HashMap<i64, usize> = HashMap::new();
    let credentials: Vec<Document> = store
        .raw("webauthn_credentials")
        .find(doc! {})
        .await?
        .try_collect()
        .await?;
    for credential in &credentials {
        let id = credential
            .get_object_id("_id")
            .map(|id| id.to_hex())
            .unwrap_or_default();
        let owner = credential
            .get_object_id("user_id")
            .map(|id| id.to_hex())
            .unwrap_or_default();
        let checked = match credential.get_str("public_key") {
            Ok(key) => webauthn::stored_key_algorithm(key).map_err(|rejected| rejected.0),
            Err(_) => Err("no public key stored"),
        };
        match checked {
            Ok(_) if !known.contains_key(&owner) => report.problems.push(Problem {
                id,
                reason: "the passkey belongs to no account".into(),
            }),
            Ok(alg) => {
                report.passkeys += 1;
                *algorithms.entry(alg).or_default() += 1;
            }
            Err(reason) => report.problems.push(Problem {
                id,
                reason: format!("the passkey's key cannot be used: {reason}"),
            }),
        }
    }
    let mut algorithms: Vec<(i64, usize)> = algorithms.into_iter().collect();
    algorithms.sort_unstable();
    report.algorithms = algorithms;
    Ok(report)
}

/// The read-only routes `compare` asks about, and whether only an administrator may.
pub const COMPARED_ROUTES: &[(&str, bool)] = &[
    ("/api/v1/auth/me", false),
    ("/api/v1/account/profile", false),
    ("/api/v1/account/passkeys", false),
    ("/api/v1/settings/impact-ai", false),
    ("/api/v1/users", true),
    ("/api/v1/users?status=invited", true),
    ("/api/v1/settings/smtp", true),
];

/// One answer that differs.
#[derive(Debug, Clone, Serialize)]
pub struct Mismatch {
    pub user: String,
    pub route: String,
    pub python: String,
    pub rust: String,
}

/// What `compare` found.
#[derive(Debug, Default, Serialize)]
pub struct CompareReport {
    pub accounts: usize,
    pub requests: usize,
    pub matched: usize,
    pub mismatches: Vec<Mismatch>,
}

impl CompareReport {
    pub fn passed(&self) -> bool {
        self.mismatches.is_empty() && self.requests > 0
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Routes: {} requests as {} accounts, {} answered the same",
            self.requests, self.accounts, self.matched
        );
        for mismatch in &self.mismatches {
            let _ = writeln!(
                out,
                "    {} as {}:\n      python: {}\n      rust:   {}",
                mismatch.route, mismatch.user, mismatch.python, mismatch.rust
            );
        }
        let _ = writeln!(
            out,
            "\nRoutes: {}",
            if self.passed() { "PASSED" } else { "FAILED" }
        );
        out
    }
}

async fn ask(client: &reqwest::Client, base: &str, route: &str, token: Option<&str>) -> String {
    let mut request = client.get(format!("{}{route}", base.trim_end_matches('/')));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    match request.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let body = response.bytes().await.unwrap_or_default();
            // Compared as JSON values, so key order and spacing do not count.
            let body = serde_json::from_slice::<Value>(&body)
                .map(|value| value.to_string())
                .unwrap_or_else(|_| String::from_utf8_lossy(&body).into_owned());
            format!("{status} {body}")
        }
        Err(error) => format!("no answer: {error}"),
    }
}

/// Ask both services each route in `COMPARED_ROUTES` as every active account, with a short-lived bearer token signed
/// with `SECRET_KEY` (the two services share it), and once unauthenticated. Both must read the same accounts: run
/// this right after `copy_accounts`, before anyone signs in on either side.
pub async fn compare(
    store: &Store,
    secret_key: &str,
    python_url: &str,
    rust_url: &str,
) -> Result<CompareReport> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut report = CompareReport::default();
    let mut questions: Vec<(String, String, Option<String>)> =
        vec![("nobody".into(), "/api/v1/auth/bootstrap".into(), None)];
    let users: Vec<Document> = store
        .raw("users")
        .find(doc! { "is_active": true, "status": "active" })
        .await?
        .try_collect()
        .await?;
    for user in &users {
        let id: ObjectId = user.get_object_id("_id")?;
        let administrator = user.get_str("role") == Ok("administrator");
        let token = tokens::encode(
            &tokens::claims(&id.to_hex(), tokens::ISSUER, 300, None),
            secret_key,
        );
        report.accounts += 1;
        for (route, admin_only) in COMPARED_ROUTES {
            if *admin_only && !administrator {
                continue;
            }
            questions.push((id.to_hex(), (*route).to_string(), Some(token.clone())));
        }
    }
    for (user, route, token) in questions {
        let python = ask(&client, python_url, &route, token.as_deref()).await;
        let rust = ask(&client, rust_url, &route, token.as_deref()).await;
        report.requests += 1;
        if python == rust {
            report.matched += 1;
        } else {
            report.mismatches.push(Mismatch {
                user,
                route,
                python,
                rust,
            });
        }
    }
    Ok(report)
}
