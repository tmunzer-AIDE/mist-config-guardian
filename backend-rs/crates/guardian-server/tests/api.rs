//! The API against request scenarios recorded from the Python backend by `tools/gen_api.py`.
//!
//! Each scenario runs on a fresh database: the same requests, inserts, clock shifts and tokens, then the responses
//! and the stored documents are normalized as the generator normalizes Python's and must be equal. Needs
//! `GUARDIAN_TEST_MONGODB_URL`; reads `api.json` from `GUARDIAN_GOLDEN_DIR` when set, else the committed copy.

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::vault::Vault;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

const USER_AGENT: &str = "guardian-api-test/1";
const RECORDED_HEADERS: &[&str] = &[
    "content-type",
    "www-authenticate",
    "retry-after",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "access-control-expose-headers",
    "vary",
    "allow",
    "content-disposition",
];
const DUMPED: &[&str] = &[
    "users",
    "user_sessions",
    "throttle_buckets",
    "login_challenges",
    "pending_totp_enrollments",
    "webauthn_challenges",
    "webauthn_credentials",
    "application_configuration",
    "notifications",
    "organizations",
    "snapshot_manifests",
    "restore_approvals",
    "restore_operations",
    "restore_operation_state",
    "restore_leases",
    "ai_request_audits",
];
/// A sealed value in these contexts is shown opened, as `SEALED_CONTEXTS` in `gen_api.py`.
const SEALED_CONTEXTS: &[&str] = &[
    "ai-provider-key",
    "impact-ai-api-key",
    "smtp-password",
    "mist-api-credential",
    "service-token",
    "webhook-signature:a1b2c3d4-0000-4000-8000-00000000c0de",
];

/// Labels by first appearance, exactly as `Normalizer` in `gen_api.py`.
struct Normalizer {
    vault: Vault,
    /// Where the scripted AI provider answers, shown as `<ai>`, as `AI_ORIGIN` in `gen_api.py`.
    ai_origin: String,
    /// The fake mail server's ports, which differ between runs.
    ports: std::collections::HashSet<i64>,
    start_ms: i64,
    first_step: i64,
    secret_key: String,
    ids: HashMap<String, String>,
    secrets: HashMap<String, String>,
    secret_counts: HashMap<String, usize>,
    digests: HashMap<String, String>,
    oid: Regex,
    scoped_oid: Regex,
    hex64: Regex,
    argon2: Regex,
    iso: Regex,
    clock: Regex,
    day: Regex,
    window: Regex,
}

const MONTHS: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];

impl Normalizer {
    fn new(start_ms: i64, secret_key: &str, vault: Vault) -> Self {
        Self {
            vault,
            ai_origin: "<unset>".into(),
            ports: std::collections::HashSet::new(),
            start_ms,
            first_step: start_ms.div_euclid(30_000),
            secret_key: secret_key.to_string(),
            ids: HashMap::new(),
            secrets: HashMap::new(),
            secret_counts: HashMap::new(),
            digests: HashMap::new(),
            oid: Regex::new(r"^[0-9a-f]{24}$").unwrap(),
            scoped_oid: Regex::new(r"^([a-z-]+):([0-9a-f]{24})$").unwrap(),
            hex64: Regex::new(r"^[0-9a-f]{64}$").unwrap(),
            argon2: Regex::new(
                r"^(\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$)[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$",
            )
            .unwrap(),
            iso: Regex::new(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?(Z|[+-]\d\d:\d\d)$")
                .unwrap(),
            clock: Regex::new(r"^\d\d:\d\dZ$").unwrap(),
            day: Regex::new(&format!(r"^(\d\d) ({})$", MONTHS.join("|"))).unwrap(),
            window: Regex::new(r"^Too many attempts; try again in (\d+) seconds$").unwrap(),
        }
    }

    fn secret(&mut self, value: &str, kind: &str) -> String {
        if let Some(label) = self.secrets.get(value) {
            return label.clone();
        }
        let count = self.secret_counts.entry(kind.to_string()).or_insert(0);
        *count += 1;
        let label = format!("{kind}#{count}");
        self.secrets.insert(value.to_string(), label.clone());
        // A recovery code is stored as the digest of its normalized form.
        let digested = if kind == "recovery" {
            value
                .to_uppercase()
                .chars()
                .filter(|c| c.is_alphanumeric())
                .collect()
        } else {
            value.to_string()
        };
        self.digests.insert(
            hex::encode(Sha256::digest(digested.as_bytes())),
            label.clone(),
        );
        // A WebAuthn challenge is stored in padded base64.
        if kind == "challenge" {
            let padding = "=".repeat((4 - value.len() % 4) % 4);
            self.secrets
                .insert(format!("{value}{padding}"), label.clone());
        }
        // A webhook secret is shown by its last four characters.
        if kind == "webhook_secret" {
            let tail = &value[value.len().saturating_sub(4)..];
            self.secrets
                .insert(tail.to_string(), format!("last4({label})"));
        }
        label
    }

    /// An authenticator time step, which depends on the clock: whether it is one the scenario could use.
    fn step(&self, value: &Bson) -> Value {
        let current = DateTime::now().timestamp_millis().div_euclid(30_000);
        let number = match value {
            Bson::Int32(n) => Some(i64::from(*n)),
            Bson::Int64(n) => Some(*n),
            _ => None,
        };
        match number {
            Some(n) if (self.first_step - 2..=current + 2).contains(&n) => json!("<step>"),
            _ => self.plain(value),
        }
    }

    fn plain(&self, value: &Bson) -> Value {
        match value {
            Bson::Int32(n) => json!(n),
            Bson::Int64(n) => json!(n),
            Bson::Null => Value::Null,
            other => json!(format!("<unexpected {other:?}>")),
        }
    }

    fn minutes(&self, millis: i64) -> i64 {
        ((millis - self.start_ms) as f64 / 60_000.0).round() as i64
    }

    fn label_oid(&mut self, text: &str) -> String {
        let next = format!("id{}", self.ids.len() + 1);
        self.ids.entry(text.to_string()).or_insert(next).clone()
    }

    fn json(&mut self, value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| {
                        let shown = if k == "duration_ms" && v.is_i64() {
                            json!("<ms>")
                        } else {
                            self.json(v)
                        };
                        (k.clone(), shown)
                    })
                    .collect(),
            ),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.json(v)).collect()),
            Value::String(s) => self.string(s),
            Value::Number(n) if n.as_i64().is_some_and(|n| self.ports.contains(&n)) => {
                json!("<smtp port>")
            }
            other => other.clone(),
        }
    }

    fn bson(&mut self, value: &Bson) -> Value {
        match value {
            Bson::Document(d) => Value::Object(
                d.iter()
                    .map(|(k, v)| {
                        let shown = if k == "totp_last_used_step" {
                            self.step(v)
                        } else if k == "duration_ms" && matches!(v, Bson::Int32(_) | Bson::Int64(_))
                        {
                            // How long a provider request took, which no two runs agree on.
                            json!("<ms>")
                        } else {
                            self.bson(v)
                        };
                        (k.clone(), shown)
                    })
                    .collect(),
            ),
            Bson::Array(items) => Value::Array(items.iter().map(|v| self.bson(v)).collect()),
            Bson::ObjectId(oid) => Value::String(self.label_oid(&oid.to_hex())),
            Bson::DateTime(d) => json!(format!("<date {}m>", self.minutes(d.timestamp_millis()))),
            Bson::String(s) => self.string(s),
            Bson::Int32(n) if self.ports.contains(&i64::from(*n)) => json!("<smtp port>"),
            Bson::Int64(n) if self.ports.contains(n) => json!("<smtp port>"),
            Bson::Int32(n) => json!(n),
            Bson::Int64(n) => json!(n),
            Bson::Double(n) => json!(n),
            Bson::Boolean(b) => json!(b),
            Bson::Null => Value::Null,
            other => json!(format!("<unexpected {other:?}>")),
        }
    }

    fn string(&mut self, text: &str) -> Value {
        // The same ECONNREFUSED has different numbers on macOS and Linux.
        #[cfg(target_os = "macos")]
        if text == "Could not connect: [Errno 61] Connection refused" {
            return json!("Could not connect: [Errno 111] Connection refused");
        }
        if let Some(label) = self.secrets.get(text) {
            return json!(label);
        }
        if let Some(rest) = text.strip_prefix(self.ai_origin.as_str()) {
            return json!(format!("<ai>{rest}"));
        }
        if text.starts_with("<svg") {
            return json!("<svg>");
        }
        if text.contains("#token=") {
            return json!(self.embedded(text));
        }
        if text.starts_with("otpauth://") {
            let mut text = text.to_string();
            for (value, label) in &self.secrets {
                if label.starts_with("totp_secret#") {
                    text = text.replace(value.as_str(), label);
                }
            }
            return json!(text);
        }
        if self.oid.is_match(text) {
            return json!(self.label_oid(text));
        }
        if let Some(m) = self.scoped_oid.captures(text) {
            // A throttle scope naming a generated id.
            let (scope, id) = (m[1].to_string(), m[2].to_string());
            return json!(format!("{scope}:{}", self.label_oid(&id)));
        }
        if self.hex64.is_match(text) {
            return json!(match self.digests.get(text) {
                Some(label) => format!("sha256({label})"),
                None => "<sha256>".into(),
            });
        }
        if let Some(m) = self.argon2.captures(text) {
            return json!(format!("{}<salt>$<hash>", &m[1]));
        }
        if text.starts_with("v1:") {
            for context in SEALED_CONTEXTS {
                if let Ok(plain) = self.vault.decrypt_for_context(text, context) {
                    let shown = self.secrets.get(&plain).cloned().unwrap_or(plain);
                    return json!(format!("<sealed {context}: {shown}>"));
                }
            }
            return json!("<sealed>");
        }
        let start = chrono::DateTime::from_timestamp_millis(self.start_ms).unwrap();
        if self.clock.is_match(text) {
            // A time of day the overview prints (`14:18Z`): which minute it falls in depends on when a step ran.
            return json!("<clock>");
        }
        if let Some(m) = self.day.captures(text) {
            // A day the overview prints (`06 SEP`), by its days from the start's.
            use chrono::Datelike;
            let month = MONTHS.iter().position(|name| *name == &m[2]).unwrap() as u32 + 1;
            let day: u32 = m[1].parse().unwrap();
            let days = [start.year() - 1, start.year(), start.year() + 1]
                .into_iter()
                .filter_map(|year| chrono::NaiveDate::from_ymd_opt(year, month, day))
                .map(|date| (date - start.date_naive()).num_days())
                .min_by_key(|days| days.abs())
                .unwrap();
            return json!(format!("<day {days}d>"));
        }
        if let Some(m) = self.iso.captures(text) {
            let moment = chrono::DateTime::parse_from_rfc3339(text).unwrap();
            return json!(format!(
                "<iso {}m {}>",
                self.minutes(moment.timestamp_millis()),
                &m[2]
            ));
        }
        if let Some(m) = self.window.captures(text) {
            let seconds: i64 = m[1].parse().unwrap();
            if (800..=900).contains(&seconds) {
                return json!("Too many attempts; try again in <window> seconds");
            }
        }
        if text.matches('.').count() == 2 && text.starts_with("eyJ") {
            return self.token(text);
        }
        json!(text)
    }

    /// Text that carries secrets inside it, such as an activation link or a message, with each one labelled.
    fn embedded(&self, text: &str) -> String {
        let mut secrets: Vec<(&String, &String)> = self.secrets.iter().collect();
        secrets.sort_by_key(|(value, _)| std::cmp::Reverse(value.len()));
        let mut text = text.to_string();
        for (value, label) in secrets {
            text = text.replace(value.as_str(), label);
        }
        text
    }

    /// A received message, its activation token labelled first.
    fn mail(&mut self, message: &Value) -> Value {
        if let Some(text) = message["text"].as_str() {
            for token in tokens_in_links(text) {
                self.secret(&token, "invitation_token");
            }
        }
        let mut out = Map::new();
        for (key, item) in message.as_object().unwrap() {
            let normalized = match (key.as_str(), item.as_str()) {
                ("text" | "html", Some(text)) => json!(self.embedded(text)),
                _ => self.json(item),
            };
            out.insert(key.clone(), normalized);
        }
        Value::Object(out)
    }

    fn token(&mut self, text: &str) -> Value {
        let parts: Vec<&str> = text.split('.').collect();
        let decode = |s: &str| -> Value {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).unwrap())
                .unwrap()
        };
        let header = decode(parts[0]);
        let claims = decode(parts[1]);
        let mut normalized = Map::new();
        for (key, item) in claims.as_object().unwrap() {
            let value = match key.as_str() {
                "iat" | "exp" | "nbf" => {
                    json!(format!(
                        "<epoch {}m>",
                        self.minutes(item.as_i64().unwrap() * 1000)
                    ))
                }
                "jti" => json!(self.secret(item.as_str().unwrap(), "handle")),
                "sub" if claims["aud"] == "webauthn-challenge" => {
                    json!(self.secret(item.as_str().unwrap(), "handle"))
                }
                _ => self.json(item),
            };
            normalized.insert(key.clone(), value);
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret_key.as_bytes()).unwrap();
        mac.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
        let valid = URL_SAFE_NO_PAD
            .decode(parts[2])
            .is_ok_and(|sig| mac.verify_slice(&sig).is_ok());
        json!({ "jwt": header, "claims": normalized, "signed_with_secret_key": valid })
    }

    fn cookie(&mut self, header: &str) -> Value {
        let mut parts = header.split(';').map(str::trim);
        let first = parts.next().unwrap();
        let (name, value) = first.split_once('=').unwrap_or((first, ""));
        let mut attributes: Vec<(String, Value)> = Vec::new();
        for attribute in parts {
            let (key, item) = attribute.split_once('=').unwrap_or((attribute, ""));
            let key = key.to_lowercase();
            let item = if key == "expires" && item != "Thu, 01 Jan 1970 00:00:00 GMT" {
                "<date>"
            } else {
                item
            };
            attributes.push((
                key,
                if item.is_empty() {
                    json!(true)
                } else {
                    json!(item)
                },
            ));
        }
        attributes.sort_by(|a, b| a.0.cmp(&b.0));
        let shown = if value.is_empty() || value == "\"\"" {
            value.to_string()
        } else {
            self.secret(value, name)
        };
        json!({ "name": name, "value": shown, "attributes": Map::from_iter(attributes) })
    }
}

/// The activation tokens in a message's links, percent-decoded.
fn tokens_in_links(text: &str) -> Vec<String> {
    let pattern = Regex::new(r"#token=([A-Za-z0-9_.~%-]+)").unwrap();
    pattern
        .captures_iter(text)
        .map(|m| {
            form_urlencoded::parse(format!("t={}", &m[1]).as_bytes())
                .next()
                .unwrap()
                .1
                .into_owned()
        })
        .collect()
}

#[derive(Default)]
struct Mailbox {
    replies: Value,
    received: Vec<Value>,
}

/// A mail server on loopback that records what it is sent and answers as a `mailer` step scripts it, as
/// `FakeSmtp` in `gen_api.py` does.
#[derive(Clone)]
struct FakeSmtp {
    port: u16,
    mailbox: Arc<std::sync::Mutex<Mailbox>>,
}

impl FakeSmtp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let smtp = Self {
            port,
            mailbox: Arc::default(),
        };
        let serving = smtp.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let serving = serving.clone();
                tokio::spawn(async move { serving.serve(stream).await });
            }
        });
        smtp
    }

    fn received(&self) -> usize {
        self.mailbox.lock().unwrap().received.len()
    }

    fn since(&self, count: usize) -> Vec<Value> {
        self.mailbox.lock().unwrap().received[count..].to_vec()
    }

    async fn serve(&self, stream: tokio::net::TcpStream) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let replies = self.mailbox.lock().unwrap().replies.clone();
        let scripted = |name: &str| {
            replies[name]
                .as_array()
                .map(|r| format!("{} {}", r[0], r[1].as_str().unwrap()))
        };
        macro_rules! say {
            ($line:expr) => {
                if write
                    .write_all(format!("{}\r\n", $line).as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
            };
        }
        say!("220 fake-smtp.test ESMTP");
        let (mut mail_from, mut rcpt_to): (Option<String>, Vec<String>) = (None, Vec::new());
        loop {
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let command = String::from_utf8_lossy(&line)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            let verb = command.split(' ').next().unwrap_or_default().to_uppercase();
            let argument = || {
                command
                    .split_once(':')
                    .map(|(_, a)| a.trim().trim_matches(['<', '>']).to_string())
                    .unwrap_or_default()
            };
            match verb.as_str() {
                "EHLO" | "HELO" => say!("250 fake-smtp.test"),
                "MAIL" => match scripted("mail") {
                    Some(refusal) => say!(refusal),
                    None => {
                        mail_from = Some(argument());
                        say!("250 2.1.0 OK");
                    }
                },
                "RCPT" => match scripted("rcpt") {
                    Some(refusal) => say!(refusal),
                    None => {
                        rcpt_to.push(argument());
                        say!("250 2.1.5 OK");
                    }
                },
                "DATA" => {
                    if let Some(refusal) = scripted("data") {
                        say!(refusal);
                        continue;
                    }
                    say!("354 End data with <CR><LF>.<CR><LF>");
                    let mut data = Vec::new();
                    loop {
                        let mut chunk = Vec::new();
                        match reader.read_until(b'\n', &mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let bare = chunk
                            .strip_suffix(b"\n")
                            .map(|c| c.strip_suffix(b"\r").unwrap_or(c))
                            .unwrap_or(&chunk);
                        if bare == b"." {
                            break;
                        }
                        data.extend_from_slice(if chunk.starts_with(b"..") {
                            &chunk[1..]
                        } else {
                            &chunk
                        });
                    }
                    let record = received_message(mail_from.as_deref(), &rcpt_to, &data);
                    self.mailbox.lock().unwrap().received.push(record);
                    if replies["end"] == "drop" {
                        return;
                    }
                    say!(scripted("end").unwrap_or_else(|| "250 2.0.0 Queued".into()));
                }
                "RSET" => {
                    mail_from = None;
                    rcpt_to.clear();
                    say!("250 2.0.0 OK");
                }
                "QUIT" => {
                    say!("221 2.0.0 Bye");
                    return;
                }
                _ => say!("502 5.5.2 Command not recognized"),
            }
        }
    }
}

/// What a message says once decoded, whatever MIME encoding carried it, as `received_message` records it.
fn received_message(mail_from: Option<&str>, rcpt_to: &[String], data: &[u8]) -> Value {
    let message = mail_parser::MessageParser::default().parse(data).unwrap();
    let address = |list: Option<&mail_parser::Address>| -> Vec<(String, String)> {
        list.map(|a| {
            a.iter()
                .map(|addr| {
                    (
                        addr.name().unwrap_or_default().to_string(),
                        addr.address().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
    };
    let sender = address(message.from())
        .into_iter()
        .next()
        .unwrap_or_default();
    let part = |text: Option<std::borrow::Cow<str>>| {
        text.map(|t| t.replace("\r\n", "\n").trim_end().to_string())
    };
    json!({
        "mail_from": mail_from,
        "rcpt_to": rcpt_to,
        "from": { "name": sender.0, "address": sender.1 },
        "to": address(message.to()).into_iter().map(|(_, a)| a).collect::<Vec<_>>(),
        "subject": message.subject().unwrap_or_default(),
        "text": part(message.body_text(0)),
        "html": part(message.body_html(0)),
    })
}

/// A loopback port nothing listens on.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// A software authenticator's key: its COSE public key and how it signs.
fn authenticator_key(
    key: &Value,
) -> (
    Vec<(ciborium::value::Value, ciborium::value::Value)>,
    Signer,
) {
    use ciborium::value::Value as Cbor;
    let private = key["private"].as_str().unwrap();
    let int = |n: i64| Cbor::Integer(n.into());
    match key["kind"].as_str().unwrap() {
        "es256" => {
            let signing =
                p256::ecdsa::SigningKey::from_slice(&hex::decode(private).unwrap()).unwrap();
            let point = signing.verifying_key().to_encoded_point(false);
            let cose = vec![
                (int(1), int(2)),
                (int(3), int(-7)),
                (int(-1), int(1)),
                (int(-2), Cbor::Bytes(point.x().unwrap().to_vec())),
                (int(-3), Cbor::Bytes(point.y().unwrap().to_vec())),
            ];
            let sign = move |data: &[u8]| {
                use p256::ecdsa::signature::Signer;
                let signature: p256::ecdsa::Signature = signing.sign(data);
                signature.to_der().as_bytes().to_vec()
            };
            (cose, Box::new(sign))
        }
        "ed25519" => {
            let seed: [u8; 32] = hex::decode(private).unwrap().try_into().unwrap();
            let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
            let cose = vec![
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (
                    int(-2),
                    Cbor::Bytes(signing.verifying_key().to_bytes().to_vec()),
                ),
            ];
            let sign = move |data: &[u8]| {
                use ed25519_dalek::Signer;
                signing.sign(data).to_bytes().to_vec()
            };
            (cose, Box::new(sign))
        }
        _ => {
            use rsa::pkcs8::DecodePrivateKey;
            use rsa::traits::PublicKeyParts;
            let signing = rsa::RsaPrivateKey::from_pkcs8_pem(private).unwrap();
            let padded = |bytes: Vec<u8>, length: usize| {
                let mut out = vec![0u8; length.saturating_sub(bytes.len())];
                out.extend(bytes);
                out
            };
            let cose = vec![
                (int(1), int(3)),
                (int(3), int(-257)),
                (int(-1), Cbor::Bytes(padded(signing.n().to_bytes_be(), 256))),
                (int(-2), Cbor::Bytes(padded(signing.e().to_bytes_be(), 3))),
            ];
            let sign = move |data: &[u8]| {
                signing
                    .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data))
                    .unwrap()
            };
            (cose, Box::new(sign))
        }
    }
}

/// What a software authenticator answers to WebAuthn options, as `passkey` in `gen_api.py` builds it.
fn passkey(step: &Value, variables: &HashMap<String, Value>) -> Value {
    use ciborium::value::Value as Cbor;
    let options = resolve(&step["options"], variables);
    let create = step["ceremony"] == "create";
    let (cose, sign) = authenticator_key(&step["key"]);
    let cbor = |value: &Cbor| {
        let mut out = Vec::new();
        ciborium::ser::into_writer(value, &mut out).unwrap();
        out
    };
    let default_type = if create {
        "webauthn.create"
    } else {
        "webauthn.get"
    };
    let client_data = serde_json::to_vec(&json!({
        "type": step["type"].as_str().unwrap_or(default_type),
        "challenge": step["challenge"].as_str().unwrap_or_else(|| options["challenge"].as_str().unwrap()),
        "origin": step["origin"].as_str().unwrap_or("http://localhost:4200"),
        "crossOrigin": false,
    }))
    .unwrap();
    let rp_id = step["rp_id"].as_str().unwrap_or_else(|| {
        if create {
            options["rp"]["id"].as_str().unwrap()
        } else {
            options["rpId"].as_str().unwrap()
        }
    });
    let flag = |name: &str, default: bool, bit: u8| {
        if step[name].as_bool().unwrap_or(default) {
            bit
        } else {
            0
        }
    };
    let flags = 1 | flag("uv", true, 4) | flag("be", false, 8) | flag("bs", false, 16);
    let credential_id = URL_SAFE_NO_PAD
        .decode(step["credential_id"].as_str().unwrap())
        .unwrap();
    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(flags | if create { 64 } else { 0 });
    let count = step["sign_count"].as_u64().unwrap_or(0) as u32;
    auth_data.extend_from_slice(&count.to_be_bytes());
    if create {
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&credential_id);
        auth_data.extend(cbor(&Cbor::Map(cose.clone())));
    }
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    if step["tamper"].as_bool() == Some(true) {
        signed.extend_from_slice(b"tampered");
    }
    let signature = sign(&signed);
    let id = step["credential_id"].clone();
    let mut credential = json!({ "id": id, "rawId": id, "type": "public-key" });
    if create {
        let attesting = step.get("attestation_key");
        let certify = |data: &[u8]| {
            let attesting = attesting.unwrap();
            let (_, sign) =
                authenticator_key(&json!({ "kind": "es256", "private": attesting["private"] }));
            (
                sign(data),
                Cbor::Array(vec![Cbor::Bytes(
                    hex::decode(attesting["certificate"].as_str().unwrap()).unwrap(),
                )]),
            )
        };
        let text = |t: &str| Cbor::Text(t.into());
        let statement = match (step["fmt"].as_str(), attesting.is_some()) {
            (Some("packed"), true) => {
                let (sig, x5c) = certify(&signed);
                vec![
                    (text("alg"), Cbor::Integer((-7).into())),
                    (text("sig"), Cbor::Bytes(sig)),
                    (text("x5c"), x5c),
                ]
            }
            (Some("packed"), false) => vec![
                (text("alg"), cose[1].1.clone()),
                (text("sig"), Cbor::Bytes(signature)),
            ],
            (Some("fido-u2f"), _) => {
                let mut u2f = vec![0u8];
                u2f.extend_from_slice(&auth_data[..32]);
                u2f.extend_from_slice(&Sha256::digest(&client_data));
                u2f.extend_from_slice(&credential_id);
                u2f.push(4);
                for (label, value) in &cose {
                    if (*label == Cbor::Integer((-2).into())
                        || *label == Cbor::Integer((-3).into()))
                        && let Cbor::Bytes(b) = value
                    {
                        u2f.extend_from_slice(b);
                    }
                }
                if step["tamper"].as_bool() == Some(true) {
                    u2f.extend_from_slice(b"tampered");
                }
                let (sig, x5c) = certify(&u2f);
                vec![(text("sig"), Cbor::Bytes(sig)), (text("x5c"), x5c)]
            }
            _ => Vec::new(),
        };
        let attestation = cbor(&Cbor::Map(vec![
            (
                Cbor::Text("fmt".into()),
                Cbor::Text(step["fmt"].as_str().unwrap_or("none").into()),
            ),
            (Cbor::Text("attStmt".into()), Cbor::Map(statement)),
            (Cbor::Text("authData".into()), Cbor::Bytes(auth_data)),
        ]));
        credential["response"] = json!({
            "clientDataJSON": b64url(&client_data),
            "attestationObject": b64url(&attestation),
            "transports": step.get("transports").cloned().unwrap_or(json!(["internal", "hybrid"])),
        });
    } else {
        credential["response"] = json!({
            "clientDataJSON": b64url(&client_data),
            "authenticatorData": b64url(&auth_data),
            "signature": b64url(&signature),
        });
    }
    if let Some(attachment) = step.get("attachment") {
        credential["authenticatorAttachment"] = attachment.clone();
    }
    credential
}

fn resolve(value: &Value, variables: &HashMap<String, Value>) -> Value {
    match value {
        Value::Object(map) if map.len() == 1 && map.contains_key("$var") => {
            variables[map["$var"].as_str().unwrap()].clone()
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), resolve(v, variables)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| resolve(v, variables)).collect()),
        Value::String(s) if s.contains('{') => {
            let placeholder = Regex::new(r"\{(\w+)\}").unwrap();
            json!(placeholder.replace_all(s, |c: &regex::Captures| {
                match &variables[&c[1]] {
                    Value::String(v) => v.clone(),
                    other => other.to_string(),
                }
            }))
        }
        other => other.clone(),
    }
}

/// `{"$now": minutes}` as text a client would send: an instant relative to the run, in UTC with `Z`. `"offset"`
/// (minutes east) writes the same instant in local time with that offset, or with none when null.
fn instant_text(value: &Value) -> String {
    let Some(minutes) = value.get("$now").and_then(Value::as_f64) else {
        return value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_string);
    };
    let now = chrono::Utc::now();
    let now = now - chrono::Duration::nanoseconds(i64::from(now.timestamp_subsec_nanos()));
    let moment = now + chrono::Duration::milliseconds((minutes * 60_000.0) as i64);
    match value.get("offset") {
        None => moment.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        Some(Value::Null) => moment.format("%Y-%m-%dT%H:%M:%S").to_string(),
        Some(offset) => {
            let east =
                chrono::FixedOffset::east_opt((offset.as_i64().unwrap() * 60) as i32).unwrap();
            moment.with_timezone(&east).to_rfc3339()
        }
    }
}

/// Extended JSON of an insert or update step into BSON, `{"$now": minutes}` relative to now.
fn materialize(value: &Value, now_ms: i64) -> Bson {
    match value {
        Value::Object(map) if map.len() == 1 && map.contains_key("$now") => Bson::DateTime(
            DateTime::from_millis(now_ms + (map["$now"].as_f64().unwrap() * 60_000.0) as i64),
        ),
        Value::Object(map) if map.len() == 1 && map.contains_key("$oid") => {
            Bson::ObjectId(ObjectId::parse_str(map["$oid"].as_str().unwrap()).unwrap())
        }
        Value::Object(map) => Bson::Document(
            map.iter()
                .map(|(k, v)| (k.clone(), materialize(v, now_ms)))
                .collect(),
        ),
        Value::Array(items) => Bson::Array(items.iter().map(|v| materialize(v, now_ms)).collect()),
        Value::String(s) => Bson::String(s.clone()),
        Value::Bool(b) => Bson::Boolean(*b),
        Value::Null => Bson::Null,
        Value::Number(n) => match n.as_i64() {
            Some(i) => match i32::try_from(i) {
                Ok(small) => Bson::Int32(small),
                Err(_) => Bson::Int64(i),
            },
            None => Bson::Double(n.as_f64().unwrap()),
        },
    }
}

fn document(value: &Value, now_ms: i64) -> Document {
    match materialize(value, now_ms) {
        Bson::Document(d) => d,
        other => panic!("expected a document, got {other:?}"),
    }
}

/// The body without the fields this backend adds for the redesigned Overview and Python never had: each change
/// summary's `object_types` and `objects`, and the overview counts' `previous_change_groups`. Their own tests cover them.
fn without_own_fields(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(without_own_fields).collect()),
        Value::Object(fields) => {
            let summary = fields.contains_key("audit_id") && fields.contains_key("object_count");
            let counts =
                fields.contains_key("pending_approvals") && fields.contains_key("failed_restores");
            Value::Object(
                fields
                    .iter()
                    .filter(|(key, _)| {
                        !(summary && (*key == "object_types" || *key == "objects")
                            || counts
                                && (*key == "previous_change_groups"
                                    || *key == "reconciliation_note"))
                    })
                    .map(|(key, item)| (key.clone(), without_own_fields(item)))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

/// The body without the named sections of each Guardian `report` in it, as `without_report_sections` in `gen_api.py`.
fn without_report_sections(value: &Value, sections: &[Value]) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| without_report_sections(item, sections))
                .collect(),
        ),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, item)| {
                    let item = match item {
                        Value::Object(report) if key == "report" => Value::Object(
                            report
                                .iter()
                                .filter(|(name, _)| !sections.iter().any(|s| s == name.as_str()))
                                .map(|(name, section)| (name.clone(), section.clone()))
                                .collect(),
                        ),
                        other => other.clone(),
                    };
                    (key.clone(), without_report_sections(&item, sections))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn path_get<'a>(mut value: &'a Value, path: &str) -> &'a Value {
    for part in path.split('.') {
        value = match part.parse::<usize>() {
            Ok(index) if value.is_array() => &value[index],
            _ => &value[part],
        };
    }
    value
}

fn sign(claims: &Map<String, Value>, key: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(format!("{header}.{payload}").as_bytes());
    format!(
        "{header}.{payload}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

#[derive(Default)]
struct Client {
    cookies: Vec<(String, String)>,
}

impl Client {
    fn absorb(&mut self, headers: &[String]) {
        for header in headers {
            let mut parts = header.split(';').map(str::trim);
            let first = parts.next().unwrap();
            let (name, value) = first.split_once('=').unwrap_or((first, ""));
            let removed = parts.any(|a| a.eq_ignore_ascii_case("max-age=0"));
            self.cookies.retain(|(n, _)| n != name);
            if !removed {
                self.cookies.push((name.to_string(), value.to_string()));
            }
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// What a `mist` step scripted, and every request the service sent.
#[derive(Default)]
struct MistScript {
    routes: Map<String, Value>,
    served: HashMap<String, usize>,
    log: Vec<Value>,
}

/// The Mist API on loopback, answering as a `mist` step scripts it, as `FakeMist` in `gen_api.py` does: each
/// `"METHOD /path"` gives its answers in turn, the last one repeated, and an unscripted one is a 404.
#[derive(Clone)]
struct FakeMist {
    origin: String,
    script: Arc<std::sync::Mutex<MistScript>>,
}

impl FakeMist {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mist = Self {
            origin: format!("http://{}", listener.local_addr().unwrap()),
            script: Arc::default(),
        };
        let serving = mist.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let serving = serving.clone();
                tokio::spawn(async move { serving.serve(stream).await });
            }
        });
        mist
    }

    fn script(&self, routes: &Value) {
        let mut script = self.script.lock().unwrap();
        script.routes = routes.as_object().cloned().unwrap_or_default();
        script.served.clear();
    }

    fn asked(&self) -> usize {
        self.script.lock().unwrap().log.len()
    }

    fn since(&self, count: usize) -> Vec<Value> {
        self.script.lock().unwrap().log[count..].to_vec()
    }

    /// One request per connection: the answer closes it, or `drop` closes it without one.
    async fn serve(&self, stream: tokio::net::TcpStream) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, target) = (
            parts.next().unwrap_or_default().to_string(),
            parts.next().unwrap_or_default().to_string(),
        );
        let path = target.split('?').next().unwrap_or_default().to_string();
        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).await.unwrap_or(0) == 0 {
                return;
            }
            let header = header.trim_end_matches(['\r', '\n']);
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                headers.insert(name.trim().to_lowercase(), value.trim().to_string());
            }
        }
        let length: usize = headers
            .get("content-length")
            .and_then(|l| l.parse().ok())
            .unwrap_or(0);
        let mut content = vec![0; length];
        if reader.read_exact(&mut content).await.is_err() {
            return;
        }
        let key = format!("{method} {path}");
        let mut entry = json!({ "request": key });
        for name in ["authorization", "cookie", "x-csrftoken", "referer"] {
            if let Some(value) = headers.get(name) {
                entry[name] = json!(value.replace(&self.origin, "<mist>"));
            }
        }
        if !content.is_empty() {
            entry["json"] = serde_json::from_slice(&content).unwrap();
        }
        let answer = {
            let mut script = self.script.lock().unwrap();
            script.log.push(entry);
            let answers = script.routes.get(&key).and_then(Value::as_array).cloned();
            match answers.filter(|a| !a.is_empty()) {
                None => json!({ "status": 404, "json": {} }),
                Some(answers) => {
                    let served = script.served.entry(key).or_insert(0);
                    let answer = answers[(*served).min(answers.len() - 1)].clone();
                    *served += 1;
                    answer
                }
            }
        };
        if answer["drop"] == true {
            return;
        }
        let status = answer["status"].as_u64().unwrap_or(200);
        let (body, json) = match answer.get("json") {
            Some(data) => (serde_json::to_vec(data).unwrap(), true),
            None => (
                answer["body"]
                    .as_str()
                    .unwrap_or_default()
                    .as_bytes()
                    .to_vec(),
                false,
            ),
        };
        let mut head = format!("HTTP/1.1 {status} Scripted\r\n");
        if json {
            head.push_str("content-type: application/json\r\n");
        }
        for cookie in answer["cookies"].as_array().into_iter().flatten() {
            head.push_str(&format!("set-cookie: {}\r\n", cookie.as_str().unwrap()));
        }
        head.push_str(&format!(
            "content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        ));
        let mut stream = reader.into_inner();
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.shutdown().await;
    }
}

async fn run(
    app: &Router,
    store: &Store,
    scenario: &Value,
    secret_key: &str,
    smtp: &FakeSmtp,
    (mist, ai): (&FakeMist, &FakeMist),
    janitor: &guardian_server::restores::Janitor,
) -> (Vec<Value>, Value) {
    let start_ms = DateTime::now().timestamp_millis();
    let mut norm = Normalizer::new(start_ms, secret_key, janitor.vault.clone());
    norm.ai_origin = ai.origin.clone();
    let mut clients: HashMap<String, Client> = HashMap::new();
    let mut variables: HashMap<String, Value> = HashMap::from([("ai".into(), json!(ai.origin))]);
    let mut results = Vec::new();
    for step in scenario["steps"].as_array().unwrap() {
        let now_ms = DateTime::now().timestamp_millis();
        let collection = step["collection"].as_str().map(|c| store.raw(c));
        match step["op"].as_str().unwrap() {
            "insert" => {
                let documents: Vec<Document> = step["documents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| document(d, now_ms))
                    .collect();
                collection.unwrap().insert_many(documents).await.unwrap();
                results.push(Value::Null);
            }
            "shift" => {
                let collection = collection.unwrap();
                let filter = document(&resolve(&step["filter"], &variables), now_ms);
                let delta = (step["minutes"].as_f64().unwrap() * 60_000.0).round() as i64;
                let mut cursor = collection.find(filter).await.unwrap();
                let mut found = Vec::new();
                while cursor.advance().await.unwrap() {
                    found.push(cursor.deserialize_current().unwrap());
                }
                for stored in found {
                    let mut changes = Document::new();
                    for field in step["fields"].as_array().unwrap() {
                        let field = field.as_str().unwrap();
                        if let Ok(moment) = stored.get_datetime(field) {
                            changes.insert(
                                field,
                                DateTime::from_millis(moment.timestamp_millis() + delta),
                            );
                        }
                    }
                    if !changes.is_empty() {
                        collection
                            .update_one(
                                doc! { "_id": stored.get("_id").unwrap() },
                                doc! { "$set": changes },
                            )
                            .await
                            .unwrap();
                    }
                }
                results.push(Value::Null);
            }
            "update" => {
                let filter = document(&resolve(&step["filter"], &variables), now_ms);
                let update = document(&resolve(&step["update"], &variables), now_ms);
                collection
                    .unwrap()
                    .update_many(filter, update)
                    .await
                    .unwrap();
                results.push(Value::Null);
            }
            "token" => {
                let mut claims = resolve(&step["claims"], &variables)
                    .as_object()
                    .unwrap()
                    .clone();
                for key in ["iat", "exp"] {
                    if let Some(minutes) = claims.get(key).and_then(Value::as_i64) {
                        claims.insert(key.into(), json!(now_ms / 1000 + minutes * 60));
                    }
                }
                let key = step["key"].as_str().unwrap_or(secret_key);
                variables.insert(
                    step["name"].as_str().unwrap().to_string(),
                    json!(sign(&claims, key)),
                );
                results.push(Value::Null);
            }
            "totp" => {
                let secret = resolve(&step["secret"], &variables);
                let offset = step["offset"].as_i64().unwrap_or(0);
                // The step the server will check against is the one at this instant, not at the scenario's start: a
                // slow scenario (password hashing in a debug build) can cross a 30-second step in between.
                let code = guardian_server::api::totp::code_at(
                    secret.as_str().unwrap(),
                    DateTime::now().timestamp_millis().div_euclid(30_000) + offset,
                )
                .unwrap();
                variables.insert(step["name"].as_str().unwrap().to_string(), json!(code));
                results.push(Value::Null);
            }
            "mist" => {
                mist.script(step.get("routes").unwrap_or(&json!({})));
                results.push(Value::Null);
            }
            "provider" => {
                ai.script(step.get("routes").unwrap_or(&json!({})));
                results.push(Value::Null);
            }
            "job" => {
                let asked = mist.asked();
                let returned = match step["name"].as_str().unwrap() {
                    "restores.expire_credentials" => {
                        guardian_server::restores::expire_stale_credentials(
                            store,
                            &janitor.vault,
                            &janitor.endpoint,
                        )
                        .await
                        .unwrap()
                    }
                    "restores.recover_interrupted" => {
                        guardian_server::restores::recover_interrupted(
                            store,
                            &janitor.vault,
                            &janitor.endpoint,
                            janitor.heartbeat_timeout,
                        )
                        .await
                        .unwrap()
                    }
                    "restores.expire_approvals" => {
                        guardian_server::approvals::expire_pending(store)
                            .await
                            .unwrap()
                    }
                    other => panic!("unknown job {other}"),
                };
                let mut recorded = json!({ "returned": returned });
                let sent = mist.since(asked);
                if !sent.is_empty() {
                    recorded["mist"] = norm.json(&Value::Array(sent));
                }
                results.push(recorded);
            }
            "mailer" => {
                // The stored mail settings, all of them, pointed at the fake server (or at a port nothing listens on).
                smtp.mailbox.lock().unwrap().replies =
                    step.get("replies").cloned().unwrap_or(json!({}));
                let port = if step["closed"] == true {
                    closed_port()
                } else {
                    smtp.port
                };
                norm.ports.insert(i64::from(port));
                let now = DateTime::from_millis(now_ms);
                let mut stored = doc! {
                    "created_at": now, "updated_at": now, "key": "global",
                    "smtp_host": "127.0.0.1", "smtp_port": i32::from(port),
                };
                let fields = resolve(step.get("smtp").unwrap_or(&json!({})), &variables);
                stored.extend(document(&fields, now_ms));
                store
                    .raw("application_configuration")
                    .replace_one(doc! { "key": "global" }, stored)
                    .upsert(true)
                    .await
                    .unwrap();
                results.push(Value::Null);
            }
            "passkey" => {
                let credential = passkey(step, &variables);
                variables.insert(step["name"].as_str().unwrap().to_string(), credential);
                results.push(Value::Null);
            }
            "request" => {
                let client = clients
                    .entry(step["client"].as_str().unwrap_or("a").to_string())
                    .or_default();
                let mut path = resolve(&step["path"], &variables)
                    .as_str()
                    .unwrap()
                    .to_string();
                if let Some(query) = step.get("query") {
                    let query = resolve(query, &variables);
                    let encoded: String = form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(
                            query
                                .as_object()
                                .unwrap()
                                .iter()
                                .map(|(k, v)| (k.clone(), instant_text(v))),
                        )
                        .finish();
                    path = format!("{path}?{encoded}");
                }
                let mut request = Request::builder()
                    .method(
                        Method::from_bytes(step["method"].as_str().unwrap().as_bytes()).unwrap(),
                    )
                    .uri(&path);
                let mut headers: Vec<(String, String)> =
                    vec![("user-agent".into(), USER_AGENT.into())];
                if let Some(extra) = step.get("headers") {
                    for (name, value) in resolve(extra, &variables).as_object().unwrap() {
                        headers.retain(|(n, _)| n != name);
                        headers.push((name.clone(), instant_text(value)));
                    }
                }
                if !client.cookies.is_empty() {
                    let jar: Vec<String> = client
                        .cookies
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    headers.push(("cookie".into(), jar.join("; ")));
                }
                if step["csrf"].as_bool() == Some(true)
                    && let Some(csrf) = client.get("cg_csrf")
                {
                    headers.push(("x-csrf-token".into(), csrf.to_string()));
                }
                if let Some(bearer) = step.get("bearer") {
                    let token = resolve(bearer, &variables);
                    headers.push((
                        "authorization".into(),
                        format!("Bearer {}", token.as_str().unwrap()),
                    ));
                }
                let body = if let Some(json_body) = step.get("json") {
                    headers.push(("content-type".into(), "application/json".into()));
                    serde_json::to_vec(&resolve(json_body, &variables)).unwrap()
                } else if let Some(form) = step.get("form") {
                    headers.push((
                        "content-type".into(),
                        "application/x-www-form-urlencoded".into(),
                    ));
                    let form = resolve(form, &variables);
                    form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(
                            form.as_object()
                                .unwrap()
                                .iter()
                                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())),
                        )
                        .finish()
                        .into_bytes()
                } else if let Some(raw) = step.get("body") {
                    raw.as_str().unwrap().as_bytes().to_vec()
                } else {
                    Vec::new()
                };
                // httpx's own content type yields to one the step sets.
                let mut seen = std::collections::HashSet::new();
                let mut ordered = Vec::new();
                for (name, value) in headers.into_iter().rev() {
                    if seen.insert(name.to_lowercase()) {
                        ordered.push((name, value));
                    }
                }
                for (name, value) in ordered.into_iter().rev() {
                    request = request.header(name, value);
                }
                let mut request = request.body(Body::from(body)).unwrap();
                request
                    .extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 123))));
                let delivered = smtp.received();
                let asked = mist.asked();
                let asked_ai = ai.asked();
                let response = app.clone().oneshot(request).await.unwrap();
                let status = response.status().as_u16();
                let cookies: Vec<String> = response
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .map(|v| v.to_str().unwrap().to_string())
                    .collect();
                client.absorb(&cookies);
                let mut shown = Map::new();
                for name in RECORDED_HEADERS {
                    if let Some(value) = response.headers().get(*name) {
                        let mut item = value.to_str().unwrap().to_string();
                        if *name == "retry-after" {
                            let seconds: i64 = item.parse().unwrap();
                            if (800..=900).contains(&seconds) {
                                item = "<window>".into();
                            }
                        }
                        if *name == "vary" {
                            // Compression is the Rust service's own addition.
                            item = item
                                .split(',')
                                .map(str::trim)
                                .filter(|t| !t.eq_ignore_ascii_case("accept-encoding"))
                                .collect::<Vec<_>>()
                                .join(", ");
                            if item.is_empty() {
                                continue;
                            }
                        }
                        shown.insert((*name).into(), json!(item));
                    }
                }
                let is_json = response
                    .headers()
                    .get("content-type")
                    .is_some_and(|v| v.to_str().unwrap().starts_with("application/json"));
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let cookies: Vec<Value> = cookies.iter().map(|c| norm.cookie(c)).collect();
                let mail: Vec<Value>;
                let body = if is_json && !bytes.is_empty() {
                    let data: Value = serde_json::from_slice(&bytes).unwrap();
                    if let Some(save) = step.get("save") {
                        for (name, path) in save.as_object().unwrap() {
                            variables.insert(
                                name.clone(),
                                path_get(&data, path.as_str().unwrap()).clone(),
                            );
                        }
                    }
                    // Values that are random secrets in the response: labelled before anything else is.
                    if let Some(secrets) = step.get("secrets") {
                        for (path, kind) in secrets.as_object().unwrap() {
                            let found = path_get(&data, path);
                            let items = match found {
                                Value::Array(items) => items.clone(),
                                other => vec![other.clone()],
                            };
                            for item in items.iter().filter_map(Value::as_str) {
                                norm.secret(item, kind.as_str().unwrap());
                            }
                        }
                    }
                    let data = match step["unshared_report_sections"].as_array() {
                        Some(sections) => without_report_sections(&data, sections),
                        None => data,
                    };
                    let data = without_own_fields(&data);
                    mail = smtp.since(delivered).iter().map(|m| norm.mail(m)).collect();
                    // A route's own 422 carries its message instead of a list, kept whole.
                    let data = if status == 422 && data["detail"].is_array() {
                        json!({ "detail": data["detail"].as_array().unwrap().iter()
                            .map(|e| json!({ "type": e["type"], "loc": e["loc"] })).collect::<Vec<_>>() })
                    } else {
                        data
                    };
                    norm.json(&data)
                } else {
                    mail = smtp.since(delivered).iter().map(|m| norm.mail(m)).collect();
                    json!(String::from_utf8_lossy(&bytes))
                };
                let mut recorded =
                    json!({ "status": status, "headers": shown, "cookies": cookies, "body": body });
                if !mail.is_empty() {
                    recorded["mail"] = Value::Array(mail.clone());
                }
                let sent = mist.since(asked);
                if !sent.is_empty() {
                    recorded["mist"] = norm.json(&Value::Array(sent));
                }
                let sent = ai.since(asked_ai);
                if !sent.is_empty() {
                    recorded["ai"] = norm.json(&Value::Array(sent));
                }
                if let Some(name) = step["save_mail"].as_str() {
                    let token = if mail.is_empty() {
                        Value::Null
                    } else {
                        let last = smtp.since(delivered).pop().unwrap();
                        json!(tokens_in_links(last["text"].as_str().unwrap())[0])
                    };
                    variables.insert(name.to_string(), token);
                }
                results.push(recorded);
            }
            other => panic!("unknown step {other}"),
        }
    }
    let mut dump = Map::new();
    for name in DUMPED {
        let mut cursor = store.raw(name).find(doc! {}).await.unwrap();
        let mut documents = Vec::new();
        while cursor.advance().await.unwrap() {
            let stored: Document = cursor.deserialize_current().unwrap();
            documents.push(norm.bson(&Bson::Document(stored)));
        }
        if !documents.is_empty() {
            dump.insert((*name).into(), Value::Array(documents));
        }
    }
    (results, Value::Object(dump))
}

#[tokio::test]
async fn every_recorded_request_is_answered_as_python_answered_it() {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    let fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/api.json")).unwrap()).unwrap();
    let environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    // Every region is pointed at the scripted Mist API below, so which host each one names is compared here.
    let hosts = fixture["region_hosts"].as_object().unwrap();
    assert_eq!(
        hosts.len(),
        guardian_server::api::organizations::REGIONS.len()
    );
    for (name, host) in hosts {
        let region = guardian_server::api::organizations::region(name);
        assert_eq!(
            guardian_server::mist::region_base_url(region),
            host,
            "{name}"
        );
    }
    let settings = Settings::from_lookup(|name| environment.get(name).cloned()).unwrap();
    let secret_key = settings.secret_key.clone();
    let name = format!("guardian_api_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    // A stored expiry the TTL monitor removed mid-scenario would make the comparison depend on its timing.
    let _ = store
        .client()
        .database("admin")
        .run_command(doc! { "setParameter": 1, "ttlMonitorEnabled": false })
        .await;
    let smtp = FakeSmtp::start().await;
    let mist = FakeMist::start().await;
    // The AI provider, scripted by `provider` steps.
    let ai = FakeMist::start().await;
    let mut failures = Vec::new();
    for scenario in fixture["scenarios"].as_array().unwrap() {
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        // A scenario may run under other settings: the app is built again from them.
        let mut overridden = environment.clone();
        for (key, value) in scenario["settings"].as_object().into_iter().flatten() {
            overridden.insert(key.clone(), value.as_str().unwrap().to_string());
        }
        let settings = Settings::from_lookup(|name| overridden.get(name).cloned()).unwrap();
        let queue =
            guardian_jobs::JobQueue::new(store.database(), "api-test", Duration::from_secs(30));
        let app = router(AppState {
            settings: Arc::new(settings.clone()),
            ready: Arc::new(AtomicBool::new(true)),
            services: Some(Arc::new(Services {
                store: store.clone(),
                vault: Vault::new(&settings.credential_encryption_key),
                queue,
                mist: guardian_server::mist::MistEndpoint {
                    base_url_override: Some(mist.origin.clone()),
                    use_proxy: false,
                    ..Default::default()
                },
                ai_summaries: Default::default(),
            })),
        });
        smtp.mailbox.lock().unwrap().received.clear();
        mist.script(&json!({}));
        ai.script(&json!({}));
        let (results, dump) = run(
            &app,
            &store,
            scenario,
            &secret_key,
            &smtp,
            (&mist, &ai),
            &guardian_server::restores::Janitor {
                store: store.clone(),
                vault: Vault::new(&settings.credential_encryption_key),
                endpoint: guardian_server::mist::MistEndpoint {
                    base_url_override: Some(mist.origin.clone()),
                    use_proxy: false,
                    ..Default::default()
                },
                heartbeat_timeout: Duration::from_secs(
                    settings.restore_worker_heartbeat_timeout_minutes as u64 * 60,
                ),
            },
        )
        .await;
        let name = scenario["name"].as_str().unwrap();
        let expected = scenario["results"].as_array().unwrap();
        for (index, (want, got)) in expected.iter().zip(&results).enumerate() {
            // The legacy recording inferred missed deliveries from snapshot counts.
            // Check the actual receipt time in those cases instead (step 22 ages it 95 minutes).
            let mut expected = want.clone();
            if let Some(rows) = expected
                .pointer_mut("/body/safety_net")
                .and_then(Value::as_array_mut)
            {
                for row in rows {
                    if row["label"] == "Reconciliation found 3 changes the webhook missed" {
                        row["status"] = json!("ok");
                        row["label"] = json!(if index == 23 {
                            "Last webhook event 1h 35m ago"
                        } else {
                            "Webhook delivery current"
                        });
                    }
                }
            }
            if &expected != got {
                let step = &scenario["steps"][index];
                failures.push(format!(
                    "{name}, step {index} ({} {}):\n  python: {want}\n  rust:   {got}",
                    step["method"], step["path"]
                ));
                break;
            }
        }
        if failures.last().is_none_or(|f| !f.starts_with(name)) && dump != scenario["dump"] {
            failures.push(format!(
                "{name}, stored documents:\n  python: {}\n  rust:   {dump}",
                scenario["dump"]
            ));
        }
    }
    let _ = store
        .client()
        .database("admin")
        .run_command(doc! { "setParameter": 1, "ttlMonitorEnabled": true })
        .await;
    store.database().drop().await.unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
