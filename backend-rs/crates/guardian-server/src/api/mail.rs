//! Outbound mail (`integrations/smtp.py`, `services/invitation_email.py`): the stored SMTP settings, one message
//! per connection, and what happened to it as Python's transport reports it.
//!
//! The transport reports rather than fails, because only it knows which protocol phase went wrong: a refusal the
//! server answered is `failed`, a message whose reply never came back is `uncertain`. The detail an administrator
//! reads keeps Python's wording, server replies included (`(550, b'...')`), so both backends say the same thing.

use super::ApiResult;
use crate::config::{Environment, Settings};
use bson::doc;
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::application::{ApplicationConfiguration, SmtpSecurity};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{AsyncSmtpConnection, TlsParameters};
use lettre::transport::smtp::commands::{Data, Mail, Rcpt};
use lettre::transport::smtp::extension::ClientId;
use lettre::transport::smtp::response::Response;
use lettre::{Address, Message};
use std::error::Error as _;
use std::net::IpAddr;
use std::time::Duration;

/// The vault context the SMTP password is sealed under.
pub const SMTP_PASSWORD_CONTEXT: &str = "smtp-password";
/// The longest server text an administrator is shown.
const MAX_DETAIL: usize = 200;
const TIMEOUT: Duration = Duration::from_secs(10);
/// Where an invitee chooses a password; the token travels in the fragment, which no server ever receives.
const ACTIVATION_PATH: &str = "/accept-invitation";

/// Everything one send needs, already decrypted.
pub struct SmtpCredentials {
    pub host: String,
    pub port: i64,
    pub security: SmtpSecurity,
    pub username: String,
    pub password: String,
    pub from_address: String,
    pub from_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Sent,
    Uncertain,
    Failed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Uncertain => "uncertain",
            Self::Failed => "failed",
        }
    }
}

/// What the transport observed. `detail` is empty only when the message was sent.
pub struct SendOutcome {
    pub status: Status,
    pub detail: String,
}

impl SendOutcome {
    fn new(status: Status, detail: String) -> Self {
        Self { status, detail }
    }
}

/// `is_loopback_host`: a literal loopback address, never a name, and never an IPv4-mapped IPv6 spelling of one.
pub fn is_loopback_host(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.is_loopback(),
        Ok(IpAddr::V6(address)) => address.to_ipv4_mapped().is_none() && address.is_loopback(),
        Err(_) => false,
    }
}

/// A stored SMTP password that does not decrypt: corrupted, or sealed under a key that has since rotated.
#[derive(Debug)]
pub struct Undecryptable;

/// `get_mail_sender`: the stored settings when email is on and safe to use, else `None`. A stored password that
/// does not decrypt is a broken mail configuration, so it is `None` too.
pub async fn sender(
    store: &Store,
    settings: &Settings,
    vault: &Vault,
) -> ApiResult<Option<SmtpCredentials>> {
    Ok(credentials(store, settings, vault)
        .await?
        .unwrap_or_else(|Undecryptable| {
            tracing::error!(
                "stored SMTP credential could not be decrypted; email disabled for this request"
            );
            None
        }))
}

/// `smtp_credentials`: the stored settings when email is on and safe to use, re-checking the plaintext rules
/// a stored document may have outlived, or `Undecryptable` when its password does not open.
pub async fn credentials(
    store: &Store,
    settings: &Settings,
    vault: &Vault,
) -> ApiResult<Result<Option<SmtpCredentials>, Undecryptable>> {
    let Some(configuration) = store
        .collection::<ApplicationConfiguration>()
        .find_one(doc! { "key": "global" })
        .await?
    else {
        return Ok(Ok(None));
    };
    if !configuration.smtp_enabled {
        return Ok(Ok(None));
    }
    if configuration.smtp_security == SmtpSecurity::None {
        if !configuration.smtp_username.is_empty() {
            tracing::warn!(
                host = %configuration.smtp_host,
                "refusing stored SMTP configuration: security=none may not be combined with a username"
            );
            return Ok(Ok(None));
        }
        if settings.environment == Environment::Production
            && !is_loopback_host(&configuration.smtp_host)
        {
            tracing::warn!(
                host = %configuration.smtp_host,
                "refusing stored SMTP configuration: security=none is only allowed in production against a \
                 literal loopback address"
            );
            return Ok(Ok(None));
        }
    }
    let password = match &configuration.encrypted_smtp_password {
        None => String::new(),
        Some(sealed) => match vault.decrypt_for_context(sealed, SMTP_PASSWORD_CONTEXT) {
            Ok(password) => password,
            Err(_) => return Ok(Err(Undecryptable)),
        },
    };
    Ok(Ok(Some(SmtpCredentials {
        host: configuration.smtp_host,
        port: configuration.smtp_port,
        security: configuration.smtp_security,
        username: configuration.smtp_username,
        password,
        from_address: configuration.smtp_from_address,
        from_name: configuration.smtp_from_name,
    })))
}

fn truncate(text: &str) -> String {
    text.chars().take(MAX_DETAIL).collect()
}

/// Python's `repr` of a `str`: single quotes unless the text holds one and no double quote.
fn py_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python's `repr` of `bytes`: printable ASCII as is, everything else escaped.
fn py_bytes(text: &str) -> String {
    let bytes = text.as_bytes();
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    let mut out = String::from("b");
    out.push(quote as char);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if b == quote => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            b => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote as char);
    out
}

/// A server reply as smtplib holds it: the code and the text after it.
struct Reply {
    code: u16,
    text: String,
}

/// How a step of the conversation ended: with the server's answer, or without one.
enum Outcome {
    Answered(Reply),
    Broken(String),
}

impl From<Response> for Outcome {
    fn from(response: Response) -> Self {
        Self::Answered(Reply {
            code: response.code().into(),
            text: response.message().collect::<Vec<_>>().join("\n"),
        })
    }
}

impl From<lettre::transport::smtp::Error> for Outcome {
    fn from(error: lettre::transport::smtp::Error) -> Self {
        match error.status() {
            // A refusal: lettre keeps the reply's text as the error's source.
            Some(code) => Self::Answered(Reply {
                code: code.into(),
                text: error.source().map(|s| s.to_string()).unwrap_or_default(),
            }),
            None => Self::Broken(python_error(&error)),
        }
    }
}

async fn step(
    sent: impl std::future::Future<Output = Result<Response, lettre::transport::smtp::Error>>,
) -> Outcome {
    match sent.await {
        Ok(response) => response.into(),
        Err(error) => error.into(),
    }
}

/// The text Python's exception would carry for a connection that broke rather than answered.
fn python_error(error: &lettre::transport::smtp::Error) -> String {
    let mut source = error.source();
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            return python_os_error(io);
        }
        source = current.source();
    }
    let text = error.to_string();
    if text.ends_with("incomplete response") {
        // smtplib reads the end of the stream as the server going away.
        return "Connection unexpectedly closed".into();
    }
    text
}

/// `str(OSError)`: `[Errno N] strerror`, `timed out` for a timeout, and getaddrinfo's own numbering.
fn python_os_error(error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::TimedOut {
        return "timed out".into();
    }
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        return "Connection unexpectedly closed".into();
    }
    let text = error.to_string();
    if let Some(code) = error.raw_os_error() {
        let message = text
            .strip_suffix(&format!(" (os error {code})"))
            .unwrap_or(&text);
        return format!("[Errno {code}] {message}");
    }
    if let Some(reason) = text.strip_prefix("failed to lookup address information: ") {
        return match reason {
            "Name or service not known" => format!("[Errno -2] {reason}"),
            "Temporary failure in name resolution" => format!("[Errno -3] {reason}"),
            "No address associated with hostname" => format!("[Errno -5] {reason}"),
            other => other.to_string(),
        };
    }
    text
}

/// Connect, upgrade and authenticate, as `connect_and_authenticate` does, with its credential-free details.
async fn connect(credentials: &SmtpCredentials) -> Result<AsyncSmtpConnection, String> {
    let port = u16::try_from(credentials.port)
        .map_err(|_| truncate("Could not connect: port must be 0-65535."))?;
    let hello = ClientId::default();
    let tls = |host: &str| {
        TlsParameters::new(host.to_string())
            .map_err(|e| truncate(&format!("Could not connect: {}", python_error(&e))))
    };
    let implicit = match credentials.security {
        SmtpSecurity::Tls => Some(tls(&credentials.host)?),
        _ => None,
    };
    let mut connection = AsyncSmtpConnection::connect_tokio1(
        (credentials.host.as_str(), port),
        Some(TIMEOUT),
        &hello,
        implicit,
        None,
    )
    .await
    .map_err(|error| {
        let reason = match Outcome::from(error) {
            Outcome::Answered(reply) => format!("({}, {})", reply.code, py_bytes(&reply.text)),
            Outcome::Broken(reason) => reason,
        };
        truncate(&format!("Could not connect: {reason}"))
    })?;
    if credentials.security == SmtpSecurity::StartTls {
        let refused =
            |reason: String| truncate(&format!("Could not negotiate a session: {reason}"));
        if !connection.can_starttls() {
            connection.abort().await;
            return Err(refused(
                "STARTTLS extension not supported by server.".into(),
            ));
        }
        if let Err(error) = connection.starttls(tls(&credentials.host)?, &hello).await {
            connection.abort().await;
            let reason = match Outcome::from(error) {
                Outcome::Answered(reply) => format!("({}, {})", reply.code, py_bytes(&reply.text)),
                Outcome::Broken(reason) => reason,
            };
            return Err(refused(reason));
        }
    }
    if !credentials.username.is_empty() {
        let login = Credentials::new(credentials.username.clone(), credentials.password.clone());
        if connection
            .auth(&[Mechanism::Plain, Mechanism::Login], &login)
            .await
            .is_err()
        {
            // Never the server's own reply: it can echo the credential back.
            connection.abort().await;
            return Err("Authentication was rejected by the server.".into());
        }
    }
    Ok(connection)
}

async fn close(mut connection: AsyncSmtpConnection) {
    let _ = connection.quit().await;
}

/// `_probe_smtp`: connect, upgrade and authenticate without sending anything, and say what happened.
pub async fn probe(credentials: &SmtpCredentials) -> (bool, String) {
    match connect(credentials).await {
        Err(detail) => (false, detail),
        Ok(connection) => {
            close(connection).await;
            let detail = if credentials.security == SmtpSecurity::None {
                "Connected. This connection is unencrypted."
            } else {
                "Connected and authenticated over TLS."
            };
            (true, detail.into())
        }
    }
}

/// Send one message over a fresh connection and classify what happened by phase.
pub async fn send(
    credentials: &SmtpCredentials,
    to: &str,
    subject: &str,
    text: &str,
    html: &str,
) -> SendOutcome {
    let Some((message, recipient, sender)) = build(credentials, to, subject, text, html) else {
        // A message that cannot be built escapes Python's transport, and the route calls that uncertain.
        return SendOutcome::new(
            Status::Uncertain,
            "The mail transport failed unexpectedly.".into(),
        );
    };
    let mut connection = match connect(credentials).await {
        Ok(connection) => connection,
        Err(detail) => return SendOutcome::new(Status::Failed, detail),
    };
    let refused = |detail: String| {
        SendOutcome::new(
            Status::Failed,
            truncate(&format!("The server refused the message: {detail}")),
        )
    };
    let unconfirmed = |reason: String| {
        SendOutcome::new(
            Status::Uncertain,
            truncate(&format!("No confirmation was received: {reason}")),
        )
    };
    // MAIL: anything but 250 refuses the sender.
    match step(connection.command(Mail::new(Some(sender), vec![]))).await {
        Outcome::Answered(reply) if reply.code == 250 => {}
        Outcome::Answered(reply) => {
            close(connection).await;
            return refused(format!(
                "({}, {}, {})",
                reply.code,
                py_bytes(&reply.text),
                py_str(&credentials.from_address)
            ));
        }
        Outcome::Broken(reason) => {
            close(connection).await;
            return unconfirmed(reason);
        }
    }
    // RCPT: 250 or 251, else every recipient was refused.
    match step(connection.command(Rcpt::new(recipient, vec![]))).await {
        Outcome::Answered(reply) if reply.code == 250 || reply.code == 251 => {}
        Outcome::Answered(reply) => {
            close(connection).await;
            return refused(format!(
                "{{{}: ({}, {})}}",
                py_str(to),
                reply.code,
                py_bytes(&reply.text)
            ));
        }
        Outcome::Broken(reason) => {
            close(connection).await;
            return unconfirmed(reason);
        }
    }
    // DATA, then the message: 354, then 250.
    match step(connection.command(Data)).await {
        Outcome::Answered(reply) if reply.code == 354 => {}
        Outcome::Answered(reply) => {
            close(connection).await;
            return refused(format!("({}, {})", reply.code, py_bytes(&reply.text)));
        }
        Outcome::Broken(reason) => {
            close(connection).await;
            return unconfirmed(reason);
        }
    }
    let outcome = match step(connection.message(&message)).await {
        Outcome::Answered(reply) if reply.code == 250 => {
            SendOutcome::new(Status::Sent, String::new())
        }
        Outcome::Answered(reply) => refused(format!("({}, {})", reply.code, py_bytes(&reply.text))),
        Outcome::Broken(reason) => unconfirmed(reason),
    };
    close(connection).await;
    outcome
}

/// The message as `SmtpMailSender._build` writes it: From, To, Subject, and the text and HTML alternatives.
fn build(
    credentials: &SmtpCredentials,
    to: &str,
    subject: &str,
    text: &str,
    html: &str,
) -> Option<(Vec<u8>, Address, Address)> {
    let sender: Address = credentials.from_address.parse().ok()?;
    let recipient: Address = to.parse().ok()?;
    let name = (!credentials.from_name.is_empty()).then(|| credentials.from_name.clone());
    let message = Message::builder()
        .from(Mailbox::new(name, sender.clone()))
        .to(Mailbox::new(None, recipient.clone()))
        .subject(subject)
        .multipart(MultiPart::alternative_plain_html(
            format!("{text}\n"),
            format!("{html}\n"),
        ))
        .ok()?;
    Some((message.formatted(), recipient, sender))
}

/// `quote(token, safe='')`: everything but unreserved characters percent-encoded.
fn quote(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `activation_url`: the link an invitee follows, the token in its fragment.
pub fn activation_url(base_url: &str, token: &str) -> String {
    format!(
        "{}{ACTIVATION_PATH}#token={}",
        base_url.trim_end_matches('/'),
        quote(token)
    )
}

/// `html.escape`.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// An invitation in the parts a mail client may show.
pub struct InvitationMessage {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// `build_invitation_message`.
pub fn invitation_message(
    app_name: &str,
    inviter: Option<&str>,
    activation_link: &str,
    expires_in_days: i64,
) -> InvitationMessage {
    let who = match inviter {
        Some(name) if !name.is_empty() => format!("{name} has invited you"),
        _ => "You have been invited".to_string(),
    };
    let closing = format!(
        "This link expires in {expires_in_days} days. If you were not expecting this invitation, you can ignore \
         this message."
    );
    InvitationMessage {
        subject: format!("Your invitation to {app_name}"),
        text: format!(
            "{who} to {app_name}.\n\nChoose a password to activate your account:\n{activation_link}\n\n{closing}"
        ),
        html: format!(
            "<p>{} to {}.</p><p><a href=\"{}\">Choose a password to activate your account</a></p><p>{closing}</p>",
            escape(&who),
            escape(app_name),
            escape(activation_link)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_are_shown_as_python_prints_them() {
        assert_eq!(
            py_bytes("5.1.1 Mailbox unavailable"),
            "b'5.1.1 Mailbox unavailable'"
        );
        assert_eq!(py_bytes("it's"), "b\"it's\"");
        assert_eq!(py_bytes("a'b\"c"), "b'a\\'b\"c'");
        assert_eq!(py_bytes("é\n"), "b'\\xc3\\xa9\\n'");
        assert_eq!(py_str("ann@example.net"), "'ann@example.net'");
        assert_eq!(py_str("o'neil@example.net"), "\"o'neil@example.net\"");
    }

    #[test]
    fn only_literal_loopback_addresses_count() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.9.9.9"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("localhost"));
        assert!(!is_loopback_host("::ffff:127.0.0.1"));
        assert!(!is_loopback_host("10.0.0.1"));
    }

    /// ECONNREFUSED, which each platform numbers its own way; Python prints the platform's number too.
    #[cfg(target_os = "linux")]
    const CONNECTION_REFUSED: i32 = 111;
    // macOS and the BSDs.
    #[cfg(not(target_os = "linux"))]
    const CONNECTION_REFUSED: i32 = 61;

    #[test]
    fn os_errors_read_as_python_reads_them() {
        let refused = std::io::Error::from_raw_os_error(CONNECTION_REFUSED);
        assert_eq!(
            python_os_error(&refused),
            format!("[Errno {CONNECTION_REFUSED}] Connection refused")
        );
        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        assert_eq!(python_os_error(&timeout), "timed out");
    }

    #[test]
    fn the_activation_link_carries_the_token_in_its_fragment() {
        assert_eq!(
            activation_url("https://guardian.example.net/", "a-b_c~d.e+f/g"),
            "https://guardian.example.net/accept-invitation#token=a-b_c~d.e%2Bf%2Fg"
        );
    }
}
