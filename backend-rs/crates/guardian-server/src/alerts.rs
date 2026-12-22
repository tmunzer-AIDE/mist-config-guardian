//! Alerts that leave the application.
//!
//! Notifications are written to the in-application feed by `notifications::emit`. This module sends them on:
//!
//! - `alerts.dispatch` (every 30 seconds) reads the organization-wide notifications of the last fifteen minutes,
//!   records one delivery per notification and matching channel (unique, so a notification is never sent twice to
//!   one channel), and queues an `alerts.deliver` job for each new delivery.
//! - `alerts.deliver` sends one delivery: email through the configured mail server, a Slack or Microsoft Teams
//!   message, or a JSON POST signed with HMAC-SHA256. Network failures, 429 and 5xx answers are retried with the
//!   queue's backoff; any other answer fails the delivery at once.
//! - `alerts.watch` (every five minutes) turns the Overview's safety net (backup, webhook, reconciliation, service
//!   token) into notifications, one per cause, so a problem nobody is looking at still reaches someone.
//!
//! Impact notifications come from the outage evaluation itself (`notify_impact`).

use crate::api::mail;
use crate::config::{Environment, Settings};
use crate::notifications::{self, Emit};
use anyhow::{Context, Result, anyhow};
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::vault::Vault;
use guardian_jobs::{Handler, HandlerError, JobQueue, NewJob};
use guardian_store::Store;
use guardian_store::documents::alert::{
    AlertChannel, AlertChannelKind, AlertDelivery, AlertDeliveryStatus, AlertMinimumSeverity,
};
use guardian_store::documents::notification::{
    Notification, NotificationKind, NotificationSeverity, NotificationTarget,
};
use guardian_store::documents::organization::{Organization, OrganizationStatus};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::sync::Arc;
use std::time::Duration;

pub const DISPATCH_JOB: &str = "alerts.dispatch";
pub const DISPATCH_EVERY: Duration = Duration::from_secs(30);
pub const DELIVER_JOB: &str = "alerts.deliver";
pub const WATCH_JOB: &str = "alerts.watch";
pub const WATCH_EVERY: Duration = Duration::from_secs(300);
/// How far back the dispatcher looks: long enough to survive a restart, short enough that a new channel is not
/// flooded with old news.
const DISPATCH_WINDOW_MS: i64 = 15 * 60 * 1000;
const DELIVERY_ATTEMPTS: i32 = 6;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DETAIL: usize = 300;
/// The sealing contexts of a channel's URL and signing secret.
pub const URL_CONTEXT: &str = "alert-channel-url";
pub const SECRET_CONTEXT: &str = "alert-channel-secret";

/// A severity's rank: recoveries (`ok`) go wherever warnings go, so whoever was told of a problem hears it ended.
fn rank(severity: NotificationSeverity) -> u8 {
    match severity {
        NotificationSeverity::Info => 0,
        NotificationSeverity::Ok | NotificationSeverity::Warning => 1,
        NotificationSeverity::Critical => 2,
    }
}

fn minimum_rank(minimum: AlertMinimumSeverity) -> u8 {
    match minimum {
        AlertMinimumSeverity::Info => 0,
        AlertMinimumSeverity::Warning => 1,
        AlertMinimumSeverity::Critical => 2,
    }
}

/// Whether `channel` takes `notification`.
pub fn accepts(channel: &AlertChannel, notification: &Notification) -> bool {
    channel.enabled
        && notification.user_id.is_none()
        && rank(notification.severity) >= minimum_rank(channel.minimum_severity)
        && (channel.kinds.is_empty()
            || channel
                .kinds
                .iter()
                .any(|k| k == notification.kind.as_str()))
        && (channel.organization_ids.is_empty()
            || channel
                .organization_ids
                .contains(&notification.organization_id))
}

/// The application path a notification opens, as the notification drawer routes it.
pub fn app_path<'a>(
    target: NotificationTarget,
    params: impl IntoIterator<Item = (&'a String, &'a String)> + Clone,
) -> String {
    let param = |name: &str| {
        params
            .clone()
            .into_iter()
            .find(|(k, v)| *k == name && !v.is_empty())
            .map(|(_, v)| v.clone())
    };
    match target {
        NotificationTarget::Overview => "/".into(),
        NotificationTarget::Changes => {
            param("change_group").map_or_else(|| "/changes".into(), |id| format!("/changes/{id}"))
        }
        NotificationTarget::Impact => {
            param("change_group").map_or_else(|| "/impact".into(), |id| format!("/impact/{id}"))
        }
        NotificationTarget::Restore => {
            param("operation").map_or_else(|| "/restores".into(), |id| format!("/restores/{id}"))
        }
        NotificationTarget::History => "/configuration".into(),
        NotificationTarget::Checks => "/checks".into(),
        NotificationTarget::Settings => {
            param("tab").map_or_else(|| "/settings".into(), |tab| format!("/settings/{tab}"))
        }
    }
}

/// What every channel says, whatever its format.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertMessage {
    pub id: String,
    pub kind: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub body: String,
    pub organization_id: String,
    pub organization_name: String,
    pub link: Option<String>,
    pub created_at: DateTime,
}

impl AlertMessage {
    pub fn of(
        notification: &Notification,
        organization_name: &str,
        base_url: Option<&str>,
    ) -> Self {
        Self {
            id: notification.id.to_hex(),
            kind: notification.kind.as_str().into(),
            severity: notification.severity,
            title: notification.title.clone(),
            body: notification.body.clone(),
            organization_id: notification.organization_id.to_hex(),
            organization_name: organization_name.into(),
            link: base_url.map(|base| {
                format!(
                    "{}{}",
                    base.trim_end_matches('/'),
                    app_path(notification.target, notification.target_params.iter())
                )
            }),
            created_at: notification.created_at,
        }
    }

    /// The message a channel's test button sends.
    pub fn test(base_url: Option<&str>) -> Self {
        Self {
            id: ObjectId::new().to_hex(),
            kind: "test".into(),
            severity: NotificationSeverity::Info,
            title: "Test alert from Config Guardian".into(),
            body: "This channel is set up. Config Guardian will send alerts here.".into(),
            organization_id: String::new(),
            organization_name: "Config Guardian".into(),
            link: base_url.map(|base| format!("{}/settings/alerts", base.trim_end_matches('/'))),
            created_at: DateTime::now(),
        }
    }

    fn severity_word(&self) -> &'static str {
        match self.severity {
            NotificationSeverity::Critical => "Critical",
            NotificationSeverity::Warning => "Warning",
            NotificationSeverity::Ok => "Resolved",
            NotificationSeverity::Info => "Info",
        }
    }

    fn subject(&self) -> String {
        if self.organization_name.is_empty() || self.kind == "test" {
            format!("[Config Guardian] {}", self.title)
        } else {
            format!(
                "[Config Guardian] {} · {}",
                self.title, self.organization_name
            )
        }
    }
}

/// `&`, `<` and `>` escaped, as Slack's mrkdwn requires.
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// A Slack incoming-webhook message.
pub fn slack_payload(message: &AlertMessage) -> Value {
    let icon = match message.severity {
        NotificationSeverity::Critical => ":red_circle:",
        NotificationSeverity::Warning => ":large_orange_circle:",
        NotificationSeverity::Ok => ":large_green_circle:",
        NotificationSeverity::Info => ":large_blue_circle:",
    };
    let mut blocks = vec![
        json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format!("{icon} *{}*\n{}", slack_escape(&message.title), slack_escape(&message.body)),
            },
        }),
        json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": format!("{} · {} · Config Guardian", slack_escape(&message.organization_name), message.severity_word()),
            }],
        }),
    ];
    if let Some(link) = &message.link {
        blocks.push(json!({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": { "type": "plain_text", "text": "Open in Config Guardian" },
                "url": link,
            }],
        }));
    }
    json!({ "text": message.subject(), "blocks": blocks })
}

/// A Microsoft Teams Workflows webhook message: one Adaptive Card.
pub fn teams_payload(message: &AlertMessage) -> Value {
    let color = match message.severity {
        NotificationSeverity::Critical => "Attention",
        NotificationSeverity::Warning => "Warning",
        NotificationSeverity::Ok => "Good",
        NotificationSeverity::Info => "Default",
    };
    let mut card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            { "type": "TextBlock", "text": message.title, "weight": "Bolder", "size": "Medium", "color": color, "wrap": true },
            { "type": "TextBlock", "text": message.body, "wrap": true },
            {
                "type": "TextBlock",
                "text": format!("{} · {} · Config Guardian", message.organization_name, message.severity_word()),
                "isSubtle": true, "spacing": "Small", "wrap": true,
            },
        ],
    });
    if let Some(link) = &message.link {
        card["actions"] =
            json!([{ "type": "Action.OpenUrl", "title": "Open in Config Guardian", "url": link }]);
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": card,
        }],
    })
}

/// The generic webhook's JSON body.
pub fn webhook_payload(message: &AlertMessage) -> Value {
    json!({
        "type": "config_guardian.notification",
        "id": message.id,
        "kind": message.kind,
        "severity": message.severity.as_str(),
        "title": message.title,
        "body": message.body,
        "organization": { "id": message.organization_id, "name": message.organization_name },
        "link": message.link,
        "created_at": crate::api::iso(message.created_at),
    })
}

/// `sha256=<hex>` of HMAC-SHA256 over `<timestamp>.<body>`, so a receiver can refuse a replayed request.
pub fn webhook_signature(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// An email's plain text and HTML.
pub fn email_bodies(message: &AlertMessage) -> (String, String) {
    let mut text = format!(
        "{}\n\n{}\n\n{} · {}",
        message.title,
        message.body,
        message.organization_name,
        message.severity_word()
    );
    let mut html = format!(
        "<p><strong>{}</strong></p><p>{}</p><p style=\"color:#6b7280\">{} · {}</p>",
        html_escape(&message.title),
        html_escape(&message.body),
        html_escape(&message.organization_name),
        message.severity_word()
    );
    if let Some(link) = &message.link {
        text.push_str(&format!("\n\nOpen in Config Guardian: {link}"));
        html.push_str(&format!(
            "<p><a href=\"{}\">Open in Config Guardian</a></p>",
            html_escape(link)
        ));
    }
    (text, html)
}

/// Why a send did not succeed: worth retrying, or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    Transient(String),
    Permanent(String),
}

impl SendError {
    pub fn detail(&self) -> &str {
        match self {
            Self::Transient(detail) | Self::Permanent(detail) => detail,
        }
    }
}

fn truncate(text: &str) -> String {
    let text = text.trim();
    if text.chars().count() <= MAX_DETAIL {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(MAX_DETAIL).collect::<String>())
    }
}

/// Whether an administrator may point a channel at `url`: an absolute http(s) URL with no credentials, and https
/// in production.
pub fn check_url(url: &str, environment: Environment) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url.trim())
        .map_err(|_| "The URL is not a valid absolute URL".to_string())?;
    let https = parsed.scheme() == "https";
    if !https && parsed.scheme() != "http" {
        return Err("The URL must start with https://".into());
    }
    if !https && environment == Environment::Production {
        return Err("The URL must use https in production".into());
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("The URL has no host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("The URL must not carry a username or password".into());
    }
    Ok(parsed)
}

/// The decrypted secrets one channel needs.
pub struct ChannelSecrets {
    pub url: Option<String>,
    pub signing_secret: Option<String>,
}

pub fn open_secrets(channel: &AlertChannel, vault: &Vault) -> Result<ChannelSecrets, String> {
    let open = |sealed: &Option<String>, context: &str| -> Result<Option<String>, String> {
        sealed
            .as_deref()
            .map(|s| {
                vault.decrypt_for_context(s, context).map_err(|_| {
                    "The stored URL or secret could not be decrypted. Enter it again and save."
                        .to_string()
                })
            })
            .transpose()
    };
    Ok(ChannelSecrets {
        url: open(&channel.encrypted_url, URL_CONTEXT)?,
        signing_secret: open(&channel.encrypted_signing_secret, SECRET_CONTEXT)?,
    })
}

/// Everything sending needs besides the channel and the message.
#[derive(Clone)]
pub struct Sender {
    pub store: Store,
    pub vault: Vault,
    pub settings: Arc<Settings>,
}

impl Sender {
    /// Send `message` to `channel`.
    pub async fn send(
        &self,
        channel: &AlertChannel,
        message: &AlertMessage,
    ) -> Result<(), SendError> {
        let secrets = open_secrets(channel, &self.vault).map_err(SendError::Permanent)?;
        match channel.kind {
            AlertChannelKind::Email => self.send_email(channel, message).await,
            AlertChannelKind::Slack => post(secrets.url, &slack_payload(message), None).await,
            AlertChannelKind::Teams => post(secrets.url, &teams_payload(message), None).await,
            AlertChannelKind::Webhook => {
                post(
                    secrets.url,
                    &webhook_payload(message),
                    secrets.signing_secret.as_deref(),
                )
                .await
            }
        }
    }

    async fn send_email(
        &self,
        channel: &AlertChannel,
        message: &AlertMessage,
    ) -> Result<(), SendError> {
        if channel.recipients.is_empty() {
            return Err(SendError::Permanent("The channel has no recipients".into()));
        }
        let credentials = match mail::credentials(&self.store, &self.settings, &self.vault).await {
            Ok(Ok(Some(credentials))) => credentials,
            Ok(Ok(None)) => {
                return Err(SendError::Permanent(
                    "Email is not enabled: set up the mail server in Settings first".into(),
                ));
            }
            Ok(Err(mail::Undecryptable)) => {
                return Err(SendError::Permanent(
                    "The stored SMTP password could not be decrypted".into(),
                ));
            }
            Err(_) => {
                return Err(SendError::Transient(
                    "The mail settings could not be read".into(),
                ));
            }
        };
        let (text, html) = email_bodies(message);
        let mut failures = Vec::new();
        let mut transient = false;
        for recipient in &channel.recipients {
            let outcome =
                mail::send(&credentials, recipient, &message.subject(), &text, &html).await;
            match outcome.status {
                mail::Status::Sent => {}
                mail::Status::Uncertain => {
                    // The server may have the message already; retrying could send it twice. Report it.
                    failures.push(format!("{recipient}: {}", outcome.detail));
                }
                mail::Status::Failed => {
                    transient = true;
                    failures.push(format!("{recipient}: {}", outcome.detail));
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else if transient && failures.len() == channel.recipients.len() {
            Err(SendError::Transient(truncate(&failures.join("; "))))
        } else {
            Err(SendError::Permanent(truncate(&failures.join("; "))))
        }
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("config-guardian/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("a client with a timeout builds")
}

async fn post(
    url: Option<String>,
    payload: &Value,
    signing_secret: Option<&str>,
) -> Result<(), SendError> {
    let url = url.ok_or_else(|| SendError::Permanent("The channel has no URL".into()))?;
    let body = serde_json::to_vec(payload).expect("a JSON value serializes");
    let mut request = client()
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-Config-Guardian-Event", "notification");
    if let Some(secret) = signing_secret.filter(|s| !s.is_empty()) {
        let timestamp = chrono::Utc::now().timestamp();
        request = request
            .header("X-Config-Guardian-Timestamp", timestamp.to_string())
            .header(
                "X-Config-Guardian-Signature",
                webhook_signature(secret, timestamp, &body),
            );
    }
    let response = request.body(body).send().await.map_err(|error| {
        let what = if error.is_timeout() {
            "The request timed out"
        } else if error.is_connect() {
            "The destination could not be reached"
        } else {
            "The request failed"
        };
        SendError::Transient(what.into())
    })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let text = response.text().await.unwrap_or_default();
    let detail = truncate(&format!("HTTP {}: {}", status.as_u16(), text));
    if status.as_u16() == 429 || status.is_server_error() {
        Err(SendError::Transient(detail))
    } else {
        Err(SendError::Permanent(detail))
    }
}

/// Queue the deliveries owed to the notifications of the last fifteen minutes. Returns how many were queued.
pub async fn dispatch(store: &Store, queue: &JobQueue, now: DateTime) -> Result<usize> {
    let channels: Vec<AlertChannel> = store
        .collection::<AlertChannel>()
        .find(doc! { "enabled": true })
        .await?
        .try_collect()
        .await?;
    if channels.is_empty() {
        return Ok(0);
    }
    let since = DateTime::from_millis(now.timestamp_millis() - DISPATCH_WINDOW_MS);
    let notifications: Vec<Notification> = store
        .collection::<Notification>()
        .find(doc! { "created_at": { "$gte": since }, "user_id": null })
        .sort(doc! { "created_at": 1 })
        .await?
        .try_collect()
        .await?;
    let mut queued = 0;
    for notification in &notifications {
        for channel in &channels {
            // A channel hears of what happened after it was set up, not before.
            if notification.created_at < channel.created_at || !accepts(channel, notification) {
                continue;
            }
            let delivery = AlertDelivery {
                id: ObjectId::new(),
                notification_id: notification.id,
                channel_id: channel.id,
                organization_id: notification.organization_id,
                status: AlertDeliveryStatus::Queued,
                attempts: 0,
                last_error: None,
                sent_at: None,
                created_at: now,
                updated_at: now,
            };
            match store
                .collection::<AlertDelivery>()
                .insert_one(&delivery)
                .await
            {
                Ok(_) => {}
                Err(error) if crate::capture::is_duplicate_key(&error) => continue,
                Err(error) => return Err(error.into()),
            }
            queue
                .enqueue(
                    NewJob::new(DELIVER_JOB, doc! { "delivery_id": delivery.id })
                        .key(format!("alert-delivery:{}", delivery.id.to_hex()))
                        .max_attempts(DELIVERY_ATTEMPTS),
                )
                .await?;
            queued += 1;
        }
    }
    Ok(queued)
}

async fn record_channel_outcome(
    store: &Store,
    channel_id: ObjectId,
    result: &Result<(), SendError>,
) -> Result<()> {
    let now = DateTime::now();
    store
        .collection::<AlertChannel>()
        .update_one(
            doc! { "_id": channel_id },
            doc! { "$set": {
                "last_delivery_at": now,
                "last_delivery_ok": result.is_ok(),
                "last_delivery_detail": result.as_ref().err().map(|e| e.detail().to_string()),
            } },
        )
        .await?;
    Ok(())
}

async fn finish(
    store: &Store,
    delivery: &AlertDelivery,
    attempts: i64,
    result: &Result<(), SendError>,
) -> Result<()> {
    let now = DateTime::now();
    let set = match result {
        Ok(()) => {
            doc! { "status": AlertDeliveryStatus::Sent.as_str(), "sent_at": now, "last_error": null, "attempts": attempts, "updated_at": now }
        }
        Err(error) => {
            doc! { "status": AlertDeliveryStatus::Failed.as_str(), "last_error": error.detail(), "attempts": attempts, "updated_at": now }
        }
    };
    store
        .collection::<AlertDelivery>()
        .update_one(doc! { "_id": delivery.id }, doc! { "$set": set })
        .await?;
    Ok(())
}

/// Send one queued delivery. `Err` asks the queue to try again later.
pub async fn deliver(
    sender: &Sender,
    delivery_id: ObjectId,
    attempt: i32,
    last_attempt: bool,
) -> Result<(), HandlerError> {
    let store = &sender.store;
    let db = |e: mongodb::error::Error| HandlerError::new(e.to_string());
    let Some(delivery) = store
        .collection::<AlertDelivery>()
        .find_one(doc! { "_id": delivery_id })
        .await
        .map_err(db)?
    else {
        return Ok(());
    };
    if delivery.status != AlertDeliveryStatus::Queued {
        return Ok(());
    }
    let attempts = i64::from(attempt);
    let fail_now = |detail: &str| Err::<(), _>(SendError::Permanent(detail.into()));
    let Some(notification) = store
        .collection::<Notification>()
        .find_one(doc! { "_id": delivery.notification_id })
        .await
        .map_err(db)?
    else {
        finish(
            store,
            &delivery,
            attempts,
            &fail_now("The notification no longer exists"),
        )
        .await
        .map_err(|e| HandlerError::new(e.to_string()))?;
        return Ok(());
    };
    let channel = store
        .collection::<AlertChannel>()
        .find_one(doc! { "_id": delivery.channel_id })
        .await
        .map_err(db)?;
    let Some(channel) = channel.filter(|c| c.enabled) else {
        finish(
            store,
            &delivery,
            attempts,
            &fail_now("The channel was removed or turned off"),
        )
        .await
        .map_err(|e| HandlerError::new(e.to_string()))?;
        return Ok(());
    };
    let organization_name = store
        .collection::<Organization>()
        .find_one(doc! { "_id": notification.organization_id })
        .await
        .map_err(db)?
        .map(|o| o.name)
        .unwrap_or_default();
    let base_url = sender.settings.public_base_url();
    let message = AlertMessage::of(&notification, &organization_name, base_url.as_deref());
    let result = sender.send(&channel, &message).await;
    let internal = |e: anyhow::Error| HandlerError::new(e.to_string());
    match &result {
        Err(SendError::Transient(detail)) if !last_attempt => {
            store
                .collection::<AlertDelivery>()
                .update_one(
                    doc! { "_id": delivery.id },
                    doc! { "$set": { "attempts": attempts, "last_error": detail, "updated_at": DateTime::now() } },
                )
                .await
                .map_err(db)?;
            Err(HandlerError::new(detail.clone()))
        }
        _ => {
            finish(store, &delivery, attempts, &result)
                .await
                .map_err(internal)?;
            record_channel_outcome(store, channel.id, &result)
                .await
                .map_err(internal)?;
            if let Err(error) = &result {
                tracing::warn!(channel = %channel.id, delivery = %delivery.id, detail = error.detail(), "alert delivery failed");
            }
            Ok(())
        }
    }
}

pub fn dispatch_handler(store: Store, queue: JobQueue) -> Handler {
    Arc::new(move |_job, _cancel| {
        let (store, queue) = (store.clone(), queue.clone());
        async move {
            dispatch(&store, &queue, DateTime::now())
                .await
                .map(|_| ())
                .map_err(|e| HandlerError::new(e.to_string()))
        }
        .boxed()
    })
}

pub fn deliver_handler(sender: Sender) -> Handler {
    Arc::new(move |job, _cancel| {
        let sender = sender.clone();
        async move {
            let Ok(id) = job.payload.get_object_id("delivery_id") else {
                return Ok(());
            };
            deliver(&sender, id, job.attempts, job.attempts >= job.max_attempts).await
        }
        .boxed()
    })
}

/// One safety-net row worth telling someone about.
#[derive(Debug, Clone, PartialEq)]
pub struct SafetyAlert {
    pub kind: NotificationKind,
    pub severity: NotificationSeverity,
    pub title: String,
    pub body: String,
    pub dedupe_key: String,
}

/// The safety-net rows of one organization that are not `ok`, as notifications. Each is keyed by what caused it
/// (the snapshot, the reconciliation run, the bad signature, the token's last check), so a problem is announced
/// once, and a new occurrence is announced again.
pub fn safety_alerts(
    organization: &Organization,
    rows: &[Value],
    snapshot: Option<ObjectId>,
    reconciliation: Option<ObjectId>,
) -> Vec<SafetyAlert> {
    let id = |id: Option<ObjectId>| id.map_or_else(|| "none".to_string(), |id| id.to_hex());
    rows.iter()
        .filter_map(|row| {
            let key = row["key"].as_str()?;
            let status = row["status"].as_str()?;
            if status == "ok" {
                return None;
            }
            let label = row["label"].as_str().unwrap_or_default().to_string();
            let detail = row["detail"].as_str().unwrap_or("—");
            let (kind, cause) = match key {
                "backup" => (NotificationKind::Snapshot, id(snapshot)),
                "webhook" => {
                    let cause = if organization.webhook_last_signature_valid == Some(false) {
                        format!(
                            "signature:{}",
                            organization
                                .webhook_last_received_at
                                .map_or(0, |at| at.timestamp_millis())
                        )
                    } else {
                        "unconfigured".into()
                    };
                    (NotificationKind::Webhook, cause)
                }
                "reconciliation" => (NotificationKind::Reconciliation, id(reconciliation)),
                "credential" => (
                    NotificationKind::Credential,
                    organization.credential_verified_at.map_or_else(
                        || "never".to_string(),
                        |at| at.timestamp_millis().to_string(),
                    ),
                ),
                _ => return None,
            };
            // Labels that carry a count or a duration change while the cause stays the same.
            let stable = if label.chars().any(|c| c.is_ascii_digit()) {
                ""
            } else {
                label.as_str()
            };
            let body = if detail == "—" {
                format!("{} in {}.", label, organization.name)
            } else {
                format!("{} in {} ({}).", label, organization.name, detail)
            };
            Some(SafetyAlert {
                kind,
                severity: if status == "crit" {
                    NotificationSeverity::Critical
                } else {
                    NotificationSeverity::Warning
                },
                title: label.clone(),
                body,
                dedupe_key: format!("safety:{key}:{cause}:{stable}"),
            })
        })
        .collect()
}

/// Emit the safety-net notifications of every organization that is not disabled.
pub async fn watch(store: &Store) -> Result<usize> {
    let organizations: Vec<Organization> = store
        .collection::<Organization>()
        .find(doc! { "status": { "$ne": OrganizationStatus::Disabled.as_str() } })
        .await?
        .try_collect()
        .await?;
    let mut emitted = 0;
    for organization in &organizations {
        let snapshot = crate::api::overview::latest_snapshot(store, organization.id, false)
            .await
            .map_err(|_| anyhow!("reading the latest snapshot failed"))?;
        let reconciliation = crate::api::overview::latest_snapshot(store, organization.id, true)
            .await
            .map_err(|_| anyhow!("reading the latest reconciliation failed"))?;
        let rows = crate::api::overview::safety_net(
            organization,
            snapshot.as_ref(),
            reconciliation.as_ref(),
            DateTime::now().timestamp_millis() * 1000,
        );
        for alert in safety_alerts(
            organization,
            &rows,
            snapshot.as_ref().map(|s| s.id),
            reconciliation.as_ref().map(|s| s.id),
        ) {
            let created = notifications::emit(
                store,
                Emit {
                    organization_id: organization.id,
                    user_id: None,
                    kind: alert.kind,
                    severity: alert.severity,
                    title: alert.title,
                    body: alert.body,
                    target: NotificationTarget::Overview,
                    target_params: Vec::new(),
                    dedupe_key: Some(alert.dedupe_key),
                },
            )
            .await
            .context("emitting a safety-net notification")?;
            emitted += usize::from(created.is_some());
        }
    }
    Ok(emitted)
}

pub fn watch_handler(store: Store) -> Handler {
    Arc::new(move |_job, _cancel| {
        let store = store.clone();
        async move {
            watch(&store)
                .await
                .map(|_| ())
                .map_err(|e| HandlerError::new(e.to_string()))
        }
        .boxed()
    })
}

/// What changed in a change's impact flag with one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactTransition {
    /// First flagged, or flagged with more confidence than before.
    Flagged {
        likely: bool,
    },
    Recovered,
    /// The flag was taken back: what raised it is not held against the change.
    Withdrawn,
}

/// Announce an impact transition once per change: the first site to flag a change (or to raise it to likely)
/// speaks for the change, and the first recovery after a flag says it ended.
pub async fn notify_impact(
    store: &Store,
    organization_id: ObjectId,
    group: &guardian_store::documents::webhook::AuditChangeGroup,
    site_name: &str,
    transition: ImpactTransition,
) -> Result<()> {
    let actor = group
        .actor
        .as_deref()
        .filter(|a| !a.is_empty())
        .unwrap_or("someone");
    let objects = describe_objects(group);
    let (severity, title, body, key) = match transition {
        ImpactTransition::Flagged { likely } => (
            if likely {
                NotificationSeverity::Critical
            } else {
                NotificationSeverity::Warning
            },
            if likely {
                "A change likely caused impact".to_string()
            } else {
                "A change may have caused impact".to_string()
            },
            format!("{site_name} degraded after {actor} changed {objects}."),
            format!(
                "impact:{}:{}",
                group.id.to_hex(),
                if likely { "likely" } else { "possibly" }
            ),
        ),
        ImpactTransition::Recovered => (
            NotificationSeverity::Ok,
            "Impact recovered".to_string(),
            format!("{site_name} recovered after the change {actor} made to {objects}."),
            format!("impact:{}:recovered", group.id.to_hex()),
        ),
        ImpactTransition::Withdrawn => (
            NotificationSeverity::Ok,
            "Impact flag withdrawn".to_string(),
            format!(
                "What degraded at {site_name} is not held against the change {actor} made to {objects}."
            ),
            format!("impact:{}:withdrawn", group.id.to_hex()),
        ),
    };
    notifications::emit(
        store,
        Emit {
            organization_id,
            user_id: None,
            kind: NotificationKind::Impact,
            severity,
            title,
            body,
            target: NotificationTarget::Impact,
            target_params: vec![("change_group", group.id.to_hex())],
            dedupe_key: Some(key),
        },
    )
    .await?;
    Ok(())
}

/// "the WLAN Guest", "3 objects (WLAN Guest, …)".
pub(crate) fn describe_objects(
    group: &guardian_store::documents::webhook::AuditChangeGroup,
) -> String {
    let named = |o: &guardian_store::documents::webhook::ChangedObjectRef| {
        let kind = o.object_type.replace('_', " ");
        if o.object_name.is_empty() {
            kind
        } else {
            format!("{kind} {}", o.object_name)
        }
    };
    match group.changed_objects.as_slice() {
        [] => "the configuration".into(),
        [only] => format!("the {}", named(only)),
        [first, rest @ ..] => format!(
            "{} objects ({}, and {} more)",
            rest.len() + 1,
            named(first),
            rest.len()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_store::documents::alert::AlertChannelKind;

    fn notification(severity: NotificationSeverity, kind: NotificationKind) -> Notification {
        Notification {
            id: ObjectId::new(),
            created_at: DateTime::now(),
            updated_at: DateTime::now(),
            organization_id: ObjectId::new(),
            user_id: None,
            kind,
            severity,
            title: "Restore failed".into(),
            body: "Mist <refused> & stopped".into(),
            target: NotificationTarget::Restore,
            target_params: [("operation".to_string(), "abc".to_string())]
                .into_iter()
                .collect(),
            mandatory: true,
            read_by: Vec::new(),
            dedupe_key: None,
        }
    }

    fn channel(minimum: AlertMinimumSeverity) -> AlertChannel {
        AlertChannel {
            id: ObjectId::new(),
            name: "ops".into(),
            kind: AlertChannelKind::Slack,
            enabled: true,
            recipients: Vec::new(),
            encrypted_url: None,
            url_host: String::new(),
            encrypted_signing_secret: None,
            minimum_severity: minimum,
            kinds: Vec::new(),
            organization_ids: Vec::new(),
            created_by: None,
            last_delivery_at: None,
            last_delivery_ok: None,
            last_delivery_detail: None,
            created_at: DateTime::now(),
            updated_at: DateTime::now(),
        }
    }

    #[test]
    fn a_channel_takes_what_is_severe_enough_and_in_its_filters() {
        let warn = channel(AlertMinimumSeverity::Warning);
        assert!(accepts(
            &warn,
            &notification(NotificationSeverity::Critical, NotificationKind::Restore)
        ));
        assert!(accepts(
            &warn,
            &notification(NotificationSeverity::Ok, NotificationKind::Impact)
        ));
        assert!(!accepts(
            &warn,
            &notification(NotificationSeverity::Info, NotificationKind::Restore)
        ));
        let crit = channel(AlertMinimumSeverity::Critical);
        assert!(!accepts(
            &crit,
            &notification(NotificationSeverity::Warning, NotificationKind::Restore)
        ));

        let mut impact_only = channel(AlertMinimumSeverity::Info);
        impact_only.kinds = vec!["impact".into()];
        assert!(!accepts(
            &impact_only,
            &notification(NotificationSeverity::Critical, NotificationKind::Restore)
        ));
        assert!(accepts(
            &impact_only,
            &notification(NotificationSeverity::Info, NotificationKind::Impact)
        ));

        let personal = Notification {
            user_id: Some(ObjectId::new()),
            ..notification(NotificationSeverity::Critical, NotificationKind::Restore)
        };
        assert!(!accepts(&warn, &personal));

        let mut one_org = channel(AlertMinimumSeverity::Info);
        let n = notification(NotificationSeverity::Critical, NotificationKind::Restore);
        one_org.organization_ids = vec![ObjectId::new()];
        assert!(!accepts(&one_org, &n));
        one_org.organization_ids.push(n.organization_id);
        assert!(accepts(&one_org, &n));

        let mut off = channel(AlertMinimumSeverity::Info);
        off.enabled = false;
        assert!(!accepts(&off, &n));
    }

    #[test]
    fn notifications_open_the_page_of_what_they_name() {
        let p = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        let app_path =
            |t, v: Vec<(String, String)>| super::app_path(t, v.iter().map(|(a, b)| (a, b)));
        assert_eq!(
            app_path(NotificationTarget::Restore, p("operation", "op1")),
            "/restores/op1"
        );
        assert_eq!(app_path(NotificationTarget::Restore, vec![]), "/restores");
        assert_eq!(
            app_path(NotificationTarget::Impact, p("change_group", "g1")),
            "/impact/g1"
        );
        assert_eq!(
            app_path(NotificationTarget::Changes, p("change_group", "g1")),
            "/changes/g1"
        );
        assert_eq!(
            app_path(NotificationTarget::History, vec![]),
            "/configuration"
        );
        assert_eq!(
            app_path(NotificationTarget::Settings, p("tab", "alerts")),
            "/settings/alerts"
        );
        assert_eq!(app_path(NotificationTarget::Overview, p("x", "y")), "/");
    }

    #[test]
    fn messages_escape_what_each_format_needs() {
        let n = notification(NotificationSeverity::Critical, NotificationKind::Restore);
        let message = AlertMessage::of(&n, "Lab", Some("https://guardian.example/"));
        assert_eq!(
            message.link.as_deref(),
            Some("https://guardian.example/restores/abc")
        );
        let slack = slack_payload(&message);
        let text = slack["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(
            text.contains("Mist &lt;refused&gt; &amp; stopped"),
            "{text}"
        );
        assert_eq!(
            slack["blocks"][2]["elements"][0]["url"],
            "https://guardian.example/restores/abc"
        );
        assert_eq!(slack["text"], "[Config Guardian] Restore failed · Lab");
        let teams = teams_payload(&message);
        let card = &teams["attachments"][0]["content"];
        assert_eq!(card["body"][0]["color"], "Attention");
        assert_eq!(card["body"][1]["text"], "Mist <refused> & stopped");
        assert_eq!(
            card["actions"][0]["url"],
            "https://guardian.example/restores/abc"
        );
        let hook = webhook_payload(&message);
        assert_eq!(hook["severity"], "crit");
        assert_eq!(hook["organization"]["name"], "Lab");
        let (text, html) = email_bodies(&message);
        assert!(text.contains("Open in Config Guardian: https://guardian.example/restores/abc"));
        assert!(html.contains("Mist &lt;refused&gt; &amp; stopped"));

        let unlinked = AlertMessage::of(&n, "Lab", None);
        assert!(slack_payload(&unlinked)["blocks"].as_array().unwrap().len() == 2);
        assert!(
            teams_payload(&unlinked)["attachments"][0]["content"]
                .get("actions")
                .is_none()
        );
    }

    #[test]
    fn the_signature_covers_the_timestamp_and_the_body() {
        // python3: hmac.new(b"secret", b'1700000000.{"a":1}', hashlib.sha256).hexdigest()
        assert_eq!(
            webhook_signature("secret", 1_700_000_000, br#"{"a":1}"#),
            "sha256=49f24e537407743fa4a0242bb63b94b9a47ee99cbbe071ccd8a22550ae411686"
        );
        assert_ne!(
            webhook_signature("secret", 1_700_000_000, br#"{"a":1}"#),
            webhook_signature("secret", 1_700_000_001, br#"{"a":1}"#)
        );
        assert!(webhook_signature("secret", 1, b"x").starts_with("sha256="));
        assert_eq!(webhook_signature("secret", 1, b"x").len(), 7 + 64);
    }

    #[test]
    fn channel_urls_must_be_safe_to_call() {
        assert!(
            check_url(
                "https://hooks.slack.com/services/T/B/x",
                Environment::Production
            )
            .is_ok()
        );
        assert!(check_url("http://10.0.0.5:8080/hook", Environment::Development).is_ok());
        assert!(check_url("http://10.0.0.5:8080/hook", Environment::Production).is_err());
        assert!(check_url("ftp://example.com/x", Environment::Development).is_err());
        assert!(check_url("https://user:pass@example.com/x", Environment::Development).is_err());
        assert!(check_url("not a url", Environment::Development).is_err());
    }

    fn organization() -> Organization {
        let mut org: Organization = bson::from_document(doc! {
            "_id": ObjectId::new(),
            "mist_org_id": "m",
            "name": "Lab",
            "encrypted_service_token": "x",
            "service_token_last_four": "abcd",
            "credential_verified_at": null,
            "credential_error": null,
            "encrypted_webhook_secret": null,
            "webhook_secret_last_four": null,
            "webhook_secret_rotated_at": null,
            "webhook_last_received_at": null,
            "webhook_last_signature_valid": null,
            "initial_snapshot_completed_at": null,
        })
        .expect("a minimal organization decodes");
        org.credential_verified_at = Some(DateTime::from_millis(1_000));
        org
    }

    #[test]
    fn safety_alerts_are_keyed_by_their_cause() {
        let org = organization();
        let snap = ObjectId::new();
        let recon = ObjectId::new();
        let rows = vec![
            json!({ "key": "backup", "label": "Backup 2 d behind", "status": "warn", "detail": "Dec 5, 02:00" }),
            json!({ "key": "webhook", "label": "Webhook not configured", "status": "warn", "detail": "x" }),
            json!({ "key": "reconciliation", "label": "Reconciliation on schedule", "status": "ok", "detail": "daily" }),
            json!({ "key": "credential", "label": "Token not verified", "status": "crit", "detail": "—" }),
        ];
        let alerts = safety_alerts(&org, &rows, Some(snap), Some(recon));
        assert_eq!(alerts.len(), 3);
        assert_eq!(alerts[0].kind, NotificationKind::Snapshot);
        assert_eq!(
            alerts[0].dedupe_key,
            format!("safety:backup:{}:", snap.to_hex())
        );
        assert_eq!(alerts[0].body, "Backup 2 d behind in Lab (Dec 5, 02:00).");
        assert_eq!(
            alerts[1].dedupe_key,
            "safety:webhook:unconfigured:Webhook not configured"
        );
        assert_eq!(alerts[2].severity, NotificationSeverity::Critical);
        assert_eq!(
            alerts[2].dedupe_key,
            "safety:credential:1000:Token not verified"
        );
        assert_eq!(alerts[2].body, "Token not verified in Lab.");

        // The same stale backup an hour later is the same alert.
        let later = vec![
            json!({ "key": "backup", "label": "Backup 2 d 1 h behind", "status": "warn", "detail": "Dec 5, 02:00" }),
        ];
        assert_eq!(
            safety_alerts(&org, &later, Some(snap), None)[0].dedupe_key,
            alerts[0].dedupe_key
        );
    }

    #[test]
    fn impact_is_announced_on_a_first_flag_a_raise_and_a_recovery() {
        use crate::outage_evaluation::{Flag, impact_transition};
        use guardian_core::outage_verdict::Grade;
        let at = Some(DateTime::from_millis(1));
        let none = Flag {
            grade: None,
            at: None,
            recovered_at: None,
        };
        let possibly = Flag {
            grade: Some(Grade::Possibly),
            at,
            recovered_at: None,
        };
        let likely = Flag {
            grade: Some(Grade::Likely),
            at,
            recovered_at: None,
        };
        let recovered = Flag {
            recovered_at: at,
            ..likely
        };
        assert_eq!(
            impact_transition(none, possibly),
            Some(ImpactTransition::Flagged { likely: false })
        );
        assert_eq!(
            impact_transition(none, likely),
            Some(ImpactTransition::Flagged { likely: true })
        );
        assert_eq!(
            impact_transition(possibly, likely),
            Some(ImpactTransition::Flagged { likely: true })
        );
        assert_eq!(impact_transition(likely, likely), None);
        assert_eq!(
            impact_transition(likely, recovered),
            Some(ImpactTransition::Recovered)
        );
        assert_eq!(impact_transition(recovered, recovered), None);
        assert_eq!(impact_transition(none, none), None);
    }
}
