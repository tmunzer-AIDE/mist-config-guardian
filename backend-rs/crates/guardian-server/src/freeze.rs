//! Change freeze windows.
//!
//! An administrator declares a period during which nothing should change, for some organizations or for all of
//! them. `freeze.watch` (every minute) reads the changes Guardian recorded since it last looked and raises a
//! critical notification for each one made inside a freeze, naming who made it; the alert channels carry it on.
//!
//! A change counts once Guardian has captured what it changed: an audit event that touches nothing Guardian backs
//! up (a sign-in, say) is not a change to the configuration. Capture can trail the event, so a change seen without
//! its objects is looked at again for a quarter of an hour before it is let go.
//!
//! Nothing here stops a change: Guardian does not sit between an administrator and Mist. A freeze is watched, not
//! enforced.

use crate::alerts::describe_objects;
use crate::notifications::{self, Emit};
use anyhow::{Context, Result};
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use futures_util::{FutureExt, TryStreamExt};
use guardian_jobs::{Handler, HandlerError};
use guardian_store::Store;
use guardian_store::documents::freeze::FreezeWindow;
use guardian_store::documents::notification::{
    NotificationKind, NotificationSeverity, NotificationTarget,
};
use guardian_store::documents::webhook::{AuditChangeGroup, ChangeSource};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub const WATCH_JOB: &str = "freeze.watch";
pub const WATCH_EVERY: Duration = Duration::from_secs(60);

/// How long after a freeze ends a change made inside it is still announced: a webhook can arrive late, and the
/// nightly reconciliation finds what no webhook told.
const LATE_MS: i64 = 24 * 60 * 60 * 1000;
/// A change is left this long before it is read, so that its objects are captured.
const SETTLE_MS: i64 = 30 * 1000;
/// How long a change without captured objects is looked at again.
const PENDING_MS: i64 = 15 * 60 * 1000;
/// More changes than this from one read of one organization are told in one notification.
const SEPARATE_NOTIFICATIONS: usize = 3;
const MAX_PENDING: usize = 500;
const MAX_CHANGES_PER_READ: i64 = 2000;

/// Where a freeze stands at an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Scheduled,
    Active,
    Ended,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Scheduled => "scheduled",
            Phase::Active => "active",
            Phase::Ended => "ended",
        }
    }
}

pub fn phase(window: &FreezeWindow, now: DateTime) -> Phase {
    if now < window.starts_at {
        Phase::Scheduled
    } else if now < window.ends_at {
        Phase::Active
    } else {
        Phase::Ended
    }
}

/// When a change was made, as the change list tells it.
pub fn changed_at(group: &AuditChangeGroup) -> DateTime {
    group.occurred_at.unwrap_or(group.created_at)
}

/// The filter for the changes a freeze counts: made inside it, in an organization it covers, with something
/// Guardian captured.
pub fn changes_filter(window: &FreezeWindow) -> bson::Document {
    let mut filter = doc! {
        "changed_objects.0": { "$exists": true },
        "$or": [
            { "occurred_at": { "$gte": window.starts_at, "$lt": window.ends_at } },
            { "occurred_at": null, "created_at": { "$gte": window.starts_at, "$lt": window.ends_at } },
        ],
    };
    if !window.organization_ids.is_empty() {
        filter.insert(
            "organization_id",
            doc! { "$in": window.organization_ids.clone() },
        );
    }
    filter
}

fn until(at: DateTime) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(at.timestamp_millis())
        .map_or_else(String::new, |at| {
            at.format("%-d %b %Y %H:%M UTC").to_string()
        })
}

fn actor(group: &AuditChangeGroup) -> &str {
    group
        .actor
        .as_deref()
        .filter(|a| !a.is_empty())
        .unwrap_or("Someone")
}

/// "Ada changed the wlan Guest", "Ada restored the wlan Guest through Guardian".
fn sentence(group: &AuditChangeGroup) -> String {
    let objects = describe_objects(group);
    match group.source {
        ChangeSource::Restore => {
            format!("{} restored {objects} through Guardian", actor(group))
        }
        ChangeSource::Reconcile | ChangeSource::Snapshot => {
            format!("A change to {objects}, which no audit event announced, was found")
        }
        ChangeSource::Webhook => format!("{} changed {objects}", actor(group)),
    }
}

/// One notification the watch raises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub title: String,
    pub body: String,
    /// The change the notification opens; `None` opens the change list.
    pub change: Option<ObjectId>,
    pub dedupe_key: String,
}

/// What to say about the changes one read found in one organization during a freeze, oldest first: each one on its
/// own, or all in one notification when there are many.
pub fn announcements(window: &FreezeWindow, changes: &[&AuditChangeGroup]) -> Vec<Announcement> {
    let frozen = format!(
        "during the freeze \"{}\", which runs until {}",
        window.name,
        until(window.ends_at)
    );
    if changes.len() <= SEPARATE_NOTIFICATIONS {
        return changes
            .iter()
            .map(|group| Announcement {
                title: "Change during a freeze".into(),
                body: format!("{} {frozen}.", sentence(group)),
                change: Some(group.id),
                dedupe_key: format!("freeze:{}:{}", window.id.to_hex(), group.id.to_hex()),
            })
            .collect();
    }
    let mut actors: Vec<&str> = Vec::new();
    for group in changes {
        let name = actor(group);
        if group.source == ChangeSource::Webhook && !actors.contains(&name) {
            actors.push(name);
        }
    }
    let by = match actors.as_slice() {
        [] => String::new(),
        [one] => format!(" by {one}"),
        [one, two] => format!(" by {one} and {two}"),
        [one, two, rest @ ..] => format!(" by {one}, {two} and {} more", rest.len()),
    };
    vec![Announcement {
        title: format!("{} changes during a freeze", changes.len()),
        body: format!(
            "{} changes were made{by} {frozen}. The first: {}.",
            changes.len(),
            sentence(changes[0])
        ),
        change: None,
        dedupe_key: format!(
            "freeze:{}:{}:many",
            window.id.to_hex(),
            changes[0].id.to_hex()
        ),
    }]
}

/// What one read of one freeze decided.
#[derive(Debug, Default)]
struct Read<'a> {
    /// The changes to announce, by organization, oldest first.
    announce: BTreeMap<ObjectId, Vec<&'a AuditChangeGroup>>,
    /// The changes to look at again.
    pending: Vec<ObjectId>,
}

/// Sort the changes a read loaded: inside the freeze with their objects are announced, inside it without them wait
/// while they are recent, and the rest are let go.
fn sort<'a>(window: &FreezeWindow, changes: &'a [AuditChangeGroup], now: DateTime) -> Read<'a> {
    let mut read = Read::default();
    for group in changes {
        if !window.covers(group.organization_id) || !window.holds(changed_at(group)) {
            continue;
        }
        if !group.changed_objects.is_empty() {
            read.announce
                .entry(group.organization_id)
                .or_default()
                .push(group);
        } else if now.timestamp_millis() - group.created_at.timestamp_millis() < PENDING_MS
            && read.pending.len() < MAX_PENDING
        {
            read.pending.push(group.id);
        }
    }
    read
}

/// Read the changes recorded since one freeze was last looked at and announce those made inside it. Returns how
/// many notifications were raised.
async fn watch_window(store: &Store, window: &FreezeWindow, now: DateTime) -> Result<usize> {
    let through = DateTime::from_millis(now.timestamp_millis() - SETTLE_MS);
    let from = window
        .checked_through
        .unwrap_or(window.starts_at)
        .max(DateTime::from_millis(now.timestamp_millis() - LATE_MS));
    if through <= from {
        return Ok(0);
    }
    let mut filter = doc! { "$or": [
        { "created_at": { "$gte": from, "$lt": through } },
        { "_id": { "$in": window.pending.clone() } },
    ] };
    if !window.organization_ids.is_empty() {
        filter.insert(
            "organization_id",
            doc! { "$in": window.organization_ids.clone() },
        );
    }
    let changes: Vec<AuditChangeGroup> = store
        .collection::<AuditChangeGroup>()
        .find(filter)
        .sort(doc! { "created_at": 1 })
        .limit(MAX_CHANGES_PER_READ)
        .await?
        .try_collect()
        .await
        .context("reading the changes made during a freeze")?;
    // A read cut short by the limit resumes where it stopped.
    let through = if i64::try_from(changes.len()).unwrap_or(i64::MAX) >= MAX_CHANGES_PER_READ {
        changes.last().map_or(through, |last| last.created_at)
    } else {
        through
    };
    let read = sort(window, &changes, now);

    let mut raised = 0;
    for (organization_id, changes) in &read.announce {
        for announcement in announcements(window, changes) {
            let created = notifications::emit(
                store,
                Emit {
                    organization_id: *organization_id,
                    user_id: None,
                    kind: NotificationKind::Freeze,
                    severity: NotificationSeverity::Critical,
                    title: announcement.title,
                    body: announcement.body,
                    target: NotificationTarget::Changes,
                    target_params: announcement
                        .change
                        .map(|id| ("change_group", id.to_hex()))
                        .into_iter()
                        .collect(),
                    dedupe_key: Some(announcement.dedupe_key),
                },
            )
            .await
            .context("raising a freeze notification")?;
            raised += usize::from(created.is_some());
        }
    }
    store
        .collection::<FreezeWindow>()
        .update_one(
            doc! { "_id": window.id },
            doc! { "$set": { "checked_through": through, "pending": read.pending } },
        )
        .await
        .context("recording how far a freeze was read")?;
    Ok(raised)
}

/// Look at every freeze that is running, or ended less than a day ago.
pub async fn watch(store: &Store) -> Result<usize> {
    watch_at(store, DateTime::now()).await
}

/// `watch`, at a given instant.
pub async fn watch_at(store: &Store, now: DateTime) -> Result<usize> {
    let windows: Vec<FreezeWindow> = store
        .collection::<FreezeWindow>()
        .find(doc! {
            "starts_at": { "$lte": now },
            "ends_at": { "$gt": DateTime::from_millis(now.timestamp_millis() - LATE_MS) },
        })
        .await?
        .try_collect()
        .await
        .context("reading the freeze windows")?;
    let mut raised = 0;
    for window in &windows {
        raised += watch_window(store, window, now).await?;
    }
    Ok(raised)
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

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_store::documents::webhook::ChangedObjectRef;

    fn at(minutes: i64) -> DateTime {
        DateTime::from_millis(1_798_000_000_000 + minutes * 60_000)
    }

    fn window() -> FreezeWindow {
        FreezeWindow {
            id: ObjectId::from_bytes([1; 12]),
            name: "Year end".into(),
            note: String::new(),
            starts_at: at(0),
            ends_at: at(600),
            organization_ids: Vec::new(),
            checked_through: None,
            pending: Vec::new(),
            created_by: None,
            created_at: at(-10),
            updated_at: at(-10),
        }
    }

    fn change(id: u8, minute: i64, actor: Option<&str>, objects: &[&str]) -> AuditChangeGroup {
        let mut group: AuditChangeGroup = bson::from_document(doc! {
            "_id": ObjectId::from_bytes([id; 12]),
            "created_at": at(minute),
            "updated_at": at(minute),
            "organization_id": ObjectId::from_bytes([9; 12]),
            "audit_id": format!("audit-{id}"),
            "actor": actor,
            "occurred_at": at(minute),
        })
        .unwrap();
        group.changed_objects = objects
            .iter()
            .map(|name| ChangedObjectRef {
                logical_object_id: ObjectId::new(),
                object_type: "wlans".into(),
                object_name: (*name).into(),
                scope: "org".into(),
                site_mist_id: None,
                event: "updated".into(),
                before_version_id: None,
                after_version_id: None,
                before_version: None,
                after_version: None,
                changed_fields: Vec::new(),
            })
            .collect();
        group
    }

    #[test]
    fn a_freeze_is_scheduled_then_active_then_ended() {
        let window = window();
        assert_eq!(phase(&window, at(-1)), Phase::Scheduled);
        assert_eq!(phase(&window, at(0)), Phase::Active);
        assert_eq!(phase(&window, at(599)), Phase::Active);
        assert_eq!(phase(&window, at(600)), Phase::Ended);
        assert!(window.holds(at(0)) && !window.holds(at(600)));
    }

    #[test]
    fn a_few_changes_are_told_one_by_one_with_who_made_them() {
        let window = window();
        let made = change(2, 5, Some("ada@example.net"), &["Guest"]);
        let mut restored = change(3, 6, Some("The operator"), &["Guest", "Corp"]);
        restored.source = ChangeSource::Restore;
        let mut found = change(4, 7, None, &["Guest"]);
        found.source = ChangeSource::Reconcile;
        let told = announcements(&window, &[&made, &restored, &found]);
        assert_eq!(told.len(), 3);
        assert_eq!(told[0].title, "Change during a freeze");
        assert_eq!(
            told[0].body,
            format!(
                "ada@example.net changed the wlans Guest during the freeze \"Year end\", which runs until {}.",
                until(at(600))
            )
        );
        assert_eq!(told[0].change, Some(made.id));
        assert_eq!(
            told[0].dedupe_key,
            format!("freeze:{}:{}", window.id.to_hex(), made.id.to_hex())
        );
        assert!(
            told[1].body.starts_with(
                "The operator restored 2 objects (wlans Guest, and 1 more) through Guardian during"
            ),
            "{}",
            told[1].body
        );
        assert!(
            told[2].body.starts_with(
                "A change to the wlans Guest, which no audit event announced, was found during the freeze"
            ),
            "{}",
            told[2].body
        );
    }

    #[test]
    fn many_changes_are_told_in_one_notification() {
        let window = window();
        let changes: Vec<AuditChangeGroup> = (0..5)
            .map(|n| {
                change(
                    10 + n,
                    i64::from(n),
                    Some(["ada", "bob", "cy"][usize::from(n % 3)]),
                    &["Guest"],
                )
            })
            .collect();
        let told = announcements(&window, &changes.iter().collect::<Vec<_>>());
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].title, "5 changes during a freeze");
        assert!(
            told[0].body.starts_with(
                "5 changes were made by ada, bob and 1 more during the freeze \"Year end\""
            ),
            "{}",
            told[0].body
        );
        assert!(
            told[0]
                .body
                .ends_with("The first: ada changed the wlans Guest."),
            "{}",
            told[0].body
        );
        assert_eq!(told[0].change, None);
    }

    #[test]
    fn a_change_without_its_objects_waits_while_it_is_recent() {
        let window = window();
        let changes = vec![
            change(2, 5, Some("ada"), &["Guest"]),
            change(3, 6, Some("ada"), &[]),
            change(4, 100, Some("ada"), &[]),
            change(5, -5, Some("ada"), &["Guest"]),
        ];
        let read = sort(&window, &changes, at(101));
        assert_eq!(read.announce.values().map(Vec::len).sum::<usize>(), 1);
        assert_eq!(read.pending, vec![changes[2].id]);
    }

    #[test]
    fn the_end_of_a_freeze_reads_as_a_day_and_a_time() {
        assert_eq!(
            until(DateTime::from_millis(1_798_099_200_000)),
            "24 Dec 2026 08:00 UTC"
        );
    }
}
