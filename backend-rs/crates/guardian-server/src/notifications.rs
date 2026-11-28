//! In-application notification emission (`services/notifications.py`, `NotificationService.emit`): the mandatory
//! alert rules and the deduplication contract. Reading the feed is `api::notifications`.

use crate::capture::is_duplicate_key;
use bson::DateTime;
use bson::oid::ObjectId;
use guardian_store::Store;
use guardian_store::documents::notification::{
    Notification, NotificationKind, NotificationSeverity, NotificationTarget,
};

/// Dedupe keys are indexed, so a key folding in a long reason must not overflow MongoDB's index key limit.
const MAX_DEDUPE_KEY_LENGTH: usize = 200;

/// `is_mandatory`: the notification classes that may never be suppressed.
pub fn is_mandatory(kind: NotificationKind, severity: NotificationSeverity) -> bool {
    use NotificationKind as K;
    use NotificationSeverity as S;
    matches!(
        (kind, severity),
        (K::Webhook, S::Warning | S::Critical)
            | (K::Snapshot, S::Critical)
            | (K::Restore, S::Critical)
            | (K::Credential, S::Warning | S::Critical)
            | (K::Reconciliation, S::Critical)
            | (K::Critical, S::Critical)
    )
}

/// One notification to persist.
pub struct Emit {
    pub organization_id: ObjectId,
    pub user_id: Option<ObjectId>,
    pub kind: NotificationKind,
    pub severity: NotificationSeverity,
    pub title: String,
    pub body: String,
    pub target: NotificationTarget,
    /// `deep_link`'s parameters, in the order given; `None` values are left out by the caller.
    pub target_params: Vec<(&'static str, String)>,
    pub dedupe_key: Option<String>,
}

/// `emit`: persist one notification, or `None` when an equivalent one is already in the feed.
pub async fn emit(store: &Store, emit: Emit) -> anyhow::Result<Option<Notification>> {
    let now = DateTime::now();
    let notification = Notification {
        id: ObjectId::new(),
        created_at: now,
        updated_at: now,
        organization_id: emit.organization_id,
        user_id: emit.user_id,
        kind: emit.kind,
        severity: emit.severity,
        title: emit.title,
        body: emit.body,
        target: emit.target,
        target_params: emit
            .target_params
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
        mandatory: is_mandatory(emit.kind, emit.severity),
        read_by: Vec::new(),
        dedupe_key: emit
            .dedupe_key
            .map(|key| key.chars().take(MAX_DEDUPE_KEY_LENGTH).collect()),
    };
    match store
        .collection::<Notification>()
        .insert_one(&notification)
        .await
    {
        Ok(_) => Ok(Some(notification)),
        Err(error) if is_duplicate_key(&error) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_alerts_python_lists_are_mandatory() {
        use NotificationKind as K;
        use NotificationSeverity as S;
        let kinds = [
            K::Critical,
            K::Restore,
            K::Webhook,
            K::Approval,
            K::Snapshot,
            K::Credential,
            K::Reconciliation,
        ];
        let severities = [S::Critical, S::Warning, S::Info, S::Ok];
        let mandatory = [
            (K::Webhook, S::Warning),
            (K::Webhook, S::Critical),
            (K::Snapshot, S::Critical),
            (K::Restore, S::Critical),
            (K::Credential, S::Warning),
            (K::Credential, S::Critical),
            (K::Reconciliation, S::Critical),
            (K::Critical, S::Critical),
        ];
        for kind in kinds {
            for severity in severities {
                assert_eq!(
                    is_mandatory(kind, severity),
                    mandatory.contains(&(kind, severity)),
                    "{kind:?} {severity:?}"
                );
            }
        }
    }
}
