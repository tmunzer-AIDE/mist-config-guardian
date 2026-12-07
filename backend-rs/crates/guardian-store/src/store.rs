//! The database handle.

use crate::common::StoredDocument;
use crate::documents::{
    alert, api_token, application, approval, challenge, freeze, git_mirror, guardian, monitoring,
    notification, organization, outage, policy, restore, session, side_content, snapshot, user,
    webhook,
};
use bson::{Document, doc};
use mongodb::options::ClientOptions;
use mongodb::{Client, Collection, Database, IndexModel};
use std::time::Duration;

/// A connected MongoDB database.
#[derive(Clone, Debug)]
pub struct Store {
    client: Client,
    db: Database,
}

impl Store {
    /// Connect and verify the server answers, within `timeout`.
    pub async fn connect(
        url: &str,
        database: &str,
        timeout: Duration,
    ) -> mongodb::error::Result<Self> {
        let mut options = ClientOptions::parse(url).await?;
        options.server_selection_timeout = Some(timeout);
        options.connect_timeout = Some(timeout);
        options
            .app_name
            .get_or_insert_with(|| "mist-config-guardian-rs".to_string());
        let client = Client::with_options(options)?;
        let db = client.database(database);
        db.run_command(doc! { "ping": 1 }).await?;
        Ok(Self { client, db })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn database(&self) -> &Database {
        &self.db
    }

    /// The typed collection of `T`.
    pub fn collection<T: StoredDocument>(&self) -> Collection<T> {
        self.db.collection(T::COLLECTION)
    }

    /// A collection as raw documents.
    pub fn raw(&self, name: &str) -> Collection<Document> {
        self.db.collection(name)
    }

    /// Create every declared index that is missing. Existing indexes with the same name and keys are left alone.
    pub async fn ensure_indexes(
        &self,
        extra: &[(&str, Vec<IndexModel>)],
    ) -> mongodb::error::Result<()> {
        for (collection, indexes) in declared_indexes()
            .into_iter()
            .chain(rust_only_indexes())
            .chain(extra.iter().map(|(c, i)| (*c, i.clone())))
        {
            if !indexes.is_empty() {
                self.raw(collection).create_indexes(indexes).await?;
            }
        }
        Ok(())
    }
}

/// The indexes of the collections only this backend writes (`documents::RUST_COLLECTIONS`). Kept apart from
/// [`declared_indexes`], which `verify-db` compares with what Python created.
pub fn rust_only_indexes() -> Vec<(&'static str, Vec<IndexModel>)> {
    vec![
        (
            side_content::SideContentBlob::COLLECTION,
            side_content::SideContentBlob::indexes(),
        ),
        (
            side_content::SideContentCapture::COLLECTION,
            side_content::SideContentCapture::indexes(),
        ),
        (
            outage::OutageEvaluation::COLLECTION,
            outage::OutageEvaluation::indexes(),
        ),
        (
            outage::OutageFeedback::COLLECTION,
            outage::OutageFeedback::indexes(),
        ),
        (
            alert::AlertChannel::COLLECTION,
            alert::AlertChannel::indexes(),
        ),
        (
            alert::AlertDelivery::COLLECTION,
            alert::AlertDelivery::indexes(),
        ),
        (
            api_token::ApiToken::COLLECTION,
            api_token::ApiToken::indexes(),
        ),
        (
            git_mirror::GitMirror::COLLECTION,
            git_mirror::GitMirror::indexes(),
        ),
        (
            git_mirror::GitMirrorFile::COLLECTION,
            git_mirror::GitMirrorFile::indexes(),
        ),
        (
            policy::PolicyFinding::COLLECTION,
            policy::PolicyFinding::indexes(),
        ),
        (
            policy::PolicyState::COLLECTION,
            policy::PolicyState::indexes(),
        ),
        (
            freeze::FreezeWindow::COLLECTION,
            freeze::FreezeWindow::indexes(),
        ),
    ]
}

/// The indexes of every collection, as the Python models declare them.
pub fn declared_indexes() -> Vec<(&'static str, Vec<IndexModel>)> {
    fn of<T: StoredDocument>() -> (&'static str, Vec<IndexModel>) {
        (T::COLLECTION, T::indexes())
    }
    vec![
        of::<application::AiRequestAudit>(),
        of::<application::ApplicationConfiguration>(),
        of::<organization::Organization>(),
        of::<user::User>(),
        of::<session::UserSession>(),
        of::<user::WebAuthnCredential>(),
        of::<challenge::WebAuthnChallenge>(),
        of::<challenge::PendingTotpEnrollment>(),
        of::<challenge::LoginChallenge>(),
        of::<challenge::ThrottleBucket>(),
        of::<snapshot::LogicalObject>(),
        of::<snapshot::ObjectIncarnation>(),
        of::<snapshot::ObjectVersion>(),
        of::<snapshot::SnapshotManifest>(),
        of::<webhook::WebhookReceipt>(),
        of::<webhook::AuditChangeGroup>(),
        of::<restore::RestoreOperation>(),
        of::<restore::RestoreOperationStateRecord>(),
        of::<restore::RestoreLease>(),
        of::<approval::RestoreApproval>(),
        of::<monitoring::MonitoringSession>(),
        of::<guardian::GuardianInvestigation>(),
        of::<guardian::GuardianRun>(),
        of::<notification::Notification>(),
    ]
}
