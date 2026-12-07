//! The Git mirror: each organization's backups pushed to a branch of a Git repository, one file per object and one
//! commit per change, so that the history can be read with ordinary Git tools and survives the application.
//!
//! The branch is the mirror's own. Guardian keeps what it last pushed (`git_mirror_files`: each object's path, blob
//! id and version), builds the next commits from that and the versions stored since, and sends only the new
//! objects (`guardian_core::git`). Nothing is ever fetched: when the branch is not where the mirror left it, the
//! next push is a full one, a single commit of every object on top of whatever is there.
//!
//! Secrets never leave: a file holds what the API shows, with protected values replaced by `********`.

use crate::config::Settings;
use crate::notifications::{self, Emit};
use anyhow::{Context, Result};
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use futures_util::{FutureExt, TryStreamExt};
use guardian_core::capture::bson_to_json;
use guardian_core::git::{
    self, Advertisement, Kind, Objects, Oid, Signature, ZERO, hex, parse_oid, write_tree,
};
use guardian_core::secrets::redact_configuration;
use guardian_core::vault::Vault;
use guardian_jobs::{Handler, HandlerError};
use guardian_store::Store;
use guardian_store::documents::git_mirror::{GitMirror, GitMirrorFile};
use guardian_store::documents::notification::{
    NotificationKind, NotificationSeverity, NotificationTarget,
};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{LogicalObject, ObjectVersion};
use mongodb::options::ReturnDocument;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

pub const SYNC_JOB: &str = "git_mirror.sync";
pub const SYNC_EVERY: Duration = Duration::from_secs(300);
/// The vault context a mirror's token is sealed under.
pub const TOKEN_CONTEXT: &str = "git-mirror:token";

/// How long one push may hold the mirror before another may start.
const LEASE_SECONDS: i64 = 900;
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
/// How many objects one query asks versions for.
const CHUNK: usize = 200;
/// The longest list of objects a commit message carries.
const MESSAGE_LINES: usize = 40;
const COMMITTER: &str = "Mist Config Guardian";
const COMMITTER_EMAIL: &str = "guardian@noreply.invalid";

/// What a file name keeps of an object or site name.
fn slug(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')') {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    cleaned.trim_matches(|c| c == ' ' || c == '.').to_string()
}

/// A name and the first characters of an id, which keep two objects of the same name apart.
fn labelled(name: &str, id: &str) -> String {
    let short: String = id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    match (slug(name), short) {
        (name, short) if name.is_empty() => short,
        (name, short) if short.is_empty() => name,
        (name, short) => format!("{name}.{short}"),
    }
}

/// What the mirror needs of a logical object.
#[derive(Debug, Clone)]
pub struct ObjectRow {
    pub id: ObjectId,
    pub site_scope: bool,
    pub object_type: String,
    pub name: String,
    pub mist_id: String,
    pub site_mist_id: Option<String>,
    pub deleted: bool,
    pub current_version: i64,
}

/// Where an object's file goes: `org/<type>/<name>.<id>.json`, or under `sites/<site>.<id>/` for a site's.
pub fn file_path(row: &ObjectRow, sites: &HashMap<String, String>) -> String {
    let id = if row.mist_id.is_empty() {
        row.id.to_hex()
    } else {
        row.mist_id.clone()
    };
    let mut file = labelled(&row.name, &id);
    if file.is_empty() {
        file = row.id.to_hex();
    }
    let kind = match slug(&row.object_type) {
        kind if kind.is_empty() => "objects".to_string(),
        kind => kind,
    };
    match (&row.site_mist_id, row.site_scope) {
        (Some(site), true) if !site.is_empty() => {
            let name = sites.get(site).map(String::as_str).unwrap_or_default();
            let site = match labelled(name, site) {
                label if label.is_empty() => "unknown".to_string(),
                label => label,
            };
            format!("sites/{site}/{kind}/{file}.json")
        }
        _ => format!("org/{kind}/{file}.json"),
    }
}

fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// A configuration as its file: secrets redacted, keys sorted so that a diff shows only what changed, indented.
pub fn render(configuration: &Document) -> Vec<u8> {
    let value = sorted(Value::Object(bson_to_json(&redact_configuration(
        configuration,
    ))));
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into());
    text.push('\n');
    text.into_bytes()
}

/// What the mirror needs of a stored version.
#[derive(Debug, Clone)]
pub struct VersionRow {
    pub id: ObjectId,
    pub logical_object_id: ObjectId,
    pub version: i64,
    pub event: String,
    pub deleted: bool,
    /// Seconds since the epoch.
    pub observed_at: i64,
    pub actor: Option<String>,
    pub audit_id: Option<String>,
    pub snapshot_id: Option<ObjectId>,
    pub changed_fields: Vec<String>,
    pub content: Vec<u8>,
}

impl VersionRow {
    fn of(version: &ObjectVersion) -> Self {
        Self {
            id: version.id,
            logical_object_id: version.logical_object_id,
            version: version.version,
            event: version.event.as_str().to_string(),
            deleted: version.is_deleted,
            observed_at: version.observed_at.timestamp_millis() / 1000,
            actor: version.actor.clone().filter(|a| !a.trim().is_empty()),
            audit_id: version.audit_id.clone().filter(|a| !a.is_empty()),
            snapshot_id: version.snapshot_id,
            changed_fields: version.changed_fields.clone(),
            content: render(&version.configuration),
        }
    }

    /// What makes consecutive versions one commit: the Mist change, or else the backup, that wrote them.
    fn group(&self) -> (Option<&str>, Option<ObjectId>) {
        match &self.audit_id {
            Some(audit) => (Some(audit.as_str()), None),
            None => (None, self.snapshot_id),
        }
    }
}

/// One object in the mirror: where its file is, its blob and the version it holds. A deleted object has no file
/// but keeps its place, so that its history is not replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileState {
    pub path: String,
    pub blob: Oid,
    pub version: i64,
}

impl FileState {
    fn gone(version: i64) -> Self {
        Self {
            path: String::new(),
            blob: ZERO,
            version,
        }
    }

    pub fn is_file(&self) -> bool {
        !self.path.is_empty()
    }
}

pub type State = BTreeMap<ObjectId, FileState>;

/// How many files a state holds.
pub fn files_in(state: &State) -> usize {
    state.values().filter(|file| file.is_file()).count()
}

/// Commits ready to push, and the state they leave.
pub struct Plan {
    pub objects: Objects,
    pub head: Oid,
    pub commits: usize,
    pub state: State,
}

fn tree_of(state: &State, objects: &mut Objects, known: &mut BTreeSet<Oid>) -> Oid {
    write_tree(
        state
            .values()
            .filter(|file| file.is_file())
            .map(|file| (file.path.as_str(), file.blob)),
        objects,
        known,
    )
}

/// An author for a commit from a version's actor: Mist names an administrator by name, email, or both.
fn author_of(actor: Option<&str>) -> (String, String) {
    let Some(actor) = actor else {
        return (COMMITTER.to_string(), COMMITTER_EMAIL.to_string());
    };
    let email = actor
        .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '(' | ')' | ','))
        .find(|word| word.contains('@') && !word.starts_with('@') && !word.ends_with('@'));
    let name = match email {
        Some(email) => actor.replace(email, ""),
        None => actor.to_string(),
    };
    let name: String = name
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '(' | ')'))
        .collect();
    let name = name.trim();
    (
        if name.is_empty() {
            email.unwrap_or(COMMITTER).to_string()
        } else {
            name.to_string()
        },
        email.unwrap_or(COMMITTER_EMAIL).to_string(),
    )
}

fn committer(when: i64) -> Signature<'static> {
    Signature {
        name: COMMITTER,
        email: COMMITTER_EMAIL,
        when,
    }
}

/// Every object as it is now, in one commit on top of `parent`. `None` when there is nothing to mirror.
pub fn plan_full(
    organization: &str,
    rows: &[ObjectRow],
    latest: &HashMap<ObjectId, VersionRow>,
    sites: &HashMap<String, String>,
    parent: Option<Oid>,
    now: i64,
) -> Option<Plan> {
    let mut objects = Objects::default();
    let mut state = State::new();
    for row in rows {
        let Some(version) = latest.get(&row.id).filter(|v| !v.deleted && !row.deleted) else {
            state.insert(row.id, FileState::gone(row.current_version));
            continue;
        };
        state.insert(
            row.id,
            FileState {
                path: file_path(row, sites),
                blob: objects.add(Kind::Blob, version.content.clone()),
                version: version.version,
            },
        );
    }
    let files = files_in(&state);
    if files == 0 {
        return None;
    }
    let tree = tree_of(&state, &mut objects, &mut BTreeSet::new());
    let who = committer(now);
    let message = format!(
        "Full mirror of {organization}\n\n{files} objects, as Mist Config Guardian holds them."
    );
    let head = objects.add(
        Kind::Commit,
        git::commit(&tree, parent.as_ref(), &who, &who, &message),
    );
    Some(Plan {
        objects,
        head,
        commits: 1,
        state,
    })
}

fn describe(row: Option<&ObjectRow>, version: &VersionRow) -> String {
    let what = match row {
        Some(row) if !row.name.is_empty() => format!("{}/{}", row.object_type, row.name),
        Some(row) => row.object_type.clone(),
        None => "an object".to_string(),
    };
    let event = if version.deleted {
        "deleted"
    } else {
        version.event.as_str()
    };
    format!("{what} {event}")
}

fn message_of(group: &[&VersionRow], rows: &HashMap<ObjectId, &ObjectRow>) -> String {
    let lines: Vec<String> = group
        .iter()
        .map(|v| {
            let mut line = describe(rows.get(&v.logical_object_id).copied(), v);
            if !v.deleted && !v.changed_fields.is_empty() {
                let fields: Vec<&str> = v
                    .changed_fields
                    .iter()
                    .take(8)
                    .map(String::as_str)
                    .collect();
                let more = v.changed_fields.len().saturating_sub(fields.len());
                line.push_str(&format!(" ({}", fields.join(", ")));
                if more > 0 {
                    line.push_str(&format!(" and {more} more"));
                }
                line.push(')');
            }
            line
        })
        .collect();
    let first = group[0];
    let subject: String = match lines.len() {
        1 => describe(rows.get(&first.logical_object_id).copied(), first)
            .chars()
            .take(120)
            .collect(),
        many => format!("{many} objects changed"),
    };
    let mut message = format!("{subject}\n");
    for line in lines.iter().take(MESSAGE_LINES) {
        message.push_str(&format!("\n- {line}"));
    }
    if lines.len() > MESSAGE_LINES {
        message.push_str(&format!("\n- and {} more", lines.len() - MESSAGE_LINES));
    }
    message.push('\n');
    match first.group() {
        (Some(audit), _) => message.push_str(&format!("\nMist audit id: {audit}")),
        (None, Some(_)) => message.push_str("\nFound by a backup or a reconciliation."),
        (None, None) => {}
    }
    message
}

/// The versions stored since `state`, one commit per change, on top of `parent`; then the files of renamed or
/// vanished objects put right. `None` when the tree does not change (the state may still have moved on: a change
/// to a secret alone leaves the same file).
pub fn plan_changes(
    rows: &[ObjectRow],
    state: &State,
    mut versions: Vec<VersionRow>,
    sites: &HashMap<String, String>,
    parent: Oid,
    now: i64,
) -> (Option<Plan>, State) {
    let by_id: HashMap<ObjectId, &ObjectRow> = rows.iter().map(|r| (r.id, r)).collect();
    let mut state = state.clone();
    // The server has every tree of what was pushed before.
    let mut known = BTreeSet::new();
    let mut tree = tree_of(&state, &mut Objects::default(), &mut known);
    let mut objects = Objects::default();
    let mut head = parent;
    let mut commits = 0;

    versions.sort_by_key(|v| (v.observed_at, v.id));
    let mut at = 0;
    while at < versions.len() {
        let key = versions[at].group();
        let mut end = at + 1;
        while end < versions.len() && versions[end].group() == key {
            end += 1;
        }
        let group: Vec<&VersionRow> = versions[at..end].iter().collect();
        at = end;
        for version in &group {
            let Some(row) = by_id.get(&version.logical_object_id) else {
                continue;
            };
            if version.deleted {
                state.insert(row.id, FileState::gone(version.version));
            } else {
                state.insert(
                    row.id,
                    FileState {
                        path: file_path(row, sites),
                        blob: objects.add(Kind::Blob, version.content.clone()),
                        version: version.version,
                    },
                );
            }
        }
        let next = tree_of(&state, &mut objects, &mut known);
        if next == tree {
            continue;
        }
        tree = next;
        let last = group[group.len() - 1];
        let (name, email) = author_of(group.iter().find_map(|v| v.actor.as_deref()));
        let author = Signature {
            name: &name,
            email: &email,
            when: last.observed_at,
        };
        head = objects.add(
            Kind::Commit,
            git::commit(
                &tree,
                Some(&head),
                &author,
                &committer(now),
                &message_of(&group, &by_id),
            ),
        );
        commits += 1;
    }

    // Objects renamed, moved to another site name, or gone without a version saying so.
    let mut moved = 0;
    let mut removed = 0;
    state.retain(|id, file| {
        let keep = by_id.contains_key(id);
        removed += usize::from(!keep && file.is_file());
        keep
    });
    for (id, file) in state.iter_mut().filter(|(_, file)| file.is_file()) {
        let row = by_id[id];
        if row.deleted {
            *file = FileState::gone(file.version);
            removed += 1;
            continue;
        }
        let path = file_path(row, sites);
        if path != file.path {
            file.path = path;
            moved += 1;
        }
    }
    let next = tree_of(&state, &mut objects, &mut known);
    if next != tree {
        let who = committer(now);
        let message = format!(
            "Files follow their objects\n\n{moved} renamed or moved, {removed} removed because the object is gone."
        );
        head = objects.add(
            Kind::Commit,
            git::commit(&next, Some(&head), &who, &who, &message),
        );
        commits += 1;
    }
    let plan = (commits > 0).then(|| Plan {
        objects,
        head,
        commits,
        state: state.clone(),
    });
    (plan, state)
}

/// A repository reached over smart HTTP.
pub struct Remote {
    http: reqwest::Client,
    url: String,
    username: String,
    token: String,
}

impl Remote {
    pub fn new(url: &str, username: &str, token: &str) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            // A redirect would turn the push into a GET and could carry the token elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("mist-config-guardian/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| "the HTTP client could not be built".to_string())?;
        Ok(Self {
            http,
            url: url.trim().trim_end_matches('/').to_string(),
            username: username.to_string(),
            token: token.to_string(),
        })
    }

    fn refusal(status: reqwest::StatusCode) -> String {
        match status.as_u16() {
            401 | 403 => format!(
                "the server refused the credentials (HTTP {}): check the username, the token and that it may write",
                status.as_u16()
            ),
            404 => "the repository was not found (HTTP 404): check the URL and that the token can see it".into(),
            code @ 300..=399 => format!(
                "the repository has moved (HTTP {code}): enter the address it answers at, ending in .git"
            ),
            code => format!("the server answered HTTP {code}"),
        }
    }

    fn failure(error: reqwest::Error) -> String {
        if error.is_timeout() {
            "the server did not answer in time".into()
        } else if error.is_connect() {
            "the server could not be reached".into()
        } else {
            format!("the request failed: {}", error.without_url())
        }
    }

    /// The refs the repository has, as it advertises them to a push.
    pub async fn advertise(&self) -> Result<Advertisement, String> {
        let response = self
            .http
            .get(format!("{}/info/refs?service=git-receive-pack", self.url))
            .basic_auth(&self.username, Some(&self.token))
            .send()
            .await
            .map_err(Self::failure)?;
        if !response.status().is_success() {
            return Err(Self::refusal(response.status()));
        }
        let smart = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/x-git-receive-pack-advertisement"));
        if !smart {
            return Err(
                "the URL does not answer as a Git repository: use the HTTPS clone URL".into(),
            );
        }
        let body = response.bytes().await.map_err(Self::failure)?;
        Advertisement::parse(&body)
    }

    /// Move `reference` from `old` to `new`, sending `objects`.
    pub async fn push(
        &self,
        reference: &str,
        old: &Oid,
        new: &Oid,
        objects: &Objects,
    ) -> Result<(), String> {
        let body = git::receive_pack_request(reference, old, new, &objects.pack());
        let response = self
            .http
            .post(format!("{}/git-receive-pack", self.url))
            .basic_auth(&self.username, Some(&self.token))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-git-receive-pack-request",
            )
            .header(
                reqwest::header::ACCEPT,
                "application/x-git-receive-pack-result",
            )
            .body(body)
            .send()
            .await
            .map_err(Self::failure)?;
        if !response.status().is_success() {
            return Err(Self::refusal(response.status()));
        }
        let body = response.bytes().await.map_err(Self::failure)?;
        git::receive_pack_result(&body, reference)
    }
}

/// What one push did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub commits: usize,
    pub files: usize,
    pub head: Option<String>,
    /// Every object was sent, because the mirror was new or the branch was not where it was left.
    pub full: bool,
}

async fn object_rows(store: &Store, organization_id: ObjectId) -> Result<Vec<ObjectRow>> {
    let objects: Vec<LogicalObject> = store
        .collection::<LogicalObject>()
        .find(doc! { "organization_id": organization_id })
        .await?
        .try_collect()
        .await?;
    Ok(objects
        .into_iter()
        .map(|o| ObjectRow {
            id: o.id,
            site_scope: o.scope.as_str() == "site",
            object_type: o.object_type,
            name: o.name,
            mist_id: o.current_mist_id,
            site_mist_id: o.site_mist_id,
            deleted: o.is_deleted,
            current_version: o.current_version,
        })
        .collect())
}

/// The versions of each `(object, after)`: every version past `after`, or only version `exactly` when given.
async fn versions(
    store: &Store,
    organization_id: ObjectId,
    wanted: &[(ObjectId, i64)],
    exact: bool,
) -> Result<Vec<VersionRow>> {
    let mut found = Vec::new();
    for chunk in wanted.chunks(CHUNK) {
        let any: Vec<Document> = chunk
            .iter()
            .map(|(id, version)| {
                if exact {
                    doc! { "logical_object_id": id, "version": version }
                } else {
                    doc! { "logical_object_id": id, "version": { "$gt": version } }
                }
            })
            .collect();
        let mut cursor = store
            .collection::<ObjectVersion>()
            .find(doc! { "organization_id": organization_id, "$or": any })
            .await?;
        while let Some(version) = cursor.try_next().await? {
            found.push(VersionRow::of(&version));
        }
    }
    Ok(found)
}

async fn load_state(store: &Store, organization_id: ObjectId) -> Result<State> {
    let files: Vec<GitMirrorFile> = store
        .collection::<GitMirrorFile>()
        .find(doc! { "organization_id": organization_id })
        .await?
        .try_collect()
        .await?;
    Ok(files
        .into_iter()
        .filter_map(|f| {
            Some((
                f.logical_object_id,
                FileState {
                    path: f.path,
                    blob: parse_oid(&f.blob)?,
                    version: f.version,
                },
            ))
        })
        .collect())
}

async fn save_state(
    store: &Store,
    organization_id: ObjectId,
    before: Option<&State>,
    after: &State,
) -> Result<()> {
    let files = store.collection::<GitMirrorFile>();
    let document = |id: &ObjectId, file: &FileState| GitMirrorFile {
        id: ObjectId::new(),
        organization_id,
        logical_object_id: *id,
        path: file.path.clone(),
        blob: hex(&file.blob),
        version: file.version,
    };
    let Some(before) = before else {
        files
            .delete_many(doc! { "organization_id": organization_id })
            .await?;
        let all: Vec<GitMirrorFile> = after.iter().map(|(id, f)| document(id, f)).collect();
        for chunk in all.chunks(1000) {
            files.insert_many(chunk).await?;
        }
        return Ok(());
    };
    let gone: Vec<ObjectId> = before
        .keys()
        .filter(|id| !after.contains_key(*id))
        .copied()
        .collect();
    if !gone.is_empty() {
        files
            .delete_many(
                doc! { "organization_id": organization_id, "logical_object_id": { "$in": gone } },
            )
            .await?;
    }
    for (id, file) in after.iter().filter(|(id, f)| before.get(*id) != Some(*f)) {
        files
            .update_one(
                doc! { "organization_id": organization_id, "logical_object_id": id },
                doc! {
                    "$set": { "path": &file.path, "blob": hex(&file.blob), "version": file.version },
                    "$setOnInsert": { "_id": ObjectId::new() },
                },
            )
            .upsert(true)
            .await?;
    }
    Ok(())
}

/// The work of one push, with the mirror already held.
async fn push_once(
    store: &Store,
    vault: &Vault,
    mirror: &GitMirror,
    organization: &Organization,
) -> Result<Outcome, String> {
    let token = vault
        .decrypt_for_context(&mirror.encrypted_token, TOKEN_CONTEXT)
        .map_err(|_| "the stored token can no longer be read: enter it again".to_string())?;
    let remote = Remote::new(&mirror.url, &mirror.username, &token)?;
    let reference = format!("refs/heads/{}", mirror.branch);
    let advertised = remote.advertise().await?;
    let remote_head = advertised.refs.get(&reference).copied();
    let internal = |error: anyhow::Error| {
        tracing::error!(error = format!("{error:#}"), organization = %organization.id, "git mirror failed");
        "Guardian could not read its own data".to_string()
    };

    let rows = object_rows(store, organization.id)
        .await
        .map_err(internal)?;
    let sites: HashMap<String, String> = rows
        .iter()
        .filter(|r| r.object_type == "sites" && !r.name.is_empty())
        .map(|r| (r.mist_id.clone(), r.name.clone()))
        .collect();
    let now = chrono::Utc::now().timestamp();
    let ours = mirror.last_commit.as_deref().and_then(parse_oid);
    let incremental = ours.is_some() && ours == remote_head;

    let (plan, state, before) = if incremental {
        let before = load_state(store, organization.id).await.map_err(internal)?;
        let wanted: Vec<(ObjectId, i64)> = rows
            .iter()
            .filter_map(|r| {
                let held = before.get(&r.id).map_or(0, |f| f.version);
                (r.current_version > held).then_some((r.id, held))
            })
            .collect();
        let found = versions(store, organization.id, &wanted, false)
            .await
            .map_err(internal)?;
        let parent = ours.unwrap_or(ZERO);
        let (plan, state) = plan_changes(&rows, &before, found, &sites, parent, now);
        (plan, state, Some(before))
    } else {
        let wanted: Vec<(ObjectId, i64)> = rows
            .iter()
            .filter(|r| !r.deleted)
            .map(|r| (r.id, r.current_version))
            .collect();
        let latest: HashMap<ObjectId, VersionRow> = versions(store, organization.id, &wanted, true)
            .await
            .map_err(internal)?
            .into_iter()
            .map(|v| (v.logical_object_id, v))
            .collect();
        let plan = plan_full(&organization.name, &rows, &latest, &sites, remote_head, now);
        let state = plan.as_ref().map(|p| p.state.clone()).unwrap_or_default();
        (plan, state, None)
    };

    let Some(plan) = plan else {
        // Nothing to push; the versions held may still have moved on.
        if before.as_ref().is_some_and(|b| *b != state) {
            save_state(store, organization.id, before.as_ref(), &state)
                .await
                .map_err(internal)?;
        }
        return Ok(Outcome {
            commits: 0,
            files: files_in(&state),
            head: remote_head.as_ref().map(hex),
            full: false,
        });
    };
    remote
        .push(
            &reference,
            &remote_head.unwrap_or(ZERO),
            &plan.head,
            &plan.objects,
        )
        .await?;
    let head = hex(&plan.head);
    // The commit first: were the files to fail after it, the next push would see a branch it knows and build on
    // files it does not, so the commit is cleared until they are saved.
    let mirrors = store.collection::<GitMirror>();
    mirrors
        .update_one(
            doc! { "_id": mirror.id },
            doc! { "$set": { "last_commit": null } },
        )
        .await
        .map_err(|e| internal(e.into()))?;
    save_state(store, organization.id, before.as_ref(), &plan.state)
        .await
        .map_err(internal)?;
    mirrors
        .update_one(
            doc! { "_id": mirror.id },
            doc! {
                "$set": { "last_commit": &head, "files": files_in(&plan.state) as i64 },
                "$inc": { "commits_pushed": plan.commits as i64 },
            },
        )
        .await
        .map_err(|e| internal(e.into()))?;
    Ok(Outcome {
        commits: plan.commits,
        files: files_in(&plan.state),
        head: Some(head),
        full: !incremental,
    })
}

/// Push one organization's mirror now. `Err` is what to show: why the push failed, or that another is running.
pub async fn sync(
    store: &Store,
    vault: &Vault,
    organization_id: ObjectId,
) -> Result<Outcome, String> {
    let internal = |_| "Guardian could not read its own data".to_string();
    let now = DateTime::now();
    let until = DateTime::from_millis(now.timestamp_millis() + LEASE_SECONDS * 1000);
    let mirrors = store.collection::<GitMirror>();
    let Some(mirror) = mirrors
        .find_one_and_update(
            doc! {
                "organization_id": organization_id,
                "$or": [{ "lease_until": null }, { "lease_until": { "$lt": now } }],
            },
            doc! { "$set": { "lease_until": until } },
        )
        .return_document(ReturnDocument::After)
        .await
        .map_err(internal)?
    else {
        let exists = mirrors
            .count_documents(doc! { "organization_id": organization_id })
            .await
            .map_err(internal)?;
        return Err(if exists == 0 {
            "No Git mirror is set up for this organization".into()
        } else {
            "A push to this mirror is already running".into()
        });
    };
    let organization = store
        .collection::<Organization>()
        .find_one(doc! { "_id": organization_id })
        .await
        .map_err(internal)?;
    let result = match &organization {
        Some(organization) => push_once(store, vault, &mirror, organization).await,
        None => Err("The organization no longer exists".into()),
    };
    let finished = DateTime::now();
    let mut set = doc! { "lease_until": null, "last_sync_at": finished, "updated_at": finished };
    match &result {
        Ok(_) => {
            set.insert("last_success_at", finished);
            set.insert("last_error", bson::Bson::Null);
        }
        Err(error) => {
            set.insert("last_error", error.as_str());
        }
    }
    if let Err(error) = mirrors
        .update_one(doc! { "_id": mirror.id }, doc! { "$set": set })
        .await
    {
        tracing::error!(%error, "recording the git mirror's result failed");
    }
    match &result {
        Ok(outcome) if outcome.commits > 0 => {
            tracing::info!(organization = %organization_id, commits = outcome.commits, full = outcome.full, "git mirror pushed");
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(organization = %organization_id, error, "git mirror push failed");
            // Once a day while it fails, in the feed and so on every alert channel.
            let day = chrono::Utc::now().format("%Y-%m-%d");
            let emitted = notifications::emit(
                store,
                Emit {
                    organization_id,
                    user_id: None,
                    kind: NotificationKind::Snapshot,
                    severity: NotificationSeverity::Warning,
                    title: "The Git mirror is not being updated".into(),
                    body: format!("The last push failed: {error}."),
                    target: NotificationTarget::Settings,
                    target_params: vec![("tab", "git".into())],
                    dedupe_key: Some(format!("git-mirror:failed:{day}")),
                },
            )
            .await;
            if let Err(error) = emitted {
                tracing::error!(
                    error = format!("{error:#}"),
                    "the git mirror notification failed"
                );
            }
        }
    }
    result
}

/// Push every enabled mirror. One mirror failing does not stop the others.
pub async fn sync_all(store: &Store, vault: &Vault) -> Result<usize> {
    let mirrors: Vec<GitMirror> = store
        .collection::<GitMirror>()
        .find(doc! { "enabled": true })
        .await
        .context("listing git mirrors")?
        .try_collect()
        .await?;
    let mut pushed = 0;
    for mirror in &mirrors {
        if let Ok(outcome) = sync(store, vault, mirror.organization_id).await {
            pushed += outcome.commits;
        }
    }
    Ok(pushed)
}

pub fn sync_handler(store: Store, settings: Arc<Settings>) -> Handler {
    Arc::new(move |_job, _cancel| {
        let store = store.clone();
        let vault = Vault::new(&settings.credential_encryption_key);
        async move {
            sync_all(&store, &vault)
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
    use bson::doc;

    fn row(id: u8, kind: &str, name: &str, site: Option<&str>, version: i64) -> ObjectRow {
        ObjectRow {
            id: ObjectId::from_bytes([id; 12]),
            site_scope: site.is_some(),
            object_type: kind.into(),
            name: name.into(),
            mist_id: format!("{id:02x}aabbcc-1111-2222-3333-444455556666"),
            site_mist_id: site.map(str::to_string),
            deleted: false,
            current_version: version,
        }
    }

    fn version(object: u8, number: i64, at: i64, audit: Option<&str>, body: &str) -> VersionRow {
        VersionRow {
            id: ObjectId::from_bytes([object, number as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, at as u8]),
            logical_object_id: ObjectId::from_bytes([object; 12]),
            version: number,
            event: if number == 1 { "created" } else { "updated" }.into(),
            deleted: false,
            observed_at: at,
            actor: Some("Ada Lovelace ada@example.net".into()),
            audit_id: audit.map(str::to_string),
            snapshot_id: None,
            changed_fields: vec!["ssid".into()],
            content: body.as_bytes().to_vec(),
        }
    }

    fn sites() -> HashMap<String, String> {
        HashMap::from([("site-1".to_string(), "HQ / Paris".to_string())])
    }

    #[test]
    fn files_are_named_after_their_objects_and_kept_apart_by_id() {
        let sites = sites();
        assert_eq!(
            file_path(&row(1, "wlans", "Corp", None, 1), &sites),
            "org/wlans/Corp.01aabbcc.json"
        );
        assert_eq!(
            file_path(
                &row(2, "wlans", "Guest: lobby/2", Some("site-1"), 1),
                &sites
            ),
            "sites/HQ _ Paris.site1/wlans/Guest_ lobby_2.02aabbcc.json"
        );
        // No name, an unknown site, and names that would climb out of the tree.
        assert_eq!(
            file_path(&row(3, "setting", "", Some("site-9"), 1), &sites),
            "sites/site9/setting/03aabbcc.json"
        );
        let hostile = file_path(&row(4, "../etc", "../../.git/config", None, 1), &sites);
        assert_eq!(hostile, "org/_etc/_.._.git_config.04aabbcc.json");
        assert!(git::valid_path(&hostile));
        for name in ["..", ".", " ", "/", ".git"] {
            assert!(
                git::valid_path(&file_path(&row(5, name, name, Some(name), 1), &sites)),
                "{name}"
            );
        }
    }

    #[test]
    fn a_file_hides_secrets_and_sorts_its_keys() {
        let text = String::from_utf8(render(&doc! {
            "ssid": "Corp",
            "auth": { "psk": { "$encrypted": "sealed", "$fingerprint": "f" }, "type": "psk" },
            "enabled": true,
        }))
        .unwrap();
        assert_eq!(
            text,
            "{\n  \"auth\": {\n    \"psk\": \"********\",\n    \"type\": \"psk\"\n  },\n  \"enabled\": true,\n  \"ssid\": \"Corp\"\n}\n"
        );
        assert!(!text.contains("sealed"));
    }

    #[test]
    fn authors_come_from_the_actor() {
        assert_eq!(
            author_of(Some("Ada Lovelace ada@example.net")),
            ("Ada Lovelace".into(), "ada@example.net".into())
        );
        assert_eq!(
            author_of(Some("ada@example.net")),
            ("ada@example.net".into(), "ada@example.net".into())
        );
        assert_eq!(
            author_of(Some("Ada Lovelace (ada@example.net)")),
            ("Ada Lovelace".into(), "ada@example.net".into())
        );
        assert_eq!(
            author_of(Some("api-token")),
            ("api-token".into(), COMMITTER_EMAIL.into())
        );
        assert_eq!(author_of(None), (COMMITTER.into(), COMMITTER_EMAIL.into()));
    }

    #[test]
    fn a_full_mirror_is_one_commit_of_every_live_object() {
        let mut gone = row(3, "wlans", "Old", None, 2);
        gone.deleted = true;
        let rows = [
            row(1, "wlans", "Corp", None, 2),
            row(2, "sites", "HQ", None, 1),
            gone,
        ];
        let latest = HashMap::from([
            (rows[0].id, version(1, 2, 100, None, "{}\n")),
            (rows[1].id, version(2, 1, 90, None, "{\"a\":1}\n")),
            (rows[2].id, version(3, 2, 95, None, "{}\n")),
        ]);
        let plan = plan_full("Lab", &rows, &latest, &sites(), None, 1000).unwrap();
        assert_eq!(plan.commits, 1);
        assert_eq!(files_in(&plan.state), 2);
        assert_eq!(plan.state[&rows[0].id].version, 2);
        // The deleted object keeps its place, so that its history is not replayed by the next push.
        assert_eq!(plan.state[&rows[2].id], FileState::gone(2));
        // Two blobs, the root, org, org/wlans and org/sites trees, and the commit.
        assert_eq!(plan.objects.len(), 7);
        assert!(plan_full("Lab", &[], &HashMap::new(), &sites(), None, 1000).is_none());
    }

    #[test]
    fn changes_become_one_commit_per_mist_change_in_order() {
        let mut rows = vec![
            row(1, "wlans", "Corp", None, 1),
            row(2, "wlans", "Guest", None, 1),
        ];
        let latest = HashMap::from([
            (rows[0].id, version(1, 1, 10, None, "a\n")),
            (rows[1].id, version(2, 1, 10, None, "b\n")),
        ]);
        let full = plan_full("Lab", &rows, &latest, &sites(), None, 1000).unwrap();

        rows[0].current_version = 3;
        rows[1].current_version = 2;
        rows.push(row(3, "wlans", "IoT", None, 1));
        let found = vec![
            // Out of order on purpose: one change touched two objects, a later one touched Corp again.
            version(1, 3, 30, Some("audit-2"), "a3\n"),
            version(2, 2, 20, Some("audit-1"), "b2\n"),
            version(1, 2, 20, Some("audit-1"), "a2\n"),
            version(3, 1, 40, None, "c\n"),
        ];
        let (plan, state) = plan_changes(&rows, &full.state, found, &sites(), full.head, 2000);
        let plan = plan.unwrap();
        assert_eq!(
            plan.commits, 3,
            "audit-1, audit-2, then the object no change names"
        );
        assert_eq!(state[&rows[0].id].version, 3);
        assert_eq!(state[&rows[1].id].version, 2);
        assert_eq!(state.len(), 3);
        assert_eq!(state, plan.state);

        // Nothing new: nothing to push.
        let (nothing, same) = plan_changes(&rows, &state, Vec::new(), &sites(), plan.head, 3000);
        assert!(nothing.is_none());
        assert_eq!(same, state);
    }

    #[test]
    fn a_version_that_changes_no_file_moves_the_state_without_a_commit() {
        let mut rows = vec![row(1, "wlans", "Corp", None, 1)];
        let latest = HashMap::from([(rows[0].id, version(1, 1, 10, None, "a\n"))]);
        let full = plan_full("Lab", &rows, &latest, &sites(), None, 1000).unwrap();
        rows[0].current_version = 2;
        // Only a secret changed: the redacted file is the same.
        let found = vec![version(1, 2, 20, Some("audit-1"), "a\n")];
        let (plan, state) = plan_changes(&rows, &full.state, found, &sites(), full.head, 2000);
        assert!(plan.is_none());
        assert_eq!(state[&rows[0].id].version, 2);
    }

    #[test]
    fn deleted_renamed_and_vanished_objects_leave_no_stale_file() {
        let mut rows = vec![
            row(1, "wlans", "Corp", None, 1),
            row(2, "wlans", "Guest", None, 1),
            row(3, "wlans", "IoT", None, 1),
        ];
        let latest: HashMap<ObjectId, VersionRow> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id, version(i as u8 + 1, 1, 10, None, "x\n")))
            .collect();
        let full = plan_full("Lab", &rows, &latest, &sites(), None, 1000).unwrap();

        // Corp is deleted by a version, Guest is renamed without one, IoT is gone from the objects altogether.
        rows[0].current_version = 2;
        rows[0].deleted = true;
        rows[1].name = "Visitors".into();
        rows.pop();
        let mut deletion = version(1, 2, 20, Some("audit-1"), "x\n");
        deletion.deleted = true;
        let (plan, state) = plan_changes(
            &rows,
            &full.state,
            vec![deletion],
            &sites(),
            full.head,
            2000,
        );
        let plan = plan.unwrap();
        assert_eq!(
            plan.commits, 2,
            "the deletion, then the files following their objects"
        );
        assert_eq!(files_in(&state), 1);
        assert_eq!(state[&rows[1].id].path, "org/wlans/Visitors.02aabbcc.json");
        assert_eq!(state[&rows[0].id], FileState::gone(2));
        assert_eq!(state.len(), 2, "the vanished object is forgotten");
    }
}
