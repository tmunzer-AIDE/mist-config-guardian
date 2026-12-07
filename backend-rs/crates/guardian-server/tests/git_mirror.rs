//! The Git mirror against a real database and the real `git`: a local server answers smart HTTP by running
//! `git receive-pack`, as a Git host does, and the repository is then read back with `git`. This backend's own, so
//! there is no recording to replay. Set `GUARDIAN_TEST_MONGODB_URL`; skipped where `git` is missing.

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use guardian_core::vault::Vault;
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::git_mirror;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tower::ServiceExt;

const ADMIN: &str = "65a1f0000000000000000051";
const VIEWER: &str = "65a1f0000000000000000052";
const TOKEN: &str = "ghp_test-token-not-a-secret";

async fn git(dir: &Path, arguments: &[&str], input: Option<&[u8]>) -> Option<(bool, Vec<u8>)> {
    let mut child = tokio::process::Command::new("git")
        .args(arguments)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Someone Else")
        .env("GIT_AUTHOR_EMAIL", "else@example.net")
        .env("GIT_COMMITTER_NAME", "Someone Else")
        .env("GIT_COMMITTER_EMAIL", "else@example.net")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take().unwrap();
    if let Some(input) = input {
        stdin.write_all(input).await.unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().await.ok()?;
    Some((output.status.success(), output.stdout))
}

async fn git_text(dir: &Path, arguments: &[&str]) -> String {
    let (ok, out) = git(dir, arguments, None).await.unwrap();
    assert!(ok, "git {arguments:?}");
    String::from_utf8(out).unwrap()
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = base64::engine::general_purpose::STANDARD.encode(format!("git:{TOKEN}"));
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Basic {expected}"))
}

/// `GET /repo.git/info/refs?service=git-receive-pack`, as `git http-backend` answers it.
async fn info_refs(
    State(repo): State<PathBuf>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if query.get("service").map(String::as_str) != Some("git-receive-pack") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (_, refs) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "--advertise-refs", "."],
        None,
    )
    .await
    .unwrap();
    let mut body = b"001f# service=git-receive-pack\n0000".to_vec();
    body.extend(refs);
    (
        [(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-advertisement",
        )],
        body,
    )
        .into_response()
}

async fn receive_pack(State(repo): State<PathBuf>, headers: HeaderMap, body: Bytes) -> Response {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let (_, answer) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "."],
        Some(&body),
    )
    .await
    .unwrap();
    (
        [(
            header::CONTENT_TYPE,
            "application/x-git-receive-pack-result",
        )],
        answer,
    )
        .into_response()
}

/// A bare repository behind a local smart HTTP server. `None` where `git` is missing.
async fn git_server(name: &str) -> Option<(PathBuf, String)> {
    let repo = std::env::temp_dir().join(format!("guardian-mirror-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo);
    std::fs::create_dir_all(&repo).unwrap();
    let Some((true, _)) = git(
        &repo,
        &["init", "--bare", "--quiet", "--initial-branch=main", "."],
        None,
    )
    .await
    else {
        eprintln!("git is not available; skipping");
        return None;
    };
    let app = axum::Router::new()
        .route("/repo.git/info/refs", axum::routing::get(info_refs))
        .route(
            "/repo.git/git-receive-pack",
            axum::routing::post(receive_pack),
        )
        .route(
            "/page",
            axum::routing::get(|| async { "<html>Sign in</html>" }),
        )
        .route(
            "/old.git/info/refs",
            axum::routing::get(|| async {
                axum::response::Redirect::permanent("/repo.git/info/refs")
            }),
        )
        .with_state(repo.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Some((repo, format!("http://{address}")))
}

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    vault: Vault,
    lab: ObjectId,
    other: ObjectId,
    repo: PathBuf,
    base: String,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.repo);
    }
}

impl World {
    async fn api(&self, method: &str, path: &str, user: &str, body: Option<Value>) -> (u16, Value) {
        let token = tokens::encode(
            &tokens::claims(user, tokens::ISSUER, 3600, None),
            &self.settings.secret_key,
        );
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn mirror_path(&self) -> String {
        format!("/organizations/{}/git-mirror", self.lab.to_hex())
    }

    async fn set_up(&self) {
        let (status, saved) = self
            .api(
                "PUT",
                &self.mirror_path(),
                ADMIN,
                Some(json!({ "url": format!("{}/repo.git", self.base), "token": TOKEN })),
            )
            .await;
        assert_eq!(status, 200, "{saved}");
    }

    async fn sync(&self) -> Value {
        let (status, result) = self
            .api("POST", &format!("{}/sync", self.mirror_path()), ADMIN, None)
            .await;
        assert_eq!(status, 200, "{result}");
        result
    }

    /// An object and its first version.
    async fn object(
        &self,
        kind: &str,
        name: &str,
        site: Option<&str>,
        configuration: Document,
    ) -> ObjectId {
        let id = ObjectId::new();
        let now = DateTime::now();
        let mist_id = format!("{}-0000-4000-8000-000000000000", &id.to_hex()[16..]);
        self.store
            .raw("logical_objects")
            .insert_one(doc! {
                "_id": id, "created_at": now, "updated_at": now, "organization_id": self.lab,
                "scope": if site.is_some() { "site" } else { "org" }, "object_type": kind,
                "source_key": mist_id.clone(), "current_mist_id": mist_id, "site_mist_id": site,
                "name": name, "is_deleted": false, "current_version": 0,
            })
            .await
            .unwrap();
        self.version(id, "initial", configuration, None, None).await;
        id
    }

    /// A new version of an object, as a change by `actor` under `audit`.
    async fn version(
        &self,
        object: ObjectId,
        event: &str,
        configuration: Document,
        actor: Option<&str>,
        audit: Option<&str>,
    ) {
        let objects = self.store.raw("logical_objects");
        let current = objects
            .find_one(doc! { "_id": object })
            .await
            .unwrap()
            .unwrap();
        let number = current
            .get_i64("current_version")
            .or_else(|_| current.get_i32("current_version").map(i64::from))
            .unwrap()
            + 1;
        let deleted = event == "deleted";
        self.store
            .raw("object_versions")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": self.lab, "logical_object_id": object,
                "incarnation_id": ObjectId::new(), "snapshot_id": null, "version": number, "event": event,
                "configuration": configuration, "configuration_hash": format!("h{number}"),
                "changed_fields": ["ssid"], "references": [], "is_deleted": deleted,
                "observed_at": DateTime::from_millis(1_765_000_000_000 + number * 60_000),
                "actor": actor, "audit_id": audit,
            })
            .await
            .unwrap();
        objects
            .update_one(
                doc! { "_id": object },
                doc! { "$set": { "current_version": number, "is_deleted": deleted } },
            )
            .await
            .unwrap();
    }

    async fn files(&self) -> Vec<String> {
        git_text(
            &self.repo,
            &["ls-tree", "-r", "--name-only", "refs/heads/main"],
        )
        .await
        .lines()
        .map(str::to_string)
        .collect()
    }

    async fn log(&self) -> Vec<String> {
        git_text(
            &self.repo,
            &["log", "--format=%an <%ae> %s", "refs/heads/main"],
        )
        .await
        .lines()
        .map(str::to_string)
        .collect()
    }
}

async fn world(name: &str) -> Option<World> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let (repo, base) = git_server(name).await?;
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../guardian-core/tests/data/api.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    let settings = Settings::from_lookup(|name| environment.get(name).cloned()).unwrap();
    let store = Store::connect(
        &url,
        &format!("guardian_gitmirror_{name}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now();
    for (user, role) in [(ADMIN, "administrator"), (VIEWER, "viewer")] {
        db.collection::<Document>("users")
            .insert_one(doc! {
                "_id": ObjectId::parse_str(user).unwrap(), "created_at": now, "updated_at": now,
                "email": format!("{role}@example.net"), "display_name": format!("The {role}"),
                "password_hash": "unused", "role": role, "is_active": true, "status": "active",
                "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
            })
            .await
            .unwrap();
    }
    let (lab, other) = (ObjectId::new(), ObjectId::new());
    for (id, name) in [(lab, "Lab"), (other, "Other")] {
        db.collection::<Document>("organizations")
            .insert_one(doc! {
                "_id": id, "created_at": now, "updated_at": now, "mist_org_id": format!("org-{name}"),
                "name": name, "status": "verified", "encrypted_service_token": "unused",
                "service_token_last_four": "abcd",
            })
            .await
            .unwrap();
    }
    let vault = Vault::new(&settings.credential_encryption_key);
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(db, "gitmirror-test", Duration::from_secs(30)),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        vault,
        lab,
        other,
        repo,
        base,
    })
}

#[tokio::test]
async fn administrators_set_the_mirror_up_and_the_token_is_never_returned() {
    let Some(world) = world("setup").await else {
        return;
    };
    let path = world.mirror_path();
    let url = format!("{}/repo.git", world.base);
    assert_eq!(
        world
            .api("GET", "/settings/git-mirrors", VIEWER, None)
            .await
            .0,
        403
    );
    assert_eq!(
        world
            .api(
                "PUT",
                &path,
                VIEWER,
                Some(json!({ "url": url, "token": TOKEN }))
            )
            .await
            .0,
        403
    );
    for refused in [
        json!({ "token": TOKEN }),
        json!({ "url": url }),
        json!({ "url": "ssh://git@example.net/repo.git", "token": TOKEN }),
        json!({ "url": "https://user:pass@example.net/repo.git", "token": TOKEN }),
        json!({ "url": url, "token": TOKEN, "branch": "a..b" }),
        json!({ "url": url, "token": TOKEN, "branch": "x y" }),
        json!({ "url": url, "token": TOKEN, "enabled": "yes" }),
    ] {
        let (status, _) = world.api("PUT", &path, ADMIN, Some(refused.clone())).await;
        assert_eq!(status, 422, "{refused}");
    }
    let missing = format!("/organizations/{}/git-mirror", ObjectId::new().to_hex());
    assert_eq!(
        world
            .api(
                "PUT",
                &missing,
                ADMIN,
                Some(json!({ "url": url, "token": TOKEN }))
            )
            .await
            .0,
        404
    );

    let (status, saved) = world
        .api(
            "PUT",
            &path,
            ADMIN,
            Some(json!({ "url": format!("{url}/"), "token": TOKEN })),
        )
        .await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["url"], url);
    assert_eq!(saved["branch"], "main");
    assert_eq!(saved["username"], "git");
    assert_eq!(saved["enabled"], true);
    assert_eq!(saved["token_set"], true);
    assert!(!saved.to_string().contains(TOKEN));
    let stored = world
        .store
        .raw("git_mirrors")
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.to_string().contains(TOKEN), "the token is sealed");

    // A blank token keeps the stored one; another organization may not take the same branch.
    let (status, saved) = world
        .api(
            "PUT",
            &path,
            ADMIN,
            Some(json!({ "enabled": false, "token": "" })),
        )
        .await;
    assert_eq!((status, &saved["enabled"]), (200, &json!(false)));
    let clash = format!("/organizations/{}/git-mirror", world.other.to_hex());
    let (status, refusal) = world
        .api(
            "PUT",
            &clash,
            ADMIN,
            Some(json!({ "url": url, "token": TOKEN })),
        )
        .await;
    assert_eq!(status, 422, "{refusal}");
    let (status, _) = world
        .api(
            "PUT",
            &clash,
            ADMIN,
            Some(json!({ "url": url, "token": TOKEN, "branch": "other" })),
        )
        .await;
    assert_eq!(status, 200);

    let (status, listed) = world.api("GET", "/settings/git-mirrors", ADMIN, None).await;
    assert_eq!(status, 200);
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["organization_name"], "Lab");
    assert!(items.iter().all(|i| i["configured"] == true));
    assert!(!listed.to_string().contains(TOKEN));

    assert_eq!(world.api("DELETE", &path, ADMIN, None).await.0, 204);
    assert_eq!(world.api("DELETE", &path, ADMIN, None).await.0, 404);
    let (_, listed) = world.api("GET", "/settings/git-mirrors", ADMIN, None).await;
    assert_eq!(listed["items"][0]["configured"], false);
}

#[tokio::test]
async fn the_mirror_pushes_everything_once_then_one_commit_per_change() {
    let Some(world) = world("push").await else {
        return;
    };
    world.set_up().await;
    // Nothing to mirror yet.
    let result = world.sync().await;
    assert_eq!(
        (&result["ok"], &result["pushed_commits"]),
        (&json!(true), &json!(0))
    );

    world
        .object("sites", "HQ Paris", None, doc! { "name": "HQ Paris" })
        .await;
    let site_mist_id = world
        .store
        .raw("logical_objects")
        .find_one(doc! { "object_type": "sites" })
        .await
        .unwrap()
        .unwrap()
        .get_str("current_mist_id")
        .unwrap()
        .to_string();
    let corp = world
        .object(
            "wlans",
            "Corp",
            None,
            doc! {
                "ssid": "Corp", "enabled": true,
                "auth": { "type": "psk", "psk": { "$encrypted": "sealed-value", "$fingerprint": "fp" } },
            },
        )
        .await;
    let guest = world
        .object(
            "wlans",
            "Guest",
            Some(&site_mist_id),
            doc! { "ssid": "Guest" },
        )
        .await;

    // The first push is everything, in one commit.
    let result = world.sync().await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        (&result["pushed_commits"], &result["full"]),
        (&json!(1), &json!(true))
    );
    assert_eq!(result["files"], 3);
    let files = world.files().await;
    assert_eq!(files.len(), 3);
    let corp_file = files
        .iter()
        .find(|f| f.starts_with("org/wlans/Corp."))
        .unwrap()
        .clone();
    assert!(files.iter().any(|f| f.starts_with("org/sites/HQ Paris.")));
    assert!(
        files
            .iter()
            .any(|f| f.starts_with("sites/HQ Paris.") && f.contains("/wlans/Guest.")),
        "{files:?}"
    );
    let shown = git_text(
        &world.repo,
        &["show", &format!("refs/heads/main:{corp_file}")],
    )
    .await;
    assert!(shown.contains("\"psk\": \"********\""), "{shown}");
    assert!(!shown.contains("sealed-value") && !shown.contains("fp"));
    assert_eq!(
        world.log().await,
        ["Mist Config Guardian <guardian@noreply.invalid> Full mirror of Lab"]
    );
    assert_eq!(
        result["last_commit"],
        git_text(&world.repo, &["rev-parse", "refs/heads/main"])
            .await
            .trim()
    );

    // Up to date: nothing is pushed.
    let result = world.sync().await;
    assert_eq!(
        (&result["pushed_commits"], &result["detail"]),
        (&json!(0), &json!("The mirror is already up to date."))
    );

    // Two Mist changes: one touches both WLANs, a later one deletes Guest.
    let ada = Some("Ada Lovelace ada@example.net");
    world
        .version(
            corp,
            "updated",
            doc! { "ssid": "Corp", "enabled": false },
            ada,
            Some("audit-1"),
        )
        .await;
    world
        .version(
            guest,
            "updated",
            doc! { "ssid": "Visitors" },
            ada,
            Some("audit-1"),
        )
        .await;
    world
        .version(
            guest,
            "deleted",
            doc! { "ssid": "Visitors" },
            Some("bob@example.net"),
            Some("audit-2"),
        )
        .await;
    let result = world.sync().await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        (&result["pushed_commits"], &result["full"]),
        (&json!(2), &json!(false))
    );
    assert_eq!(
        world.log().await,
        [
            "bob@example.net <bob@example.net> wlans/Guest deleted",
            "Ada Lovelace <ada@example.net> 2 objects changed",
            "Mist Config Guardian <guardian@noreply.invalid> Full mirror of Lab",
        ]
    );
    let body = git_text(
        &world.repo,
        &["log", "-1", "--skip=1", "--format=%b", "refs/heads/main"],
    )
    .await;
    assert!(body.contains("- wlans/Corp updated (ssid)"), "{body}");
    assert!(body.contains("Mist audit id: audit-1"), "{body}");
    assert_eq!(world.files().await.len(), 2);
    let shown = git_text(
        &world.repo,
        &["show", &format!("refs/heads/main:{corp_file}")],
    )
    .await;
    assert!(shown.contains("\"enabled\": false"));
    let (ok, _) = git(&world.repo, &["fsck", "--strict", "--full"], None)
        .await
        .unwrap();
    assert!(ok, "git fsck");

    // A rename moves the file.
    world
        .store
        .raw("logical_objects")
        .update_one(
            doc! { "_id": corp },
            doc! { "$set": { "name": "Corporate" } },
        )
        .await
        .unwrap();
    let result = world.sync().await;
    assert_eq!(result["pushed_commits"], 1, "{result}");
    assert!(
        world
            .files()
            .await
            .iter()
            .any(|f| f.starts_with("org/wlans/Corporate."))
    );
    assert_eq!(
        world.log().await[0],
        "Mist Config Guardian <guardian@noreply.invalid> Files follow their objects"
    );

    // The mirror's own record matches what it pushed.
    let (_, listed) = world.api("GET", "/settings/git-mirrors", ADMIN, None).await;
    let lab = &listed["items"][0];
    assert_eq!(
        (&lab["commits_pushed"], &lab["files"]),
        (&json!(4), &json!(2))
    );
    assert_eq!(lab["last_error"], Value::Null);
    assert!(lab["last_success_at"].is_string());
}

#[tokio::test]
async fn a_branch_someone_else_moved_gets_a_full_commit_on_top() {
    let Some(world) = world("moved").await else {
        return;
    };
    world.set_up().await;
    let corp = world
        .object("wlans", "Corp", None, doc! { "ssid": "Corp" })
        .await;
    assert_eq!(world.sync().await["pushed_commits"], 1);

    // Someone commits to the branch: an empty tree, on top of the mirror's commit.
    let ours = git_text(&world.repo, &["rev-parse", "refs/heads/main"]).await;
    let empty = git_text(
        &world.repo,
        &["hash-object", "-t", "tree", "-w", "/dev/null"],
    )
    .await;
    let theirs = git_text(
        &world.repo,
        &["commit-tree", empty.trim(), "-p", ours.trim(), "-m", "Oops"],
    )
    .await;
    git_text(
        &world.repo,
        &["update-ref", "refs/heads/main", theirs.trim()],
    )
    .await;
    assert!(world.files().await.is_empty());

    world
        .version(
            corp,
            "updated",
            doc! { "ssid": "Corp2" },
            None,
            Some("audit-9"),
        )
        .await;
    let result = world.sync().await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        (&result["pushed_commits"], &result["full"]),
        (&json!(1), &json!(true))
    );
    let log = world.log().await;
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(log[0].ends_with("Full mirror of Lab") && log[1].ends_with("Oops"));
    assert_eq!(world.files().await.len(), 1);
    let file = world.files().await[0].clone();
    let shown = git_text(&world.repo, &["show", &format!("refs/heads/main:{file}")]).await;
    assert!(shown.contains("Corp2"));

    // And from there the mirror goes on change by change.
    world
        .version(
            corp,
            "updated",
            doc! { "ssid": "Corp3" },
            None,
            Some("audit-10"),
        )
        .await;
    let result = world.sync().await;
    assert_eq!(
        (&result["pushed_commits"], &result["full"]),
        (&json!(1), &json!(false))
    );
}

#[tokio::test]
async fn a_failed_push_is_reported_recorded_and_alerted_without_the_token() {
    let Some(world) = world("failed").await else {
        return;
    };
    world
        .object("wlans", "Corp", None, doc! { "ssid": "Corp" })
        .await;
    let path = world.mirror_path();
    let url = format!("{}/repo.git", world.base);

    // A wrong token.
    world
        .api(
            "PUT",
            &path,
            ADMIN,
            Some(json!({ "url": url, "token": "wrong" })),
        )
        .await;
    let result = world.sync().await;
    assert_eq!(result["ok"], false);
    let detail = result["detail"].as_str().unwrap();
    assert!(
        detail.contains("refused the credentials (HTTP 401)"),
        "{detail}"
    );
    assert!(!result.to_string().contains("wrong"));
    assert_eq!(result["last_error"], detail);
    let notifications: Vec<Document> = {
        use futures_util::TryStreamExt;
        world
            .store
            .raw("notifications")
            .find(doc! {})
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    };
    assert_eq!(notifications.len(), 1);
    assert_eq!(
        notifications[0].get_str("title").unwrap(),
        "The Git mirror is not being updated"
    );
    // A second failure the same day does not alert again.
    world.sync().await;
    assert_eq!(
        world
            .store
            .raw("notifications")
            .count_documents(doc! {})
            .await
            .unwrap(),
        1
    );

    // A URL that is not a repository, and one nothing listens on.
    world
        .api(
            "PUT",
            &path,
            ADMIN,
            Some(json!({ "url": format!("{}/page", world.base), "token": TOKEN })),
        )
        .await;
    let result = world.sync().await;
    assert!(
        result["detail"].as_str().unwrap().contains("HTTP 404"),
        "{result}"
    );
    // A repository that moved: the push does not follow, since a redirect could carry the token elsewhere.
    world
        .api(
            "PUT",
            &path,
            ADMIN,
            Some(json!({ "url": format!("{}/old.git", world.base) })),
        )
        .await;
    let result = world.sync().await;
    assert!(
        result["detail"]
            .as_str()
            .unwrap()
            .contains("has moved (HTTP 308)"),
        "{result}"
    );
    world
        .api(
            "PUT",
            &path,
            ADMIN,
            Some(json!({ "url": "http://127.0.0.1:9/repo.git" })),
        )
        .await;
    let result = world.sync().await;
    assert_eq!(result["detail"], "the server could not be reached");

    // Put right, it pushes, and the error is cleared.
    world
        .api("PUT", &path, ADMIN, Some(json!({ "url": url })))
        .await;
    let result = world.sync().await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["last_error"], Value::Null);
    assert_eq!(world.files().await.len(), 1);
}

#[tokio::test]
async fn the_job_pushes_enabled_mirrors_and_a_running_push_holds_the_mirror() {
    let Some(world) = world("job").await else {
        return;
    };
    world.set_up().await;
    world
        .object("wlans", "Corp", None, doc! { "ssid": "Corp" })
        .await;

    // Paused: the job leaves it alone.
    world
        .api(
            "PUT",
            &world.mirror_path(),
            ADMIN,
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(
        git_mirror::sync_all(&world.store, &world.vault)
            .await
            .unwrap(),
        0
    );
    let (ok, _) = git(
        &world.repo,
        &["rev-parse", "--verify", "--quiet", "refs/heads/main"],
        None,
    )
    .await
    .unwrap();
    assert!(!ok, "nothing was pushed");

    world
        .api(
            "PUT",
            &world.mirror_path(),
            ADMIN,
            Some(json!({ "enabled": true })),
        )
        .await;
    // Another push holds the mirror.
    world
        .store
        .raw("git_mirrors")
        .update_one(
            doc! {},
            doc! { "$set": { "lease_until": DateTime::from_millis(DateTime::now().timestamp_millis() + 60_000) } },
        )
        .await
        .unwrap();
    assert_eq!(
        git_mirror::sync(&world.store, &world.vault, world.lab).await,
        Err("A push to this mirror is already running".into())
    );
    // A lease left by a push that died is taken over once it has run out.
    world
        .store
        .raw("git_mirrors")
        .update_one(
            doc! {},
            doc! { "$set": { "lease_until": DateTime::from_millis(DateTime::now().timestamp_millis() - 1000) } },
        )
        .await
        .unwrap();
    assert_eq!(
        git_mirror::sync_all(&world.store, &world.vault)
            .await
            .unwrap(),
        1
    );
    assert_eq!(world.files().await.len(), 1);
    assert_eq!(
        git_mirror::sync(&world.store, &world.vault, world.other).await,
        Err("No Git mirror is set up for this organization".into())
    );
}
