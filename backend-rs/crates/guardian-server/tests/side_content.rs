//! Side content (`SIDE_CONTENT`): what objects keep behind a URL, backed up by snapshots. Rust-only behaviour, so
//! not replayed against Python. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use bson::doc;
use bson::oid::ObjectId;
use futures_util::TryStreamExt;
use guardian_core::canonical::HashKey;
use guardian_core::vault::{MIST_CREDENTIAL_CONTEXT, Vault};
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_server::side_content::{SideContentSettings, sha256_hex};
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::side_content::{SideContentBlob, SideContentCapture};
use guardian_store::documents::snapshot::{SnapshotKind, SnapshotManifest, SnapshotStatus};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY: &str = "side-content-test-key-not-a-secret";
const ORG: &str = "8a3e5f2c-1b2d-4c3e-9f40-0000000000bb";
const TOKEN: &str = "side-content-test-token";
const SITE: &str = "5a7e0000-0000-4000-8000-0000000000c1";

fn id(n: u32) -> String {
    format!("2f6e0b1c-0000-4000-8000-{n:012x}")
}

fn png(tag: &str) -> Vec<u8> {
    let mut data = b"\x89PNG\r\n\x1a\n".to_vec();
    data.extend_from_slice(tag.as_bytes());
    data
}

#[derive(Default)]
struct Fake {
    /// Mist API paths and the list each answers on page one.
    api: HashMap<String, Value>,
    /// File paths and what each answers: content type and body.
    files: HashMap<String, (&'static str, Vec<u8>)>,
    /// Requests per file path, and whether any carried an Authorization header.
    hits: HashMap<String, usize>,
    authorized_file_reads: usize,
}

type Shared = Arc<Mutex<Fake>>;

async fn answer(State(fake): State<Shared>, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let mut fake = fake.lock().unwrap();
    if path == "/loop" {
        *fake.hits.entry(path.clone()).or_default() += 1;
        return (StatusCode::FOUND, [(header::LOCATION, "/loop")]).into_response();
    }
    if let Some(target) = path.strip_prefix("/stream") {
        // Sent in chunks, with no length announced.
        let Some((content_type, body)) = fake.files.get(&format!("/files{target}")).cloned() else {
            return (StatusCode::NOT_FOUND, "missing").into_response();
        };
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
            body.chunks(8).map(|c| Ok(c.to_vec())).collect();
        let body = axum::body::Body::from_stream(futures_util::stream::iter(chunks));
        return (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response();
    }
    if let Some(target) = path.strip_prefix("/redirect") {
        *fake.hits.entry(path.clone()).or_default() += 1;
        return (
            StatusCode::FOUND,
            [(header::LOCATION, format!("/files{target}"))],
        )
            .into_response();
    }
    if path.starts_with("/files/") {
        *fake.hits.entry(path.clone()).or_default() += 1;
        if request.headers().contains_key(header::AUTHORIZATION) {
            fake.authorized_file_reads += 1;
        }
        return match fake.files.get(&path) {
            Some((content_type, body)) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, *content_type)],
                body.clone(),
            )
                .into_response(),
            None => (StatusCode::NOT_FOUND, "missing").into_response(),
        };
    }
    let page = request
        .uri()
        .query()
        .unwrap_or("")
        .split('&')
        .find_map(|pair| pair.strip_prefix("page="))
        .unwrap_or("1")
        .to_string();
    match fake.api.get(&path) {
        Some(_) if page != "1" => (StatusCode::OK, "[]").into_response(),
        Some(body) => (StatusCode::OK, body.to_string()).into_response(),
        None => (StatusCode::NOT_FOUND, "{}").into_response(),
    }
}

struct World {
    store: Store,
    organization: Organization,
    endpoint: MistEndpoint,
    base: String,
    fake: Shared,
}

impl World {
    async fn new(name: &str) -> Option<Self> {
        let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
            eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
            return None;
        };
        let store = Store::connect(
            &url,
            &format!("guardian_side_content_{name}_{}", std::process::id()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        let vault = Vault::new(KEY);
        let organization: Organization = bson::from_document(doc! {
            "_id": ObjectId::new(), "mist_org_id": ORG, "name": "Side content", "status": "verified",
            "encrypted_service_token": vault.encrypt_for_context(TOKEN, MIST_CREDENTIAL_CONTEXT).unwrap(),
            "service_token_last_four": &TOKEN[TOKEN.len() - 4..],
        })
        .unwrap();
        store
            .collection::<Organization>()
            .insert_one(&organization)
            .await
            .unwrap();
        // Every read Python makes answers, empty, so a snapshot completes unless a test says otherwise.
        let mut answers = Fake::default();
        for definition in guardian_core::registry::collected(false) {
            let path = definition
                .endpoint
                .replace("{org_id}", ORG)
                .replace("{site_id}", SITE);
            let empty = if definition.is_list {
                json!([])
            } else {
                json!({})
            };
            answers.api.insert(path, empty);
        }
        let fake: Shared = Arc::new(Mutex::new(answers));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(answer).with_state(fake.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Some(Self {
            store,
            organization,
            endpoint: MistEndpoint {
                base_url_override: Some(format!("http://{address}")),
                retry_unit: Duration::from_millis(1),
                use_proxy: false,
            },
            base: format!("http://{address}"),
            fake,
        })
    }

    fn settings() -> SideContentSettings {
        SideContentSettings {
            allow_private_addresses: true,
            use_proxy: false,
            ..SideContentSettings::new(Vec::new())
        }
    }

    async fn snapshot(&self, side_content: Option<SideContentSettings>) -> SnapshotManifest {
        Processor {
            store: self.store.clone(),
            vault: Vault::new(KEY),
            hash_key: HashKey::derive(KEY),
            mist: self.endpoint.clone(),
            track_deletions: false,
            extended_coverage: false,
            side_content,
            guardian_enabled: false,
        }
        .run_snapshot(self.organization.id, SnapshotKind::Manual, None)
        .await
        .unwrap()
    }

    fn api(&self, path: String, body: Value) {
        self.fake.lock().unwrap().api.insert(path, body);
    }

    fn file(&self, path: &str, content_type: &'static str, body: Vec<u8>) {
        self.fake
            .lock()
            .unwrap()
            .files
            .insert(path.to_string(), (content_type, body));
    }

    fn hits(&self, path: &str) -> usize {
        self.fake
            .lock()
            .unwrap()
            .hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    /// Every capture, oldest first.
    async fn captures(&self) -> Vec<SideContentCapture> {
        let mut captures: Vec<SideContentCapture> = self
            .store
            .collection::<SideContentCapture>()
            .find(doc! {})
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        captures.sort_by_key(|c| (c.captured_at, c.id));
        captures
    }

    async fn latest(&self, slot: &str) -> Option<SideContentCapture> {
        self.captures()
            .await
            .into_iter()
            .rev()
            .find(|c| c.slot == slot)
    }

    async fn blobs(&self) -> Vec<SideContentBlob> {
        self.store
            .collection::<SideContentBlob>()
            .find(doc! {})
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap()
    }

    async fn drop(self) {
        self.store.database().drop().await.unwrap();
    }
}

#[tokio::test]
async fn side_content_is_kept_once_and_read_again_only_when_its_file_changes() {
    let Some(world) = World::new("history").await else {
        return;
    };
    let base = world.base.clone();
    world.api(
        format!("/api/v1/orgs/{ORG}/sites"),
        json!([{ "id": SITE, "name": "HQ" }]),
    );
    let maps = |url: &str| json!([{ "id": id(1), "name": "Floor 1", "type": "image", "url": format!("{base}{url}") }]);
    world.api(
        format!("/api/v1/sites/{SITE}/maps"),
        maps("/files/floor1.png?Signature=one"),
    );
    world.api(
        format!("/api/v1/orgs/{ORG}/wlans"),
        json!([{
            "id": id(2), "ssid": "guest",
            "portal_template_url": format!("{base}/files/guest.json?Signature=one"),
            "portal_image": format!("{base}/redirect/guest.png"),
        }]),
    );
    world.file("/files/floor1.png", "binary/octet-stream", png("floor one"));
    world.file("/files/floor1-copy.png", "image/png", png("floor one"));
    world.file("/files/floor2.png", "image/png", png("floor two"));
    world.file(
        "/files/guest.json",
        "application/json",
        br#"{"title":"Welcome"}"#.to_vec(),
    );
    world.file("/files/guest.png", "image/png", png("guest"));

    // Off, a snapshot reads nothing behind a URL, as Python.
    world.snapshot(None).await;
    assert!(world.captures().await.is_empty());
    assert!(world.blobs().await.is_empty());
    assert_eq!(world.hits("/files/floor1.png"), 0);

    // On, each slot is read once, through a redirect when Mist answers with one, and never with the Mist token.
    let manifest = world.snapshot(Some(World::settings())).await;
    assert_eq!(
        manifest.status,
        SnapshotStatus::Completed,
        "{:?}",
        manifest.errors
    );
    assert!(
        manifest.side_content_errors.is_empty(),
        "{:?}",
        manifest.side_content_errors
    );
    let captures = world.captures().await;
    assert_eq!(captures.len(), 3, "{captures:?}");
    let floor = world.latest("image").await.unwrap();
    assert_eq!(
        floor.sha256.as_deref(),
        Some(sha256_hex(&png("floor one")).as_str())
    );
    assert_eq!(floor.content_type.as_deref(), Some("image/png"));
    assert_eq!(
        floor.source.as_deref(),
        Some(format!("{base}/files/floor1.png").as_str())
    );
    assert_eq!(floor.snapshot_id, Some(manifest.id));
    assert_eq!(floor.organization_id, world.organization.id);
    let template = world.latest("portal_template").await.unwrap();
    assert_eq!(template.content_type.as_deref(), Some("application/json"));
    assert_eq!(
        world.latest("portal_image").await.unwrap().size,
        Some(png("guest").len() as i64)
    );
    assert_eq!(world.hits("/redirect/guest.png"), 1);
    assert_eq!(world.hits("/files/guest.png"), 1);
    assert_eq!(world.fake.lock().unwrap().authorized_file_reads, 0);
    let blob = world
        .store
        .collection::<SideContentBlob>()
        .find_one(doc! { "_id": sha256_hex(&png("floor one")) })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blob.data.bytes, png("floor one"));
    assert_eq!(blob.size, png("floor one").len() as i64);

    // A new signature on the same file is not a new file.
    world.api(
        format!("/api/v1/sites/{SITE}/maps"),
        maps("/files/floor1.png?Signature=two"),
    );
    world.snapshot(Some(World::settings())).await;
    assert_eq!(world.hits("/files/floor1.png"), 1);
    assert_eq!(world.captures().await.len(), 3);

    // Another file with the same bytes is read, kept once, and only where it is read from changes.
    world.api(
        format!("/api/v1/sites/{SITE}/maps"),
        maps("/files/floor1-copy.png"),
    );
    world.snapshot(Some(World::settings())).await;
    assert_eq!(world.hits("/files/floor1-copy.png"), 1);
    assert_eq!(world.captures().await.len(), 3);
    assert_eq!(
        world.latest("image").await.unwrap().source.as_deref(),
        Some(format!("{base}/files/floor1-copy.png").as_str())
    );
    assert_eq!(world.blobs().await.len(), 3);

    // New content is a new capture; the old one stays for a restore to an earlier instant.
    world.api(
        format!("/api/v1/sites/{SITE}/maps"),
        maps("/files/floor2.png"),
    );
    world.snapshot(Some(World::settings())).await;
    assert_eq!(world.captures().await.len(), 4);
    assert_eq!(
        world.latest("image").await.unwrap().sha256.as_deref(),
        Some(sha256_hex(&png("floor two")).as_str())
    );
    assert_eq!(world.blobs().await.len(), 4);

    // A slot emptied is recorded as empty, once.
    world.api(
        format!("/api/v1/orgs/{ORG}/wlans"),
        json!([{ "id": id(2), "ssid": "guest", "portal_template_url": format!("{base}/files/guest.json") }]),
    );
    world.snapshot(Some(World::settings())).await;
    world.snapshot(Some(World::settings())).await;
    assert_eq!(world.captures().await.len(), 5);
    let emptied = world.latest("portal_image").await.unwrap();
    assert_eq!(
        (emptied.source, emptied.sha256, emptied.size),
        (None, None, None)
    );
    assert_eq!(world.hits("/files/guest.json"), 1);
    world.drop().await;
}

#[tokio::test]
async fn what_cannot_be_read_is_reported_and_the_slot_keeps_what_it_held() {
    let Some(world) = World::new("errors").await else {
        return;
    };
    let base = world.base.clone();
    world.api(
        format!("/api/v1/orgs/{ORG}/sites"),
        json!([{ "id": SITE, "name": "HQ" }]),
    );
    world.api(
        format!("/api/v1/sites/{SITE}/devices"),
        json!([{ "id": id(3), "name": "AP lobby", "mac": "5c5b35000001", "type": "ap",
                 "image1_url": format!("{base}/files/lobby.png?Signature=secret-signature") }]),
    );
    world.api(
        format!("/api/v1/orgs/{ORG}/nacportals"),
        json!([{ "id": id(4), "name": "Visitors", "template_url": format!("{base}/files/visitors.txt") }]),
    );
    world.api(
        format!("/api/v1/sites/{SITE}/maps"),
        json!([{ "id": id(5), "name": "Big", "url": format!("{base}/files/big.png") }]),
    );
    world.file(
        "/files/visitors.txt",
        "text/plain",
        b"not a template".to_vec(),
    );
    world.file("/files/big.png", "image/png", png(&"x".repeat(64)));
    world.api(
        format!("/api/v1/sites/{SITE}/wlans"),
        json!([{ "id": id(6), "ssid": "lobby", "portal_image": format!("{base}/stream/big.png") }]),
    );
    world.api(
        format!("/api/v1/orgs/{ORG}/pskportals"),
        json!([{ "id": id(7), "name": "Staff", "bg_image_url": format!("{base}/loop") }]),
    );
    let settings = SideContentSettings {
        max_image_bytes: 32,
        ..World::settings()
    };

    let manifest = world.snapshot(Some(settings.clone())).await;
    // The configuration was read, so the snapshot is complete; what is missing is said apart.
    assert_eq!(
        manifest.status,
        SnapshotStatus::Completed,
        "{:?}",
        manifest.errors
    );
    assert!(manifest.errors.is_empty());
    let messages: Vec<String> = manifest
        .side_content_errors
        .iter()
        .map(|e| {
            format!(
                "{}|{}|{}",
                e.object_type,
                e.scope_id.as_deref().unwrap_or(""),
                e.message
            )
        })
        .collect();
    assert!(
        messages.contains(&format!(
            "devices|{SITE}|The image1 of AP lobby was not backed up: the address answered 404"
        )),
        "{messages:?}"
    );
    assert!(
        messages.contains(&"nacportals||The portal template of Visitors was not backed up: the content is not a JSON object".to_string()),
        "{messages:?}"
    );
    assert!(
        messages.contains(&format!(
            "maps|{SITE}|The image of Big was not backed up: the content is larger than 32 bytes"
        )),
        "{messages:?}"
    );
    assert!(
        messages.contains(&format!(
            "wlans|{SITE}|The portal image of lobby was not backed up: the content is larger than 32 bytes"
        )),
        "{messages:?}"
    );
    assert!(
        messages.contains(
            &"pskportals||The portal image of Staff was not backed up: more than 3 redirects"
                .to_string()
        ),
        "{messages:?}"
    );
    assert_eq!(world.hits("/loop"), 4);
    assert_eq!(messages.len(), 5, "{messages:?}");
    assert!(manifest.side_content_errors.iter().all(|e| e.retryable));
    assert!(
        !messages.iter().any(|m| m.contains("secret-signature")),
        "{messages:?}"
    );
    assert!(world.captures().await.is_empty());
    assert!(world.blobs().await.is_empty());
    let stored = world
        .store
        .collection::<SnapshotManifest>()
        .find_one(doc! { "_id": manifest.id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.side_content_errors, manifest.side_content_errors);

    // Once readable, the next snapshot keeps it; a later failure leaves that capture as the slot's content.
    world.file("/files/lobby.png", "image/png", png("lobby"));
    let manifest = world.snapshot(Some(settings.clone())).await;
    assert_eq!(manifest.side_content_errors.len(), 4);
    assert_eq!(world.captures().await.len(), 1);
    world.api(
        format!("/api/v1/sites/{SITE}/devices"),
        json!([{ "id": id(3), "name": "AP lobby", "mac": "5c5b35000001", "type": "ap",
                 "image1_url": format!("{base}/files/lobby-new.png") }]),
    );
    let manifest = world.snapshot(Some(settings)).await;
    assert_eq!(manifest.side_content_errors.len(), 5);
    let captures = world.captures().await;
    assert_eq!(captures.len(), 1);
    assert_eq!(
        captures[0].sha256.as_deref(),
        Some(sha256_hex(&png("lobby")).as_str())
    );
    world.drop().await;
}

#[tokio::test]
async fn a_snapshot_without_side_content_errors_stores_none() {
    let Some(world) = World::new("clean").await else {
        return;
    };
    // Its history is read newest first by object and slot, so that index is made with the others.
    let indexes = world
        .store
        .raw("side_content_captures")
        .list_index_names()
        .await
        .unwrap();
    assert!(
        indexes.contains(&"side_content_capture_history".to_string()),
        "{indexes:?}"
    );
    world.api(format!("/api/v1/orgs/{ORG}/sites"), json!([]));
    let manifest = world.snapshot(Some(World::settings())).await;
    assert!(manifest.side_content_errors.is_empty());
    let raw = world
        .store
        .raw("snapshot_manifests")
        .find_one(doc! { "_id": manifest.id })
        .await
        .unwrap()
        .unwrap();
    // Python's manifest has no such field, so it is written only when there is something in it.
    assert!(!raw.contains_key("side_content_errors"), "{raw:?}");
    world.drop().await;
}
