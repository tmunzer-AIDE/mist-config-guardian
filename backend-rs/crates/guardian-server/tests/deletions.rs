//! Deletion tracking beyond Python's site cascade (`DELETION_TRACKING`): children the relationship catalog names,
//! objects a complete read no longer returns, and delete audits without an id. Rust-only behaviour, so these are
//! not replayed against Python. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bson::doc;
use bson::oid::ObjectId;
use futures_util::TryStreamExt;
use guardian_core::canonical::HashKey;
use guardian_core::registry::{Scope, get_definition};
use guardian_core::vault::{MIST_CREDENTIAL_CONTEXT, Vault};
use guardian_server::capture::{CaptureContext, Recorder};
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_store::Store;
use guardian_store::documents::organization::Organization;
use guardian_store::documents::snapshot::{
    LogicalObject, ObjectVersion, SnapshotKind, VersionEvent,
};
use guardian_store::documents::webhook::WebhookReceipt;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY: &str = "deletions-test-key-not-a-secret";
const ORG: &str = "8a3e5f2c-1b2d-4c3e-9f40-0000000000aa";
const TOKEN: &str = "deletions-test-token";
const SITE_A: &str = "5a7e0000-0000-4000-8000-00000000000a";
const SITE_B: &str = "5a7e0000-0000-4000-8000-00000000000b";

fn id(n: u32) -> String {
    format!("1f6e0b1c-0000-4000-8000-{n:012x}")
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

/// A Mist that answers each path with a fixed list, page one only; anything else is a 404.
type Answers = Arc<Mutex<HashMap<String, Value>>>;

async fn answer(State(answers): State<Answers>, request: Request) -> Response {
    let path = request.uri().path().to_string();
    let page = request
        .uri()
        .query()
        .unwrap_or("")
        .split('&')
        .find_map(|pair| pair.strip_prefix("page="))
        .unwrap_or("1")
        .to_string();
    match answers.lock().unwrap().get(&path) {
        Some(_) if page != "1" => (StatusCode::OK, "[]").into_response(),
        Some(body) => (StatusCode::OK, body.to_string()).into_response(),
        None => (StatusCode::NOT_FOUND, "{}").into_response(),
    }
}

struct World {
    store: Store,
    vault: Vault,
    hash_key: HashKey,
    organization: Organization,
    endpoint: MistEndpoint,
    answers: Answers,
}

impl World {
    async fn new(name: &str) -> Option<Self> {
        let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
            eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
            return None;
        };
        let store = Store::connect(
            &url,
            &format!("guardian_deletions_{name}_{}", std::process::id()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        let vault = Vault::new(KEY);
        let organization: Organization = bson::from_document(doc! {
            "_id": ObjectId::new(), "mist_org_id": ORG, "name": "Deletions", "status": "verified",
            "encrypted_service_token": vault.encrypt_for_context(TOKEN, MIST_CREDENTIAL_CONTEXT).unwrap(),
            "service_token_last_four": &TOKEN[TOKEN.len() - 4..],
        })
        .unwrap();
        store
            .collection::<Organization>()
            .insert_one(&organization)
            .await
            .unwrap();
        let answers: Answers = Arc::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(answer).with_state(answers.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Some(Self {
            store,
            vault,
            hash_key: HashKey::derive(KEY),
            organization,
            endpoint: MistEndpoint {
                base_url_override: Some(format!("http://{address}")),
                retry_unit: Duration::from_millis(1),
                use_proxy: false,
            },
            answers,
        })
    }

    fn recorder(&self, track_deletions: bool) -> Recorder<'_> {
        Recorder {
            store: &self.store,
            vault: &self.vault,
            hash_key: &self.hash_key,
            track_deletions,
        }
    }

    async fn capture(&self, scope: &str, key: &str, site: Option<&str>, configuration: Value) {
        let context = CaptureContext {
            snapshot_id: None,
            site_id: site,
            new_event: VersionEvent::Initial,
            actor: None,
            audit_id: None,
        };
        self.recorder(true)
            .capture_configuration(
                self.organization.id,
                get_definition(scope, key).unwrap(),
                &object(configuration),
                &context,
            )
            .await
            .unwrap();
    }

    /// The live objects, as `type:mist id`, sorted.
    async fn live(&self) -> Vec<String> {
        let mut live: Vec<String> = self
            .store
            .collection::<LogicalObject>()
            .find(doc! { "is_deleted": false })
            .await
            .unwrap()
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .into_iter()
            .map(|logical| format!("{}:{}", logical.object_type, logical.current_mist_id))
            .collect();
        live.sort();
        live
    }

    async fn missing(
        &self,
        track: bool,
        scope: &str,
        key: &str,
        site: Option<&str>,
        present: Value,
    ) -> u64 {
        let present: Vec<Map<String, Value>> = present
            .as_array()
            .unwrap()
            .iter()
            .map(|item| object(item.clone()))
            .collect();
        self.recorder(track)
            .tombstone_missing(
                self.organization.id,
                get_definition(scope, key).unwrap(),
                site,
                &present,
                None,
                None,
            )
            .await
            .unwrap()
    }

    async fn audit(&self, track: bool, payload: Value) {
        let receipt: WebhookReceipt = bson::from_document(doc! {
            "_id": ObjectId::new(), "organization_id": self.organization.id, "topic": "audits",
            "event_id": "e1", "audit_id": "audit-1", "payload_hash": "h", "encrypted_payload": "x",
            "signature_version": "v1",
        })
        .unwrap();
        self.recorder(track)
            .apply_audit(
                &receipt,
                &object(payload),
                &self.organization,
                &self.endpoint,
            )
            .await
            .unwrap();
    }

    async fn drop(self) {
        self.store.database().drop().await.unwrap();
    }
}

#[tokio::test]
async fn a_deleted_parent_takes_the_children_the_catalog_names() {
    let Some(world) = World::new("cascade").await else {
        return;
    };
    let (template, other_template, map) = (id(1), id(2), id(3));
    world
        .capture(
            "org",
            "templates",
            None,
            json!({ "id": template, "name": "Corp" }),
        )
        .await;
    world
        .capture(
            "org",
            "templates",
            None,
            json!({ "id": other_template, "name": "Lab" }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(10), "ssid": "Guest", "template_id": template }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(11), "ssid": "Guest", "template_id": other_template }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(12), "ssid": "Loose" }),
        )
        .await;
    world
        .capture(
            "org",
            "wxrules",
            None,
            json!({ "id": id(13), "order": 1, "template_id": template }),
        )
        .await;
    world
        .capture(
            "site",
            "maps",
            Some(SITE_A),
            json!({ "id": map, "name": "Floor 1" }),
        )
        .await;
    world
        .capture(
            "site",
            "zones",
            Some(SITE_A),
            json!({ "id": id(20), "name": "Lobby", "map_id": map }),
        )
        .await;
    world
        .capture(
            "site",
            "beacons",
            Some(SITE_A),
            json!({ "id": id(21), "name": "B1", "map_id": id(99) }),
        )
        .await;
    // Another site's maps, and a zone there naming the same map id, are another site's business.
    world
        .capture(
            "site",
            "maps",
            Some(SITE_B),
            json!({ "id": id(4), "name": "Floor 1" }),
        )
        .await;
    world
        .capture(
            "site",
            "zones",
            Some(SITE_B),
            json!({ "id": id(22), "name": "Dock", "map_id": map }),
        )
        .await;
    let before = world.live().await;
    assert_eq!(before.len(), 11);

    // Off: what Python records, nothing more.
    assert_eq!(
        world
            .missing(
                false,
                "org",
                "templates",
                None,
                json!([{ "id": other_template }])
            )
            .await,
        0
    );
    assert_eq!(world.live().await, before);

    // The template is gone: its WLAN and its WxLAN rule go with it, the other template's WLAN stays.
    assert_eq!(
        world
            .missing(
                true,
                "org",
                "templates",
                None,
                json!([{ "id": other_template }])
            )
            .await,
        3
    );
    // The map is gone from its site: its zone goes, a beacon on another map stays, and so does the other site.
    assert_eq!(
        world
            .missing(true, "site", "maps", Some(SITE_A), json!([]))
            .await,
        2
    );
    assert_eq!(
        world.live().await,
        vec![
            format!("beacons:{}", id(21)),
            format!("maps:{}", id(4)),
            format!("templates:{other_template}"),
            format!("wlans:{}", id(11)),
            format!("wlans:{}", id(12)),
            format!("zones:{}", id(22)),
        ]
    );
    // Again: nothing is left to tombstone.
    assert_eq!(
        world
            .missing(
                true,
                "org",
                "templates",
                None,
                json!([{ "id": other_template }])
            )
            .await,
        0
    );
    world.drop().await;
}

#[tokio::test]
async fn a_site_gone_from_a_complete_read_takes_its_objects_and_singletons_are_never_missing() {
    let Some(world) = World::new("sites").await else {
        return;
    };
    for site in [SITE_A, SITE_B] {
        world
            .capture("org", "sites", None, json!({ "id": site, "name": site }))
            .await;
        world
            .capture(
                "site",
                "info",
                Some(site),
                json!({ "id": site, "name": site }),
            )
            .await;
        world
            .capture("site", "settings", Some(site), json!({ "vars": {} }))
            .await;
        world
            .capture(
                "site",
                "devices",
                Some(site),
                json!({ "id": format!("00000000-0000-0000-1000-{}", &site[24..]), "name": "ap" }),
            )
            .await;
    }
    world
        .capture("org", "settings", None, json!({ "password_policy": {} }))
        .await;
    assert_eq!(world.live().await.len(), 9);
    assert_eq!(
        world
            .missing(true, "org", "settings", None, json!([]))
            .await,
        0
    );
    // Site A is gone; its info, settings and device go with it.
    assert_eq!(
        world
            .missing(true, "org", "sites", None, json!([{ "id": SITE_B }]))
            .await,
        4
    );
    let live = world.live().await;
    assert_eq!(live.len(), 5);
    assert!(live.iter().all(|entry| !entry.contains(SITE_A)), "{live:?}");
    world.drop().await;
}

#[tokio::test]
async fn a_delete_audit_without_an_id_reads_its_collection_again() {
    let Some(world) = World::new("audits").await else {
        return;
    };
    let (gone, kept) = (id(30), id(31));
    world
        .capture("org", "wlans", None, json!({ "id": gone, "ssid": "guest" }))
        .await;
    world
        .capture("org", "wlans", None, json!({ "id": kept, "ssid": "guest" }))
        .await;
    let delete =
        json!({ "message": "Delete WLAN \"guest\"", "wlan_id": "None", "admin_name": "Ann" });

    // Two WLANs are named guest, so the name names none; off, that is where it ends.
    world.audit(false, delete.clone()).await;
    assert_eq!(world.live().await.len(), 2);

    // On, a failed read tombstones nothing.
    world.audit(true, delete.clone()).await;
    assert_eq!(world.live().await.len(), 2);

    // A complete read says which one went.
    world.answers.lock().unwrap().insert(
        format!("/api/v1/orgs/{ORG}/wlans"),
        json!([{ "id": kept, "ssid": "guest" }]),
    );
    world.audit(true, delete).await;
    assert_eq!(world.live().await, vec![format!("wlans:{kept}")]);

    // An audit that names an id this backend never stored reads nothing again, even if the read would differ.
    world
        .answers
        .lock()
        .unwrap()
        .insert(format!("/api/v1/orgs/{ORG}/wlans"), json!([]));
    world
        .audit(
            true,
            json!({ "message": "Delete WLAN \"other\"", "wlan_id": id(39) }),
        )
        .await;
    assert_eq!(world.live().await, vec![format!("wlans:{kept}")]);
    let tombstone = world
        .store
        .raw("object_versions")
        .find_one(doc! { "is_deleted": true })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tombstone.get_str("actor").unwrap(), "Ann");
    assert_eq!(tombstone.get_str("audit_id").unwrap(), "audit-1");
    world.drop().await;
}

#[tokio::test]
async fn a_delete_audit_with_an_id_takes_the_children_only_when_tracking() {
    let Some(world) = World::new("audit_ids").await else {
        return;
    };
    let (corp, lab) = (id(40), id(41));
    for (template, wlan) in [(&corp, id(42)), (&lab, id(43))] {
        world
            .capture(
                "org",
                "templates",
                None,
                json!({ "id": template, "name": template }),
            )
            .await;
        world
            .capture(
                "org",
                "wlans",
                None,
                json!({ "id": wlan, "ssid": "Guest", "template_id": template }),
            )
            .await;
    }

    // Off: the template goes, its WLAN stays, as Python records it.
    world
        .audit(
            false,
            json!({ "message": "Delete Template \"Corp\"", "template_id": corp }),
        )
        .await;
    assert_eq!(
        world.live().await,
        vec![
            format!("templates:{lab}"),
            format!("wlans:{}", id(42)),
            format!("wlans:{}", id(43)),
        ]
    );

    // On: the WLAN goes with its template.
    world
        .audit(
            true,
            json!({ "message": "Delete Template \"Lab\"", "template_id": lab }),
        )
        .await;
    assert_eq!(world.live().await, vec![format!("wlans:{}", id(42))]);
    world.drop().await;
}

#[tokio::test]
async fn a_delete_audit_reads_nothing_again_without_a_usable_token() {
    let Some(mut world) = World::new("tokens").await else {
        return;
    };
    world.organization.encrypted_service_token = "not-a-token".into();
    for wlan in [id(50), id(51)] {
        world
            .capture("org", "wlans", None, json!({ "id": wlan, "ssid": "guest" }))
            .await;
    }
    world.answers.lock().unwrap().insert(
        format!("/api/v1/orgs/{ORG}/wlans"),
        json!([{ "id": id(51), "ssid": "guest" }]),
    );
    world
        .audit(
            true,
            json!({ "message": "Delete WLAN \"guest\"", "wlan_id": "None" }),
        )
        .await;
    assert_eq!(world.live().await.len(), 2);
    world.drop().await;
}

#[tokio::test]
async fn a_snapshot_tombstones_what_a_complete_read_no_longer_returns() {
    let Some(world) = World::new("snapshots").await else {
        return;
    };
    world
        .capture("org", "sites", None, json!({ "id": SITE_A, "name": "A" }))
        .await;
    world
        .capture(
            "site",
            "maps",
            Some(SITE_A),
            json!({ "id": id(60), "name": "Floor 1" }),
        )
        .await;
    for wlan in [id(61), id(62)] {
        world
            .capture("org", "wlans", None, json!({ "id": wlan, "ssid": "guest" }))
            .await;
    }
    // A second site, gone with its map: the cascade counts too.
    world
        .capture("org", "sites", None, json!({ "id": SITE_B, "name": "B" }))
        .await;
    world
        .capture(
            "site",
            "maps",
            Some(SITE_B),
            json!({ "id": id(63), "name": "Floor 1" }),
        )
        .await;
    {
        let mut answers = world.answers.lock().unwrap();
        answers.insert(
            format!("/api/v1/orgs/{ORG}/sites"),
            json!([{ "id": SITE_A, "name": "A" }]),
        );
        answers.insert(
            format!("/api/v1/orgs/{ORG}/wlans"),
            json!([{ "id": id(62), "ssid": "guest" }]),
        );
        // Every other read fails, the site's maps among them: a failed read says nothing is gone.
    }
    let processor = |track_deletions| Processor {
        store: world.store.clone(),
        vault: Vault::new(KEY),
        hash_key: HashKey::derive(KEY),
        mist: world.endpoint.clone(),
        track_deletions,
        extended_coverage: false,
        side_content: None,
        guardian_enabled: false,
    };
    let untracked = processor(false)
        .run_snapshot(world.organization.id, SnapshotKind::Manual, None)
        .await
        .unwrap();
    assert_eq!(world.live().await.len(), 6);
    assert_eq!(untracked.deleted_objects, 0);
    let tracked = processor(true)
        .run_snapshot(world.organization.id, SnapshotKind::Manual, None)
        .await
        .unwrap();
    // The manifest counts what it marked deleted: a WLAN, and a site with its map.
    assert_eq!(tracked.deleted_objects, 3);
    let stored = world
        .store
        .collection::<guardian_store::documents::snapshot::SnapshotManifest>()
        .find_one(bson::doc! { "_id": tracked.id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.deleted_objects, 3);
    assert_eq!(
        world.live().await,
        vec![
            format!("maps:{}", id(60)),
            format!("sites:{SITE_A}"),
            format!("wlans:{}", id(62)),
        ]
    );
    world.drop().await;
}

#[tokio::test]
async fn extended_coverage_collects_the_types_python_never_backed_up() {
    let Some(world) = World::new("extended").await else {
        return;
    };
    {
        let mut answers = world.answers.lock().unwrap();
        answers.insert(
            format!("/api/v1/orgs/{ORG}/sites"),
            json!([{ "id": SITE_A, "name": "A" }]),
        );
        answers.insert(
            format!("/api/v1/orgs/{ORG}/wxtags"),
            json!([{ "id": id(70), "name": "Printers", "type": "match" }]),
        );
        answers.insert(
            format!("/api/v1/orgs/{ORG}/wxtunnels"),
            json!([{ "id": id(71), "name": "Guest tunnel", "secret": "tunnel-secret" }]),
        );
        answers.insert(
            format!("/api/v1/sites/{SITE_A}/assetfilters"),
            json!([{ "id": id(72), "name": "Badges" }]),
        );
    }
    let processor = |extended_coverage| Processor {
        store: world.store.clone(),
        vault: Vault::new(KEY),
        hash_key: HashKey::derive(KEY),
        mist: world.endpoint.clone(),
        track_deletions: false,
        extended_coverage,
        side_content: None,
        guardian_enabled: false,
    };
    // Off, a snapshot reads what Python reads, and nothing else: no error even names the other types.
    let manifest = processor(false)
        .run_snapshot(world.organization.id, SnapshotKind::Manual, None)
        .await
        .unwrap();
    assert_eq!(world.live().await, vec![format!("sites:{SITE_A}")]);
    let extended = |object_type: &str, site: bool| {
        guardian_core::registry::extended_definitions()
            .iter()
            .any(|d| d.key == object_type && (d.scope == Scope::Site) == site)
    };
    assert!(
        manifest
            .errors
            .iter()
            .all(|error| !extended(&error.object_type, error.scope_id.is_some())),
        "{:?}",
        manifest.errors
    );
    // On, they are collected like any other, their secrets protected.
    let manifest = processor(true)
        .run_snapshot(world.organization.id, SnapshotKind::Manual, None)
        .await
        .unwrap();
    assert_eq!(
        world.live().await,
        vec![
            format!("assetfilters:{}", id(72)),
            format!("sites:{SITE_A}"),
            format!("wxtags:{}", id(70)),
            format!("wxtunnels:{}", id(71)),
        ]
    );
    // A type Mist would not read is an error of the snapshot, as any.
    assert!(
        manifest
            .errors
            .iter()
            .any(|error| error.object_type == "evpn_topologies"
                && error.scope_id.as_deref() == Some(SITE_A)),
        "{:?}",
        manifest.errors
    );
    let tunnel = world
        .store
        .collection::<ObjectVersion>()
        .find_one(doc! { "configuration.name": "Guest tunnel" })
        .await
        .unwrap()
        .unwrap();
    assert!(
        tunnel.configuration.get_document("secret").is_ok(),
        "{:?}",
        tunnel.configuration
    );
    world.drop().await;
}
