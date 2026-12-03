//! The change-group projection of changes Python's per-device monitoring once watched. Those monitoring sessions are
//! not ported: a group they name is projected like any other, whether its own receipt or a device event rebuilds it.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use guardian_core::canonical::HashKey;
use guardian_core::vault::Vault;
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_store::Store;
use guardian_store::documents::webhook::{AuditChangeGroup, WebhookReceipt};
use serde_json::{Map, Value, json};
use std::time::Duration;

const KEY: &str = "test-key";
const SITE: &str = "5f1c0b2e-7a3d-4e5f-8a6b-000000000001";
const AP: &str = "5c5b35000001";

struct Lab {
    store: Store,
    processor: Processor,
    organization: ObjectId,
}

impl Lab {
    async fn new(name: &str) -> Option<Self> {
        let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
            eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
            return None;
        };
        let database = format!("guardian_projection_test_{name}_{}", std::process::id());
        let store = Store::connect(&url, &database, Duration::from_secs(5))
            .await
            .unwrap();
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        let processor = Processor {
            store: store.clone(),
            vault: Vault::new(KEY),
            hash_key: HashKey::derive(KEY),
            mist: MistEndpoint {
                base_url_override: Some("http://127.0.0.1:9".into()),
                retry_unit: Duration::from_millis(1),
                use_proxy: false,
            },
            track_deletions: false,
            extended_coverage: false,
            side_content: None,
            guardian_enabled: false,
        };
        Some(Self {
            store,
            processor,
            organization: ObjectId::new(),
        })
    }

    /// A WLAN change at the site under `audit_id`, with the group Python's capture left for it.
    async fn change(&self, audit_id: &str) {
        let logical = ObjectId::new();
        let now = DateTime::now();
        self.store
            .raw("logical_objects")
            .insert_one(doc! {
                "_id": logical, "organization_id": self.organization, "scope": "site", "object_type": "wlans",
                "source_key": "wlan-1", "current_mist_id": "wlan-1", "site_mist_id": SITE, "name": "Corp",
                "current_version": 2_i64, "created_at": now, "updated_at": now,
            })
            .await
            .unwrap();
        for (version, auth) in [(1_i64, "psk"), (2, "eap")] {
            self.store
                .raw("object_versions")
                .insert_one(doc! {
                    "_id": ObjectId::new(), "organization_id": self.organization, "logical_object_id": logical,
                    "incarnation_id": logical, "snapshot_id": Bson::Null, "version": version,
                    "event": if version == 1 { "initial" } else { "updated" },
                    "configuration": { "ssid": "Corp", "auth": { "type": auth } },
                    "configuration_hash": format!("hash-{version}"), "observed_at": now,
                    "actor": "admin@example.net",
                    "audit_id": if version == 2 { Bson::from(audit_id) } else { Bson::Null },
                })
                .await
                .unwrap();
        }
        self.store
            .raw("audit_change_groups")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": self.organization, "audit_id": audit_id,
                "created_at": now, "updated_at": now, "occurred_at": now, "affected_site_ids": [SITE],
                "changed_objects": [], "impact_severity": "warning", "monitoring_session_ids": [ObjectId::new()],
            })
            .await
            .unwrap();
    }

    /// The session Python's monitoring opened on the access point for `audit_id`.
    async fn session(&self, audit_id: &str) {
        self.store
            .raw("monitoring_sessions")
            .insert_one(doc! {
                "_id": ObjectId::new(), "organization_id": self.organization, "audit_ids": [audit_id],
                "device_mac": AP, "site_id": SITE, "active": true, "created_at": DateTime::now(),
            })
            .await
            .unwrap();
    }

    async fn group(&self, audit_id: &str) -> AuditChangeGroup {
        self.store
            .collection::<AuditChangeGroup>()
            .find_one(doc! { "organization_id": self.organization, "audit_id": audit_id })
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn a_change_python_monitored_is_projected_without_its_sessions() {
    let Some(lab) = Lab::new("monitored").await else {
        return;
    };
    lab.change("audit-1").await;
    lab.session("audit-1").await;
    let projected = lab
        .processor
        .rebuild_projection(lab.organization, "audit-1")
        .await
        .expect("a monitored change is projected")
        .expect("its group exists");
    assert_eq!(projected.changed_objects.len(), 1);
    let stored = lab.group("audit-1").await;
    assert_eq!(stored.changed_objects.len(), 1);
    assert!(stored.monitoring_session_ids.is_empty());
    assert_eq!(
        bson::to_bson(&stored.impact_severity).unwrap(),
        Bson::String("none".into())
    );
    lab.store.database().drop().await.unwrap();
}

#[tokio::test]
async fn a_device_event_without_an_audit_rebuilds_the_change_its_session_watched() {
    let Some(lab) = Lab::new("device_event").await else {
        return;
    };
    lab.change("audit-1").await;
    lab.session("audit-1").await;
    let receipt: WebhookReceipt = bson::from_document(doc! {
        "_id": ObjectId::new(), "organization_id": lab.organization, "topic": "device-events",
        "event_id": "event-1", "audit_id": Bson::Null, "payload_hash": "hash", "encrypted_payload": "unused",
        "signature_version": "v2", "source_ip": Bson::Null, "processing_error": Bson::Null,
        "processed_at": Bson::Null, "deployment": Bson::Null,
    })
    .unwrap();
    let payload: Map<String, Value> =
        json!({ "type": "AP_DISCONNECTED", "mac": "5c:5b:35:00:00:01" })
            .as_object()
            .unwrap()
            .clone();
    let projected = lab
        .processor
        .project(&receipt, &payload)
        .await
        .expect("the device event is processed");
    assert!(projected.is_none(), "the receipt has no audit of its own");
    assert_eq!(lab.group("audit-1").await.changed_objects.len(), 1);
    lab.store.database().drop().await.unwrap();
}
