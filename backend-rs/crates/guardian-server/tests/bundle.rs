//! The dependency-aware restore bundle against history in MongoDB: what a deleted WLAN template and a deleted site
//! take with them, what is only offered, and the order the actions run in. Rust-only, so not replayed against
//! Python. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, doc};
use guardian_core::canonical::HashKey;
use guardian_core::registry::get_definition;
use guardian_core::vault::Vault;
use guardian_server::bundle::{
    Bundle, BundleError, BundleRequest, Group, Plan, Selection, Why, build,
};
use guardian_server::capture::{CaptureContext, Recorder};
use guardian_store::Store;
use guardian_store::documents::restore::{RestoreActionReason, RestoreActionType};
use guardian_store::documents::snapshot::{LogicalObject, VersionEvent};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::time::Duration;

const KEY: &str = "bundle-test-key-not-a-secret";

fn id(n: u32) -> String {
    format!("2b7c0d1e-0000-4000-8000-{n:012x}")
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

struct World {
    store: Store,
    vault: Vault,
    hash_key: HashKey,
    organization_id: ObjectId,
}

impl World {
    async fn new(name: &str) -> Option<Self> {
        let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
            eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
            return None;
        };
        let store = Store::connect(
            &url,
            &format!("guardian_bundle_{name}_{}", std::process::id()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        store.database().drop().await.unwrap();
        store.ensure_indexes(&[]).await.unwrap();
        Some(Self {
            store,
            vault: Vault::new(KEY),
            hash_key: HashKey::derive(KEY),
            organization_id: ObjectId::new(),
        })
    }

    fn recorder(&self) -> Recorder<'_> {
        Recorder {
            store: &self.store,
            vault: &self.vault,
            hash_key: &self.hash_key,
            track_deletions: true,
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
        self.recorder()
            .capture_configuration(
                self.organization_id,
                get_definition(scope, key).unwrap(),
                &object(configuration),
                &context,
            )
            .await
            .unwrap();
    }

    /// What a complete read of one collection returned; the rest is deleted, with what it takes.
    async fn read(&self, scope: &str, key: &str, site: Option<&str>, present: Value) {
        let present: Vec<Map<String, Value>> = present
            .as_array()
            .unwrap()
            .iter()
            .map(|item| object(item.clone()))
            .collect();
        self.recorder()
            .tombstone_missing(
                self.organization_id,
                get_definition(scope, key).unwrap(),
                site,
                &present,
                None,
                None,
            )
            .await
            .unwrap();
    }

    async fn logical(&self, object_type: &str, mist_id: &str) -> LogicalObject {
        self.store
            .collection::<LogicalObject>()
            .find_one(doc! { "object_type": object_type, "current_mist_id": mist_id })
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{object_type} {mist_id} was captured"))
    }

    async fn bundle(&self, object_type: &str, mist_id: &str) -> Bundle {
        let target = self.logical(object_type, mist_id).await;
        build(
            &self.store,
            self.organization_id,
            &BundleRequest {
                logical_object_id: target.id,
                at: None,
            },
        )
        .await
        .unwrap()
    }

    async fn drop(self) {
        self.store.database().drop().await.unwrap();
    }
}

/// Later captures land on a later millisecond.
async fn later() {
    tokio::time::sleep(Duration::from_millis(5)).await;
}

/// The bundle's objects in one group, as `type:name`, sorted.
fn group(bundle: &Bundle, group: Group) -> Vec<String> {
    let mut names: Vec<String> = bundle
        .items
        .iter()
        .filter(|item| item.group == group)
        .map(|item| format!("{}:{}", item.logical.object_type, item.logical.name))
        .collect();
    names.sort();
    names
}

/// The plan's actions in order, as `action type:name`.
fn steps(plan: &Plan) -> Vec<String> {
    plan.actions
        .iter()
        .map(|action| {
            format!(
                "{} {}:{}",
                action.action.as_str(),
                action.object_type,
                action.object_name
            )
        })
        .collect()
}

/// The `vlan_id` the default plan writes for one object.
fn plan_default_wlan_vlan(bundle: &Bundle, vault: &Vault, logical_id: ObjectId) -> Option<i64> {
    let plan = bundle.plan(&Selection::default(), vault).unwrap();
    let action = plan
        .actions
        .iter()
        .find(|action| action.logical_object_id == logical_id)?;
    action
        .protected_configuration
        .get("vlan_id")
        .and_then(|value| match value {
            Bson::Int32(n) => Some(i64::from(*n)),
            Bson::Int64(n) => Some(*n),
            _ => None,
        })
}

fn invalid(result: Result<Plan, BundleError>) -> String {
    match result {
        Err(BundleError::Invalid(message)) => message,
        other => panic!("refused, not {other:?}"),
    }
}

#[tokio::test]
async fn a_deleted_wlan_template_comes_back_with_its_wlans_rules_and_what_they_require() {
    let Some(world) = World::new("template").await else {
        return;
    };
    let (site, gone_site, template, profile, tunnel) = (id(1), id(2), id(3), id(4), id(5));
    let (lab, second_tunnel) = (id(6), id(7));
    world
        .capture("org", "sites", None, json!({ "id": site, "name": "Paris" }))
        .await;
    world
        .capture(
            "org",
            "sites",
            None,
            json!({ "id": gone_site, "name": "Lyon" }),
        )
        .await;
    world
        .capture(
            "org",
            "mxtunnels",
            None,
            json!({ "id": tunnel, "name": "Tunnel" }),
        )
        .await;
    world
        .capture(
            "org",
            "mxtunnels",
            None,
            json!({ "id": second_tunnel, "name": "Tunnel 2" }),
        )
        .await;
    world
        .capture(
            "org",
            "deviceprofiles",
            None,
            json!({ "id": profile, "name": "AP profile", "type": "ap", "port_config": { "eth1": { "mx_tunnel_id": second_tunnel } } }),
        )
        .await;
    world
        .capture(
            "org",
            "templates",
            None,
            json!({
                "id": template, "name": "Corp",
                "applies": { "site_ids": [site, gone_site] },
                "deviceprofile_ids": [profile],
            }),
        )
        .await;
    world
        .capture(
            "org",
            "templates",
            None,
            json!({ "id": lab, "name": "Lab" }),
        )
        .await;
    world
        .capture("org", "wlans", None, json!({ "id": id(10), "ssid": "Corp", "template_id": template, "mxtunnel_ids": [tunnel] }))
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(11), "ssid": "Loose" }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(13), "ssid": "Lab", "template_id": lab }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(14), "ssid": "Kept", "template_id": template }),
        )
        .await;
    world
        .capture(
            "org",
            "wxrules",
            None,
            json!({ "id": id(12), "name": "Rule", "order": 1, "template_id": template }),
        )
        .await;
    later().await;
    // The WLAN changes before the template goes; the newest version before the deletion is the one restored.
    world
        .capture("org", "wlans", None, json!({ "id": id(10), "ssid": "Corp", "template_id": template, "mxtunnel_ids": [tunnel], "vlan_id": 10 }))
        .await;
    later().await;
    // Lyon and the tunnel go first, then the template goes with its WLANs and its rule.
    world
        .read("org", "sites", None, json!([{ "id": site }]))
        .await;
    world
        .read("org", "mxtunnels", None, json!([{ "id": second_tunnel }]))
        .await;
    later().await;
    world
        .read("org", "templates", None, json!([{ "id": lab }]))
        .await;
    // The cascade's tombstones carry the same instant as the template's, as one audit's would.
    let corp = world.logical("templates", &template).await;
    let deleted_at = world
        .store
        .raw("object_versions")
        .find_one(doc! { "logical_object_id": corp.id, "is_deleted": true })
        .await
        .unwrap()
        .unwrap()
        .get_datetime("observed_at")
        .unwrap()
        .to_owned();
    world
        .store
        .raw("object_versions")
        .update_many(
            doc! { "is_deleted": true, "observed_at": { "$gt": deleted_at } },
            doc! { "$set": { "observed_at": deleted_at } },
        )
        .await
        .unwrap();
    later().await;
    // Afterwards: the profile changes, its second tunnel goes, Lab goes with its WLAN, and one of Corp's WLANs is
    // read again, live.
    world
        .capture(
            "org",
            "deviceprofiles",
            None,
            json!({ "id": profile, "name": "AP profile", "type": "ap", "radio_config": {} }),
        )
        .await;
    world.read("org", "mxtunnels", None, json!([])).await;
    world.read("org", "templates", None, json!([])).await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": id(14), "ssid": "Kept", "template_id": template }),
        )
        .await;
    assert!(!world.logical("wlans", &id(14)).await.is_deleted);
    assert!(world.logical("wlans", &id(13)).await.is_deleted);
    assert!(world.logical("wlans", &id(10)).await.is_deleted);

    let bundle = world.bundle("templates", &template).await;
    assert_eq!(
        group(&bundle, Group::Required),
        vec![
            "mxtunnels:Tunnel",
            "templates:Corp",
            "wlans:Corp",
            "wxrules:Rule"
        ]
    );
    assert_eq!(
        group(&bundle, Group::Optional),
        vec!["deviceprofiles:AP profile"]
    );
    assert!(group(&bundle, Group::Recommended).is_empty());
    let wlan = world.logical("wlans", &id(10)).await;
    let template_logical = world.logical("templates", &template).await;
    assert_eq!(
        bundle.item(wlan.id).unwrap().why,
        Why::ChildOf {
            parent: template_logical.id
        }
    );
    let tunnel_logical = world.logical("mxtunnels", &tunnel).await;
    assert_eq!(
        bundle.item(tunnel_logical.id).unwrap().why,
        Why::RequiredBy {
            by: wlan.id,
            path: "mxtunnel_ids.0".into()
        }
    );
    let profile_logical = world.logical("deviceprofiles", &profile).await;
    let optional = bundle.item(profile_logical.id).unwrap();
    assert!(!optional.selected);
    assert_eq!(
        optional.why,
        Why::ChangedSince {
            by: template_logical.id,
            path: "deviceprofile_ids.0".into()
        }
    );

    let plan = bundle.plan(&Selection::default(), &world.vault).unwrap();
    assert_eq!(
        steps(&plan),
        vec![
            "create mxtunnels:Tunnel",
            "create templates:Corp",
            "create wlans:Corp",
            "create wxrules:Rule",
        ]
    );
    assert!(
        plan.preflight_errors.is_empty(),
        "{:?}",
        plan.preflight_errors
    );
    // Lyon stays deleted: it leaves the template's list, which says so.
    let created = &plan.actions[1];
    assert_eq!(
        created
            .protected_configuration
            .get_document("applies")
            .unwrap(),
        &doc! { "site_ids": [site.as_str()] }
    );
    assert!(
        plan.warnings
            .iter()
            .any(|w| w == "Corp: Lyon stays deleted, so it is removed from applies.site_ids.1"),
        "{:?}",
        plan.warnings
    );
    let wlan_action = &plan.actions[2];
    let mut depends: Vec<ObjectId> = wlan_action.depends_on.clone();
    depends.sort();
    let mut expected = vec![template_logical.id, tunnel_logical.id];
    expected.sort();
    assert_eq!(depends, expected);
    assert_eq!(created.expected_current_hash, None);

    // Ticking the profile rolls it back first; it is live, so its current digest is expected.
    let plan = bundle
        .plan(
            &Selection {
                include: HashSet::from([profile_logical.id]),
                exclude: HashSet::new(),
                ..Default::default()
            },
            &world.vault,
        )
        .unwrap();
    assert_eq!(steps(&plan)[0], "update deviceprofiles:AP profile");
    assert!(plan.actions[0].expected_current_hash.is_some());

    // The template's children cannot be left out, and an object outside the bundle cannot be ticked.
    assert_eq!(
        invalid(bundle.plan(
            &Selection {
                include: HashSet::new(),
                exclude: HashSet::from([wlan.id]),
                ..Default::default()
            },
            &world.vault,
        )),
        "Corp is required by this restore and cannot be left out"
    );
    let loose = world.logical("wlans", &id(11)).await;
    assert_eq!(
        invalid(bundle.plan(
            &Selection {
                include: HashSet::from([loose.id]),
                exclude: HashSet::new(),
                ..Default::default()
            },
            &world.vault,
        )),
        "A ticked object is not in this restore"
    );
    // The restored WLAN is its newest version before the deletion, and the tunnel its last live one.
    assert_eq!(
        plan_default_wlan_vlan(&bundle, &world.vault, wlan.id),
        Some(10)
    );
    assert!(!bundle.item(tunnel_logical.id).unwrap().source.is_deleted);
    // Ticking the profile restores a version that requires a tunnel that stays deleted.
    let plan = bundle
        .plan(
            &Selection {
                include: HashSet::from([profile_logical.id]),
                exclude: HashSet::new(),
                ..Default::default()
            },
            &world.vault,
        )
        .unwrap();
    assert_eq!(
        plan.preflight_errors,
        vec!["AP profile requires Tunnel 2 at port_config.eth1.mx_tunnel_id, which stays deleted"]
    );
    // The template is deleted now: an instant after the deletion finds nothing to restore.
    let after = build(
        &world.store,
        world.organization_id,
        &BundleRequest {
            logical_object_id: corp.id,
            at: Some(DateTime::now()),
        },
    )
    .await;
    assert!(
        matches!(&after, Err(BundleError::Invalid(m)) if m == "Corp did not exist at that instant"),
        "{after:?}"
    );
    // Restoring the WLAN alone brings back the template it belongs to, and with it the template's other children.
    let from_wlan = world.bundle("wlans", &id(10)).await;
    assert_eq!(
        group(&from_wlan, Group::Required),
        vec![
            "mxtunnels:Tunnel",
            "templates:Corp",
            "wlans:Corp",
            "wxrules:Rule"
        ]
    );
    world.drop().await;
}

#[tokio::test]
async fn a_deleted_site_comes_back_with_its_content_and_its_assignments() {
    let Some(world) = World::new("site").await else {
        return;
    };
    let (site, other_site, rftemplate, map, template, rule, role) =
        (id(20), id(21), id(22), id(23), id(24), id(25), id(26));
    world
        .capture(
            "org",
            "rftemplates",
            None,
            json!({ "id": rftemplate, "name": "RF" }),
        )
        .await;
    world
        .capture(
            "org",
            "sites",
            None,
            json!({ "id": site, "name": "Paris", "rftemplate_id": rftemplate }),
        )
        .await;
    world
        .capture(
            "org",
            "sites",
            None,
            json!({ "id": other_site, "name": "Nice" }),
        )
        .await;
    world
        .capture(
            "site",
            "settings",
            Some(&site),
            json!({ "vars": { "a": "1" } }),
        )
        .await;
    world
        .capture(
            "site",
            "maps",
            Some(&site),
            json!({ "id": map, "name": "Floor 1" }),
        )
        .await;
    world
        .capture(
            "site",
            "zones",
            Some(&site),
            json!({ "id": id(27), "name": "Lobby", "map_id": map }),
        )
        .await;
    world
        .capture(
            "site",
            "wlans",
            Some(&site),
            json!({ "id": id(28), "ssid": "Shop" }),
        )
        .await;
    world
        .capture(
            "site",
            "devices",
            Some(&site),
            json!({ "id": id(29), "name": "AP 1", "mac": "5c5b35000001" }),
        )
        .await;
    world
        .capture(
            "site",
            "devices",
            Some(&site),
            json!({ "id": id(32), "name": "AP 2", "mac": "" }),
        )
        .await;
    world
        .capture(
            "org",
            "deviceprofiles",
            None,
            json!({ "id": id(31), "name": "Old profile", "type": "ap" }),
        )
        .await;
    world
        .capture("org", "templates", None, json!({ "id": template, "name": "Corp", "applies": { "site_ids": [other_site, site] }, "deviceprofile_ids": [id(31)] }))
        .await;
    world
        .capture(
            "org",
            "nacrules",
            None,
            json!({ "id": rule, "name": "Staff", "matching": { "site_ids": [site] } }),
        )
        .await;
    world
        .capture("org", "ssoroles", None, json!({ "id": role, "name": "Paris admins", "privileges": [{ "scope": "site", "site_id": site }] }))
        .await;
    // A restore recreated the RF template under a new id; the site still names the old one.
    let rf = world.logical("rftemplates", &rftemplate).await;
    world
        .store
        .raw("object_incarnations")
        .insert_one(doc! {
            "organization_id": world.organization_id, "logical_object_id": rf.id, "mist_object_id": id(30),
            "site_mist_id": Bson::Null, "ordinal": 2, "started_at": DateTime::now(), "ended_at": Bson::Null,
        })
        .await
        .unwrap();
    world
        .store
        .raw("logical_objects")
        .update_one(
            doc! { "_id": rf.id },
            doc! { "$set": { "current_mist_id": id(30) } },
        )
        .await
        .unwrap();
    later().await;
    world
        .read("org", "sites", None, json!([{ "id": other_site }]))
        .await;
    // Mist took the site out of the template and the role; the NAC rule kept its id.
    world
        .capture(
            "org",
            "templates",
            None,
            json!({ "id": template, "name": "Corp", "applies": { "site_ids": [other_site] }, "deviceprofile_ids": [id(31)] }),
        )
        .await;
    // The template still names a profile deleted since: it is written back as Mist holds it, and not restored.
    world.read("org", "deviceprofiles", None, json!([])).await;
    world
        .capture(
            "org",
            "ssoroles",
            None,
            json!({ "id": role, "name": "Paris admins", "privileges": [] }),
        )
        .await;

    let bundle = world.bundle("sites", &site).await;
    assert_eq!(
        group(&bundle, Group::Required),
        vec![
            "maps:Floor 1",
            "settings:Site Settings",
            "sites:Paris",
            "wlans:Shop",
            "zones:Lobby"
        ]
    );
    assert_eq!(
        group(&bundle, Group::Recommended),
        vec!["devices:AP 1", "nacrules:Staff", "templates:Corp"]
    );
    // A device comes back through the inventory, by its MAC address.
    assert_eq!(group(&bundle, Group::NotRestorable), vec!["devices:AP 2"]);
    let device = world.logical("devices", &id(29)).await;
    assert_eq!(
        bundle.item(device.id).unwrap().notes,
        vec![
            "Assigned to the recreated site through the inventory, unless it is now on another site, where it is left"
        ]
    );
    let unknown = world.logical("devices", &id(32)).await;
    assert_eq!(
        bundle.item(unknown.id).unwrap().notes,
        vec!["No MAC address was recorded for it, so the inventory cannot assign it"]
    );
    assert!(group(&bundle, Group::Optional).is_empty());
    assert!(
        bundle
            .notes
            .iter()
            .any(|n| n == "Paris admins named Paris at privileges.0.site_id when it was deleted; that place no longer exists, so it is left alone"),
        "{:?}",
        bundle.notes
    );

    let plan = bundle.plan(&Selection::default(), &world.vault).unwrap();
    assert_eq!(
        steps(&plan),
        vec![
            "create sites:Paris",
            "update settings:Site Settings",
            "create maps:Floor 1",
            "create zones:Lobby",
            "create wlans:Shop",
            "update devices:AP 1",
            "update nacrules:Staff",
            "update templates:Corp",
        ]
    );
    assert!(
        plan.preflight_errors.is_empty(),
        "{:?}",
        plan.preflight_errors
    );
    let site_logical = world.logical("sites", &site).await;
    for action in &plan.actions[1..] {
        assert!(
            action.depends_on.contains(&site_logical.id),
            "{} waits for the site",
            action.object_name
        );
    }
    assert_eq!(
        plan.actions[0].reference_remap,
        indexmap::IndexMap::from([(rftemplate.clone(), id(30))])
    );
    // Tier 8, before the assignments rewritten on live objects.
    let device_action = &plan.actions[5];
    assert_eq!(
        (
            device_action.current_mist_id.as_str(),
            device_action.site_mist_id.as_deref(),
            device_action.expected_current_hash.as_deref(),
        ),
        (id(29).as_str(), Some(site.as_str()), None)
    );
    let template_action = &plan.actions[7];
    assert_eq!(
        template_action.reason,
        RestoreActionReason::ReferenceRewrite
    );
    assert_eq!(template_action.action, RestoreActionType::Update);
    assert_eq!(
        template_action
            .protected_configuration
            .get_document("applies")
            .unwrap()
            .get_array("site_ids")
            .unwrap(),
        &vec![Bson::String(other_site.clone()), Bson::String(site.clone())]
    );
    assert!(template_action.expected_current_hash.is_some());
    // The NAC rule is written as it is now; the executor points the old id at the new site.
    let template_item = bundle
        .item(world.logical("templates", &template).await.id)
        .unwrap();
    assert_eq!(
        template_item.notes,
        vec!["Paris is added back at applies.site_ids.1"]
    );
    let rule_logical = world.logical("nacrules", &rule).await;
    let rule_item = bundle.item(rule_logical.id).unwrap();
    assert_eq!(rule_item.notes, vec!["now points at the recreated Paris"]);

    // Recommended assignments can be left out; the template then stays as it is.
    let template_logical = world.logical("templates", &template).await;
    let plan = bundle
        .plan(
            &Selection {
                include: HashSet::new(),
                exclude: HashSet::from([template_logical.id]),
                ..Default::default()
            },
            &world.vault,
        )
        .unwrap();
    assert_eq!(plan.actions.len(), 7);
    // So can a device, which then stays in the inventory; one without a MAC address cannot be ticked.
    let plan = bundle
        .plan(
            &Selection {
                include: HashSet::new(),
                exclude: HashSet::from([device.id]),
                ..Default::default()
            },
            &world.vault,
        )
        .unwrap();
    assert!(!steps(&plan).contains(&"update devices:AP 1".to_string()));
    assert_eq!(
        invalid(bundle.plan(
            &Selection {
                include: HashSet::from([unknown.id]),
                exclude: HashSet::new(),
                ..Default::default()
            },
            &world.vault,
        )),
        "AP 2 cannot be restored: No MAC address was recorded for it, so the inventory cannot assign it"
    );
    // Restoring the device itself is required and cannot be written: it comes back with its site.
    let device_bundle = world.bundle("devices", &id(29)).await;
    assert_eq!(group(&device_bundle, Group::Required), vec!["devices:AP 1"]);
    let plan = device_bundle
        .plan(&Selection::default(), &world.vault)
        .unwrap();
    assert_eq!(
        plan.preflight_errors,
        vec![
            "AP 1: A device comes back with its site, which assigns it through the inventory; restore the site instead"
        ]
    );
    world.drop().await;
}

#[tokio::test]
async fn a_live_object_needs_an_instant_and_a_masked_secret_blocks_the_plan() {
    let Some(world) = World::new("live").await else {
        return;
    };
    let wlan = id(40);
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": wlan, "ssid": "Guest", "auth": { "type": "psk", "psk": "********" } }),
        )
        .await;
    later().await;
    let first = DateTime::now();
    later().await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": wlan, "ssid": "Guest", "auth": { "type": "open" } }),
        )
        .await;
    let logical = world.logical("wlans", &wlan).await;
    let refused = build(
        &world.store,
        world.organization_id,
        &BundleRequest {
            logical_object_id: logical.id,
            at: None,
        },
    )
    .await;
    assert!(
        matches!(&refused, Err(BundleError::Invalid(m)) if m == "Guest still exists; choose the instant to restore it to"),
        "{refused:?}"
    );
    let before = build(
        &world.store,
        world.organization_id,
        &BundleRequest {
            logical_object_id: logical.id,
            at: Some(DateTime::from_millis(0)),
        },
    )
    .await;
    assert!(
        matches!(&before, Err(BundleError::Invalid(m)) if m == "Guest did not exist at that instant"),
        "{before:?}"
    );
    let bundle = build(
        &world.store,
        world.organization_id,
        &BundleRequest {
            logical_object_id: logical.id,
            at: Some(first),
        },
    )
    .await
    .unwrap();
    let plan = bundle.plan(&Selection::default(), &world.vault).unwrap();
    assert_eq!(steps(&plan), vec!["update wlans:Guest"]);
    assert_eq!(
        plan.preflight_errors,
        vec!["Guest requires unavailable secret values: auth.psk"]
    );
    // Another organization's object is not found.
    let elsewhere = build(
        &world.store,
        ObjectId::new(),
        &BundleRequest {
            logical_object_id: logical.id,
            at: Some(first),
        },
    )
    .await;
    assert!(matches!(elsewhere, Err(BundleError::NotFound)));
    world.drop().await;
}

#[tokio::test]
async fn only_children_of_a_deleted_parent_in_its_own_site_come_back() {
    let Some(world) = World::new("children").await else {
        return;
    };
    let (site_a, site_b, map, template) = (id(50), id(51), id(52), id(53));
    world
        .capture(
            "site",
            "maps",
            Some(&site_a),
            json!({ "id": map, "name": "Floor 1" }),
        )
        .await;
    world
        .capture(
            "site",
            "zones",
            Some(&site_a),
            json!({ "id": id(54), "name": "Lobby", "map_id": map }),
        )
        .await;
    world
        .capture(
            "site",
            "zones",
            Some(&site_b),
            json!({ "id": id(55), "name": "Dock", "map_id": map }),
        )
        .await;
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
            "wlans",
            None,
            json!({ "id": id(56), "ssid": "Corp", "template_id": template }),
        )
        .await;
    later().await;
    let mark = DateTime::now();
    later().await;
    world.read("site", "maps", Some(&site_a), json!([])).await;
    world.read("site", "zones", Some(&site_b), json!([])).await;
    world.read("org", "wlans", None, json!([])).await;
    world
        .capture(
            "org",
            "templates",
            None,
            json!({ "id": template, "name": "Corp", "ssids": [] }),
        )
        .await;

    let map_bundle = world.bundle("maps", &map).await;
    assert_eq!(
        group(&map_bundle, Group::Required),
        vec!["maps:Floor 1", "zones:Lobby"]
    );

    // A live template restored to an earlier instant does not bring back a WLAN deleted since.
    let corp = world.logical("templates", &template).await;
    let earlier = build(
        &world.store,
        world.organization_id,
        &BundleRequest {
            logical_object_id: corp.id,
            at: Some(mark),
        },
    )
    .await
    .unwrap();
    assert_eq!(group(&earlier, Group::Required), vec!["templates:Corp"]);
    let plan = earlier.plan(&Selection::default(), &world.vault).unwrap();
    assert_eq!(steps(&plan), vec!["update templates:Corp"]);

    // Restored to now, it already matches.
    let now = build(
        &world.store,
        world.organization_id,
        &BundleRequest {
            logical_object_id: corp.id,
            at: Some(DateTime::now()),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        now.item(corp.id).unwrap().notes,
        vec!["Already matches the chosen version"]
    );
    let plan = now.plan(&Selection::default(), &world.vault).unwrap();
    assert!(plan.actions.is_empty());
    assert_eq!(
        plan.warnings,
        vec!["The chosen versions already match the recorded current state"]
    );
    world.drop().await;
}

#[tokio::test]
async fn a_tag_and_tunnel_only_extended_coverage_backs_up_come_back_before_the_wlan_that_names_them()
 {
    let Some(world) = World::new("extended").await else {
        return;
    };
    let (tag, tunnel, wlan) = (id(80), id(81), id(82));
    world
        .capture(
            "org",
            "wxtags",
            None,
            json!({ "id": tag, "name": "Printers", "type": "match" }),
        )
        .await;
    world
        .capture(
            "org",
            "wxtunnels",
            None,
            json!({ "id": tunnel, "name": "Guest tunnel" }),
        )
        .await;
    world
        .capture(
            "org",
            "wlans",
            None,
            json!({ "id": wlan, "ssid": "Guest", "wxtag_ids": [tag], "wxtunnel_id": tunnel }),
        )
        .await;
    later().await;
    world.read("org", "wlans", None, json!([])).await;
    world.read("org", "wxtags", None, json!([])).await;
    world.read("org", "wxtunnels", None, json!([])).await;
    let bundle = world.bundle("wlans", &wlan).await;
    assert_eq!(
        group(&bundle, Group::Required),
        vec!["wlans:Guest", "wxtags:Printers", "wxtunnels:Guest tunnel"]
    );
    let plan = bundle.plan(&Selection::default(), &world.vault).unwrap();
    assert_eq!(
        steps(&plan),
        vec![
            "create wxtags:Printers",
            "create wxtunnels:Guest tunnel",
            "create wlans:Guest",
        ]
    );
    assert!(
        plan.preflight_errors.is_empty(),
        "{:?}",
        plan.preflight_errors
    );
    world.drop().await;
}
