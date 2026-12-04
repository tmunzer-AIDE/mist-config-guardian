//! The walk from a changed organization object to the sites it reaches.

use bson::{Document, doc};
use guardian_core::change_reach::{Changed, Holder, Inventory};
use guardian_core::change_scope::Family;
use std::collections::BTreeSet;

/// An object of the organization's configuration, with the ids its configuration holds as its references.
struct Object {
    object_type: &'static str,
    mist_id: &'static str,
    site_id: Option<&'static str>,
    references: Vec<String>,
    configuration: Document,
}

fn object(
    object_type: &'static str,
    mist_id: &'static str,
    site_id: Option<&'static str>,
    references: &[&str],
    configuration: Document,
) -> Object {
    Object {
        object_type,
        mist_id,
        site_id,
        references: references.iter().map(|r| r.to_string()).collect(),
        configuration,
    }
}

fn site(id: &'static str, references: &[&str]) -> Object {
    object("sites", id, None, references, doc! { "name": id })
}

fn device(id: &'static str, site: &'static str, kind: &str) -> Object {
    object("devices", id, Some(site), &[], doc! { "type": kind })
}

fn holders(objects: &[Object]) -> Vec<Holder<'_>> {
    objects
        .iter()
        .map(|o| Holder {
            object_type: o.object_type,
            mist_id: o.mist_id,
            site_id: o.site_id,
            references: &o.references,
            configuration: &o.configuration,
        })
        .collect()
}

fn reach(objects: &[Object], changed: Changed<'_>) -> Vec<String> {
    let holders = holders(objects);
    Inventory::new(&holders)
        .reach(&changed)
        .into_iter()
        .collect()
}

fn changed<'a>(object_type: &'a str, mist_id: &'a str, after: &'a Document) -> Changed<'a> {
    Changed {
        object_type,
        mist_id,
        name: after.get_str("name").unwrap_or(""),
        before: Some(after),
        after: Some(after),
    }
}

/// Three sites: s1 uses gateway template gt1 and is in site group g1, s2 uses gt2, s3 is in g1.
fn organization() -> Vec<Object> {
    vec![
        site("s1", &["gt1", "g1"]),
        site("s2", &["gt2"]),
        site("s3", &["g1"]),
        object(
            "gatewaytemplates",
            "gt1",
            None,
            &["sp1"],
            doc! { "name": "branch", "service_policies": [{ "servicepolicy_id": "sp1" }, { "services": ["app_echo-dot"], "tenants": ["PRD-SRV"] }] },
        ),
        object("gatewaytemplates", "gt2", None, &[], doc! { "name": "hub" }),
        object(
            "servicepolicies",
            "sp1",
            None,
            &[],
            doc! { "name": "web", "services": ["web"] },
        ),
        object(
            "templates",
            "t1",
            None,
            &["g1", "s3"],
            doc! { "name": "corp", "applies": { "sitegroup_ids": ["g1"] }, "exceptions": { "site_ids": ["s3"] } },
        ),
        object(
            "templates",
            "t2",
            None,
            &[],
            doc! { "name": "everywhere", "applies": { "org_id": "o1" } },
        ),
        object(
            "devices",
            "d1",
            Some("s2"),
            &["dp1"],
            doc! { "type": "ap", "deviceprofile_id": "dp1" },
        ),
        object(
            "deviceprofiles",
            "dp1",
            None,
            &[],
            doc! { "name": "ap-profile" },
        ),
        device("gw1", "s1", "gateway"),
        device("gw2", "s2", "gateway"),
        device("ap3", "s3", "ap"),
        device("ap4", "s3", "ap"),
    ]
}

#[test]
fn a_gateway_template_reaches_the_sites_assigned_to_it() {
    let objects = organization();
    let gt1 = doc! { "name": "branch" };
    assert_eq!(
        reach(&objects, changed("gatewaytemplates", "gt1", &gt1)),
        ["s1"]
    );
}

#[test]
fn a_service_reaches_the_sites_whose_gateway_policies_use_it_by_name() {
    let objects = organization();
    let service = doc! { "name": "app_echo-dot", "addresses": ["10.0.0.1"] };
    assert_eq!(
        reach(&objects, changed("services", "svc1", &service)),
        ["s1"]
    );
    // Through a service policy that names it, too.
    let web = doc! { "name": "web" };
    assert_eq!(reach(&objects, changed("services", "svc2", &web)), ["s1"]);
    // A network is named the same way, here as a policy's tenant.
    let network = doc! { "name": "PRD-SRV", "subnet": "10.1.0.0/24" };
    assert_eq!(reach(&objects, changed("networks", "n1", &network)), ["s1"]);
    // A service nothing uses reaches nothing.
    let unused = doc! { "name": "echo-dl" };
    assert!(reach(&objects, changed("services", "svc3", &unused)).is_empty());
}

#[test]
fn a_service_policy_reaches_the_sites_through_its_templates() {
    let objects = organization();
    let policy = doc! { "name": "web" };
    assert_eq!(
        reach(&objects, changed("servicepolicies", "sp1", &policy)),
        ["s1"]
    );
}

#[test]
fn a_device_profile_reaches_the_sites_of_its_devices() {
    let objects = organization();
    let profile = doc! { "name": "ap-profile" };
    assert_eq!(
        reach(&objects, changed("deviceprofiles", "dp1", &profile)),
        ["s2"]
    );
}

#[test]
fn a_wlan_template_reaches_where_it_applies_less_its_exceptions() {
    let objects = organization();
    let t1 = objects
        .iter()
        .find(|o| o.mist_id == "t1")
        .unwrap()
        .configuration
        .clone();
    assert_eq!(reach(&objects, changed("templates", "t1", &t1)), ["s1"]);
    // An organization WLAN goes where its template applies.
    let wlan = doc! { "ssid": "Corp", "template_id": "t2" };
    assert_eq!(
        reach(&objects, changed("wlans", "w1", &wlan)),
        ["s1", "s2", "s3"]
    );
}

#[test]
fn a_template_reaches_the_sites_it_stopped_applying_to() {
    let objects = organization();
    let before = doc! { "applies": { "site_ids": ["s2"] } };
    let after = doc! { "applies": { "site_ids": ["s1"] } };
    let found = reach(
        &objects,
        Changed {
            object_type: "templates",
            mist_id: "t9",
            name: "moved",
            before: Some(&before),
            after: Some(&after),
        },
    );
    assert_eq!(found, ["s1", "s2"]);
}

#[test]
fn a_site_group_reaches_its_member_sites_and_a_site_itself() {
    let objects = organization();
    let group = doc! { "name": "g1" };
    let found = reach(&objects, changed("sitegroups", "g1", &group));
    // The sites in the group, and those of the template that applies to it.
    assert!(found.contains(&"s1".to_string()) && found.contains(&"s3".to_string()));
    let toronto = doc! { "name": "s2", "sitegroup_ids": [] };
    assert_eq!(reach(&objects, changed("sites", "s2", &toronto)), ["s2"]);
}

#[test]
fn a_nac_rule_reaches_the_sites_it_matches_else_every_site() {
    let objects = organization();
    let narrow = doc! { "name": "r", "matching": { "sitegroup_ids": ["g1"] } };
    assert_eq!(
        reach(&objects, changed("nacrules", "r1", &narrow)),
        ["s1", "s3"]
    );
    let everywhere = doc! { "name": "r", "matching": { "auth_type": "eap-tls" } };
    assert_eq!(
        reach(&objects, changed("nacrules", "r2", &everywhere)),
        ["s1", "s2", "s3"]
    );
}

#[test]
fn unknown_sites_are_not_reached() {
    let objects = organization();
    let edge = doc! { "name": "me", "site_id": "gone" };
    assert!(reach(&objects, changed("mxedges", "m1", &edge)).is_empty());
    let edge = doc! { "name": "me", "site_id": "s2" };
    assert_eq!(reach(&objects, changed("mxedges", "m1", &edge)), ["s2"]);
}

#[test]
fn ranking_keeps_the_sites_with_most_reached_devices() {
    let objects = organization();
    let holders = holders(&objects);
    let inventory = Inventory::new(&holders);
    let all: BTreeSet<String> = ["s1", "s2", "s3"].iter().map(|s| s.to_string()).collect();
    assert_eq!(inventory.rank(&all, &[Family::Ap], 10), ["s3", "s2"]);
    assert_eq!(inventory.rank(&all, &[Family::Ap], 1), ["s3"]);
    assert_eq!(inventory.rank(&all, &[Family::Gateway], 10), ["s1", "s2"]);
    // A site without a device of those families has nothing to measure.
    assert!(inventory.rank(&all, &[Family::Switch], 10).is_empty());
}
