//! Guardian's read path against MongoDB (`services/guardian_reads.py`): the batched summaries the pages will show,
//! with their device overlay and how they degrade, and the bounded, ordered run read of one investigation. The
//! routes themselves are compared with Python's in the API test. Skipped unless `GUARDIAN_TEST_MONGODB_URL` names a
//! reachable MongoDB. Each test uses its own database.

use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_core::guardian::reads::{Availability, RootStatus};
use guardian_server::guardian_reads::{investigation, run, summaries};
use guardian_store::Store;
use std::time::Duration;

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let test = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    let digest = test.bytes().fold(0xcbf29ce484222325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let name = format!("guardian_reads_test_{digest:016x}");
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

fn ago(minutes: i64) -> DateTime {
    DateTime::from_millis(DateTime::now().timestamp_millis() - minutes * 60_000)
}

fn device(mac: &str) -> Document {
    doc! { "mac": mac, "site_id": "site-1", "name": "", "peak": "warning", "current": "none" }
}

fn result(run: ObjectId, kind: &str) -> Document {
    doc! {
        "run_id": run, "run_kind": kind, "evaluated_at": ago(5), "peak": "warning", "current": "none",
        "recovery": "recovered", "confidence": "low", "coverage": "complete", "sources": ["monitoring"],
        "impacted_devices": [device("aabbccddee01")], "impacted_device_count": 4, "summary": "Peak warning",
    }
}

/// A root for `audit`, publishing `early` and `final_` when given.
fn root(
    organization: ObjectId,
    audit: &str,
    early: Option<ObjectId>,
    final_: Option<ObjectId>,
) -> Document {
    let published = final_
        .map(|id| result(id, "final"))
        .or_else(|| early.map(|id| result(id, "early")));
    let done = final_.is_some();
    doc! {
        "_id": ObjectId::new(), "organization_id": organization, "audit_id": audit, "changed_at": ago(90),
        "anchor_known": true, "status": if done { "done" } else { "waiting" },
        "status_reason": if done { Bson::from("Final run published") } else { Bson::Null },
        "next_check_at": if done { Bson::Null } else { Bson::DateTime(ago(-1)) }, "claim": null,
        "attempts": { "early": i32::from(early.is_some()), "final": i32::from(done) },
        "early_run_id": early, "final_run_id": final_, "result": published,
    }
}

fn run_document(
    id: ObjectId,
    organization: ObjectId,
    root: ObjectId,
    kind: &str,
    attempt: i32,
    devices: Vec<Document>,
) -> Document {
    doc! {
        "_id": id, "organization_id": organization, "investigation_id": root, "audit_id": "audit",
        "kind": kind, "attempt": attempt, "state": "succeeded", "started_at": ago(60), "finished_at": ago(58),
        "verdict": {
            "peak": "warning", "current": "none", "recovery": "recovered", "confidence": "low",
            "coverage": "complete", "sources": ["monitoring"], "summary": "Peak warning",
            "impacted_devices": devices, "impacted_devices_omitted": 3,
        },
    }
}

async fn insert(store: &Store, collection: &str, documents: Vec<Document>) {
    store.raw(collection).insert_many(documents).await.unwrap();
}

#[tokio::test]
async fn summaries_project_each_audit_and_overlay_the_published_runs_rows() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let (early, final_, unread_run) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    let finished = root(organization, "audit-final", Some(early), Some(final_));
    let finished_id = finished.get_object_id("_id").unwrap();
    let mut unreadable_rows = root(organization, "audit-rows", Some(unread_run), None);
    let rows_id = unreadable_rows.get_object_id("_id").unwrap();
    unreadable_rows.insert("status_reason", "x".repeat(450));
    let mut unreadable = root(organization, "audit-broken", None, None);
    unreadable.insert("status", "lost");
    let mut anonymous = root(organization, "", None, None);
    anonymous.remove("audit_id");
    insert(
        &store,
        "guardian_investigations",
        vec![
            finished,
            unreadable_rows,
            unreadable,
            anonymous,
            root(organization, "audit-waiting", None, None),
            // Another tenant's root for an audit asked about.
            root(ObjectId::new(), "audit-foreign", None, None),
        ],
    )
    .await;
    insert(
        &store,
        "guardian_runs",
        vec![
            run_document(early, organization, finished_id, "early", 1, vec![]),
            run_document(
                final_,
                organization,
                finished_id,
                "final",
                1,
                vec![device("aabbccddee01"), device("aabbccddee02")],
            ),
            run_document(
                unread_run,
                organization,
                rows_id,
                "early",
                1,
                vec![device("NOT-A-MAC")],
            ),
        ],
    )
    .await;
    let audits: Vec<String> = [
        "audit-final",
        "audit-rows",
        "audit-broken",
        "audit-waiting",
        "audit-foreign",
        "audit-none",
        "audit-final",
    ]
    .map(String::from)
    .to_vec();

    let plain = summaries(&store, organization, &audits, false)
        .await
        .unwrap();
    let keys: Vec<&str> = plain.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["audit-broken", "audit-final", "audit-rows", "audit-waiting"]
    );
    let done = &plain["audit-final"];
    assert_eq!(done.availability, Availability::Projected);
    assert_eq!(done.status, Some(RootStatus::Done));
    assert_eq!(
        done.result.as_ref().unwrap().run_id,
        final_.to_hex(),
        "the final result is the one published"
    );
    assert!(done.impacted.is_none(), "rows only when asked for");
    // A summary reads only the projection, which holds no constraint on the reason's length.
    assert_eq!(plain["audit-rows"].availability, Availability::Projected);
    assert_eq!(
        plain["audit-broken"].availability,
        Availability::Unavailable
    );
    assert_eq!(plain["audit-waiting"].status, Some(RootStatus::Waiting));
    assert!(plain["audit-waiting"].result.is_none());

    let with_rows = summaries(&store, organization, &audits, true)
        .await
        .unwrap();
    let impacted = with_rows["audit-final"].impacted.as_ref().unwrap();
    let macs: Vec<&str> = impacted.devices.iter().map(|d| d.mac.as_str()).collect();
    assert_eq!(
        macs,
        ["aabbccddee01", "aabbccddee02"],
        "the final run's rows"
    );
    assert_eq!(impacted.omitted, 3);
    // Rows this build cannot read make the whole audit unavailable rather than nothing impacted.
    assert_eq!(
        with_rows["audit-rows"],
        guardian_core::guardian::reads::Summary::unavailable()
    );
    assert!(
        with_rows["audit-waiting"].impacted.is_none(),
        "no pointer, no rows"
    );
    assert_eq!(
        with_rows["audit-broken"].availability,
        Availability::Unavailable
    );

    assert!(
        summaries(&store, organization, &[], true)
            .await
            .unwrap()
            .is_empty()
    );
    let page: Vec<String> = (0..501).map(|n| format!("audit-{n}")).collect();
    assert!(summaries(&store, organization, &page, false).await.is_err());
    let mut repeated = page[..500].to_vec();
    repeated.push(page[0].clone());
    assert!(
        summaries(&store, organization, &repeated, false)
            .await
            .is_ok(),
        "the limit counts distinct audits"
    );
}

#[tokio::test]
async fn a_failed_read_degrades_the_whole_batch() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    store
        .database()
        .collection::<Document>("guardian_investigations")
        .drop()
        .await
        .unwrap();
    // A view whose pipeline fails on every document it reads.
    store
        .database()
        .create_collection("guardian_investigations")
        .view_on("source".to_string())
        .pipeline(vec![
            doc! { "$addFields": { "broken": { "$divide": [1, "$zero"] } } },
        ])
        .await
        .unwrap();
    insert(
        &store,
        "source",
        vec![doc! { "organization_id": organization, "audit_id": "audit-1", "zero": 0 }],
    )
    .await;
    let audits = ["audit-1".to_string(), "audit-2".to_string()];
    let degraded = summaries(&store, organization, &audits, false)
        .await
        .unwrap();
    assert_eq!(degraded.len(), 2);
    assert!(
        degraded
            .values()
            .all(|s| s.availability == Availability::Unavailable)
    );
}

#[tokio::test]
async fn an_investigation_reads_at_most_four_runs_in_kind_and_attempt_order() {
    let Some(store) = store().await else { return };
    let organization = ObjectId::new();
    let group = ObjectId::new();
    insert(
        &store,
        "audit_change_groups",
        vec![doc! {
            "_id": group, "created_at": ago(91), "updated_at": ago(90), "organization_id": organization,
            "audit_id": "audit", "source": "webhook", "occurred_at": ago(90),
        }],
    )
    .await;
    let early = ObjectId::new();
    let stored = root(organization, "audit", Some(early), None);
    let root_id = stored.get_object_id("_id").unwrap();
    insert(&store, "guardian_investigations", vec![stored]).await;
    let ids: Vec<ObjectId> = (0..5).map(|_| ObjectId::new()).collect();
    // Inserted out of order, with one more than an investigation can hold.
    let runs = vec![
        run_document(ids[0], organization, root_id, "final", 3, vec![]),
        run_document(ids[1], organization, root_id, "final", 2, vec![]),
        run_document(early, organization, root_id, "early", 1, vec![]),
        run_document(ids[2], organization, root_id, "final", 1, vec![]),
        run_document(ids[3], organization, root_id, "early", 2, vec![]),
    ];
    insert(&store, "guardian_runs", runs).await;
    let read = investigation(&store, organization, group)
        .await
        .unwrap()
        .unwrap();
    let order: Vec<(String, i64)> = read
        .attempts
        .iter()
        .map(|a| (format!("{:?}", a.kind), a.attempt))
        .collect();
    assert_eq!(
        order,
        [
            ("Early".to_string(), 1),
            ("Early".to_string(), 2),
            ("Final".to_string(), 1),
            ("Final".to_string(), 2)
        ]
    );
    assert_eq!(read.unreadable_attempts, 0, "the fifth run is never read");
    assert_eq!(read.runs.len(), 1);
    assert!(read.attempts[0].published && !read.attempts[1].published);
    // Through another organization, nothing is found, even one with its own root for the same audit.
    assert!(
        investigation(&store, ObjectId::new(), group)
            .await
            .unwrap()
            .is_none()
    );
    let other = ObjectId::new();
    insert(
        &store,
        "guardian_investigations",
        vec![root(other, "audit", None, None)],
    )
    .await;
    assert!(investigation(&store, other, group).await.unwrap().is_none());
    let one = run(&store, organization, group, ids[2])
        .await
        .unwrap()
        .unwrap();
    assert!(!one.published);
    assert_eq!(one.investigation_id, root_id.to_hex());
    assert!(
        run(&store, organization, group, ObjectId::new())
            .await
            .unwrap()
            .is_none()
    );
}
