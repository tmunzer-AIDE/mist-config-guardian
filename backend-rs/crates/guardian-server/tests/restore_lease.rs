//! The MongoDB lease admits one restore per organization (`tests/test_restore_lease_mongo.py`, ported). Skipped
//! unless `GUARDIAN_TEST_MONGODB_URL` names a reachable MongoDB.

use bson::doc;
use bson::oid::ObjectId;
use futures_util::TryStreamExt;
use guardian_server::restores::{
    acquire_lease, has_active_restore, lease_held_by_another, release_lease, renew_lease,
};
use guardian_store::Store;
use guardian_store::StoredDocument;
use guardian_store::documents::restore::{RestoreLease, RestoreOperation};
use std::time::Duration;

const TTL: Duration = Duration::from_secs(15 * 60);

async fn store() -> Option<Store> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let name = format!("guardian_lease_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    Some(store)
}

/// A lease that has already lapsed: taken for no time at all, then waited out.
async fn lapsed(store: &Store, organization: ObjectId, holder: ObjectId) {
    assert!(
        acquire_lease(store, organization, holder, Duration::ZERO)
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
}

#[tokio::test]
async fn the_lease_admits_one_restore_per_organization() {
    let Some(store) = store().await else { return };
    let s = &store;

    // One holder per organization.
    let (organization, first, second) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    assert!(acquire_lease(s, organization, first, TTL).await.unwrap());
    assert!(!acquire_lease(s, organization, second, TTL).await.unwrap());
    assert!(acquire_lease(s, organization, first, TTL).await.unwrap());
    assert!(!renew_lease(s, organization, second, TTL).await.unwrap());
    assert!(renew_lease(s, organization, first, TTL).await.unwrap());
    release_lease(s, organization, second).await.unwrap();
    assert!(!acquire_lease(s, organization, second, TTL).await.unwrap());
    release_lease(s, organization, first).await.unwrap();
    assert!(acquire_lease(s, organization, second, TTL).await.unwrap());

    // An expired lease can be taken over.
    let (organization, first, second) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    lapsed(s, organization, first).await;
    assert!(acquire_lease(s, organization, second, TTL).await.unwrap());
    assert!(!renew_lease(s, organization, first, TTL).await.unwrap());
    release_lease(s, organization, first).await.unwrap();
    assert!(!acquire_lease(s, organization, first, TTL).await.unwrap());

    // Concurrent acquisitions admit exactly one holder.
    let organization = ObjectId::new();
    let contenders: Vec<ObjectId> = (0..12).map(|_| ObjectId::new()).collect();
    let won = futures_util::future::join_all(
        contenders
            .iter()
            .map(|contender| acquire_lease(s, organization, *contender, TTL)),
    )
    .await
    .into_iter()
    .map(Result::unwrap)
    .collect::<Vec<bool>>();
    assert_eq!(won.iter().filter(|w| **w).count(), 1);
    let holder = contenders[won.iter().position(|w| *w).unwrap()];
    let stored: Vec<bson::Document> = s
        .raw(RestoreLease::COLLECTION)
        .find(doc! { "organization_id": organization })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let holders: Vec<ObjectId> = stored
        .iter()
        .map(|lease| lease.get_object_id("holder_operation_id").unwrap())
        .collect();
    assert_eq!(holders, vec![holder]);

    // Abandoned leases expire, and organizations are unique.
    let indexes: Vec<mongodb::IndexModel> = s
        .raw(RestoreLease::COLLECTION)
        .list_indexes()
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let named = |name: &str| {
        indexes
            .iter()
            .find(|index| index.options.as_ref().and_then(|o| o.name.as_deref()) == Some(name))
            .and_then(|index| index.options.clone())
            .unwrap()
    };
    assert_eq!(
        named("restore_lease_expiry").expire_after,
        Some(Duration::ZERO)
    );
    assert_eq!(
        named("restore_lease_organization_unique").unique,
        Some(true)
    );

    // Active restores are other queued or running operations.
    let organization = ObjectId::new();
    let queued = ObjectId::new();
    s.raw(RestoreOperation::COLLECTION)
        .insert_one(doc! {
            "_id": queued, "organization_id": organization, "requested_by": ObjectId::new(),
            "mode": "non_destructive", "target_at": bson::DateTime::now(), "status": "queued",
        })
        .await
        .unwrap();
    assert!(!has_active_restore(s, organization, queued).await.unwrap());
    assert!(
        has_active_restore(s, organization, ObjectId::new())
            .await
            .unwrap()
    );
    assert!(
        !has_active_restore(s, ObjectId::new(), ObjectId::new())
            .await
            .unwrap()
    );
    for status in ["running", "completed"] {
        s.raw(RestoreOperation::COLLECTION)
            .update_one(
                doc! { "_id": queued },
                doc! { "$set": { "status": status } },
            )
            .await
            .unwrap();
        let active = has_active_restore(s, organization, ObjectId::new())
            .await
            .unwrap();
        assert_eq!(active, status == "running", "{status}");
    }

    // A live lease of another restore is active without a queued operation.
    let (organization, holder, asking) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
    assert!(!has_active_restore(s, organization, asking).await.unwrap());
    // The holder's worker died between its terminal persist and its release.
    acquire_lease(s, organization, holder, TTL).await.unwrap();
    assert!(
        lease_held_by_another(s, organization, asking)
            .await
            .unwrap()
    );
    assert!(
        !lease_held_by_another(s, organization, holder)
            .await
            .unwrap()
    );
    assert!(has_active_restore(s, organization, asking).await.unwrap());
    assert!(!has_active_restore(s, organization, holder).await.unwrap());
    release_lease(s, organization, holder).await.unwrap();
    lapsed(s, organization, holder).await;
    assert!(
        !lease_held_by_another(s, organization, asking)
            .await
            .unwrap()
    );
    assert!(!has_active_restore(s, organization, asking).await.unwrap());

    store.database().drop().await.unwrap();
}
