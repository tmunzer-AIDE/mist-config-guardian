//! The digests that bind an approval to its reviewed plan, the approval policy and the plan summary, against values
//! the Python backend computed itself (`tools/gen_golden.py`, `approvals.jsonl`).

use guardian_server::approvals::{
    action_signature, delete_count, evaluate_policy, intent_hash, plan_hash, plan_summary,
};
use guardian_store::documents::approval::ApprovalPolicy;
use guardian_store::documents::restore::RestoreOperation;
use serde_json::Value;

fn rows(name: &str) -> Vec<Value> {
    // GUARDIAN_GOLDEN_DIR points at another copy of the data; the committed one was recorded from the Python backend.
    let dir = std::env::var("GUARDIAN_GOLDEN_DIR")
        .unwrap_or_else(|_| format!("{}/../guardian-core/tests/data", env!("CARGO_MANIFEST_DIR")));
    let path = format!("{dir}/{name}");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .lines()
        .map(|line| serde_json::from_str(line).expect("golden row"))
        .collect()
}

/// The stored operation, read from the BSON PyMongo wrote, with the defaults the model fills in.
fn operation(value: &Value) -> RestoreOperation {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.as_str().expect("base64 BSON"))
        .expect("base64");
    let mut document = bson::Document::from_reader(&bytes[..]).expect("a BSON document");
    document.insert("created_at", bson::DateTime::now());
    document.insert("updated_at", bson::DateTime::now());
    bson::from_document(document).expect("a restore operation")
}

#[test]
fn approval_digests_policy_and_summary_match_python() {
    let rows = rows("approvals.jsonl");
    assert!(rows.len() >= 300);
    for (i, row) in rows.iter().enumerate() {
        let operation = operation(&row["operation"]);
        let policy: ApprovalPolicy =
            serde_json::from_value(row["policy"].clone()).expect("an approval policy");
        assert_eq!(
            plan_hash(&operation.actions).unwrap(),
            row["plan_hash"].as_str().unwrap(),
            "row {i}: plan hash"
        );
        assert_eq!(
            intent_hash(&operation).unwrap(),
            row["intent_hash"].as_str().unwrap(),
            "row {i}: intent hash"
        );
        assert_eq!(
            action_signature(&operation.actions).unwrap(),
            row["action_signature"].as_str().unwrap(),
            "row {i}: action signature"
        );
        let triggered = evaluate_policy(&policy, &operation.actions, operation.mode);
        assert_eq!(
            serde_json::to_value(&triggered).unwrap(),
            row["triggered"],
            "row {i}: triggered rules"
        );
        assert_eq!(
            plan_summary(&operation),
            row["summary"].as_str().unwrap(),
            "row {i}: summary"
        );
        assert_eq!(
            delete_count(&operation),
            row["delete_count"].as_i64().unwrap(),
            "row {i}: deletes"
        );
    }
}

#[tokio::test]
async fn only_pending_approvals_past_their_window_expire() {
    use bson::doc;
    use guardian_server::approvals::expire_pending;
    use guardian_store::Store;
    use std::time::Duration;

    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return;
    };
    let name = format!("guardian_approvals_test_{}", std::process::id());
    let store = Store::connect(&url, &name, Duration::from_secs(5))
        .await
        .unwrap();
    store.database().drop().await.unwrap();
    let now = bson::DateTime::now().timestamp_millis();
    let at = |minutes: i64| bson::DateTime::from_millis(now + minutes * 60_000);
    let approvals = store.raw("restore_approvals");
    let rows = [
        ("pending", -1, "lapsed"),
        ("pending", 0, "lapsed"),
        ("pending", 5, "open"),
        ("approved", -5, "decided"),
        ("rejected", -5, "decided"),
    ];
    for (n, (status, minutes, _)) in rows.iter().enumerate() {
        approvals
            .insert_one(doc! {
                "_id": n as i32, "status": *status, "expires_at": at(*minutes), "updated_at": at(-60),
            })
            .await
            .unwrap();
    }
    assert_eq!(expire_pending(&store).await.unwrap(), 2);
    for (n, (status, _, kind)) in rows.iter().enumerate() {
        let stored = approvals
            .find_one(doc! { "_id": n as i32 })
            .await
            .unwrap()
            .unwrap();
        let expected = if *kind == "lapsed" { "expired" } else { status };
        assert_eq!(stored.get_str("status").unwrap(), expected, "row {n}");
        let touched = stored
            .get_datetime("updated_at")
            .unwrap()
            .timestamp_millis()
            > now - 60_000;
        assert_eq!(touched, *kind == "lapsed", "row {n}: updated_at");
    }
    assert_eq!(expire_pending(&store).await.unwrap(), 0);
    store.database().drop().await.unwrap();
}
