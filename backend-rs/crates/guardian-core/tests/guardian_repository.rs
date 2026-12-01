//! The repository's argument checks at their exact bounds, beyond the random cases replayed in `golden.rs`.

use bson::oid::ObjectId;
use bson::{Bson, doc};
use guardian_core::guardian::contracts::RunKind;
use guardian_core::guardian::repository::{
    ClaimFence, Outcome, exhaust_final_attempts, finalize_run, publish_succeeded_run,
};

fn refusal<T: std::fmt::Debug>(
    result: Result<T, guardian_core::guardian::repository::RepositoryError>,
) -> String {
    result.unwrap_err().0
}

#[test]
fn reasons_are_bounded_at_their_own_limits() {
    let root = ObjectId::new();
    assert!(exhaust_final_attempts(root, &"r".repeat(300)).is_ok());
    assert_eq!(
        refusal(exhaust_final_attempts(root, &"r".repeat(301))),
        "Exhaustion reports the last final run's bounded failure reason"
    );
    let fence = ClaimFence::new(root, ObjectId::new(), Some(1)).unwrap();
    let result = doc! { "run_id": fence.token, "run_kind": "final" };
    for (length, accepted) in [(301, true), (400, true), (401, false)] {
        let reason = "s".repeat(length);
        let published = publish_succeeded_run(&fence, RunKind::Final, &result, Some(&reason));
        assert_eq!(published.is_ok(), accepted, "{length}");
    }
    let token = ObjectId::new();
    assert!(finalize_run(token, Outcome::Failed, &doc! {}, Some(&"f".repeat(300))).is_ok());
    assert!(finalize_run(token, Outcome::Failed, &doc! {}, Some(&"f".repeat(301))).is_err());
}

#[test]
fn finalization_names_unknown_fields_in_order_and_needs_a_verdict() {
    let token = ObjectId::new();
    let fields = doc! { "zeta": 1, "verdict": { "peak": "none" }, "alpha": 2 };
    assert_eq!(
        refusal(finalize_run(token, Outcome::Succeeded, &fields, None)),
        "Not a run outcome field: alpha, zeta"
    );
    let empty = doc! { "verdict": Bson::Null };
    assert_eq!(
        refusal(finalize_run(token, Outcome::Succeeded, &empty, None)),
        "A succeeded run needs a verdict"
    );
}
