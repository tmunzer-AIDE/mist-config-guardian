//! `guardian/repository.py`: the filter and update of every conditional write in the Guardian lifecycle, and the
//! tenant-scoped reads the API is served from.
//!
//! This is the only place lifecycle predicates are written. Each builder is pure; the service executes what it
//! returns and never writes its own. Nothing uses transactions.
//!
//! - **Tenancy.** A read names the organization, and a run read names the investigation as well, so no read
//!   resolves a run of another tenant or another audit.
//! - **One clock for root time.** Every authoritative time predicate and assignment on `guardian_investigations` uses
//!   MongoDB's `$$NOW` through `$expr` filters and pipeline updates. Worker time appears only in the due query and the
//!   first scheduling hint, both of which a later server-time write checks again.
//! - **Fencing.** Every root write that touches a claim filters on its exact token and phase: uncommitted
//!   (`claim.attempt` null) or committed (`claim.attempt` equal to the run's attempt).
//! - **Literals.** Every value a pipeline assigns is wrapped in `$literal`, so stored text that starts with `$` is
//!   never read as a field path.
//! - **Immutable terminal runs.** Every run update filters on `state == running`, so none matches a terminal run.

use super::contracts::{MAX_REASON_CHARS, MAX_STATUS_REASON_CHARS, RunKind};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use std::time::Duration;

pub const NOW: &str = "$$NOW";
pub const DUE_LIMIT: i64 = 20;
pub const MAX_ATTEMPTS_PER_KIND: i64 = 2;
/// How long a lease holds the root before recovery may take it.
pub const LEASE: Duration = Duration::from_secs(300);
/// How long an attempt may run, counted from just before its commit.
pub const ATTEMPT_DEADLINE: Duration = Duration::from_secs(240);
pub const RECHECK_DELAY: Duration = Duration::from_secs(60);
/// An early attempt only starts within this long after the change.
pub const EARLY_CUTOFF: Duration = Duration::from_secs(45 * 60);
/// A final attempt starts no earlier than this after the change.
pub const FINAL_MINIMUM: Duration = Duration::from_secs(60 * 60);
/// From this long after the change, a final attempt no longer waits for monitoring to settle.
pub const FINAL_FORCED: Duration = Duration::from_secs(120 * 60);
pub const ABANDONED_REASON: &str = "Lease expired before the attempt finished";
/// The fields a finalization may store. Identity, timing and state are set by the builders themselves.
pub const RUN_OUTCOME_FIELDS: [&str; 18] = [
    "anchor",
    "as_of",
    "change",
    "change_omitted",
    "evidence",
    "ledger",
    "ledger_omitted",
    "obligations",
    "obligations_omitted",
    "monitoring",
    "deployment",
    "rules",
    "agent",
    "verdict",
    "steps",
    "steps_omitted",
    "budget",
    "second_opinion",
];

/// A builder refused its arguments: a bug in the caller, never a condition of the stored data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryError(pub String);

impl std::fmt::Display for RepositoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RepositoryError {}

fn refuse<T>(message: impl Into<String>) -> Result<T, RepositoryError> {
    Err(RepositoryError(message.into()))
}

/// An update: a pipeline of stages, or a classic update document.
#[derive(Debug, Clone, PartialEq)]
pub enum Update {
    Pipeline(Vec<Document>),
    Document(Document),
}

/// One conditional `update_one` (or `find_one_and_update`).
#[derive(Debug, Clone, PartialEq)]
pub struct Write {
    pub filter: Document,
    pub update: Update,
    pub upsert: bool,
}

impl Write {
    fn pipeline(filter: Document, set: Document) -> Self {
        Self {
            filter,
            update: Update::Pipeline(vec![doc! { "$set": set }]),
            upsert: false,
        }
    }
}

/// One tenant-scoped query: the filter, and the projection and sort it is read with.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    pub filter: Document,
    pub projection: Option<Document>,
    pub sort: Document,
}

/// A claim token and its phase: `attempt` is null until the attempt is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimFence {
    pub root_id: ObjectId,
    pub token: ObjectId,
    pub attempt: Option<i64>,
}

fn check_attempt(attempt: i64) -> Result<(), RepositoryError> {
    if (1..=MAX_ATTEMPTS_PER_KIND).contains(&attempt) {
        Ok(())
    } else {
        refuse(format!(
            "A committed attempt is numbered 1 to {MAX_ATTEMPTS_PER_KIND}"
        ))
    }
}

impl ClaimFence {
    pub fn new(
        root_id: ObjectId,
        token: ObjectId,
        attempt: Option<i64>,
    ) -> Result<Self, RepositoryError> {
        if let Some(attempt) = attempt {
            check_attempt(attempt)?;
        }
        Ok(Self {
            root_id,
            token,
            attempt,
        })
    }

    pub fn as_filter(&self) -> Document {
        doc! { "_id": self.root_id, "claim.token": self.token, "claim.attempt": self.attempt.map(py_int) }
    }

    fn uncommitted(&self) -> Result<Document, RepositoryError> {
        if self.attempt.is_some() {
            return refuse("This transition needs an uncommitted claim");
        }
        Ok(self.as_filter())
    }

    fn committed(&self) -> Result<Document, RepositoryError> {
        if self.attempt.is_none() {
            return refuse("This transition needs a committed claim");
        }
        Ok(self.as_filter())
    }
}

/// A committed claim with its root identity: enough to rebuild the attempt record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedAttempt {
    pub token: ObjectId,
    pub organization_id: ObjectId,
    pub investigation_id: ObjectId,
    pub audit_id: String,
    pub kind: RunKind,
    pub attempt: i64,
    pub started_at: DateTime,
    pub retained_until: Option<DateTime>,
}

impl CommittedAttempt {
    pub fn check(&self) -> Result<(), RepositoryError> {
        check_attempt(self.attempt)
    }
}

fn literal(value: impl Into<Bson>) -> Document {
    doc! { "$literal": value.into() }
}

fn millis(delay: Duration) -> i64 {
    delay.as_millis() as i64
}

/// An integer as Python's driver encodes it: int32 when it fits, int64 otherwise.
fn py_int(value: i64) -> Bson {
    i32::try_from(value).map_or(Bson::Int64(value), Bson::Int32)
}

/// `_after`: a server-side instant `delay` after `start`, a field path or `$$NOW`.
fn after(start: &str, delay: Duration) -> Document {
    doc! { "$dateAdd": { "startDate": start, "unit": "millisecond", "amount": py_int(millis(delay)) } }
}

fn plus(at: DateTime, delay: Duration) -> DateTime {
    DateTime::from_millis(at.timestamp_millis() + millis(delay))
}

/// `SafeReason` and `StatusReason`: one non-empty line within its bound.
fn bounded_line(text: Option<&str>, max: usize) -> bool {
    text.is_some_and(|text| {
        let count = text.chars().count();
        (1..=max).contains(&count)
            && !text
                .chars()
                .any(|c| ('\u{0}'..='\u{1f}').contains(&c) || c == '\u{7f}')
    })
}

/// Idempotent root creation. `$$NOW` is unavailable in a classic upsert, so the first check is a worker hint.
pub fn ensure_investigation(
    organization_id: ObjectId,
    audit_id: &str,
    changed_at: DateTime,
    anchor_known: bool,
    now: DateTime,
    retained_until: Option<DateTime>,
) -> Write {
    Write {
        filter: doc! { "organization_id": organization_id, "audit_id": audit_id },
        update: Update::Document(doc! {
            "$setOnInsert": {
                "changed_at": changed_at,
                "anchor_known": anchor_known,
                "status": "waiting",
                "status_reason": Bson::Null,
                "next_check_at": plus(now.max(changed_at), RECHECK_DELAY),
                "claim": Bson::Null,
                "attempts": { "early": 0, "final": 0 },
                "early_run_id": Bson::Null,
                "final_run_id": Bson::Null,
                "result": Bson::Null,
                "retained_until": retained_until,
                "created_at": now,
                "updated_at": now,
            }
        }),
        upsert: true,
    }
}

/// Candidate selection on worker time over the `(status, next_check_at)` index; every step checks it again.
pub fn due_candidates_filter(now: DateTime) -> Document {
    doc! {
        "status": "waiting",
        "next_check_at": { "$lte": now },
        "$or": [{ "claim": Bson::Null }, { "claim.lease_until": { "$lte": now } }],
    }
}

/// The due query's order: the longest-waiting root first.
pub fn due_sort() -> Document {
    doc! { "next_check_at": 1 }
}

pub fn nothing_due(root_id: ObjectId) -> Write {
    Write::pipeline(
        doc! {
            "_id": root_id, "status": "waiting", "claim": Bson::Null,
            "$expr": { "$lte": ["$next_check_at", NOW] },
        },
        doc! { "next_check_at": after(NOW, RECHECK_DELAY), "updated_at": NOW },
    )
}

/// Take an uncommitted lease, repeating the root-local trigger conditions. No attempt is consumed.
pub fn lease(root_id: ObjectId, kind: RunKind, token: ObjectId) -> Write {
    let counter = format!("attempts.{}", kind.as_str());
    let mut query = doc! { "_id": root_id, "status": "waiting", "claim": Bson::Null };
    query.insert(counter, doc! { "$lt": py_int(MAX_ATTEMPTS_PER_KIND) });
    let mut conditions = vec![Bson::from(doc! { "$lte": ["$next_check_at", NOW] })];
    let final_forced = match kind {
        RunKind::Early => {
            query.insert("early_run_id", Bson::Null);
            conditions.push(doc! { "$lt": [NOW, after("$changed_at", EARLY_CUTOFF)] }.into());
            Bson::from(literal(false))
        }
        RunKind::Final => {
            conditions.push(doc! { "$gte": [NOW, after("$changed_at", FINAL_MINIMUM)] }.into());
            doc! { "$gte": [NOW, after("$changed_at", FINAL_FORCED)] }.into()
        }
    };
    query.insert("$expr", doc! { "$and": conditions });
    let claim = doc! {
        "token": literal(token),
        "kind": literal(kind.as_str()),
        "lease_until": after(NOW, LEASE),
        "attempt": literal(Bson::Null),
        "started_at": literal(Bson::Null),
        "final_forced": final_forced,
    };
    Write::pipeline(query, doc! { "claim": claim, "updated_at": NOW })
}

/// Free an uncommitted lease after a failed revalidation or an unmatched commit. Idempotent with recovery.
pub fn release(fence: &ClaimFence) -> Result<Write, RepositoryError> {
    Ok(Write::pipeline(
        fence.uncommitted()?,
        doc! { "claim": literal(Bson::Null), "next_check_at": after(NOW, RECHECK_DELAY), "updated_at": NOW },
    ))
}

/// Consume one attempt under a live lease. Never retry it: an ambiguous response is resolved by reading.
pub fn commit_attempt(fence: &ClaimFence, kind: RunKind) -> Result<Write, RepositoryError> {
    let counter = format!("attempts.{}", kind.as_str());
    let mut query = fence.uncommitted()?;
    query.insert("claim.kind", kind.as_str());
    query.insert("status", "waiting");
    query.insert(
        counter.clone(),
        doc! { "$lt": py_int(MAX_ATTEMPTS_PER_KIND) },
    );
    let mut conditions = vec![Bson::from(doc! { "$gt": ["$claim.lease_until", NOW] })];
    if kind == RunKind::Early {
        query.insert("early_run_id", Bson::Null);
        conditions.push(doc! { "$lt": [NOW, after("$changed_at", EARLY_CUTOFF)] }.into());
    }
    query.insert("$expr", doc! { "$and": conditions });
    let attempt = doc! { "$add": [format!("${counter}"), 1] };
    let mut set = Document::new();
    set.insert(counter, attempt.clone());
    set.insert("claim.attempt", attempt);
    set.insert("claim.started_at", NOW);
    set.insert("claim.lease_until", after(NOW, LEASE));
    set.insert("updated_at", NOW);
    Ok(Write::pipeline(query, set))
}

/// Matches the root only if this uncommitted fence's commit was applied.
pub fn commit_applied_filter(fence: &ClaimFence) -> Result<Document, RepositoryError> {
    let mut filter = fence.uncommitted()?;
    filter.insert("claim.attempt", doc! { "$ne": Bson::Null });
    Ok(filter)
}

/// Clear an expired uncommitted claim. A stale commit that wins first makes this match nothing.
pub fn recover_uncommitted_claim(fence: &ClaimFence) -> Result<Write, RepositoryError> {
    let mut filter = fence.uncommitted()?;
    filter.insert("$expr", doc! { "$lte": ["$claim.lease_until", NOW] });
    Ok(Write::pipeline(
        filter,
        doc! { "claim": literal(Bson::Null), "updated_at": NOW },
    ))
}

/// Gate committed recovery on server time before touching the run.
///
/// Nothing renews a committed lease, so once this matches, the claim's worker is past its deadline for good.
/// Recovery then inserts or abandons the run, or adopts a terminal one, and closes with [`publish_succeeded_run`]
/// or [`publish_failed_run`] on the same fence.
pub fn expired_committed_claim_filter(fence: &ClaimFence) -> Result<Document, RepositoryError> {
    let mut filter = fence.committed()?;
    filter.insert("$expr", doc! { "$lte": ["$claim.lease_until", NOW] });
    Ok(filter)
}

/// The one run a committed claim owns, inside its own tenant and investigation.
pub fn claimed_run(
    fence: &ClaimFence,
    organization_id: ObjectId,
) -> Result<Document, RepositoryError> {
    fence.committed()?;
    Ok(
        doc! { "_id": fence.token, "organization_id": organization_id, "investigation_id": fence.root_id },
    )
}

/// The roots of one page of audits, projected to what a summary shows: status, reason, result and pointers.
pub fn investigations_for_audits(organization_id: ObjectId, audit_ids: &[String]) -> Read {
    Read {
        filter: doc! { "organization_id": organization_id, "audit_id": { "$in": audit_ids } },
        projection: Some(doc! {
            "audit_id": 1, "status": 1, "status_reason": 1, "result": 1, "early_run_id": 1, "final_run_id": 1,
        }),
        sort: Document::new(),
    }
}

/// One audit's root inside its tenant; the identity index makes it unique.
pub fn investigation_identity(organization_id: ObjectId, audit_id: &str) -> Read {
    Read {
        filter: doc! { "organization_id": organization_id, "audit_id": audit_id },
        projection: None,
        sort: Document::new(),
    }
}

/// Every attempt one root consumed, in kind and attempt order, inside its tenant.
pub fn investigation_runs(root_id: ObjectId, organization_id: ObjectId) -> Read {
    Read {
        filter: doc! { "organization_id": organization_id, "investigation_id": root_id },
        projection: None,
        sort: doc! { "kind": 1, "attempt": 1 },
    }
}

/// One run, and only when it belongs to this organization and to this root's investigation.
pub fn run_in_investigation(
    run_id: ObjectId,
    root_id: ObjectId,
    organization_id: ObjectId,
) -> Read {
    Read {
        filter: doc! { "_id": run_id, "organization_id": organization_id, "investigation_id": root_id },
        projection: None,
        sort: Document::new(),
    }
}

/// The exact runs a page of roots points at, projected to the impacted-device rows a site overlay shows.
///
/// Each pointer is `(run_id, investigation_id)`, so a root only ever reaches the run it published itself.
pub fn published_runs(pointers: &[(ObjectId, ObjectId)], organization_id: ObjectId) -> Read {
    let any: Vec<Document> = pointers
        .iter()
        .map(|(run_id, root_id)| doc! { "_id": run_id, "investigation_id": root_id })
        .collect();
    Read {
        filter: doc! { "organization_id": organization_id, "$or": any },
        projection: Some(doc! {
            "investigation_id": 1, "verdict.impacted_devices": 1, "verdict.impacted_devices_omitted": 1,
        }),
        sort: Document::new(),
    }
}

/// The final run whose recorded reason closes an exhausted root: the highest attempt that recorded one.
pub fn last_failed_final_run(root_id: ObjectId, organization_id: ObjectId) -> Read {
    Read {
        filter: doc! {
            "organization_id": organization_id, "investigation_id": root_id, "kind": "final",
            "failure_reason": { "$ne": Bson::Null },
        },
        projection: Some(doc! { "attempt": 1, "failure_reason": 1 }),
        sort: doc! { "attempt": -1 },
    }
}

/// Point the root at a succeeded run. Used by the run's worker and by recovery; at most one matches.
///
/// `result` is the stored `GuardianResult` of this run, which replaces any earlier result whole.
pub fn publish_succeeded_run(
    fence: &ClaimFence,
    kind: RunKind,
    result: &Document,
    status_reason: Option<&str>,
) -> Result<Write, RepositoryError> {
    let mut query = fence.committed()?;
    query.insert("claim.kind", kind.as_str());
    query.insert("status", "waiting");
    if result.get("run_id") != Some(&Bson::ObjectId(fence.token))
        || result.get("run_kind") != Some(&Bson::from(kind.as_str()))
    {
        return refuse("A published result describes the run it points at");
    }
    let mut set = doc! { "claim": literal(Bson::Null) };
    set.insert(format!("{}_run_id", kind.as_str()), literal(fence.token));
    set.insert("result", literal(result.clone()));
    match kind {
        RunKind::Final => {
            if !bounded_line(status_reason, MAX_STATUS_REASON_CHARS) {
                return refuse("A final publication needs a bounded single-line status reason");
            }
            set.insert("status", literal("done"));
            set.insert("status_reason", literal(status_reason));
            set.insert("next_check_at", literal(Bson::Null));
        }
        RunKind::Early => {
            if status_reason.is_some() {
                return refuse("An early publication sets no status reason");
            }
            set.insert("next_check_at", after(NOW, RECHECK_DELAY));
        }
    }
    set.insert("updated_at", NOW);
    Ok(Write::pipeline(query, set))
}

/// Publish a failed or abandoned run: no pointer, the result stays, and the root is checked again later.
pub fn publish_failed_run(fence: &ClaimFence) -> Result<Write, RepositoryError> {
    let mut filter = fence.committed()?;
    filter.insert("status", "waiting");
    Ok(Write::pipeline(
        filter,
        doc! { "claim": literal(Bson::Null), "next_check_at": after(NOW, RECHECK_DELAY), "updated_at": NOW },
    ))
}

/// Complete a root whose final attempts all failed, keeping any early result. Runs only after recovery.
pub fn exhaust_final_attempts(
    root_id: ObjectId,
    last_failure_reason: &str,
) -> Result<Write, RepositoryError> {
    if !bounded_line(Some(last_failure_reason), MAX_REASON_CHARS) {
        return refuse("Exhaustion reports the last final run's bounded failure reason");
    }
    let reason =
        format!("Final run failed after {MAX_ATTEMPTS_PER_KIND} attempts: {last_failure_reason}");
    Ok(Write::pipeline(
        doc! {
            "_id": root_id, "status": "waiting", "claim": Bson::Null,
            "attempts.final": py_int(MAX_ATTEMPTS_PER_KIND), "final_run_id": Bson::Null,
            "$expr": { "$lte": ["$next_check_at", NOW] },
        },
        doc! {
            "status": literal("done"), "status_reason": literal(reason), "next_check_at": literal(Bson::Null),
            "updated_at": NOW,
        },
    ))
}

fn run_identity(attempt: &CommittedAttempt, now: DateTime) -> Document {
    doc! {
        "_id": attempt.token,
        "organization_id": attempt.organization_id,
        "investigation_id": attempt.investigation_id,
        "audit_id": &attempt.audit_id,
        "kind": attempt.kind.as_str(),
        "attempt": py_int(attempt.attempt),
        "started_at": attempt.started_at,
        "deadline_at": plus(attempt.started_at, ATTEMPT_DEADLINE),
        "retained_until": attempt.retained_until,
        "created_at": now,
        "updated_at": now,
    }
}

/// The run a worker inserts after its commit. A duplicate key means recovery already resolved the token.
pub fn running_run_document(attempt: &CommittedAttempt, now: DateTime) -> Document {
    let mut run = run_identity(attempt, now);
    run.extend(
        doc! { "state": "running", "finished_at": Bson::Null, "failure_reason": Bson::Null },
    );
    run
}

/// The record recovery inserts for a committed attempt with no run. On a duplicate key, read the run again.
pub fn abandoned_run_document(attempt: &CommittedAttempt, now: DateTime) -> Document {
    let mut run = run_identity(attempt, now);
    run.extend(
        doc! { "state": "abandoned", "finished_at": now, "failure_reason": ABANDONED_REASON },
    );
    run
}

/// The terminal state a finalization moves a running run to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Succeeded,
    Failed,
}

/// Move a running run to its terminal state before publication. No match means recovery abandoned it.
///
/// `fields` are already in stored form; the order they are given in is the order they are written.
pub fn finalize_run(
    token: ObjectId,
    state: Outcome,
    fields: &Document,
    failure_reason: Option<&str>,
) -> Result<Write, RepositoryError> {
    let mut unknown: Vec<&str> = fields
        .keys()
        .map(String::as_str)
        .filter(|name| !RUN_OUTCOME_FIELDS.contains(name))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return refuse(format!("Not a run outcome field: {}", unknown.join(", ")));
    }
    let state = match state {
        Outcome::Succeeded => {
            if matches!(fields.get("verdict"), None | Some(Bson::Null)) {
                return refuse("A succeeded run needs a verdict");
            }
            if failure_reason.is_some() {
                return refuse("A succeeded run has no failure reason");
            }
            "succeeded"
        }
        Outcome::Failed => {
            if !bounded_line(failure_reason, MAX_REASON_CHARS) {
                return refuse("A failed run needs a bounded single-line failure reason");
            }
            "failed"
        }
    };
    let mut set: Document = fields
        .iter()
        .map(|(name, value)| (name.clone(), Bson::from(literal(value.clone()))))
        .collect();
    set.insert("state", literal(state));
    set.insert("failure_reason", literal(failure_reason));
    set.insert("finished_at", NOW);
    set.insert("updated_at", NOW);
    Ok(Write::pipeline(
        doc! { "_id": token, "state": "running" },
        set,
    ))
}

/// Recovery's mark for a run whose lease expired while it was running. No match means it already ended.
pub fn abandon_running_run(token: ObjectId) -> Write {
    Write::pipeline(
        doc! { "_id": token, "state": "running" },
        doc! {
            "state": literal("abandoned"), "failure_reason": literal(ABANDONED_REASON), "finished_at": NOW,
            "updated_at": NOW,
        },
    )
}
