//! The redesigned outage detection's views (phase 5.8): the changes that need attention, one change's evidence at
//! each site, and what people said of them. Python has no equivalent: these routes read `outage_evaluations`, which
//! only this backend writes (with `OUTAGE_DETECTION` on), and keep feedback in `outage_feedback`.
//!
//! A row is one change, never one device: its grade is the most alarming of its sites' latest verdicts, and a
//! change that was flagged likely or possibly stays listed as recovered once its checks clear.

use super::approvals::{errors_of, organization, settle};
use super::change_groups::site_names;
use super::user_admin::query;
use super::validate::{Choice, Model, object_id, parse_body};
use super::{ApiError, ApiResult, Operator, Viewer, iso, iso_opt, services};
use crate::http::AppState;
use crate::outage_evaluation::{Flag, grade_name};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use futures_util::TryStreamExt;
use guardian_core::outage_verdict::{
    DeviceEvidence, Discount, Grade, Outcome, Test, Unmonitored, Verdict,
};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::outage::{
    OutageEvaluation, OutageEvaluationStatus, OutageFeedback, OutageFeedbackVerdict,
};
use guardian_store::documents::user::User;
use guardian_store::documents::webhook::AuditChangeGroup;
use guardian_store::{Store, StoredDocument};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const RANGES: &[&str] = &["24h", "7d", "30d"];
/// `attention` is every change ever flagged likely or possibly, ongoing, unresolved or recovered; `pending` is a change not
/// checked yet; the others select the latest grade.
const GRADES: &[&str] = &[
    "attention",
    "all",
    "likely",
    "possibly",
    "expected_effect",
    "unrelated",
    "no_impact",
    "not_enough_data",
    "not_monitored",
    "pending",
];
const VERDICTS: &[&str] = &["related", "not_related"];
const MAX_NOTE: usize = 1000;
pub const OUTAGE_NOT_FOUND: &str = "Outage evaluation not found";
pub const FEEDBACK_NOT_FOUND: &str = "Feedback not found";
/// How far before the push another change still counts as overlapping, as the evaluation counts it.
const OVERLAP_BEFORE: i64 = 3600;

fn attention(grade: Grade) -> bool {
    matches!(grade, Grade::Likely | Grade::Possibly)
}

fn seconds(at: DateTime) -> i64 {
    at.timestamp_millis().div_euclid(1000)
}

fn at_seconds(seconds: i64) -> DateTime {
    DateTime::from_millis(seconds * 1000)
}

/// One site's evaluation, with its verdict read back.
struct Site<'a> {
    evaluation: &'a OutageEvaluation,
    verdict: Option<Verdict>,
    flag: Flag,
}

impl<'a> Site<'a> {
    fn new(evaluation: &'a OutageEvaluation) -> Self {
        Self {
            evaluation,
            verdict: evaluation
                .verdict
                .clone()
                .and_then(|v| bson::from_document(v).ok()),
            flag: Flag::of(evaluation),
        }
    }

    fn grade(&self) -> Option<Grade> {
        self.verdict.as_ref().map(|v| v.grade)
    }

    fn reason(&self) -> Option<String> {
        if self
            .evaluation
            .verdict
            .as_ref()?
            .contains_key("evidence_pruned_at")
        {
            return Some("Detailed evidence expired under the retention policy.".into());
        }
        self.verdict
            .as_ref()
            .map(|v| reason(v, &self.evaluation.scope))
    }

    fn device_count(&self) -> usize {
        self.evaluation
            .verdict
            .as_ref()
            .and_then(|v| v.get_i32("device_count").ok())
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(self.evaluation.devices.len())
    }

    fn unresolved(&self) -> bool {
        self.evaluation.status == OutageEvaluationStatus::Final
            && self.flag.grade.is_some()
            && self.flag.recovered_at.is_none()
            && (self.evaluation.last_error.is_some() || !self.grade().is_some_and(attention))
    }

    /// Flagged, or graded as one, and not over: a flag whose device events all ended keeps its grade and is over.
    fn open(&self) -> bool {
        (self.grade().is_some_and(attention) || self.flag.grade.is_some())
            && self.flag.recovered_at.is_none()
    }

    /// Whether the site's flag was taken back and none stands in its place.
    fn withdrawn(&self) -> bool {
        self.flag.grade.is_none()
            && self.evaluation.withdrawn.is_some()
            && !self.grade().is_some_and(attention)
    }

    /// When the outage began: the first degraded check of a flagged signal, or the first event that settled it,
    /// else the check that flagged it.
    fn onset(&self) -> Option<DateTime> {
        let Some(verdict) = self.verdict.as_ref().filter(|v| attention(v.grade)) else {
            return if self.open() { self.flag.at } else { None };
        };
        verdict
            .signals
            .iter()
            .filter(|s| attention(s.grade))
            .filter_map(|s| s.degraded_since)
            .chain(verdict.device_evidence.iter().map(|e| e.at))
            .min()
            .map(at_seconds)
            .or(self.flag.at)
    }
}

/// The scope item a verdict names, as stored.
fn item(scope: &[Document], index: usize) -> Option<&Document> {
    scope.get(index)
}

fn effect(scope: &[Document], index: usize) -> Option<String> {
    item(scope, index).and_then(|i| i.get_str("effect").ok().map(str::to_string))
}

fn percent(rate: f64) -> String {
    format!("{:.1}%", rate * 100.0)
}

fn test_label(test: Test) -> &'static str {
    match test {
        Test::EnoughTraffic => "enough traffic",
        Test::Magnitude => "the size of the drop",
        Test::NormalBand => "the normal band",
        Test::Persistence => "persistence",
        Test::Onset => "the onset",
        Test::NotPreExisting => "not pre-existing",
        Test::ControlGroup => "the control group",
        Test::ClassifierMatch => "the classifier",
        Test::Exclusivity => "exclusivity",
    }
}

fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Passed => "passed",
        Outcome::Failed => "failed",
        Outcome::NotMeasured => "not_measured",
    }
}

fn test_name(test: Test) -> String {
    match bson::to_bson(&test) {
        Ok(Bson::String(name)) => name,
        _ => unreachable!("a test serializes to its name"),
    }
}

fn joined(parts: &[String]) -> String {
    match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// The most ports a reason names for one kind of event; beyond it the detail lists them.
const MAX_NAMED_PORTS: usize = 3;

/// One sentence on why a site's verdict is what it is.
pub fn reason(verdict: &Verdict, scope: &[Document]) -> String {
    let mut sentence = match verdict.grade {
        Grade::Likely | Grade::Possibly if !verdict.device_evidence.is_empty() => {
            let mut devices: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
            for event in &verdict.device_evidence {
                devices
                    .entry(event.event_type.as_str())
                    .or_default()
                    .insert(event.device_mac.as_str());
            }
            let parts: Vec<String> = devices
                .iter()
                .map(|(event, macs)| {
                    let plural = if macs.len() == 1 { "" } else { "s" };
                    // The ports the events name, when they all happened on one device and are few enough to read.
                    let ports: BTreeSet<&str> = verdict
                        .device_evidence
                        .iter()
                        .filter(|e| e.event_type == *event)
                        .filter_map(|e| e.port.as_deref())
                        .collect();
                    let ports = match ports.len() {
                        0 => String::new(),
                        _ if macs.len() > 1 || ports.len() > MAX_NAMED_PORTS => String::new(),
                        1 => format!(" (port {})", ports.iter().next().unwrap_or(&"")),
                        _ => format!(
                            " (ports {})",
                            ports.iter().copied().collect::<Vec<_>>().join(", ")
                        ),
                    };
                    format!("{event} on {} device{plural}{ports}", macs.len())
                })
                .collect();
            format!("{} after the push.", joined(&parts))
        }
        Grade::Likely | Grade::Possibly if !verdict.client_evidence.is_empty() => {
            let parts: Vec<String> = verdict
                .client_evidence
                .iter()
                .map(|(_, kind, before, after)| {
                    let kind = match bson::to_bson(kind) {
                        Ok(Bson::String(name)) => name.replace('_', " "),
                        _ => String::new(),
                    };
                    format!("{kind} rose from {before} to {after}")
                })
                .collect();
            let mut text = joined(&parts);
            text[..1].make_ascii_uppercase();
            format!("{text} after the push.")
        }
        Grade::Likely | Grade::Possibly | Grade::Unrelated => {
            match verdict.signals.iter().find(|s| s.grade == verdict.grade) {
                Some(signal) => {
                    let mut text = match (signal.before, signal.after) {
                        (Some(before), Some(after)) => format!(
                            "{} rose from {} to {} of samples",
                            signal.metric,
                            percent(before),
                            percent(after)
                        ),
                        _ => format!("{} degraded", signal.metric),
                    };
                    if let Some(classifier) = &signal.classifier {
                        text.push_str(&format!(", mostly {classifier}"));
                    }
                    let unsettled: Vec<String> = signal
                        .tests
                        .iter()
                        .filter(|(_, outcome)| *outcome != Outcome::Passed)
                        .map(|(test, _)| test_label(*test).to_string())
                        .collect();
                    match verdict.grade {
                        Grade::Likely => format!("{text}, after the push."),
                        Grade::Possibly if unsettled.is_empty() => format!("{text}."),
                        Grade::Possibly => {
                            format!("{text}; not confirmed by {}.", joined(&unsettled))
                        }
                        _ => format!("{text}; ruled out by {}.", joined(&unsettled)),
                    }
                }
                None => "A signal the change can move degraded.".to_string(),
            }
        }
        Grade::ExpectedEffect => {
            let notes: Vec<String> = verdict
                .expected
                .iter()
                .filter_map(|index| item(scope, *index))
                .map(|item| match item.get_str("expected") {
                    Ok("clients_leave_ssid") => match item.get_str("ssid") {
                        Ok(ssid) => format!("clients leaving SSID \"{ssid}\""),
                        Err(_) => "clients leaving the removed SSID".to_string(),
                    },
                    Ok("ports_disabled") => "losing what was behind the disabled ports".to_string(),
                    _ => "the change's own effect".to_string(),
                })
                .collect();
            let mut text = if notes.is_empty() {
                "the change's own effect".to_string()
            } else {
                joined(&notes)
            };
            text[..1].make_ascii_uppercase();
            format!("{text}: the intended effect of the change.")
        }
        Grade::NoImpact => "The signals this change can move did not degrade.".to_string(),
        Grade::NotEnoughData => "Too little traffic, or a failed read, to judge.".to_string(),
        Grade::NotMonitored => match verdict.unmonitored {
            Some(Unmonitored::NoSignal) => {
                // The hard evidence the scope watched, if any, is what was looked for.
                let watched = scope.iter().any(|item| {
                    item.get_str("effect") != Ok("not_pushed")
                        && ["device_events", "client_evidence"]
                            .iter()
                            .any(|key| item.get_array(key).is_ok_and(|watched| !watched.is_empty()))
                });
                match watched {
                    true => "No service level covers what this change touched, and no device or client failure \
                             followed; nothing was measured."
                        .to_string(),
                    false => "No service level covers what this change touched; nothing was measured.".to_string(),
                }
            }
            // Verdicts stored before the reason existed only ever meant this.
            Some(Unmonitored::NothingReached) | None => {
                "Nothing this change touched reaches a device.".to_string()
            }
        },
    };
    if verdict.overlapping {
        sentence.push_str(" Other changes at the site overlap.");
    }
    if let Some(seen) = discounted(verdict) {
        sentence.push(' ');
        sentence.push_str(&seen);
    }
    sentence
}

/// One sentence on the device events the scope watches that are not held against the change, when there are any.
fn discounted(verdict: &Verdict) -> Option<String> {
    let of = |discount: Discount| -> Option<String> {
        let events: Vec<&DeviceEvidence> = verdict
            .discounted_evidence
            .iter()
            .filter(|e| e.discount == Some(discount))
            .collect();
        let first = events.first()?;
        let kinds: BTreeSet<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        let devices: BTreeSet<&str> = events.iter().map(|e| e.device_mac.as_str()).collect();
        let ports: BTreeSet<&str> = events.iter().filter_map(|e| e.port.as_deref()).collect();
        let on = match devices.len() {
            1 => first
                .device_name
                .clone()
                .unwrap_or_else(|| "1 device".to_string()),
            n => format!("{n} devices"),
        };
        let ports = match ports.len() {
            0 => String::new(),
            _ if devices.len() > 1 || ports.len() > MAX_NAMED_PORTS => String::new(),
            1 => format!(" (port {})", ports.iter().next().unwrap_or(&"")),
            _ => format!(
                " (ports {})",
                ports.iter().copied().collect::<Vec<_>>().join(", ")
            ),
        };
        let kinds: Vec<String> = kinds.into_iter().map(str::to_string).collect();
        Some(format!("{} on {on}{ports}", joined(&kinds)))
    };
    let not_changed = of(Discount::PortNotChanged)
        .map(|seen| format!("{seen} followed the push, but not on a port this change set."));
    let already = of(Discount::AlreadyHappening)
        .map(|seen| format!("{seen} followed the push, but was already happening before it."));
    let parts: Vec<String> = [not_changed, already].into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// What a change's sites add up to.
struct Rollup {
    grade: Option<Grade>,
    flagged: Option<Grade>,
    state: Option<&'static str>,
    since: Option<DateTime>,
    active: bool,
    affected_sites: usize,
    devices: usize,
    reason: Option<String>,
}

fn rollup(sites: &[Site<'_>]) -> Rollup {
    let flagged = sites.iter().filter_map(|s| s.flag.grade).min();
    let open: Vec<_> = sites.iter().filter(|s| s.open()).collect();
    let ongoing: Vec<_> = open.iter().copied().filter(|s| !s.unresolved()).collect();
    let relevant = if ongoing.is_empty() { &open } else { &ongoing };
    let (state, since) = if !ongoing.is_empty() {
        (
            Some("ongoing"),
            ongoing.iter().filter_map(|s| s.onset()).min(),
        )
    } else if !open.is_empty() {
        (
            Some("unresolved"),
            open.iter().filter_map(|s| s.onset()).min(),
        )
    } else if flagged.is_some() {
        (
            Some("recovered"),
            sites.iter().filter_map(|s| s.flag.recovered_at).max(),
        )
    } else if sites.iter().any(Site::withdrawn) {
        (
            Some("withdrawn"),
            sites.iter().filter_map(|s| s.evaluation.withdrawn_at).max(),
        )
    } else {
        (None, None)
    };
    // When a flagged site cannot be read, a quiet peer must not supply the incident's explanation.
    let worst = sites
        .iter()
        .filter(|s| s.grade().is_some())
        .filter(|s| open.is_empty() || (s.open() && (ongoing.is_empty() || !s.unresolved())))
        .min_by_key(|s| (s.grade(), &s.evaluation.site_id));

    Rollup {
        grade: worst.and_then(Site::grade),
        flagged,
        state,
        since,
        active: sites
            .iter()
            .any(|s| s.evaluation.status == OutageEvaluationStatus::Active),
        affected_sites: relevant.len(),
        devices: sites.iter().map(Site::device_count).sum(),
        reason: worst.and_then(Site::reason),
    }
}

fn selected(rollup: &Rollup, grade: &str) -> bool {
    match grade {
        "all" => true,
        "attention" => rollup.flagged.is_some(),
        "pending" => rollup.grade.is_none(),
        name => rollup.grade.is_some_and(|g| grade_name(g) == name),
    }
}

fn feedback_counts(feedback: &[&OutageFeedback], me: ObjectId) -> Value {
    let count = |verdict| feedback.iter().filter(|f| f.verdict == verdict).count();
    json!({
        "related": count(OutageFeedbackVerdict::Related),
        "not_related": count(OutageFeedbackVerdict::NotRelated),
        "mine": feedback.iter().find(|f| f.user_id == me).map(|f| f.verdict.as_str()),
    })
}

/// The fields a list row and the detail share.
fn row(
    group: &AuditChangeGroup,
    sites: usize,
    rollup: Rollup,
    feedback: &[&OutageFeedback],
    me: ObjectId,
) -> Value {
    json!({
        "change_group_id": group.id.to_hex(),
        "audit_id": group.audit_id,
        "actor": group.actor,
        "occurred_at": iso(group.occurred_at.unwrap_or(group.created_at)),
        "summary": group.summary,
        "objects": group.changed_objects.iter().map(|o| json!({
            "object_type": o.object_type,
            "object_name": o.object_name,
        })).collect::<Vec<_>>(),
        "grade": rollup.grade.map(grade_name),
        "flagged": rollup.flagged.map(grade_name),
        "state": rollup.state,
        "since": iso_opt(rollup.since),
        "status": if rollup.active { "active" } else { "final" },
        "sites": sites,
        "affected_sites": rollup.affected_sites,
        "devices": rollup.devices,
        "reason": rollup.reason,
        "feedback": feedback_counts(feedback, me),
    })
}

/// Each grade's feedback over the window: how often people found a flag related, the false positive rate to tune
/// the thresholds against.
fn feedback_summary(feedback: &[OutageFeedback]) -> Value {
    let mut by_grade: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for entry in feedback {
        let counts = by_grade
            .entry(entry.grade.clone().unwrap_or_else(|| "pending".into()))
            .or_default();
        match entry.verdict {
            OutageFeedbackVerdict::Related => counts.0 += 1,
            OutageFeedbackVerdict::NotRelated => counts.1 += 1,
        }
    }
    Value::Object(
        by_grade
            .into_iter()
            .map(|(grade, (related, not_related))| {
                (
                    grade,
                    json!({ "related": related, "not_related": not_related }),
                )
            })
            .collect(),
    )
}

fn window_start(range: &str) -> DateTime {
    let hours = match range {
        "24h" => 24,
        "30d" => 30 * 24,
        _ => 7 * 24,
    };
    DateTime::from_millis(DateTime::now().timestamp_millis() - hours * 3_600_000)
}

async fn evaluations(store: &Store, filter: Document) -> ApiResult<Vec<OutageEvaluation>> {
    Ok(store
        .collection::<OutageEvaluation>()
        .find(filter)
        .sort(doc! { "site_id": 1 })
        .await?
        .try_collect()
        .await?)
}

async fn feedback_of(
    store: &Store,
    organization_id: ObjectId,
    groups: Vec<ObjectId>,
) -> ApiResult<Vec<OutageFeedback>> {
    Ok(store
        .collection::<OutageFeedback>()
        .find(doc! { "organization_id": organization_id, "change_group_id": { "$in": groups } })
        .sort(doc! { "updated_at": -1 })
        .await?
        .try_collect()
        .await?)
}

/// `GET /organizations/{organization_id}/outages`: one row per evaluated change in the window, newest first; by
/// default only those flagged likely or possibly, ongoing, unresolved or recovered.
pub async fn list(
    State(state): State<AppState>,
    Path(organization_id): Path<String>,
    RawQuery(raw): RawQuery,
    super::Authorized(viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let parameters = query(raw.as_deref());
    let mut model = Model::at("query", &parameters);
    let range = model.defaulted_choice("range", RANGES, Choice::Literal);
    let grade = model.defaulted_choice("grade", GRADES, Choice::Literal);
    let skip = model.query_int("skip", 0, 0, None);
    let limit = model.query_int("limit", 50, 1, Some(200));
    let organization = settle(organization, errors_of(model))?;
    let (Some(range), Some(grade), Some(skip), Some(limit)) = (range, grade, skip, limit) else {
        unreachable!("a valid query yields its filters");
    };
    let range = range.unwrap_or_else(|| "7d".into());
    let grade = grade.unwrap_or_else(|| "attention".into());
    let start = window_start(&range);

    // Reduce each change to its id and peak flag in Mongo. Keep the window-wide
    // feedback denominator, but fetch evidence only for the requested page.
    let window = doc! { "organization_id": organization.id, "created_at": { "$gte": start } };
    let mut groups = store.collection::<OutageEvaluation>().aggregate([
        doc! { "$match": window.clone() },
        doc! { "$group": {
            "_id": "$change_group_id",
            "attention": { "$max": { "$in": ["$flagged", ["possibly", "likely"]] } },
            "priority":{"$max":{"$cond":[{"$and":[
                {"$in":["$flagged",["possibly","likely"]]},
                {"$eq":[{"$ifNull":["$recovered_at",null]},null]}
            ]},{"$cond":[{"$and":[{"$eq":["$status","final"]},{"$or":[
                {"$ne":[{"$ifNull":["$last_error",null]},null]},
                {"$not":[{"$in":["$verdict.grade",["possibly","likely"]]}]}
            ]}]},1,2]},0]}},
        }},
        doc! { "$lookup": {
            "from": AuditChangeGroup::COLLECTION, "localField": "_id", "foreignField": "_id", "as": "change"
        }},
        doc! { "$unwind": "$change" },
        doc! { "$match": { "change.organization_id": organization.id } },
        doc! { "$project": { "attention": 1,"priority":1, "at": "$change.occurred_at" } },
        doc! { "$sort": { "at": -1, "_id": -1 } },
    ]).await?;
    let skip = usize::try_from(skip).unwrap_or(usize::MAX);
    let limit = usize::try_from(limit).unwrap_or(0);
    let common = matches!(grade.as_str(), "all" | "attention");
    let mut ids = Vec::new();
    let mut candidates = Vec::new();
    let mut flags = BTreeSet::new();
    let mut unresolved = 0;
    let mut total = 0;
    while let Some(group) = groups.try_next().await? {
        let Ok(id) = group.get_object_id("_id") else {
            continue;
        };
        ids.push(id);
        if group.get_bool("attention").unwrap_or(false) {
            flags.insert(id);
            if group.get_i32("priority").ok() == Some(1) {
                unresolved += 1;
            }
        }
        if grade == "attention" && !group.get_bool("attention").unwrap_or(false) {
            continue;
        }
        if !common || (total >= skip && candidates.len() < limit) {
            candidates.push(id);
        }
        if common {
            total += 1;
        }
    }

    // Exact-grade filters need the decoded multi-site rollup. Bound retained
    // evidence even when many changes need checking to count the matches.
    let mut page_ids = Vec::new();
    let mut summaries = HashMap::new();
    for batch in candidates.chunks(100) {
        let mut filter = window.clone();
        filter.insert("change_group_id", doc! { "$in": batch.to_vec() });
        let mut cursor = store.collection::<OutageEvaluation>().find(filter).await?;
        let mut by_group: HashMap<ObjectId, Vec<OutageEvaluation>> = HashMap::new();
        while let Some(evaluation) = cursor.try_next().await? {
            by_group
                .entry(evaluation.change_group_id)
                .or_default()
                .push(evaluation);
        }
        for id in batch {
            let Some(found) = by_group.remove(id) else {
                continue;
            };
            let sites: Vec<_> = found.iter().map(Site::new).collect();
            let summary = rollup(&sites);
            if !selected(&summary, &grade) {
                continue;
            }
            if common || (total >= skip && page_ids.len() < limit) {
                page_ids.push(*id);
                summaries.insert(*id, (sites.len(), summary));
            }
            if !common {
                total += 1;
            }
        }
    }
    let mut changes = store
        .collection::<AuditChangeGroup>()
        .find(doc! {"organization_id": organization.id, "_id": { "$in": page_ids }})
        .projection(doc!{"organization_id":1,"audit_id":1,"actor":1,"occurred_at":1,"created_at":1,"summary":1,"changed_objects":1})
        .sort(doc! { "occurred_at": -1, "_id": -1 })
        .await?;
    let mut page = Vec::new();
    while let Some(group) = changes.try_next().await? {
        if let Some((count, summary)) = summaries.remove(&group.id) {
            page.push((group, count, summary));
        }
    }
    // Only the detail route displays notes. Bound the query size even on large windows.
    let mut feedback = Vec::new();
    for batch in ids.chunks(5000) {
        let mut cursor = store.collection::<OutageFeedback>()
            .find(doc! {"organization_id": organization.id, "change_group_id": {"$in":batch.to_vec()}})
            .projection(doc! {"note":0})
            .await?;
        while let Some(answer) = cursor.try_next().await? {
            feedback.push(answer);
        }
    }
    let mut by_change: HashMap<ObjectId, Vec<&OutageFeedback>> = HashMap::new();
    for answer in &feedback {
        by_change
            .entry(answer.change_group_id)
            .or_default()
            .push(answer);
    }
    // Operators may vote more than once across a group. Disagreement
    // and missing feedback are distinct from a confirmed false positive.
    let (mut confirmed, mut unrelated, mut disputed) = (0, 0, 0);
    for id in &flags {
        if let Some(answers) = by_change.get(id) {
            let related = answers
                .iter()
                .any(|a| a.verdict == OutageFeedbackVerdict::Related);
            let negative = answers
                .iter()
                .any(|a| a.verdict == OutageFeedbackVerdict::NotRelated);
            match (related, negative) {
                (true, true) => disputed += 1,
                (true, false) => confirmed += 1,
                (false, true) => unrelated += 1,
                _ => {}
            }
        }
    }
    let items: Vec<Value> = page
        .into_iter()
        .map(|(group, count, summary)| {
            let own = by_change
                .get(&group.id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            row(&group, count, summary, own, viewer.user.id)
        })
        .collect();
    // A change older than the first evaluation was never looked at, which is not the same as reaching no site.
    let first = store
        .raw(OutageEvaluation::COLLECTION)
        .find_one(doc! { "organization_id": organization.id })
        .projection(doc! {"created_at":1,"_id":0})
        .sort(doc! { "created_at": 1 })
        .await?;
    Ok(Json(json!({
        "items": items,
        "total": total,
        "feedback": feedback_summary(&feedback),
        "quality":{"flagged":flags.len(),"confirmed":confirmed,"unrelated":unrelated,
            "disputed":disputed,"unresolved":unresolved},
        "detection_since": iso_opt(first.and_then(|e|e.get_datetime("created_at").copied().ok())),
    })))
}

fn changed_object(group: &AuditChangeGroup, index: Option<i64>) -> Value {
    index
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| group.changed_objects.get(i))
        .map_or(Value::Null, |o| {
            json!({
                "logical_object_id": o.logical_object_id.to_hex(),
                "object_type": o.object_type,
                "object_name": o.object_name,
            })
        })
}

fn bson_json(document: &Document) -> Value {
    Bson::Document(document.clone()).into_relaxed_extjson()
}

fn site_detail(
    group: &AuditChangeGroup,
    site: &Site<'_>,
    names: &HashMap<String, String>,
) -> Value {
    let evaluation = site.evaluation;
    let scope = &evaluation.scope;
    let verdict = site.verdict.as_ref();
    json!({
        "site_id": evaluation.site_id,
        "site_name": names.get(&evaluation.site_id).unwrap_or(&evaluation.site_id),
        "status": evaluation.status.as_str(),
        "checks": evaluation.checks,
        "pushed_at": iso_opt(evaluation.pushed_at),
        "next_check_at": match evaluation.status {
            OutageEvaluationStatus::Active => Value::String(iso(evaluation.next_check_at)),
            OutageEvaluationStatus::Final => Value::Null,
        },
        "last_error": evaluation.last_error,
        "grade": site.grade().map(grade_name),
        "flagged": site.flag.grade.map(grade_name),
        "flagged_at": iso_opt(site.flag.at),
        "recovered_at": iso_opt(site.flag.recovered_at),
        "withdrawn": if site.withdrawn() { evaluation.withdrawn.clone() } else { None },
        "withdrawn_at": if site.withdrawn() { iso_opt(evaluation.withdrawn_at) } else { Value::Null },
        "onset": iso_opt(site.onset()),
        "reason": site.reason(),
        "overlapping": verdict.is_some_and(|v| v.overlapping),
        "unmonitored": verdict.and_then(|v| match v.grade {
            Grade::NotMonitored => Some(v.unmonitored.unwrap_or(Unmonitored::NothingReached)),
            _ => None,
        }),
        "devices": evaluation.devices,
        "scope": scope.iter().map(|item| {
            let mut view = bson_json(item);
            view["object"] = changed_object(group, item.get_i64("object").ok());
            view
        }).collect::<Vec<_>>(),
        "signals": verdict.map_or(Vec::new(), |v| v.signals.iter().map(|s| json!({
            "metric": s.metric,
            "effect": effect(scope, s.item),
            "grade": grade_name(s.grade),
            "before": s.before,
            "after": s.after,
            "classifier": s.classifier,
            "degraded_since": iso_opt(s.degraded_since.map(at_seconds)),
            "error": s.error,
            "tests": s.tests.iter().map(|(test, outcome)| json!({
                "test": test_name(*test),
                "outcome": outcome_name(*outcome),
            })).collect::<Vec<_>>(),
        })).collect()),
        "device_evidence": verdict.map_or(Vec::new(), |v| {
            v.device_evidence.iter().map(|e| device_event(group, scope, e)).collect()
        }),
        "discounted_evidence": verdict.map_or(Vec::new(), |v| {
            v.discounted_evidence.iter().map(|e| device_event(group, scope, e)).collect()
        }),
        "client_evidence": verdict.map_or(Vec::new(), |v| v.client_evidence.iter().map(|(index, kind, before, after)| json!({
            "effect": effect(scope, *index),
            "kind": kind,
            "before": before,
            "after": after,
        })).collect()),
        "expected": verdict.map_or(Vec::new(), |v| v.expected.iter().filter_map(|index| item(scope, *index)).map(|item| json!({
            "effect": item.get_str("effect").ok(),
            "expected": item.get_str("expected").ok(),
            "ssid": item.get_str("ssid").ok(),
        })).collect()),
    })
}

/// A device event as the detail gives it: what happened, and the changed object, changed paths and rule that tie it
/// to the change. Evidence stored before the tie was kept has none.
fn device_event(group: &AuditChangeGroup, scope: &[Document], event: &DeviceEvidence) -> Value {
    let held = event.item.and_then(|index| item(scope, index));
    json!({
        "event_type": event.event_type,
        "device_mac": event.device_mac,
        "device_name": event.device_name,
        "port": event.port,
        "at": iso(at_seconds(event.at)),
        "ended_at": event.ended_at.map(|at| iso(at_seconds(at))),
        "rule": event.rule,
        "discount": event.discount,
        "object": held.map_or(Value::Null, |item| changed_object(group, item.get_i64("object").ok())),
        "effect": held.and_then(|item| item.get_str("effect").ok()),
        "paths": held.and_then(|item| item.get_array("paths").ok()).map(|paths| {
            paths.iter().filter_map(Bson::as_str).collect::<Vec<_>>()
        }),
    })
}

/// The other changes at the evaluated sites from an hour before the push to the latest check: the candidates a
/// reader weighs against this one.
async fn overlapping(
    store: &Store,
    group: &AuditChangeGroup,
    found: &[OutageEvaluation],
) -> ApiResult<Vec<String>> {
    let sites: Vec<&str> = found.iter().map(|e| e.site_id.as_str()).collect();
    let changed_at = group.occurred_at.unwrap_or(group.created_at);
    let pushed = found
        .iter()
        .map(|e| e.pushed_at.unwrap_or(changed_at))
        .min()
        .unwrap_or(changed_at);
    let until = found
        .iter()
        .map(|e| e.updated_at)
        .max()
        .unwrap_or(changed_at);
    let others: Vec<AuditChangeGroup> = store
        .collection::<AuditChangeGroup>()
        .find(doc! {
            "organization_id": group.organization_id,
            "_id": { "$ne": group.id },
            "$or": [
                { "affected_site_ids": { "$in": &sites } },
                { "changed_objects.site_mist_id": { "$in": &sites } },
            ],
            "occurred_at": { "$gt": at_seconds(seconds(pushed) - OVERLAP_BEFORE), "$lte": until },
        })
        .sort(doc! { "occurred_at": 1, "_id": 1 })
        .await?
        .try_collect()
        .await?;
    Ok(others.iter().map(|g| g.id.to_hex()).collect())
}

/// The organization and change group of a route, and the group's evaluations; 404 when nothing evaluated it.
async fn evaluated(
    store: &Store,
    organization: Result<Organization, Value>,
    change_group_id: &str,
    rest: Vec<Value>,
) -> ApiResult<(Organization, AuditChangeGroup, Vec<OutageEvaluation>)> {
    let group_id = object_id("change_group_id", change_group_id);
    let mut errors: Vec<Value> = group_id.clone().err().into_iter().collect();
    errors.extend(rest);
    let organization = settle(organization, errors)?;
    let Ok(group_id) = group_id else {
        unreachable!("a valid path yields its change group");
    };
    let found = evaluations(
        store,
        doc! { "organization_id": organization.id, "change_group_id": group_id },
    )
    .await?;
    let group = match found.is_empty() {
        true => None,
        false => {
            store
                .collection::<AuditChangeGroup>()
                .find_one(doc! { "_id": group_id })
                .await?
        }
    };
    match group {
        Some(group) => Ok((organization, group, found)),
        None => Err(ApiError::not_found(OUTAGE_NOT_FOUND)),
    }
}

/// `GET /organizations/{organization_id}/outages/{change_group_id}`: one change's verdict at each site, with the
/// evidence, the tests behind it, the other changes in its window and what people said of it.
pub async fn detail(
    State(state): State<AppState>,
    Path((organization_id, change_group_id)): Path<(String, String)>,
    super::Authorized(viewer): Viewer,
) -> ApiResult<Json<Value>> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let (organization, group, found) =
        evaluated(store, organization, &change_group_id, Vec::new()).await?;
    let sites: Vec<Site<'_>> = found.iter().map(Site::new).collect();
    let site_ids: Vec<String> = found.iter().map(|e| e.site_id.clone()).collect();
    let names = site_names(store, organization.id, &site_ids).await?;
    let feedback = feedback_of(store, organization.id, vec![group.id]).await?;
    let users: HashMap<ObjectId, User> = store
        .collection::<User>()
        .find(doc! { "_id": { "$in": feedback.iter().map(|f| f.user_id).collect::<Vec<_>>() } })
        .await?
        .try_collect::<Vec<User>>()
        .await?
        .into_iter()
        .map(|u| (u.id, u))
        .collect();
    let own: Vec<&OutageFeedback> = feedback.iter().collect();
    let mut detail = row(&group, sites.len(), rollup(&sites), &own, viewer.user.id);
    detail["message"] = json!(group.message);
    detail["site_details"] = Value::Array(
        sites
            .iter()
            .map(|site| site_detail(&group, site, &names))
            .collect(),
    );
    detail["overlapping_change_group_ids"] = json!(overlapping(store, &group, &found).await?);
    detail["feedback_entries"] = Value::Array(
        feedback
            .iter()
            .map(|f| {
                let user = users.get(&f.user_id);
                json!({
                    "user_id": f.user_id.to_hex(),
                    "display_name": user.map(|u| u.display_name.as_str()),
                    "email": user.map(|u| u.email.as_str()),
                    "verdict": f.verdict.as_str(),
                    "grade": f.grade,
                    "note": f.note,
                    "updated_at": iso(f.updated_at),
                })
            })
            .collect(),
    );
    Ok(Json(detail))
}

/// `PUT /organizations/{organization_id}/outages/{change_group_id}/feedback`: the operator's answer to "did this
/// change cause it?", replacing any earlier one, with the grade the change had then.
pub async fn give_feedback(
    State(state): State<AppState>,
    Path((organization_id, change_group_id)): Path<(String, String)>,
    mut parts: Parts,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let body = parse_body(&parts.headers, &body)?;
    let super::Authorized(operator) = Operator::from_request_parts(&mut parts, &state).await?;
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let mut model = Model::body(&body);
    let verdict = model.required_choice("verdict", VERDICTS, Choice::Literal);
    let note = model.optional_string("note", 0, MAX_NOTE);
    let (organization, group, found) =
        evaluated(store, organization, &change_group_id, errors_of(model)).await?;
    let (Some(verdict), Some(note)) = (verdict, note) else {
        unreachable!("a valid body yields its answer");
    };
    let verdict = match verdict.as_str() {
        "related" => OutageFeedbackVerdict::Related,
        _ => OutageFeedbackVerdict::NotRelated,
    };
    let sites: Vec<Site<'_>> = found.iter().map(Site::new).collect();
    let grade = rollup(&sites).grade.map(grade_name);
    let now = DateTime::now();
    let filter = doc! {
        "organization_id": organization.id,
        "change_group_id": group.id,
        "user_id": operator.user.id,
    };
    store
        .collection::<OutageFeedback>()
        .update_one(
            filter.clone(),
            doc! {
                "$set": {
                    "verdict": verdict.as_str(),
                    "grade": grade.clone(),
                    "note": note.clone(),
                    "updated_at": now,
                },
                "$setOnInsert": { "_id": ObjectId::new(), "created_at": now },
            },
        )
        .upsert(true)
        .await?;
    super::diagnostics::record(store, organization.id, doc! {"impact":1_i64}).await;
    Ok(Json(json!({
        "change_group_id": group.id.to_hex(),
        "verdict": verdict.as_str(),
        "grade": grade,
        "note": note,
        "updated_at": iso(now),
    })))
}

/// `DELETE /organizations/{organization_id}/outages/{change_group_id}/feedback`: withdraw the operator's answer.
pub async fn withdraw_feedback(
    State(state): State<AppState>,
    Path((organization_id, change_group_id)): Path<(String, String)>,
    super::Authorized(operator): Operator,
) -> ApiResult<Response> {
    let services = services(&state)?;
    let store = &services.store;
    let organization = organization(store, &organization_id).await?;
    let (organization, group, _) =
        evaluated(store, organization, &change_group_id, Vec::new()).await?;
    let deleted = store
        .raw(OutageFeedback::COLLECTION)
        .delete_one(doc! {
            "organization_id": organization.id,
            "change_group_id": group.id,
            "user_id": operator.user.id,
        })
        .await?
        .deleted_count;
    if deleted == 0 {
        return Err(ApiError::not_found(FEEDBACK_NOT_FOUND));
    }
    super::diagnostics::record(store, organization.id, doc! {"impact":1_i64}).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}
