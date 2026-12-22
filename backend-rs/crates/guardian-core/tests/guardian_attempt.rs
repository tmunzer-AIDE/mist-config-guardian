//! One investigation attempt from loaded inputs: the outage evaluations stand in for Python's monitoring sessions,
//! so these tests state the design rather than compare with Python.

use bson::{Bson, doc};
use guardian_core::diffing::{ENCRYPTED_MARKER, FINGERPRINT_MARKER};
use guardian_core::guardian::agent::NO_RUNTIME;
use guardian_core::guardian::agent::{ModelClient, ModelError};
use guardian_core::guardian::attempt::{
    AttemptInputs, AttemptOutcome, AttemptTools, RunFields, SharedClock, SupersededObject,
    device_identity, execute_attempt, fit, fit_conclusion, mask_secrets, named,
    protected_configuration, version_cap_gap,
};
use guardian_core::guardian::change::{ObjectChange, Scope};
use guardian_core::guardian::contracts::{
    AnchorSource, Band, Conclusion, Coverage, DeviceImpact, Finding,
};
use guardian_core::guardian::deployment::DeviceEventReceipt;
use guardian_core::guardian::evidence::json_size;
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::outage::{EvaluationStatus, OutageRecord, ReceivingDevice};
use guardian_core::guardian::reader::BoxFuture;
use guardian_core::guardian::repository::RUN_OUTCOME_FIELDS;
use guardian_core::guardian::second_opinion::{DecisionClient, OpinionState};
use guardian_core::outage_verdict::{Grade, Outcome, SignalVerdict, Test, Verdict};
use guardian_core::registry::get_definition;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const AUDIT: &str = "audit-1";
const ORG: &str = "4ac1dcf4-9d8b-7211-65c4-057819f0862b";
const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const AP: &str = "5c5b35000001";

fn at(text: &str) -> Moment {
    Moment::parse(text).expect("a time")
}

fn clock() -> SharedClock {
    Arc::new(|| 0.0)
}

fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("an attempt without transports never waits"),
    }
}

fn wlan(id: &str, version: i64, before: bson::Document, after: bson::Document) -> ObjectChange {
    ObjectChange {
        logical_object_id: id.to_string(),
        scope: Scope::Site,
        object_type: "wlans".to_string(),
        name: "Corp".to_string(),
        version,
        before,
        after,
        site_id: Some(SITE.to_string()),
        device_mac: None,
        mist_id: Some("8c1a7c3e-0000-4000-8000-000000000001".to_string()),
    }
}

fn receipt(id: &str, at_text: &str, event_type: &str, audit: Option<&str>) -> DeviceEventReceipt {
    DeviceEventReceipt {
        receipt_id: id.to_string(),
        received_at: at(at_text),
        event_type: event_type.to_string(),
        device_mac: AP.to_string(),
        site_id: SITE.to_string(),
        occurred_at: Some(at(at_text)),
        audit_id: audit.map(str::to_string),
    }
}

fn signal(metric: &str, grade: Grade) -> SignalVerdict {
    SignalVerdict {
        item: 0,
        metric: metric.to_string(),
        grade,
        before: Some(0.01),
        after: Some(0.4),
        tests: vec![(Test::EnoughTraffic, Outcome::Passed)],
        degraded_since: None,
        classifier: None,
        error: None,
    }
}

fn outage(grade: Grade) -> OutageRecord {
    OutageRecord {
        evaluation_id: "ev-1".to_string(),
        audit_id: AUDIT.to_string(),
        site_id: SITE.to_string(),
        status: EvaluationStatus::Final,
        created_at: at("2026-12-01T10:05:00Z"),
        updated_at: at("2026-12-01T11:05:00Z"),
        checks: 6,
        pushed_at: Some(at("2026-12-01T10:00:30Z")),
        devices: vec![ReceivingDevice {
            device_type: "ap".to_string(),
            device_mac: AP.to_string(),
        }],
        verdict: Some(Verdict {
            grade,
            signals: vec![signal("successful-connect", grade)],
            device_evidence: Vec::new(),
            client_evidence: Vec::new(),
            expected: Vec::new(),
            overlapping: false,
            unmonitored: None,
            discounted_evidence: Vec::new(),
            evidence_ended_at: None,
        }),
        flagged: None,
        flagged_at: None,
        recovered_at: None,
        last_error: None,
    }
}

fn inputs() -> AttemptInputs {
    AttemptInputs {
        mist_org_id: ORG.to_string(),
        audit_id: AUDIT.to_string(),
        received_at: at("2026-12-01T10:00:05Z"),
        audit_time: Some(at("2026-12-01T10:00:00Z")),
        changes: vec![wlan(
            "lo1",
            2,
            doc! {"ssid": "Corp", "enabled": true},
            doc! {"ssid": "Corp", "enabled": false},
        )],
        receipts: vec![
            receipt(
                "r1",
                "2026-12-01T10:00:10Z",
                "AP_CONFIG_CHANGED_BY_USER",
                Some(AUDIT),
            ),
            receipt("r2", "2026-12-01T10:00:40Z", "AP_CONFIGURED", None),
        ],
        outages: vec![outage(Grade::Likely)],
        gaps: Vec::new(),
        superseded: Vec::new(),
    }
}

fn run(inputs: &AttemptInputs, tools: AttemptTools<'_>) -> AttemptOutcome {
    ready(execute_attempt(
        inputs,
        tools,
        at("2026-12-01T12:00:00Z"),
        0.0,
        clock(),
    ))
}

fn succeeded(outcome: AttemptOutcome) -> RunFields {
    match outcome {
        AttemptOutcome::Succeeded(fields) => *fields,
        AttemptOutcome::Failed(reason) => panic!("the attempt failed: {reason}"),
    }
}

#[test]
fn a_likely_outage_at_the_changed_site_makes_the_change_critical() {
    let fields = succeeded(run(&inputs(), AttemptTools::none(NO_RUNTIME)));
    assert_eq!(fields.anchor.source, AnchorSource::Audit);
    assert_eq!(fields.anchor.changed_at, at("2026-12-01T10:00:00Z"));
    let monitoring = fields
        .monitoring
        .as_ref()
        .expect("the outage phase concluded");
    assert_eq!(monitoring.peak, Band::Critical);
    assert_eq!(fields.verdict.peak, Band::Critical);
    assert!(
        fields
            .verdict
            .sources
            .iter()
            .any(|source| source == "monitoring"),
        "{:?}",
        fields.verdict
    );
    let agent = fields.agent.as_ref().expect("the agent's skip is recorded");
    assert!(!agent.concluded);
    assert_eq!(agent.reason.as_deref(), Some(NO_RUNTIME));
    assert!(fields.steps.is_empty());
    assert_eq!(fields.budget.model_turns, 0);
    assert!(!fields.change.is_empty());
    assert!(
        fields
            .evidence
            .iter()
            .any(|item| item.source == "monitoring")
    );
    assert!(
        fields
            .evidence
            .iter()
            .any(|item| item.source == "deployment")
    );
}

#[test]
fn the_stored_fields_are_the_run_outcome_fields_in_order() {
    let fields = succeeded(run(&inputs(), AttemptTools::none(NO_RUNTIME)));
    let value = serde_json::to_value(&fields).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    // `second_opinion` is stored only when the decision model was asked.
    assert_eq!(
        keys,
        RUN_OUTCOME_FIELDS[..RUN_OUTCOME_FIELDS.len() - 1].to_vec()
    );
}

struct ReportingModel;

impl ModelClient for ReportingModel {
    fn complete<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Result<String, ModelError>> {
        let report = r#"{"action":"report","peak_impact":"info","current_impact":"none","confidence":"low","summary":"A small change.","evidence":[]}"#;
        Box::pin(async move { Ok(report.to_string()) })
    }
}

struct Deciding {
    peak: &'static str,
    seen: Mutex<Vec<(Value, f64)>>,
}

impl DecisionClient for Deciding {
    fn decide<'a>(
        &'a self,
        request: &'a Value,
        timeout: f64,
    ) -> BoxFuture<'a, Result<Value, ModelError>> {
        self.seen.lock().unwrap().push((request.clone(), timeout));
        let answer = json!({"object": "decision", "model": "m", "results": [{
            "decision": {"peak_impact": self.peak, "current_impact": "none"},
            "fields": {
                "peak_impact": {"value": self.peak, "probability": 0.97, "tree": true},
                "current_impact": {"value": "none", "probability": 0.88, "tree": true},
            },
        }]});
        Box::pin(async move { Ok(answer) })
    }
}

fn with_decision(decision: &Deciding) -> AttemptTools<'_> {
    AttemptTools {
        model_client: Some(Box::new(ReportingModel)),
        decision_client: Some(Box::new(DecisionRef(decision))),
        ..AttemptTools::default()
    }
}

struct DecisionRef<'d>(&'d Deciding);

impl DecisionClient for DecisionRef<'_> {
    fn decide<'a>(
        &'a self,
        request: &'a Value,
        timeout: f64,
    ) -> BoxFuture<'a, Result<Value, ModelError>> {
        self.0.decide(request, timeout)
    }
}

#[test]
fn the_decision_model_rates_the_agents_report_from_the_same_evidence() {
    let decision = Deciding {
        peak: "warning",
        seen: Mutex::new(Vec::new()),
    };
    let fields = succeeded(run(&inputs(), with_decision(&decision)));
    let agent = fields.agent.as_ref().unwrap();
    assert!(agent.concluded, "{agent:?}");
    let opinion = fields
        .second_opinion
        .as_ref()
        .expect("the decision model was asked");
    assert_eq!(opinion.state, OpinionState::Disagreed);
    let differing: Vec<_> = opinion.disagreements().collect();
    assert_eq!(differing.len(), 1);
    assert_eq!(
        (differing[0].agent, differing[0].decision),
        (Band::Info, Band::Warning)
    );
    // The verdict is the same as without the second opinion.
    let without = succeeded(run(
        &inputs(),
        AttemptTools {
            model_client: Some(Box::new(ReportingModel)),
            ..AttemptTools::default()
        },
    ));
    assert_eq!(fields.verdict, without.verdict);
    assert!(without.second_opinion.is_none());
    let seen = decision.seen.lock().unwrap();
    let (request, timeout) = &seen[0];
    assert_eq!(*timeout, 30.0);
    let context = request["contexts"][0].as_str().unwrap();
    assert!(context.contains("## evidence") && context.contains("## change"));
    assert!(!context.contains("## tools") && !context.contains("turns_left"));
    let value = serde_json::to_value(&fields).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, RUN_OUTCOME_FIELDS.to_vec());
}

#[test]
fn a_matching_answer_agrees() {
    let decision = Deciding {
        peak: "info",
        seen: Mutex::new(Vec::new()),
    };
    let fields = succeeded(run(&inputs(), with_decision(&decision)));
    assert_eq!(fields.second_opinion.unwrap().state, OpinionState::Agreed);
}

#[test]
fn no_outage_evaluation_leaves_monitoring_without_severity() {
    let mut quiet = inputs();
    quiet.outages.clear();
    let fields = succeeded(run(&quiet, AttemptTools::none(NO_RUNTIME)));
    assert_eq!(fields.monitoring.as_ref().unwrap().peak, Band::None);
    assert_ne!(fields.verdict.peak, Band::Critical);
}

#[test]
fn a_change_set_that_cannot_be_built_fails_the_attempt() {
    let mut broken = inputs();
    let twin = broken.changes[0].clone();
    broken.changes.push(twin);
    match run(&broken, AttemptTools::none(NO_RUNTIME)) {
        AttemptOutcome::Failed(reason) => {
            assert!(
                reason.starts_with("The attempt could not be completed: "),
                "{reason}"
            );
        }
        AttemptOutcome::Succeeded(_) => panic!("a duplicate version must fail the attempt"),
    }
}

#[test]
fn what_loading_could_not_see_becomes_core_gaps() {
    let mut partial = inputs();
    partial.gaps.push(version_cap_gap(200));
    partial.superseded.push(SupersededObject {
        logical_object_id: "lo1".to_string(),
        name: "Corp".to_string(),
        versions: 2,
        attributes: vec![
            "enabled".into(),
            "vlan_id".into(),
            "auth".into(),
            "psk".into(),
            "ssid".into(),
        ],
    });
    let fields = succeeded(run(&partial, AttemptTools::none(NO_RUNTIME)));
    let texts: Vec<&str> = fields
        .verdict
        .gaps
        .iter()
        .map(|gap| gap.text.as_str())
        .collect();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("more than 200 object versions")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|text| text.contains("Object Corp was changed 2 times")
                && text.contains("vlan_id, auth, psk and 1 more ended where they started")),
        "{texts:?}"
    );
    assert_ne!(fields.verdict.coverage, Coverage::Complete);
}

#[test]
fn an_object_whose_net_change_is_empty_is_still_reported() {
    let mut reverted = inputs();
    reverted.changes = vec![wlan("lo1", 3, doc! {"ssid": "Corp"}, doc! {"ssid": "Corp"})];
    reverted.superseded.push(SupersededObject {
        logical_object_id: "lo1".to_string(),
        name: String::new(),
        versions: 3,
        attributes: Vec::new(),
    });
    let fields = succeeded(run(&reverted, AttemptTools::none(NO_RUNTIME)));
    assert!(fields.verdict.gaps.iter().any(|gap| gap.text.starts_with(
        "Object lo1 was changed 3 times within this audit and its net change is empty"
    )));
}

#[test]
fn fit_reserves_the_digest_once_anything_is_packed() {
    let items: Vec<String> = (0..20).map(|n| format!("item-{n:02}")).collect();
    let (kept, omitted) = fit(items.clone(), 60, |item| item.clone()).unwrap();
    assert_eq!(kept.len() as i64 + omitted, 20);
    let used: i64 = kept.iter().map(json_size).sum::<i64>() + 2 + (kept.len() as i64 - 1) + 8;
    assert!(used <= 60, "{used}");
    assert_eq!(kept[0], "item-00");
    let (all, none) = fit(items, 10_000, |item| item.clone()).unwrap();
    assert_eq!((all.len(), none), (20, 0));
    let (empty, zero) = fit(Vec::<String>::new(), 2, |item| item.clone()).unwrap();
    assert!(empty.is_empty() && zero == 0);
}

#[test]
fn fit_conclusion_drops_listed_devices_before_findings() {
    let conclusion = Conclusion {
        peak: Band::Warning,
        current: Band::Warning,
        findings: (0..5)
            .map(|n| Finding {
                text: format!("finding {n}"),
                severity: Band::Warning,
                evidence_ids: vec!["E1".into()],
            })
            .collect(),
        impacted_devices: (0..5)
            .map(|n| DeviceImpact {
                mac: format!("5c5b350000{n:02}"),
                severity: Band::Warning,
                evidence_ids: vec!["E1".into()],
            })
            .collect(),
        ..Conclusion::default()
    };
    let size = json_size(&conclusion);
    assert_eq!(
        fit_conclusion(Some(conclusion.clone()), size),
        Some(conclusion.clone())
    );
    let trimmed = fit_conclusion(Some(conclusion.clone()), size - 1).unwrap();
    assert_eq!(
        (trimmed.impacted_devices.len(), trimmed.findings.len()),
        (4, 5)
    );
    let bare = fit_conclusion(Some(conclusion.clone()), 10).unwrap();
    assert!(bare.impacted_devices.is_empty() && bare.findings.is_empty());
    assert_eq!(bare.peak, Band::Warning);
    assert_eq!(fit_conclusion::<Conclusion>(None, 10), None);
}

#[test]
fn named_lists_three_attributes_and_counts_the_rest() {
    let names = |list: &[&str]| named(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(names(&["a"]), "a");
    assert_eq!(names(&["a", "b", "c"]), "a, b, c");
    assert_eq!(names(&["a", "b", "c", "d", "e"]), "a, b, c and 2 more");
}

#[test]
fn unprotected_secrets_are_masked_with_a_fingerprint() {
    let definition = get_definition("site", "wlans");
    let stored = doc! {
        "ssid": "Corp",
        "PSK": "hunter2",
        "auth": {"psk": {ENCRYPTED_MARKER: "ciphertext", FINGERPRINT_MARKER: "f1"}},
        "radius": [{"secret": "s1"}, {"secret": "s2"}],
    };
    let masked = protected_configuration(Some(&stored), definition);
    assert_eq!(masked.get_str("ssid").unwrap(), "Corp");
    let psk = masked.get_document("PSK").unwrap();
    assert_eq!(psk.get_str(ENCRYPTED_MARKER).unwrap(), "");
    assert_eq!(psk.get_str(FINGERPRINT_MARKER).unwrap().len(), 64);
    // An already protected value is kept as stored.
    assert_eq!(
        masked
            .get_document("auth")
            .unwrap()
            .get_document("psk")
            .unwrap()
            .get_str(FINGERPRINT_MARKER)
            .unwrap(),
        "f1"
    );
    let radius = masked.get_array("radius").unwrap();
    let print = |n: usize| match &radius[n] {
        Bson::Document(d) => d
            .get_document("secret")
            .unwrap()
            .get_str(FINGERPRINT_MARKER)
            .unwrap()
            .to_string(),
        other => panic!("{other:?}"),
    };
    assert_ne!(print(0), print(1));
    assert!(!format!("{masked:?}").contains("hunter2"));
    assert_eq!(protected_configuration(None, None), bson::Document::new());
    // An unknown type still masks the default sensitive names.
    assert!(
        protected_configuration(Some(&doc! {"password": "x"}), None)
            .get_document("password")
            .is_ok()
    );
    assert_eq!(
        mask_secrets(&Bson::Int32(1), &["psk"], Some("psk"))
            .as_document()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_device_identity_needs_a_normalizable_mac_and_a_site() {
    assert_eq!(
        device_identity(&doc! {"mac": "5C:5B:35:00:00:01", "site_id": SITE}),
        Some((AP.to_string(), SITE.to_string()))
    );
    assert_eq!(
        device_identity(&doc! {"mac": "5c5b35000001", "site_id": ""}),
        None
    );
    assert_eq!(device_identity(&doc! {"mac": "zz", "site_id": SITE}), None);
    assert_eq!(device_identity(&doc! {"mac": 5, "site_id": SITE}), None);
    assert_eq!(device_identity(&doc! {"site_id": SITE}), None);
}
