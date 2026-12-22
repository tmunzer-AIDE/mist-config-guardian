//! The outage phase: monitoring obligations, severity and impacted devices from the per-change outage evaluations.
//! Python has no equivalent (it replays per-device monitoring sessions), so these tests state the design itself.

use guardian_core::guardian::contracts::{
    AnchorSource, Band, EmptyPolicy, ExpectedDevice, LedgerResolution, LedgerRow, Obligation,
    ObligationKind, ObligationRole, RunAnchor, StatusValue, Target, Validate,
};
use guardian_core::guardian::deployment::{
    DeploymentReplay, DeploymentState, DeviceDeployment, Precondition, ReplayFrame,
};
use guardian_core::guardian::evidence::{EvidenceRegistry, MONITORING_EVIDENCE_BUDGET, json_size};
use guardian_core::guardian::ledger::Ledger;
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::outage::{
    ACTIVE_REASON, Answer, DeviceStatus, EvaluationStatus, LATER_REASON, NO_DEVICE_REASON,
    NO_EVALUATION_REASON, NO_EXPECTED_DEVICES_GAP, NO_SITE_REASON, NO_TRAFFIC_REASON,
    NO_VERDICT_REASON, OutageRecord, OutageReplay, ReceivingDevice, SiteState, answer, grade_band,
    record_outages, replay_outages,
};
use guardian_core::outage_verdict::{DeviceEvidence, Grade, Outcome, SignalVerdict, Test, Verdict};

const AUDIT: &str = "audit-1";

fn at(text: &str) -> Moment {
    Moment::parse(text).expect("a time")
}

fn frame() -> ReplayFrame {
    ReplayFrame {
        audit_id: AUDIT.to_string(),
        anchor: RunAnchor {
            changed_at: at("2026-12-01T10:00:00Z"),
            source: AnchorSource::Audit,
        },
        as_of: at("2026-12-01T12:00:00Z"),
    }
}

fn mac(n: usize) -> String {
    format!("aabbcc{n:06x}")
}

fn device_row(n: usize, site: Option<&str>) -> LedgerRow {
    LedgerRow {
        atom_id: format!("A{n}"),
        target: Target {
            device_mac: Some(mac(n)),
            site_id: site.map(str::to_string),
            ..Target::default()
        },
        resolution: LedgerResolution::Claimed,
        obligation_ids: Vec::new(),
        uncovered_paths: Vec::new(),
    }
}

fn monitoring(id: &str, target: Target, metric: &str, policy: EmptyPolicy) -> Obligation {
    Obligation {
        id: id.to_string(),
        owner: "dns".to_string(),
        change_ref: None,
        paths: Vec::new(),
        role: ObligationRole::Observation,
        kind: ObligationKind::Monitoring,
        target,
        metric: Some(metric.to_string()),
        empty_policy: Some(policy),
    }
}

fn on_device(n: usize) -> Target {
    Target {
        device_mac: Some(mac(n)),
        ..Target::default()
    }
}

fn on_site(site: &str) -> Target {
    Target {
        site_id: Some(site.to_string()),
        ..Target::default()
    }
}

fn ledger(rows: Vec<LedgerRow>, obligations: Vec<Obligation>) -> Ledger {
    Ledger {
        rows,
        obligations,
        ..Ledger::default()
    }
}

fn signal(metric: &str, grade: Grade) -> SignalVerdict {
    let enough = grade != Grade::NotEnoughData;
    SignalVerdict {
        item: 0,
        metric: metric.to_string(),
        grade,
        before: enough.then_some(0.01),
        after: enough.then_some(0.02),
        tests: vec![(
            Test::EnoughTraffic,
            if enough {
                Outcome::Passed
            } else {
                Outcome::Failed
            },
        )],
        degraded_since: None,
        classifier: None,
        error: None,
    }
}

fn unread(metric: &str, error: &str) -> SignalVerdict {
    SignalVerdict {
        error: Some(error.to_string()),
        ..signal(metric, Grade::NotEnoughData)
    }
}

fn verdict(grade: Grade, signals: Vec<SignalVerdict>) -> Verdict {
    Verdict {
        grade,
        signals,
        device_evidence: Vec::new(),
        client_evidence: Vec::new(),
        expected: Vec::new(),
        overlapping: false,
        unmonitored: None,
        discounted_evidence: Vec::new(),
        evidence_ended_at: None,
    }
}

fn record(site: &str, verdict: Option<Verdict>) -> OutageRecord {
    OutageRecord {
        evaluation_id: format!("ev-{site}"),
        audit_id: AUDIT.to_string(),
        site_id: site.to_string(),
        status: EvaluationStatus::Final,
        created_at: at("2026-12-01T10:05:00Z"),
        updated_at: at("2026-12-01T11:05:00Z"),
        checks: 5,
        pushed_at: Some(at("2026-12-01T10:01:00Z")),
        devices: vec![ReceivingDevice {
            device_type: "ap".to_string(),
            device_mac: mac(1),
        }],
        verdict,
        flagged: None,
        flagged_at: None,
        recovered_at: None,
        last_error: None,
    }
}

fn expected() -> Vec<ExpectedDevice> {
    vec![ExpectedDevice {
        mac: mac(1),
        site_id: "s1".to_string(),
        device_type: None,
    }]
}

fn replay(records: &[OutageRecord], ledger: &Ledger) -> OutageReplay {
    replay_outages(records, &frame(), ledger, &expected(), &no_deployment())
}

/// One device at s1 with one obligation on `metric`, answered by `records`.
fn single(metric: &str, policy: EmptyPolicy, records: &[OutageRecord]) -> OutageReplay {
    let ledger = ledger(
        vec![device_row(1, Some("s1"))],
        vec![monitoring("O1", on_device(1), metric, policy)],
    );
    replay(records, &ledger)
}

fn status_of(replay: &OutageReplay, id: &str) -> (StatusValue, Option<String>) {
    let status = &replay.statuses[id];
    (status.status, status.reason.clone())
}

fn unsatisfied(reason: &str) -> (StatusValue, Option<String>) {
    (StatusValue::Unsatisfied, Some(reason.to_string()))
}

#[test]
fn grades_map_to_bands() {
    assert_eq!(grade_band(Grade::Likely), Band::Critical);
    assert_eq!(grade_band(Grade::Possibly), Band::Warning);
    for grade in [
        Grade::ExpectedEffect,
        Grade::Unrelated,
        Grade::NotEnoughData,
    ] {
        assert_eq!(grade_band(grade), Band::Info);
    }
    for grade in [Grade::NoImpact, Grade::NotMonitored] {
        assert_eq!(grade_band(grade), Band::None);
    }
}

#[test]
fn a_metric_is_answered_by_its_signals_and_their_aliases() {
    let v = verdict(
        Grade::NoImpact,
        vec![
            signal("failed-to-connect", Grade::NoImpact),
            signal("switch-stc-new", Grade::NotEnoughData),
            unread("application-health", "timeout"),
            unread("gateway-health", "boom"),
            signal("gateway-health", Grade::NotEnoughData),
            unread("switch-health", "first"),
            unread("switch-health", "second"),
            signal("ap-health", Grade::NotEnoughData),
            signal("ap-health", Grade::Possibly),
        ],
    );
    assert_eq!(answer(&v, "successful-connect"), Answer::Measured);
    assert_eq!(answer(&v, "failed-to-connect"), Answer::Measured);
    assert_eq!(answer(&v, "switch-stc"), Answer::NoTraffic);
    assert_eq!(
        answer(&v, "application-health"),
        Answer::Unread("timeout".to_string())
    );
    // One signal with too little traffic is an answer; an unreadable twin does not hide it.
    assert_eq!(answer(&v, "gateway-health"), Answer::NoTraffic);
    assert_eq!(
        answer(&v, "switch-health"),
        Answer::Unread("first".to_string())
    );
    assert_eq!(answer(&v, "ap-health"), Answer::Measured);
    assert_eq!(answer(&v, "coverage"), Answer::NotWatched);
    assert_eq!(answer(&v, "time-to-connect"), Answer::NotWatched);
}

#[test]
fn statuses_follow_the_answer_and_the_empty_policy() {
    let v = verdict(
        Grade::NoImpact,
        vec![
            signal("ap-health", Grade::Possibly),
            signal("switch-stc", Grade::NotEnoughData),
            unread("gateway-health", "HTTP 500"),
        ],
    );
    let records = [record("s1", Some(v))];
    let measured = single("ap-health", EmptyPolicy::Incomplete, &records);
    assert_eq!(status_of(&measured, "O1"), (StatusValue::Satisfied, None));
    let quiet = single("switch-stc", EmptyPolicy::NotExercised, &records);
    assert_eq!(status_of(&quiet, "O1"), (StatusValue::NotExercised, None));
    let hole = single("switch-stc", EmptyPolicy::Incomplete, &records);
    assert_eq!(status_of(&hole, "O1"), unsatisfied(NO_TRAFFIC_REASON));
    let failed = single("gateway-health", EmptyPolicy::NotExercised, &records);
    assert_eq!(
        status_of(&failed, "O1"),
        unsatisfied("The gateway-health signal could not be read: HTTP 500")
    );
    let unwatched = single("application-health", EmptyPolicy::NotExercised, &records);
    assert_eq!(
        status_of(&unwatched, "O1"),
        unsatisfied("The outage evaluation does not watch application-health")
    );
    assert_eq!(unwatched.sites[0].status, DeviceStatus::Unsatisfied);
    assert_eq!(quiet.sites[0].status, DeviceStatus::NotExercised);
    assert_eq!(measured.sites[0].status, DeviceStatus::Satisfied);
}

#[test]
fn a_long_reason_is_bounded() {
    let v = verdict(
        Grade::NotEnoughData,
        vec![unread("ap-health", &"x".repeat(900))],
    );
    let replay = single(
        "ap-health",
        EmptyPolicy::Incomplete,
        &[record("s1", Some(v))],
    );
    let reason = status_of(&replay, "O1").1.expect("a reason");
    assert_eq!(reason.chars().count(), 500);
    assert!(reason.ends_with('…'));
}

#[test]
fn the_evaluation_must_be_there_final_and_settled_by_as_of() {
    let v = || {
        Some(verdict(
            Grade::NoImpact,
            vec![signal("ap-health", Grade::NoImpact)],
        ))
    };
    let check =
        |records: Vec<OutageRecord>, state: SiteState, expected: (StatusValue, Option<String>)| {
            let replay = single("ap-health", EmptyPolicy::Incomplete, &records);
            assert_eq!(replay.sites.len(), 1);
            assert_eq!(replay.sites[0].state, state);
            assert_eq!(status_of(&replay, "O1"), expected);
        };
    check(
        vec![],
        SiteState::Missing,
        unsatisfied(NO_EVALUATION_REASON),
    );
    let other_audit = OutageRecord {
        audit_id: "audit-2".to_string(),
        ..record("s1", v())
    };
    check(
        vec![other_audit],
        SiteState::Missing,
        unsatisfied(NO_EVALUATION_REASON),
    );
    let unborn = OutageRecord {
        created_at: at("2026-12-01T12:00:01Z"),
        ..record("s1", v())
    };
    check(
        vec![unborn],
        SiteState::Missing,
        unsatisfied(NO_EVALUATION_REASON),
    );
    let born = OutageRecord {
        created_at: at("2026-12-01T12:00:00Z"),
        updated_at: at("2026-12-01T12:00:00Z"),
        ..record("s1", v())
    };
    check(vec![born], SiteState::Final, (StatusValue::Satisfied, None));
    let later = OutageRecord {
        updated_at: at("2026-12-01T12:00:00.000001Z"),
        ..record("s1", v())
    };
    check(vec![later], SiteState::Later, unsatisfied(LATER_REASON));
    let active = OutageRecord {
        status: EvaluationStatus::Active,
        ..record("s1", v())
    };
    check(vec![active], SiteState::Active, unsatisfied(ACTIVE_REASON));
    let active_blank = OutageRecord {
        status: EvaluationStatus::Active,
        ..record("s1", None)
    };
    check(
        vec![active_blank],
        SiteState::Active,
        unsatisfied(ACTIVE_REASON),
    );
    check(
        vec![record("s1", None)],
        SiteState::Final,
        unsatisfied(NO_VERDICT_REASON),
    );
    let failing = OutageRecord {
        last_error: Some("Mist said 503".to_string()),
        ..record("s1", None)
    };
    check(
        vec![failing],
        SiteState::Final,
        unsatisfied("The outage evaluation has no verdict: Mist said 503"),
    );
}

#[test]
fn a_device_with_no_site_is_unanswered() {
    let ledger = ledger(
        vec![device_row(1, None)],
        vec![monitoring(
            "O1",
            on_device(1),
            "ap-health",
            EmptyPolicy::NotExercised,
        )],
    );
    let replay = replay(
        &[record("s1", Some(verdict(Grade::NoImpact, vec![])))],
        &ledger,
    );
    assert_eq!(status_of(&replay, "O1"), unsatisfied(NO_SITE_REASON));
    let states: Vec<(Option<&str>, SiteState)> = replay
        .sites
        .iter()
        .map(|s| (s.site_id.as_deref(), s.state))
        .collect();
    assert_eq!(
        states,
        vec![(Some("s1"), SiteState::Final), (None, SiteState::Unknown)]
    );
    assert_eq!(replay.sites[1].devices.get("unsatisfied"), Some(&1));
}

#[test]
fn an_obligation_is_answered_at_the_site_it_reaches() {
    let quiet = verdict(
        Grade::NoImpact,
        vec![signal("ap-health", Grade::NotEnoughData)],
    );
    let measured = verdict(Grade::NoImpact, vec![signal("ap-health", Grade::NoImpact)]);
    let rows = vec![
        device_row(1, Some("s1")),
        device_row(2, Some("s1")),
        device_row(3, Some("s2")),
    ];
    let mut wildcard = monitoring(
        "O4",
        Target::default(),
        "ap-health",
        EmptyPolicy::Incomplete,
    );
    wildcard.target.port_id = Some("ge-0/0/1".to_string());
    let ledger = ledger(
        rows,
        vec![
            monitoring("O1", on_site("s1"), "ap-health", EmptyPolicy::Incomplete),
            monitoring("O2", on_device(3), "ap-health", EmptyPolicy::Incomplete),
            monitoring("O3", on_device(9), "ap-health", EmptyPolicy::Incomplete),
            wildcard,
        ],
    );
    let replay = replay(
        &[record("s1", Some(measured)), record("s2", Some(quiet))],
        &ledger,
    );
    assert_eq!(status_of(&replay, "O1"), (StatusValue::Satisfied, None));
    assert_eq!(status_of(&replay, "O2"), unsatisfied(NO_TRAFFIC_REASON));
    assert_eq!(status_of(&replay, "O3"), unsatisfied(NO_DEVICE_REASON));
    assert_eq!(status_of(&replay, "O4"), unsatisfied(NO_DEVICE_REASON));
    assert_eq!(replay.reach["O1"], vec![Some("s1".to_string())]);
    assert_eq!(replay.reach["O3"], Vec::<Option<String>>::new());
    assert_eq!(replay.sites[0].devices.get("satisfied"), Some(&2));
    assert_eq!(replay.sites[1].devices.get("unsatisfied"), Some(&1));
    // Only monitoring obligations get a status here.
    let mut rule = monitoring("R1", on_site("s1"), "ap-health", EmptyPolicy::Incomplete);
    rule.kind = ObligationKind::Rule;
    rule.metric = None;
    rule.empty_policy = None;
    let mut with_rule = ledger_with(&replay_rows(), vec![rule]);
    with_rule.gaps.clear();
    let only_rule = replay_outages(&[], &frame(), &with_rule, &expected(), &no_deployment());
    assert!(only_rule.statuses.is_empty());
    assert_eq!(only_rule.sites[0].devices.get("no_checks"), Some(&1));
    assert_eq!(only_rule.sites[0].status, DeviceStatus::NoChecks);
}

fn replay_rows() -> Vec<LedgerRow> {
    vec![device_row(1, Some("s1"))]
}

fn ledger_with(rows: &[LedgerRow], obligations: Vec<Obligation>) -> Ledger {
    ledger(rows.to_vec(), obligations)
}

#[test]
fn core_obligations_select_nothing() {
    let mut core = monitoring("C1", on_site("s1"), "ap-health", EmptyPolicy::Incomplete);
    core.owner = "core".to_string();
    let ledger = ledger_with(&replay_rows(), vec![core]);
    let replay = replay(&[], &ledger);
    // The core obligation is still a monitoring obligation, but it reaches no selected device.
    assert_eq!(status_of(&replay, "C1"), unsatisfied(NO_DEVICE_REASON));
    assert!(replay.sites.is_empty());
}

#[test]
fn the_strictest_policy_sets_a_checks_treatment() {
    let quiet = verdict(
        Grade::NoImpact,
        vec![signal("ap-health", Grade::NotEnoughData)],
    );
    let both = ledger_with(
        &replay_rows(),
        vec![
            monitoring("O1", on_device(1), "ap-health", EmptyPolicy::NotExercised),
            monitoring("O2", on_site("s1"), "ap-health", EmptyPolicy::Incomplete),
        ],
    );
    let replay = replay(&[record("s1", Some(quiet.clone()))], &both);
    assert_eq!(replay.sites[0].checks.len(), 1);
    assert_eq!(
        replay.sites[0].checks[0].treatment,
        StatusValue::Unsatisfied
    );
    assert_eq!(
        replay.sites[0].checks[0].reason.as_deref(),
        Some(NO_TRAFFIC_REASON)
    );
    let lenient = ledger_with(
        &replay_rows(),
        vec![monitoring(
            "O1",
            on_device(1),
            "ap-health",
            EmptyPolicy::NotExercised,
        )],
    );
    let replay = replay_outages(
        &[record("s1", Some(quiet))],
        &frame(),
        &lenient,
        &expected(),
        &no_deployment(),
    );
    assert_eq!(
        replay.sites[0].checks[0].treatment,
        StatusValue::NotExercised
    );
    assert_eq!(replay.sites[0].checks[0].reason, None);
}

#[test]
fn every_evaluation_sets_severity() {
    let ledger = ledger_with(&replay_rows(), vec![]);
    let cleared = OutageRecord {
        flagged: Some(Grade::Likely),
        recovered_at: Some(at("2026-12-01T11:00:00Z")),
        ..record("s1", Some(verdict(Grade::NoImpact, vec![])))
    };
    let possible = record("s2", Some(verdict(Grade::Possibly, vec![])));
    let replay = replay(&[cleared, possible], &ledger);
    assert_eq!(
        (replay.sites[0].peak, replay.sites[0].current),
        (Some(Band::Critical), Some(Band::None))
    );
    assert_eq!(
        replay.sites[0].recovered_at,
        Some(at("2026-12-01T11:00:00Z"))
    );
    assert_eq!(
        (replay.sites[1].peak, replay.sites[1].current),
        (Some(Band::Warning), Some(Band::Warning))
    );
    assert_eq!(
        (replay.peak, replay.current),
        (Band::Critical, Band::Warning)
    );

    // A flag below the latest grade does not lower it; a recovery after as_of is not shown.
    let worse = OutageRecord {
        flagged: Some(Grade::Possibly),
        recovered_at: Some(at("2026-12-01T12:00:01Z")),
        ..record("s1", Some(verdict(Grade::Likely, vec![])))
    };
    let replay = replay_outages(&[worse], &frame(), &ledger, &expected(), &no_deployment());
    assert_eq!(
        (replay.peak, replay.current),
        (Band::Critical, Band::Critical)
    );
    assert_eq!(replay.sites[0].recovered_at, None);

    // Unsettled and missing evaluations set nothing; an active one counts.
    let later = OutageRecord {
        updated_at: at("2026-12-01T13:00:00Z"),
        ..record("s1", Some(verdict(Grade::Likely, vec![])))
    };
    let replay = replay_outages(&[later], &frame(), &ledger, &expected(), &no_deployment());
    assert_eq!(
        (replay.peak, replay.current, replay.sites[0].peak),
        (Band::None, Band::None, None)
    );
    assert_eq!(replay.sites[0].grade, None);
    let active = OutageRecord {
        status: EvaluationStatus::Active,
        ..record("s1", Some(verdict(Grade::Unrelated, vec![])))
    };
    let replay = replay_outages(&[active], &frame(), &ledger, &expected(), &no_deployment());
    assert_eq!((replay.peak, replay.current), (Band::Info, Band::Info));
    let blank = replay_outages(
        &[record("s1", None)],
        &frame(),
        &ledger,
        &expected(),
        &no_deployment(),
    );
    assert_eq!((blank.peak, blank.sites[0].peak), (Band::None, None));
}

#[test]
fn devices_a_verdict_names_are_impacted() {
    let mut v = verdict(Grade::Likely, vec![]);
    let event = |n: usize, at: i64| DeviceEvidence {
        event_type: "AP_DISCONNECTED".to_string(),
        device_mac: mac(n),
        at,
        port: None,
        device_name: None,
        ..Default::default()
    };
    let as_of = frame().as_of.micros() / 1_000_000;
    v.device_evidence = vec![
        event(2, as_of - 60),
        event(2, as_of - 30),
        event(3, as_of),
        event(4, as_of + 1),
    ];
    let deployment = DeploymentReplay {
        devices: vec![DeviceDeployment {
            mac: mac(2),
            state: DeploymentState::Configured,
            precondition: Precondition::Satisfied,
            ..serde_json::from_value(serde_json::json!({"mac": mac(2)})).expect("a device")
        }],
        ..no_deployment()
    };
    let ledger = ledger_with(&replay_rows(), vec![]);
    let replay = replay_outages(
        &[record("s1", Some(v))],
        &frame(),
        &ledger,
        &expected(),
        &deployment,
    );
    let impacted: Vec<(String, Band, usize)> = replay.sites[0]
        .impacted
        .iter()
        .map(|d| (d.mac.clone(), d.severity, d.events.len()))
        .collect();
    assert_eq!(
        impacted,
        vec![(mac(2), Band::Critical, 2), (mac(3), Band::Critical, 1)]
    );
    assert_eq!(
        replay.sites[0].impacted[0].deployment,
        Some(DeploymentState::Configured)
    );
    assert_eq!(
        replay.sites[0].impacted[0].deployment_precondition,
        Some(Precondition::Satisfied)
    );
    assert_eq!(replay.sites[0].impacted[1].deployment, None);
    assert_eq!(
        replay.impacted,
        vec![
            (mac(2), Some("s1".to_string()), Band::Critical),
            (mac(3), Some("s1".to_string()), Band::Critical)
        ]
    );
}

#[test]
fn impacted_devices_are_listed_worst_first_and_bounded() {
    let event = |n: usize| DeviceEvidence {
        event_type: "SW_PORT_DOWN".to_string(),
        device_mac: mac(n),
        at: 0,
        port: None,
        device_name: None,
        ..Default::default()
    };
    let mut likely = verdict(Grade::Likely, vec![]);
    likely.device_evidence = (10..22).rev().map(event).collect();
    // Stored data is never trusted to agree with itself: a device takes its site's peak.
    let mut possible = verdict(Grade::Possibly, vec![]);
    possible.device_evidence = vec![event(1)];
    let ledger = ledger_with(&replay_rows(), vec![]);
    let replay = replay(
        &[record("s2", Some(likely)), record("s1", Some(possible))],
        &ledger,
    );
    assert_eq!(replay.sites[1].impacted.len(), 10);
    assert_eq!(replay.sites[1].more_impacted, 2);
    assert_eq!(replay.sites[1].impacted[0].mac, mac(10));
    assert_eq!(replay.sites[0].more_impacted, 0);
    assert_eq!(replay.impacted.len(), 13);
    assert_eq!(
        replay.impacted[0],
        (mac(10), Some("s2".to_string()), Band::Critical)
    );
    assert_eq!(
        replay.impacted[12],
        (mac(1), Some("s1".to_string()), Band::Warning)
    );
}

#[test]
fn gaps_name_the_sites() {
    let names: Vec<String> = (1..=8).map(|n| format!("s{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let ledger = across(&names, EmptyPolicy::Incomplete);
    let older = OutageRecord {
        evaluation_id: "ev-old".to_string(),
        created_at: at("2026-12-01T10:01:00Z"),
        ..record("s1", Some(verdict(Grade::Likely, vec![])))
    };
    let newer = record("s1", Some(verdict(Grade::NoImpact, vec![])));
    let tie = OutageRecord {
        evaluation_id: "ev-a".to_string(),
        ..record("s2", Some(verdict(Grade::Likely, vec![])))
    };
    let tie_later = OutageRecord {
        evaluation_id: "ev-b".to_string(),
        ..record("s2", None)
    };
    let later = OutageRecord {
        updated_at: at("2026-12-01T12:30:00Z"),
        ..record("s3", None)
    };
    let replay = replay_outages(
        &[newer, older, tie_later, tie, later],
        &frame(),
        &ledger,
        &[],
        &no_deployment(),
    );
    assert_eq!(replay.sites[0].evaluation_id.as_deref(), Some("ev-s1"));
    assert_eq!(replay.sites[0].grade, Some(Grade::NoImpact));
    assert_eq!(replay.sites[1].evaluation_id.as_deref(), Some("ev-b"));
    assert_eq!(
        replay.gaps,
        vec![
            NO_EXPECTED_DEVICES_GAP.to_string(),
            "No outage evaluation covers the site at 5 site(s): s4, s5, s6, s7, s8".to_string(),
            "The outage evaluation was updated after this attempt began at 1 site(s): s3"
                .to_string(),
            "The outage evaluation has no verdict at 1 site(s): s2".to_string(),
            "Several outage evaluations cover the site; the latest was used at 2 site(s): s1, s2"
                .to_string(),
        ]
    );
    let many = replay_outages(
        &[],
        &frame(),
        &across(&names[..7], EmptyPolicy::Incomplete),
        &expected(),
        &no_deployment(),
    );
    assert_eq!(
        many.gaps,
        vec!["No outage evaluation covers the site at 7 site(s): s1, s2, s3, s4, s5 and 2 more"]
    );
    let quiet = replay_outages(
        &[record("s1", Some(verdict(Grade::NoImpact, vec![])))],
        &frame(),
        &ledger_with(&replay_rows(), vec![]),
        &expected(),
        &no_deployment(),
    );
    assert!(quiet.gaps.is_empty());
}

#[test]
fn the_site_payload_shows_the_verdict() {
    let mut s = signal("ap-health", Grade::Possibly);
    s.tests = vec![
        (Test::EnoughTraffic, Outcome::Passed),
        (Test::Persistence, Outcome::Failed),
        (Test::ControlGroup, Outcome::NotMeasured),
        (Test::Onset, Outcome::Failed),
    ];
    s.classifier = Some("dns".to_string());
    let mut signals: Vec<SignalVerdict> = (0..30)
        .map(|n| SignalVerdict {
            item: n,
            ..signal("coverage", Grade::NoImpact)
        })
        .collect();
    signals.push(s);
    signals.push(signal("roaming", Grade::NotEnoughData));
    let mut v = verdict(Grade::Possibly, signals);
    v.overlapping = true;
    let ledger = ledger_with(&replay_rows(), vec![]);
    let failing = OutageRecord {
        last_error: Some("late".to_string()),
        ..record("s1", Some(v))
    };
    let replay = replay(&[failing], &ledger);
    let site = &replay.sites[0];
    assert_eq!(site.signals.len(), 24);
    assert_eq!(site.signals[0].metric, "ap-health");
    assert_eq!(site.signals[0].failed, vec![Test::Persistence, Test::Onset]);
    assert_eq!(site.signals[0].not_measured, vec![Test::ControlGroup]);
    assert_eq!(site.signals[0].classifier.as_deref(), Some("dns"));
    assert_eq!(site.signals[1].item, 0);
    assert_eq!(site.more_signals.get("no_impact"), Some(&7));
    assert_eq!(site.more_signals.get("not_enough_data"), Some(&1));
    assert!(site.overlapping);
    assert_eq!(site.checks_run, 5);
    assert_eq!(site.received, 1);
    assert_eq!(site.pushed_at, Some(at("2026-12-01T10:01:00Z")));
    assert_eq!(site.last_error.as_deref(), Some("late"));
    // A site that does not count shows what was found, not what it said.
    let later = OutageRecord {
        updated_at: at("2026-12-01T13:00:00Z"),
        ..record(
            "s1",
            Some(verdict(
                Grade::Likely,
                vec![signal("coverage", Grade::Likely)],
            )),
        )
    };
    let replay = replay_outages(&[later], &frame(), &ledger, &expected(), &no_deployment());
    let site = &replay.sites[0];
    assert_eq!(site.evaluation_id.as_deref(), Some("ev-s1"));
    assert!(
        site.signals.is_empty()
            && site.pushed_at.is_none()
            && site.received == 0
            && site.checks_run == 0
    );
}

#[test]
fn evidence_cites_each_site_and_the_conclusion_holds() {
    let ledger = ledger(
        vec![device_row(1, Some("s1")), device_row(2, Some("s2"))],
        vec![
            monitoring("O1", on_site("s1"), "ap-health", EmptyPolicy::Incomplete),
            monitoring("O2", on_site("s2"), "ap-health", EmptyPolicy::Incomplete),
        ],
    );
    let mut likely = verdict(Grade::Likely, vec![signal("ap-health", Grade::Likely)]);
    likely.device_evidence = vec![DeviceEvidence {
        event_type: "AP_DISCONNECTED".to_string(),
        device_mac: mac(2),
        at: 0,
        port: None,
        device_name: None,
        ..Default::default()
    }];
    let replay = replay(
        &[
            record("s1", Some(verdict(Grade::NoImpact, vec![]))),
            record("s2", Some(likely)),
        ],
        &ledger,
    );
    let mut registry = EvidenceRegistry::new();
    registry.reserve("deployment").expect("reserved");
    let conclusion = record_outages(&replay, &frame(), &mut registry).expect("recorded");
    conclusion.validate().expect("a valid conclusion");
    // The critical site first.
    let items = registry.evidence();
    assert_eq!(items[0].title, "Outage evaluation at site s2");
    assert_eq!(items[0].id, "E2");
    assert_eq!(items[0].scope.device_macs, vec![mac(2)]);
    assert_eq!(items[0].collection.as_str(), "complete");
    assert_eq!(
        items[0].window.as_ref().map(|w| (w.start, w.end)),
        Some((frame().anchor.changed_at, frame().as_of))
    );
    assert_eq!(items[0].payload["grade"], "likely");
    assert_eq!(items[1].title, "Outage evaluation at site s1");
    assert_eq!(conclusion.statuses["O1"].evidence_ids, vec!["E3"]);
    assert_eq!(conclusion.statuses["O1"].status, StatusValue::Unsatisfied);
    assert_eq!(conclusion.statuses["O2"].evidence_ids, vec!["E2"]);
    assert_eq!(
        (conclusion.peak, conclusion.current),
        (Band::Critical, Band::Critical)
    );
    assert_eq!(conclusion.impacted_devices.len(), 1);
    assert_eq!(conclusion.impacted_devices[0].evidence_ids, vec!["E2"]);
    assert_eq!(conclusion.gaps, replay.gaps);
}

#[test]
fn partial_items_and_an_unknown_site() {
    let ledger = ledger(
        vec![device_row(1, None), device_row(2, Some("s2"))],
        vec![
            monitoring("O1", on_device(1), "ap-health", EmptyPolicy::Incomplete),
            monitoring("O2", on_device(2), "ap-health", EmptyPolicy::Incomplete),
        ],
    );
    let active = OutageRecord {
        status: EvaluationStatus::Active,
        ..record("s2", Some(verdict(Grade::NoImpact, vec![])))
    };
    let replay = replay(&[active], &ledger);
    let mut registry = EvidenceRegistry::new();
    let conclusion = record_outages(&replay, &frame(), &mut registry).expect("recorded");
    let items = registry.evidence();
    // Both unsatisfied: the unknown site last among equals.
    assert_eq!(items[0].title, "Outage evaluation at site s2");
    assert_eq!(items[1].title, "Devices with an unknown site");
    assert!(items[1].scope.site_ids.is_empty());
    assert_eq!(items[0].collection.as_str(), "partial");
    assert_eq!(items[1].collection.as_str(), "partial");
    assert_eq!(conclusion.statuses["O1"].evidence_ids, vec!["E2"]);
    assert_eq!(conclusion.statuses["O2"].evidence_ids, vec!["E1"]);
    // An anchor after as_of gives no window.
    let mut early = frame();
    early.as_of = at("2026-12-01T09:59:59Z");
    let mut registry = EvidenceRegistry::new();
    record_outages(&replay, &early, &mut registry).expect("recorded");
    assert!(registry.evidence().iter().all(|item| item.window.is_none()));
    let empty = record_outages(
        &OutageReplay::default(),
        &frame(),
        &mut EvidenceRegistry::new(),
    )
    .expect("recorded");
    assert!(empty.statuses.is_empty() && empty.impacted_devices.is_empty());
    assert_eq!(empty.peak, Band::None);
}

#[test]
fn sites_beyond_the_budget_go_to_one_digest() {
    let sites: Vec<String> = (0..40).map(|n| format!("site-{n:02}")).collect();
    let rows: Vec<LedgerRow> = sites
        .iter()
        .enumerate()
        .map(|(n, s)| device_row(n + 1, Some(s)))
        .collect();
    let obligations = sites
        .iter()
        .map(|s| {
            monitoring(
                &format!("O-{s}"),
                on_site(s),
                "ap-health",
                EmptyPolicy::Incomplete,
            )
        })
        .collect();
    let ledger = ledger(rows, obligations);
    let wide = |n: usize| -> Vec<SignalVerdict> {
        (0..20)
            .map(|i| SignalVerdict {
                item: i,
                ..signal(
                    if n.is_multiple_of(2) {
                        "ap-health"
                    } else {
                        "coverage"
                    },
                    Grade::NoImpact,
                )
            })
            .collect()
    };
    let records: Vec<OutageRecord> = sites
        .iter()
        .enumerate()
        .map(|(n, s)| {
            record(
                s,
                Some(verdict(
                    if n == 39 {
                        Grade::Possibly
                    } else {
                        Grade::NoImpact
                    },
                    wide(n),
                )),
            )
        })
        .collect();
    let replay = replay(&records, &ledger);
    let mut registry = EvidenceRegistry::new();
    let conclusion = record_outages(&replay, &frame(), &mut registry).expect("recorded");
    let items = registry.evidence();
    let digest = items.last().expect("a digest");
    assert_eq!(digest.representation.as_str(), "digest");
    assert_eq!(digest.title, "Outage evaluation digest");
    let full = &items[..items.len() - 1];
    assert!(
        full.len() > 3 && full.len() < 40,
        "{} full items",
        full.len()
    );
    let total: i64 = items.iter().map(json_size).sum();
    assert!(total <= MONITORING_EVIDENCE_BUDGET, "{total}");
    // The warning site first, then the unsatisfied ones (odd sites watch no ap-health).
    assert_eq!(full[0].title, "Outage evaluation at site site-39");
    assert!(full[1..].iter().all(|item| {
        let n: usize = item.title[item.title.len() - 2..]
            .parse()
            .expect("a number");
        n % 2 == 1
    }));
    let counted: i64 = digest.payload["sites"]
        .as_object()
        .expect("counts")
        .values()
        .map(|v| v.as_i64().unwrap_or(0))
        .sum();
    assert_eq!(counted as usize + full.len(), 40);
    let digest_id = digest.id.clone();
    assert_eq!(
        conclusion.statuses["O-site-00"].evidence_ids,
        vec![digest_id]
    );
    assert_eq!(
        conclusion.statuses["O-site-39"].evidence_ids,
        vec![full[0].id.clone()]
    );
}

fn no_deployment() -> DeploymentReplay {
    serde_json::from_value(serde_json::json!({})).expect("an empty replay")
}

/// One device per site, each reached by its own site obligation.
fn across(sites: &[&str], policy: EmptyPolicy) -> Ledger {
    let rows = sites
        .iter()
        .enumerate()
        .map(|(n, site)| device_row(n + 1, Some(site)))
        .collect();
    let obligations = sites
        .iter()
        .map(|site| monitoring(&format!("O-{site}"), on_site(site), "ap-health", policy))
        .collect();
    ledger(rows, obligations)
}
