//! The graded verdict: each test removes one source of false positives, and hard evidence settles it at once.

use bson::{Document, doc};
use guardian_core::change_scope::{
    ClientEvidence, ObjectChange, ObjectEvent, ScopeItem, scope_change,
};
use guardian_core::outage_verdict::{
    Bucket, ClassifierShare, ClientCounts, DeviceEvidence, Discount, Grade, Inputs, MatchRule,
    Outcome, SignalMeasurement, Test, Thresholds, Unmonitored, Verdict, judge,
};

const PUSH: i64 = 1_800_000_000;
const STEP: i64 = 300;

fn modified(object_type: &str, before: Document, after: Document) -> Vec<ScopeItem> {
    scope_change(&[ObjectChange {
        object_type,
        event: ObjectEvent::Modified,
        before: Some(&before),
        after: Some(&after),
    }])
}

fn wlan_access() -> Vec<ScopeItem> {
    modified(
        "wlans",
        doc! { "ssid": "Corp", "auth": { "type": "psk" } },
        doc! { "ssid": "Corp", "auth": { "type": "eap" } },
    )
}

fn rf() -> Vec<ScopeItem> {
    modified(
        "rftemplates",
        doc! { "band_5": { "power": 8 } },
        doc! { "band_5": { "power": 17 } },
    )
}

/// Five-minute buckets from an hour before the push to `until`, `before` and `after` degraded per 100 samples.
fn buckets(before: f64, after: f64, until: i64) -> Vec<Bucket> {
    let mut out = Vec::new();
    let mut start = PUSH - 3600;
    while start < until {
        let rate = if start < PUSH { before } else { after };
        out.push(Bucket {
            start,
            total: 100.0,
            degraded: rate,
        });
        start += STEP;
    }
    out
}

fn measurement(item: usize, metric: &str, affected: Vec<Bucket>) -> SignalMeasurement {
    SignalMeasurement {
        item,
        metric: metric.into(),
        affected,
        control: None,
        history: Vec::new(),
        classifiers: Vec::new(),
        error: None,
    }
}

struct Case {
    scope: Vec<ScopeItem>,
    measurements: Vec<SignalMeasurement>,
    device_events: Vec<DeviceEvidence>,
    prior_events: Vec<DeviceEvidence>,
    client_counts: Vec<ClientCounts>,
    now: i64,
    overlapping: usize,
}

impl Case {
    fn new(scope: Vec<ScopeItem>) -> Self {
        Self {
            scope,
            measurements: Vec::new(),
            device_events: Vec::new(),
            prior_events: Vec::new(),
            client_counts: Vec::new(),
            now: PUSH + 3600,
            overlapping: 0,
        }
    }

    fn judge(&self, previous: Option<&Verdict>) -> Verdict {
        judge(&Inputs {
            scope: &self.scope,
            measurements: &self.measurements,
            device_events: &self.device_events,
            prior_events: &self.prior_events,
            client_counts: &self.client_counts,
            pushed_at: PUSH,
            now: self.now,
            overlapping_changes: self.overlapping,
            previous,
            thresholds: Thresholds::default(),
        })
    }

    /// Judged twice, the persistence gap apart, as the poll job would.
    fn judge_twice(&mut self) -> Verdict {
        self.now -= 900;
        let first = self.judge(None);
        self.now += 900;
        self.judge(Some(&first))
    }
}

fn outcome(verdict: &Verdict, test: Test) -> Outcome {
    verdict.signals[0]
        .tests
        .iter()
        .find(|(t, _)| *t == test)
        .map(|(_, o)| *o)
        .unwrap_or_else(|| panic!("{test:?} not run"))
}

/// A clean, attributable authorization failure: every test passes.
fn likely_case() -> Case {
    let mut case = Case::new(wlan_access());
    let mut m = measurement(0, "successful-connect", buckets(2.0, 30.0, PUSH + 3600));
    m.control = Some(buckets(2.0, 3.0, PUSH + 3600));
    m.history = vec![0.02, 0.03, 0.01, 0.02];
    m.classifiers = vec![
        ClassifierShare {
            name: "Authorization".into(),
            before: 10.0,
            after: 300.0,
        },
        ClassifierShare {
            name: "DHCP".into(),
            before: 5.0,
            after: 9.0,
        },
    ];
    case.measurements.push(m);
    case
}

#[test]
fn a_drop_that_passes_every_test_is_likely() {
    let verdict = likely_case().judge_twice();
    assert_eq!(verdict.grade, Grade::Likely);
    let signal = &verdict.signals[0];
    assert_eq!(signal.grade, Grade::Likely);
    assert_eq!(signal.before, Some(0.02));
    assert_eq!(signal.after, Some(0.30));
    assert_eq!(signal.classifier.as_deref(), Some("Authorization"));
    assert!(
        signal.tests.iter().all(|(_, o)| *o == Outcome::Passed),
        "{:?}",
        signal.tests
    );
    assert!(!verdict.overlapping);
}

#[test]
fn a_single_degraded_check_is_only_possibly_related() {
    let case = likely_case();
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::Possibly);
    assert_eq!(outcome(&verdict, Test::Persistence), Outcome::Failed);
    assert_eq!(verdict.signals[0].degraded_since, Some(PUSH + 3600));
    // A second check too soon after is still not persistent.
    let mut later = likely_case();
    later.now += 300;
    let again = later.judge(Some(&verdict));
    assert_eq!(
        again.signals[0].degraded_since,
        Some(PUSH + 3600),
        "the clock keeps its start"
    );
    assert_eq!(again.grade, Grade::Possibly);
    later.now += 300;
    assert_eq!(later.judge(Some(&again)).grade, Grade::Likely);
}

#[test]
fn a_previous_verdict_for_another_signal_does_not_start_the_clock() {
    let first = likely_case().judge(None);
    let mut other = likely_case();
    other.measurements[0].metric = "time-to-connect".into();
    other.now += 900;
    assert_eq!(other.judge(Some(&first)).grade, Grade::Possibly);
}

#[test]
fn too_little_traffic_is_not_enough_data() {
    let mut case = likely_case();
    for b in &mut case.measurements[0].affected {
        b.total = 2.0;
        b.degraded = b.degraded.min(2.0);
    }
    let verdict = case.judge_twice();
    assert_eq!(verdict.grade, Grade::NotEnoughData);
    assert_eq!(
        verdict.signals[0].tests,
        [(Test::EnoughTraffic, Outcome::Failed)]
    );
    assert_eq!(verdict.signals[0].before, None);
}

#[test]
fn a_failed_collection_or_no_time_since_settling_is_not_enough_data() {
    let mut failed = likely_case();
    failed.measurements[0].error = Some("HTTP 500".into());
    let verdict = failed.judge(None);
    assert_eq!(verdict.grade, Grade::NotEnoughData);
    // The reason is kept, so a failed read is not taken for a quiet site.
    assert_eq!(verdict.signals[0].error.as_deref(), Some("HTTP 500"));
    assert_eq!(likely_case().judge(None).signals[0].error, None);
    let mut early = likely_case();
    early.now = PUSH + 200;
    assert_eq!(early.judge(None).grade, Grade::NotEnoughData);
    let mut nothing_before = likely_case();
    nothing_before.measurements[0]
        .affected
        .retain(|b| b.start >= PUSH);
    assert_eq!(nothing_before.judge(None).grade, Grade::NotEnoughData);
}

#[test]
fn the_rate_is_weighted_by_samples_not_a_mean_of_percentages() {
    let mut case = likely_case();
    // After the push: one tiny bucket fully degraded, the rest healthy. A mean of percentages would see a drop.
    let m = &mut case.measurements[0];
    m.affected = buckets(2.0, 2.0, PUSH + 3600);
    m.affected
        .iter_mut()
        .find(|b| b.start == PUSH + 600)
        .unwrap()
        .total = 1.0;
    m.affected
        .iter_mut()
        .find(|b| b.start == PUSH + 600)
        .unwrap()
        .degraded = 1.0;
    let verdict = case.judge_twice();
    assert_eq!(verdict.grade, Grade::NoImpact);
    assert_eq!(outcome(&verdict, Test::Magnitude), Outcome::Failed);
}

#[test]
fn windows_are_equal_and_skip_the_settling_minutes() {
    // A burst only while devices apply the change does not count.
    let mut case = likely_case();
    let m = &mut case.measurements[0];
    m.affected = buckets(2.0, 2.0, PUSH + 3600);
    for b in m
        .affected
        .iter_mut()
        .filter(|b| b.start >= PUSH && b.start < PUSH + 300)
    {
        b.degraded = 90.0;
    }
    assert_eq!(case.judge_twice().grade, Grade::NoImpact);
    // Twenty minutes after the push, only the last fifteen minutes before it are compared.
    let mut short = likely_case();
    short.now = PUSH + 1200;
    let m = &mut short.measurements[0];
    m.affected = buckets(2.0, 2.0, PUSH + 1200);
    for b in m.affected.iter_mut().filter(|b| b.start < PUSH - 900) {
        b.degraded = 60.0;
    }
    let verdict = short.judge(None);
    assert_eq!(
        verdict.signals[0].before,
        Some(0.02),
        "older buckets are outside the window"
    );
}

#[test]
fn a_rise_within_the_normal_band_is_no_impact() {
    let mut case = likely_case();
    case.measurements[0].history = vec![0.05, 0.40, 0.10, 0.30, 0.02];
    let verdict = case.judge_twice();
    assert_eq!(verdict.grade, Grade::NoImpact);
    assert_eq!(outcome(&verdict, Test::Magnitude), Outcome::Passed);
    assert_eq!(outcome(&verdict, Test::NormalBand), Outcome::Failed);
}

#[test]
fn without_enough_history_the_band_is_not_measured_and_the_minimum_rise_decides() {
    let mut case = likely_case();
    case.measurements[0].history = vec![0.02, 0.03];
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::NormalBand), Outcome::NotMeasured);
    assert_eq!(verdict.grade, Grade::Likely);
    let mut small = likely_case();
    small.measurements[0].history.clear();
    small.measurements[0].affected = buckets(2.0, 6.0, PUSH + 3600);
    assert_eq!(
        small.judge_twice().grade,
        Grade::NoImpact,
        "a four point rise is below the minimum"
    );
}

#[test]
fn a_drop_that_starts_late_is_only_possibly_related() {
    let mut case = likely_case();
    let m = &mut case.measurements[0];
    for b in m
        .affected
        .iter_mut()
        .filter(|b| b.start >= PUSH && b.start < PUSH + 1500)
    {
        b.degraded = 2.0;
    }
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::Onset), Outcome::Failed);
    assert_eq!(verdict.grade, Grade::Possibly);
}

#[test]
fn a_drop_already_there_before_the_push_is_unrelated() {
    let mut case = likely_case();
    let m = &mut case.measurements[0];
    for b in m
        .affected
        .iter_mut()
        .filter(|b| b.start >= PUSH - 900 && b.start < PUSH)
    {
        b.degraded = 40.0;
    }
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::NotPreExisting), Outcome::Failed);
    assert_eq!(verdict.grade, Grade::Unrelated);
}

#[test]
fn a_drop_the_untouched_peers_share_is_unrelated() {
    let mut case = likely_case();
    case.measurements[0].control = Some(buckets(2.0, 25.0, PUSH + 3600));
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::ControlGroup), Outcome::Failed);
    assert_eq!(verdict.grade, Grade::Unrelated);
}

#[test]
fn without_a_control_group_a_drop_is_only_possibly_related() {
    let mut case = likely_case();
    case.measurements[0].control = None;
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::ControlGroup), Outcome::NotMeasured);
    assert_eq!(verdict.grade, Grade::Possibly);
    // A control group with too little traffic is not measured either.
    let mut thin = likely_case();
    for b in thin.measurements[0].control.as_mut().unwrap() {
        b.total = 1.0;
    }
    assert_eq!(
        outcome(&thin.judge_twice(), Test::ControlGroup),
        Outcome::NotMeasured
    );
}

#[test]
fn a_failing_classifier_the_change_cannot_explain_is_unrelated() {
    let mut case = likely_case();
    case.measurements[0].classifiers = vec![
        ClassifierShare {
            name: "Authorization".into(),
            before: 10.0,
            after: 20.0,
        },
        ClassifierShare {
            name: "DHCP".into(),
            before: 5.0,
            after: 400.0,
        },
    ];
    let verdict = case.judge_twice();
    assert_eq!(verdict.signals[0].classifier.as_deref(), Some("DHCP"));
    assert_eq!(outcome(&verdict, Test::ClassifierMatch), Outcome::Failed);
    assert_eq!(verdict.grade, Grade::Unrelated);
}

#[test]
fn classifiers_are_not_measured_when_none_rose_or_the_signal_names_none() {
    let mut flat = likely_case();
    for c in &mut flat.measurements[0].classifiers {
        c.after = c.before;
    }
    let verdict = flat.judge_twice();
    assert_eq!(
        outcome(&verdict, Test::ClassifierMatch),
        Outcome::NotMeasured
    );
    assert_eq!(verdict.signals[0].classifier, None);
    assert_eq!(verdict.grade, Grade::Likely);
    // Radio signals watch the metric itself, whatever classifier rose.
    let mut radio = Case::new(rf());
    let mut m = measurement(0, "coverage", buckets(2.0, 30.0, PUSH + 3600));
    m.control = Some(buckets(2.0, 2.0, PUSH + 3600));
    m.classifiers = vec![ClassifierShare {
        name: "Weak signal".into(),
        before: 1.0,
        after: 50.0,
    }];
    radio.measurements.push(m);
    let verdict = radio.judge_twice();
    assert_eq!(
        outcome(&verdict, Test::ClassifierMatch),
        Outcome::NotMeasured
    );
    assert_eq!(verdict.grade, Grade::Likely);
}

#[test]
fn another_change_in_the_window_lowers_likely_to_possibly() {
    let mut case = likely_case();
    case.overlapping = 1;
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::Exclusivity), Outcome::Failed);
    assert_eq!(verdict.grade, Grade::Possibly);
    assert!(verdict.overlapping);
    // When something else also held it back, the overlap is not the reason.
    let mut both = likely_case();
    both.overlapping = 1;
    both.measurements[0].control = None;
    let verdict = both.judge_twice();
    assert_eq!(verdict.grade, Grade::Possibly);
    assert!(!verdict.overlapping);
}

#[test]
fn hard_evidence_after_the_push_settles_the_verdict() {
    let mut case = Case::new(wlan_access());
    case.device_events.push(DeviceEvidence {
        event_type: "AP_CONFIG_FAILED".into(),
        device_mac: "5c5b35000001".into(),
        at: PUSH + 60,
        port: None,
        device_name: None,
        ..Default::default()
    });
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(verdict.device_evidence.len(), 1);
    // Before the push, or an event the scope does not watch, it settles nothing.
    let mut early = Case::new(wlan_access());
    early.device_events.push(DeviceEvidence {
        event_type: "AP_CONFIG_FAILED".into(),
        device_mac: "5c5b35000001".into(),
        at: PUSH - 1,
        port: None,
        device_name: None,
        ..Default::default()
    });
    early.device_events.push(DeviceEvidence {
        event_type: "SW_PORT_DOWN".into(),
        device_mac: "5c5b35000002".into(),
        at: PUSH + 60,
        port: None,
        device_name: None,
        ..Default::default()
    });
    let verdict = early.judge(None);
    assert_eq!(verdict.grade, Grade::NotMonitored);
    assert_eq!(verdict.unmonitored, Some(Unmonitored::NoSignal));
    assert!(verdict.device_evidence.is_empty());
}

#[test]
fn hard_evidence_with_another_change_at_the_site_is_only_possibly() {
    let mut case = Case::new(wlan_access());
    case.overlapping = 1;
    case.device_events.push(DeviceEvidence {
        event_type: "AP_CONFIG_FAILED".into(),
        device_mac: "5c5b35000001".into(),
        at: PUSH + 60,
        port: None,
        device_name: None,
        ..Default::default()
    });
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::Possibly);
    assert!(verdict.overlapping);
    assert_eq!(verdict.device_evidence.len(), 1);
    assert_eq!(verdict.unmonitored, None);
    let mut clients = Case::new(wlan_access());
    clients.overlapping = 2;
    clients.client_counts.push(ClientCounts {
        item: 0,
        kind: ClientEvidence::AuthFailures,
        before: 3,
        after: 9,
    });
    let verdict = clients.judge(None);
    assert_eq!(
        (verdict.grade, verdict.overlapping),
        (Grade::Possibly, true)
    );
    assert_eq!(verdict.client_evidence.len(), 1);
    // Without evidence, an overlap alone lowers nothing and flags nothing.
    let mut quiet = Case::new(rf());
    quiet.overlapping = 1;
    quiet
        .measurements
        .push(measurement(0, "coverage", buckets(2.0, 2.0, PUSH + 3600)));
    let verdict = quiet.judge_twice();
    assert_eq!(
        (verdict.grade, verdict.overlapping),
        (Grade::NoImpact, false)
    );
}

#[test]
fn client_failures_that_tripled_settle_the_verdict() {
    let mut case = Case::new(wlan_access());
    case.client_counts.push(ClientCounts {
        item: 0,
        kind: ClientEvidence::AuthFailures,
        before: 3,
        after: 9,
    });
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(
        verdict.client_evidence,
        [(0, ClientEvidence::AuthFailures, 3, 9)]
    );
    for (before, after) in [(4, 9), (0, 4)] {
        let mut weak = Case::new(wlan_access());
        weak.client_counts.push(ClientCounts {
            item: 0,
            kind: ClientEvidence::AuthFailures,
            before,
            after,
        });
        assert_eq!(
            weak.judge(None).grade,
            Grade::NotMonitored,
            "{before} -> {after}"
        );
    }
    // DHCP failures say nothing about an authentication change.
    let mut other = Case::new(wlan_access());
    other.client_counts.push(ClientCounts {
        item: 0,
        kind: ClientEvidence::DhcpFailures,
        before: 0,
        after: 50,
    });
    assert_eq!(other.judge(None).grade, Grade::NotMonitored);
}

#[test]
fn clients_leaving_a_removed_ssid_are_an_expected_effect() {
    let before = doc! { "ssid": "Guest", "enabled": true };
    let scope = scope_change(&[ObjectChange {
        object_type: "wlans",
        event: ObjectEvent::Deleted,
        before: Some(&before),
        after: None,
    }]);
    let mut case = Case::new(scope);
    case.measurements.push(measurement(
        0,
        "successful-connect",
        buckets(2.0, 60.0, PUSH + 3600),
    ));
    let verdict = case.judge_twice();
    assert_eq!(verdict.grade, Grade::ExpectedEffect);
    assert_eq!(verdict.expected, [0]);
    assert!(
        verdict.signals.is_empty(),
        "the intended item's signals are not judged"
    );
}

#[test]
fn a_real_drop_elsewhere_outranks_an_expected_effect() {
    let removed = doc! { "ssid": "Guest", "enabled": true };
    let auth_before = doc! { "ssid": "Corp", "auth": { "type": "psk" } };
    let auth_after = doc! { "ssid": "Corp", "auth": { "type": "eap" } };
    let scope = scope_change(&[
        ObjectChange {
            object_type: "wlans",
            event: ObjectEvent::Deleted,
            before: Some(&removed),
            after: None,
        },
        ObjectChange {
            object_type: "wlans",
            event: ObjectEvent::Modified,
            before: Some(&auth_before),
            after: Some(&auth_after),
        },
    ]);
    let mut case = Case::new(scope);
    let mut m = likely_case().measurements.remove(0);
    m.item = 1;
    case.measurements.push(m);
    let verdict = case.judge_twice();
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(verdict.expected, [0]);
}

#[test]
fn disabled_ports_are_expected_only_when_every_changed_port_was_disabled() {
    let all = modified(
        "networktemplates",
        doc! { "port_config": { "ge-0/0/5": { "usage": "access" } } },
        doc! { "port_config": { "ge-0/0/5": { "usage": "access", "disabled": true } } },
    );
    let mut case = Case::new(all);
    case.measurements.push(measurement(
        0,
        "switch-stc",
        buckets(2.0, 40.0, PUSH + 3600),
    ));
    assert_eq!(case.judge_twice().grade, Grade::ExpectedEffect);
    let mixed = modified(
        "networktemplates",
        doc! { "port_config": { "ge-0/0/5": { "usage": "access" }, "ge-0/0/6": { "usage": "access" } } },
        doc! { "port_config": { "ge-0/0/5": { "usage": "access", "disabled": true }, "ge-0/0/6": { "usage": "iot" } } },
    );
    let mut case = Case::new(mixed);
    let mut m = measurement(0, "switch-stc", buckets(2.0, 40.0, PUSH + 3600));
    m.control = Some(buckets(2.0, 2.0, PUSH + 3600));
    case.measurements.push(m);
    let verdict = case.judge_twice();
    assert_eq!(verdict.grade, Grade::Likely);
    assert!(verdict.expected.is_empty());
}

#[test]
fn the_most_alarming_signal_decides() {
    let mut case = likely_case();
    let mut quiet = measurement(0, "time-to-connect", buckets(2.0, 2.0, PUSH + 3600));
    quiet.history = vec![0.02, 0.02, 0.03];
    case.measurements.insert(0, quiet);
    let verdict = case.judge_twice();
    assert_eq!(verdict.signals[0].grade, Grade::NoImpact);
    assert_eq!(verdict.signals[1].grade, Grade::Likely);
    assert_eq!(verdict.grade, Grade::Likely);
}

#[test]
fn measured_and_quiet_is_no_impact_and_unmeasured_is_not_enough_data() {
    let mut quiet = Case::new(rf());
    quiet
        .measurements
        .push(measurement(0, "coverage", buckets(2.0, 2.0, PUSH + 3600)));
    quiet
        .measurements
        .push(measurement(0, "capacity", Vec::new()));
    let verdict = quiet.judge_twice();
    assert_eq!(verdict.grade, Grade::NoImpact);
    assert_eq!(verdict.unmonitored, None, "measured, so monitored");
    let mut unread = Case::new(rf());
    unread
        .measurements
        .push(measurement(0, "coverage", Vec::new()));
    assert_eq!(unread.judge_twice().grade, Grade::NotEnoughData);
}

#[test]
fn hard_evidence_only_scopes_without_evidence_are_not_monitored_for_want_of_a_signal() {
    let created = doc! { "port_config": { "ge-0/0/1": { "usage": "ap" } } };
    let scope = scope_change(&[ObjectChange {
        object_type: "networktemplates",
        event: ObjectEvent::Created,
        before: None,
        after: Some(&created),
    }]);
    // Nothing was measured, so the quiet devices are not taken as no impact.
    let verdict = Case::new(scope).judge(None);
    assert_eq!(verdict.grade, Grade::NotMonitored);
    assert_eq!(verdict.unmonitored, Some(Unmonitored::NoSignal));
}

#[test]
fn changes_that_reach_no_device_are_not_monitored() {
    let mut case = Case::new(modified(
        "nacrules",
        doc! { "name": "a" },
        doc! { "name": "b" },
    ));
    case.device_events.push(DeviceEvidence {
        event_type: "AP_DISCONNECTED".into(),
        device_mac: "x".into(),
        at: PUSH + 10,
        port: None,
        device_name: None,
        ..Default::default()
    });
    case.client_counts.push(ClientCounts {
        item: 0,
        kind: ClientEvidence::AuthFailures,
        before: 0,
        after: 100,
    });
    case.measurements.push(measurement(
        0,
        "successful-connect",
        buckets(2.0, 60.0, PUSH + 3600),
    ));
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::NotMonitored);
    assert_eq!(verdict.unmonitored, Some(Unmonitored::NothingReached));
    assert!(verdict.signals.is_empty());
    assert!(verdict.device_evidence.is_empty());
    assert!(verdict.client_evidence.is_empty());
}

#[test]
fn measurements_for_unknown_items_are_ignored() {
    let mut case = Case::new(rf());
    case.measurements
        .push(measurement(5, "coverage", buckets(2.0, 60.0, PUSH + 3600)));
    case.client_counts.push(ClientCounts {
        item: 5,
        kind: ClientEvidence::AuthFailures,
        before: 0,
        after: 100,
    });
    let verdict = case.judge(None);
    assert!(verdict.signals.is_empty());
    assert_eq!(verdict.grade, Grade::NotMonitored);
    assert_eq!(verdict.unmonitored, Some(Unmonitored::NoSignal));
}

#[test]
fn the_verdict_serializes_in_snake_case() {
    let value = serde_json::to_value(likely_case().judge_twice()).unwrap();
    assert_eq!(value["grade"], "likely");
    assert_eq!(
        value["signals"][0]["tests"][0],
        serde_json::json!(["enough_traffic", "passed"])
    );
    assert!(
        value.get("unmonitored").is_none(),
        "left out when monitored"
    );
    let unread = serde_json::to_value(Case::new(wlan_access()).judge(None)).unwrap();
    assert_eq!(unread["unmonitored"], "no_signal");
    // A verdict stored before the reason existed still reads.
    let mut older = unread.clone();
    older.as_object_mut().unwrap().remove("unmonitored");
    let older: Verdict = serde_json::from_value(older).unwrap();
    assert_eq!(older.unmonitored, None);
}

#[test]
fn the_windows_start_and_end_on_bucket_boundaries() {
    // Twenty minutes after the push: fifteen minutes on each side, from PUSH - 900 and from PUSH + 300.
    let mut case = likely_case();
    case.now = PUSH + 1200;
    let m = &mut case.measurements[0];
    m.affected = buckets(2.0, 30.0, PUSH + 1200);
    m.affected
        .iter_mut()
        .find(|b| b.start == PUSH - 900)
        .unwrap()
        .degraded = 11.0;
    m.affected
        .iter_mut()
        .find(|b| b.start == PUSH + 300)
        .unwrap()
        .degraded = 45.0;
    let verdict = case.judge(None);
    assert_eq!(verdict.signals[0].before, Some(0.05), "(11 + 2 + 2) / 300");
    assert_eq!(verdict.signals[0].after, Some(0.35), "(45 + 30 + 30) / 300");
}

#[test]
fn a_short_history_before_the_push_shortens_the_window_after_it() {
    let mut case = likely_case();
    let m = &mut case.measurements[0];
    m.affected.retain(|b| b.start >= PUSH - 1200);
    // Degraded for the first twenty minutes after settling, quiet afterwards.
    for b in m.affected.iter_mut().filter(|b| b.start >= PUSH + 1500) {
        b.degraded = 2.0;
    }
    let verdict = case.judge(None);
    assert_eq!(
        verdict.signals[0].after,
        Some(0.30),
        "only the first twenty minutes are compared"
    );
}

#[test]
fn both_windows_need_enough_samples() {
    for side_before in [true, false] {
        let mut case = likely_case();
        for b in &mut case.measurements[0].affected {
            if (b.start < PUSH) == side_before {
                b.total = 2.0;
                b.degraded = 0.0;
            }
        }
        let verdict = case.judge_twice();
        assert_eq!(
            verdict.grade,
            Grade::NotEnoughData,
            "thin {}",
            if side_before { "before" } else { "after" }
        );
    }
}

#[test]
fn a_rise_of_exactly_the_minimum_counts() {
    let mut case = likely_case();
    case.measurements[0].history.clear();
    case.measurements[0].affected = buckets(0.0, 5.0, PUSH + 3600);
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::Magnitude), Outcome::Passed);
}

#[test]
fn degradation_only_while_settling_does_not_date_the_onset() {
    let mut case = likely_case();
    let m = &mut case.measurements[0];
    for b in m
        .affected
        .iter_mut()
        .filter(|b| b.start >= PUSH + 300 && b.start < PUSH + 1200)
    {
        b.degraded = 2.0;
    }
    let verdict = case.judge_twice();
    assert_eq!(outcome(&verdict, Test::Onset), Outcome::Failed);
}

#[test]
fn a_signal_error_is_stored_only_when_there_is_one() {
    let quiet = likely_case().judge(None);
    let stored = serde_json::to_value(&quiet).expect("serialized");
    assert!(stored["signals"][0].get("error").is_none());
    // Verdicts stored before the field existed still read.
    let read: Verdict = serde_json::from_value(stored).expect("read back");
    assert_eq!(read, quiet);
    let mut failed = likely_case();
    failed.measurements[0].error = Some("timeout".into());
    let stored = serde_json::to_value(failed.judge(None)).expect("serialized");
    assert_eq!(stored["signals"][0]["error"], "timeout");
}

/// One gateway's health: Mist counts it per device and ten-minute slice, a handful of samples an hour.
fn one_gateway(before: f64, after: f64) -> Vec<Bucket> {
    let mut out = Vec::new();
    let mut start = PUSH - 3600;
    while start < PUSH + 3600 {
        let degraded = if start < PUSH { before } else { after };
        out.push(Bucket {
            start,
            total: 1.0,
            degraded,
        });
        start += 600;
    }
    out
}

#[test]
fn a_lone_gateway_is_enough_traffic_for_its_own_health() {
    let scope = modified(
        "gatewaytemplates",
        doc! { "bgp_config": { "wan": { "neighbors": {} } } },
        doc! { "bgp_config": { "wan": { "neighbors": { "10.0.0.1": {} } } } },
    );
    let mut case = Case::new(scope);
    case.measurements
        .push(measurement(0, "gateway-health", one_gateway(0.0, 0.0)));
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::NoImpact);
    assert_eq!(outcome(&verdict, Test::EnoughTraffic), Outcome::Passed);
    // The same few samples of client minutes are still too few.
    let mut case = Case::new(wlan_access());
    case.measurements
        .push(measurement(0, "successful-connect", one_gateway(0.0, 0.0)));
    assert_eq!(case.judge(None).grade, Grade::NotEnoughData);
    assert_eq!(Thresholds::default().min_samples_of("wan-link-health"), 3.0);
    assert_eq!(Thresholds::default().min_samples_of("switch-stc"), 30.0);
}

fn port_down(mac: &str, port: Option<&str>) -> DeviceEvidence {
    DeviceEvidence {
        event_type: "SW_PORT_DOWN".into(),
        device_mac: mac.into(),
        at: PUSH + 60,
        port: port.map(str::to_string),
        ..Default::default()
    }
}

/// One switch whose port 1/1/11 was configured, as a device object.
fn switch_port() -> Vec<ScopeItem> {
    modified(
        "devices",
        doc! { "type": "switch", "mac": "34c515513120", "port_config": {} },
        doc! { "type": "switch", "mac": "34c515513120", "port_config": { "1/1/11": { "usage": "ap" } } },
    )
}

#[test]
fn a_port_going_down_counts_only_on_a_port_the_change_touched() {
    let judged = |event: DeviceEvidence| {
        let mut case = Case::new(switch_port());
        case.device_events.push(event);
        case.judge(None)
    };
    let hit = judged(port_down("34c515513120", Some("1/1/11")));
    assert_eq!(hit.grade, Grade::Likely);
    assert_eq!(hit.device_evidence[0].port.as_deref(), Some("1/1/11"));
    // Another port of the same switch, a port the event does not name, or the same port of another switch.
    for event in [
        port_down("34c515513120", Some("1/1/12")),
        port_down("34c515513120", None),
        port_down("34c515519999", Some("1/1/11")),
    ] {
        let verdict = judged(event);
        assert_eq!(verdict.grade, Grade::NotMonitored);
        assert!(verdict.device_evidence.is_empty());
    }
    // The switch itself dropping off is still held against the change, whatever its ports.
    let mut gone = port_down("34c515513120", None);
    gone.event_type = "SW_DISCONNECTED".into();
    assert_eq!(judged(gone).grade, Grade::Likely);
}

#[test]
fn a_change_to_every_port_does_not_answer_for_a_port_it_did_not_set() {
    // A port profile reaches every port that uses it, on every switch the template is pushed to: which ports those
    // are is not known, so a port going down there is seen and named, never held against the change.
    let profile = modified(
        "networktemplates",
        doc! { "port_usages": { "ap": { "mode": "trunk" } } },
        doc! { "port_usages": { "ap": { "mode": "access" } } },
    );
    for port in [Some("ge-0/0/7"), None] {
        let mut case = Case::new(profile.clone());
        case.device_events.push(port_down("5c5b35000002", port));
        let verdict = case.judge(None);
        assert_eq!(verdict.grade, Grade::NotMonitored);
        assert!(verdict.device_evidence.is_empty());
        assert_eq!(verdict.evidence_ended_at, None);
        let seen = &verdict.discounted_evidence[0];
        assert_eq!(
            (seen.item, seen.rule, seen.discount),
            (
                Some(0),
                Some(MatchRule::AnyPort),
                Some(Discount::PortNotChanged)
            )
        );
    }
    // Named ports next to a profile: the named port is held against the change, the others are not.
    let both = modified(
        "devices",
        doc! { "type": "switch", "mac": "34c515513120", "port_usages": { "ap": { "mode": "trunk" } } },
        doc! { "type": "switch", "mac": "34c515513120", "port_usages": { "ap": { "mode": "access" } },
        "port_config": { "1/1/11": { "usage": "ap" } } },
    );
    let mut case = Case::new(both);
    case.device_events
        .push(port_down("34c515513120", Some("1/1/20")));
    assert_eq!(case.judge(None).grade, Grade::NotMonitored);
    case.device_events
        .push(port_down("34c515513120", Some("1/1/11")));
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::Likely);
    assert_eq!(verdict.device_evidence.len(), 1);
    assert_eq!(
        verdict.device_evidence[0].rule,
        Some(MatchRule::ChangedPort)
    );
    assert_eq!(verdict.device_evidence[0].discount, None);
    assert_eq!(verdict.discounted_evidence.len(), 1);
}

#[test]
fn a_new_network_in_a_template_is_not_blamed_for_a_port_that_keeps_going_down() {
    // A network template gained a network nothing uses; one switch then reported two of its ports down seven times.
    let scope = modified(
        "networktemplates",
        doc! { "networks": { "vlan10": { "vlan_id": "10" } } },
        doc! { "networks": { "vlan10": { "vlan_id": "10" }, "test": { "vlan_id": "20", "subnet": "" } } },
    );
    assert!(scope[0].all_ports);
    let mut case = Case::new(scope);
    for (seconds, port) in [
        (833, "1/3/3"),
        (869, "1/3/3"),
        (1148, "1/3/2"),
        (1858, "1/3/3"),
    ] {
        let mut event = port_down("d4e053b1a800", Some(port));
        event.at = PUSH + seconds;
        case.device_events.push(event);
    }
    // The service level the change can move was measured and did not drop.
    case.measurements
        .push(measurement(0, "switch-stc", buckets(2.0, 0.0, case.now)));
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::NoImpact);
    assert!(verdict.device_evidence.is_empty());
    assert_eq!(verdict.discounted_evidence.len(), 4);
    assert!(
        verdict
            .discounted_evidence
            .iter()
            .all(|e| e.discount == Some(Discount::PortNotChanged))
    );
}

#[test]
fn an_event_the_device_was_already_reporting_before_the_push_is_not_evidence() {
    let mut case = Case::new(switch_port());
    case.device_events
        .push(port_down("34c515513120", Some("1/1/11")));
    assert_eq!(case.judge(None).grade, Grade::Likely);
    // The same port went down the evening before: it was flapping already.
    let mut before = port_down("34c515513120", Some("1/1/11.0"));
    before.at = PUSH - 40_000;
    case.prior_events.push(before);
    let verdict = case.judge(None);
    assert_eq!(verdict.grade, Grade::NotMonitored);
    assert!(verdict.device_evidence.is_empty());
    let seen = &verdict.discounted_evidence[0];
    assert_eq!(seen.rule, Some(MatchRule::ChangedPort));
    assert_eq!(seen.discount, Some(Discount::AlreadyHappening));
    // Another port, another switch or another kind of event before the push says nothing about this one.
    for (mac, port, kind) in [
        ("34c515513120", Some("1/1/12"), "SW_PORT_DOWN"),
        ("34c515519999", Some("1/1/11"), "SW_PORT_DOWN"),
        ("34c515513120", Some("1/1/11"), "SW_PORT_UP"),
    ] {
        let mut case = Case::new(switch_port());
        case.device_events
            .push(port_down("34c515513120", Some("1/1/11")));
        let mut before = port_down(mac, port);
        before.at = PUSH - 40_000;
        before.event_type = kind.into();
        case.prior_events.push(before);
        assert_eq!(case.judge(None).grade, Grade::Likely);
    }
    // The device as a whole: a switch that already dropped off the day before.
    let mut case = Case::new(switch_port());
    let mut gone = port_down("34c515513120", None);
    gone.event_type = "SW_DISCONNECTED".into();
    case.device_events.push(gone.clone());
    assert_eq!(
        case.judge(None).device_evidence[0].rule,
        Some(MatchRule::ReceivedPush)
    );
    gone.at = PUSH - 60;
    case.prior_events.push(gone);
    assert_eq!(case.judge(None).grade, Grade::NotMonitored);
}

#[test]
fn device_events_that_all_ended_say_when_the_outage_was_over() {
    let mut case = Case::new(switch_port());
    case.device_events
        .push(port_down("34c515513120", Some("1/1/11")));
    let open = case.judge(None);
    assert_eq!(open.device_evidence[0].ended_at, None);
    assert_eq!(open.evidence_ended_at, None);
    // The port came back up: on another port or another switch it would not answer this one.
    for (mac, port) in [("34c515513120", "1/1/12"), ("34c515519999", "1/1/11")] {
        let mut up = port_down(mac, Some(port));
        up.event_type = "SW_PORT_UP".into();
        up.at = PUSH + 200;
        case.device_events.push(up);
    }
    assert_eq!(case.judge(None).evidence_ended_at, None);
    let mut up = port_down("34c515513120", Some("1/1/11"));
    up.event_type = "SW_PORT_UP".into();
    up.at = PUSH + 300;
    case.device_events.push(up.clone());
    let over = case.judge(None);
    // Still what the change did, and over.
    assert_eq!(over.grade, Grade::Likely);
    assert_eq!(over.device_evidence[0].ended_at, Some(PUSH + 300));
    assert_eq!(over.evidence_ended_at, Some(PUSH + 300));
    // It went down again and stayed down: not over.
    let mut again = port_down("34c515513120", Some("1/1/11"));
    again.at = PUSH + 400;
    case.device_events.push(again);
    let verdict = case.judge(None);
    assert_eq!(verdict.device_evidence.len(), 2);
    assert_eq!(verdict.evidence_ended_at, None);
    // An event with no recovery of its own, such as a failed push, never ends.
    let mut failed = Case::new(switch_port());
    let mut event = port_down("34c515513120", None);
    event.event_type = "SW_CONFIG_FAILED".into();
    failed.device_events.push(event);
    failed.device_events.push(up);
    assert_eq!(failed.judge(None).evidence_ended_at, None);
}

#[test]
fn a_stored_verdict_is_weighed_again_from_the_events_it_kept() {
    use guardian_core::outage_verdict::reconsider;
    // As the older rules stored it: any port of a reached switch counted against a change to every port.
    let scope = modified(
        "networktemplates",
        doc! { "networks": {} },
        doc! { "networks": { "test": { "vlan_id": "20" } } },
    );
    let mut case = Case::new(scope.clone());
    case.measurements
        .push(measurement(0, "switch-stc", buckets(2.0, 0.0, case.now)));
    let mut stored = case.judge(None);
    assert_eq!(stored.grade, Grade::NoImpact);
    stored.grade = Grade::Likely;
    stored.device_evidence = vec![port_down("d4e053b1a800", Some("1/3/3"))];
    let again = reconsider(&stored, &scope, &[], &[], PUSH, case.now);
    assert_eq!(again.grade, Grade::NoImpact);
    assert_eq!(again.signals, stored.signals);
    assert!(again.device_evidence.is_empty());
    assert_eq!(
        again.discounted_evidence[0].discount,
        Some(Discount::PortNotChanged)
    );
    // Evidence on a port the change set stays; what the devices reported since tells whether it ended, and what
    // they reported before whether it was new.
    let scope = switch_port();
    let mut held = Case::new(scope.clone()).judge(None);
    held.grade = Grade::Likely;
    held.device_evidence = vec![port_down("34c515513120", Some("1/1/11"))];
    let again = reconsider(&held, &scope, &[], &[], PUSH, PUSH + 3600);
    assert_eq!(again.grade, Grade::Likely);
    assert_eq!(again.device_evidence[0].rule, Some(MatchRule::ChangedPort));
    let mut up = port_down("34c515513120", Some("1/1/11"));
    up.event_type = "SW_PORT_UP".into();
    up.at = PUSH + 500;
    // The stored event is among those received again: it is counted once.
    let received = [port_down("34c515513120", Some("1/1/11")), up];
    let again = reconsider(&held, &scope, &received, &[], PUSH, PUSH + 3600);
    assert_eq!(again.device_evidence.len(), 1);
    assert_eq!(again.evidence_ended_at, Some(PUSH + 500));
    let mut before = port_down("34c515513120", Some("1/1/11"));
    before.at = PUSH - 500;
    let again = reconsider(&held, &scope, &[], &[before], PUSH, PUSH + 3600);
    assert_eq!(again.grade, Grade::NotMonitored);
    // Another change at the site had lowered it to possibly: it stays lowered.
    held.grade = Grade::Possibly;
    held.overlapping = true;
    let again = reconsider(&held, &scope, &[], &[], PUSH, PUSH + 3600);
    assert_eq!(again.grade, Grade::Possibly);
    assert!(again.overlapping);
}

#[test]
fn a_disabled_port_going_down_is_not_evidence() {
    let scope = modified(
        "devices",
        doc! { "type": "switch", "mac": "34c515513120", "port_config": {
        "ge-0/0/5": { "usage": "ap" }, "ge-0/0/6": { "usage": "ap" } } },
        doc! { "type": "switch", "mac": "34c515513120", "port_config": {
        "ge-0/0/5": { "usage": "ap", "disabled": true }, "ge-0/0/6": { "usage": "iot" } } },
    );
    let mut case = Case::new(scope.clone());
    case.device_events
        .push(port_down("34c515513120", Some("ge-0/0/5")));
    assert!(case.judge(None).device_evidence.is_empty());
    let mut case = Case::new(scope);
    case.device_events
        .push(port_down("34c515513120", Some("ge-0/0/6")));
    assert_eq!(case.judge(None).grade, Grade::Likely);
}

#[test]
fn configured_port_names_match_ranges_lists_and_units() {
    use guardian_core::outage_verdict::port_matches;
    assert!(port_matches("ge-0/0/3", "ge-0/0/3"));
    assert!(port_matches("ge-0/0/3", "ge-0/0/3.0"));
    assert!(port_matches("ge-0/0/1-4", "ge-0/0/1"));
    assert!(port_matches("ge-0/0/1-4", "ge-0/0/4"));
    assert!(port_matches("ge-0/0/0, ge-0/0/8-10", "ge-0/0/9"));
    assert!(port_matches("1/1/11", "1/1/11"));
    assert!(!port_matches("ge-0/0/1-4", "ge-0/0/5"));
    assert!(!port_matches("ge-0/0/1-4", "ge-1/0/2"));
    assert!(!port_matches("ge-0/0/1-4", "xe-0/0/2"));
    assert!(!port_matches("ge-0/0/1", "ge-0/0/11"));
    assert!(!port_matches("1/1/11", "1/1/1"));
    assert!(!port_matches("ge-0/0/1-4", "ge-0/0/x"));
}

#[test]
fn evidence_stored_before_ports_were_recorded_still_reads() {
    let old: DeviceEvidence =
        serde_json::from_str(r#"{"event_type":"SW_PORT_DOWN","device_mac":"34c515513120","at":5}"#)
            .unwrap();
    assert_eq!(old.port, None);
    assert_eq!(
        serde_json::to_string(&old).unwrap(),
        r#"{"event_type":"SW_PORT_DOWN","device_mac":"34c515513120","at":5}"#
    );
}

#[test]
fn a_quiet_signal_cannot_mask_a_failed_read_but_hard_evidence_still_wins() {
    let mut case = Case::new(wlan_access());
    case.measurements.push(measurement(
        0,
        "time-to-connect",
        buckets(2.0, 2.0, case.now),
    ));
    case.measurements.push(SignalMeasurement {
        metric: "failed-to-connect".into(),
        error: Some("unavailable".into()),
        ..Default::default()
    });
    assert_eq!(case.judge(None).grade, Grade::NotEnoughData);
    case.device_events.push(DeviceEvidence {
        event_type: "AP_CONFIG_FAILED".into(),
        device_mac: "5c5b35000001".into(),
        at: case.now + 1,
        port: None,
        device_name: None,
        ..Default::default()
    });
    assert_eq!(case.judge(None).grade, Grade::NotEnoughData);
    case.now += 1;
    assert_eq!(case.judge(None).grade, Grade::Likely);
}

#[test]
fn recurring_busy_hour_is_not_an_outage_but_an_unusual_jump_is() {
    let mut case = likely_case();
    case.measurements[0].history = vec![0.31, 0.30, 0.29];
    assert_eq!(case.judge(None).grade, Grade::NoImpact);
    case.measurements[0].history = vec![0.04, 0.05, 0.03];
    assert_eq!(case.judge_twice().grade, Grade::Likely);
}

#[test]
fn invalid_historical_rates_do_not_count_towards_coverage() {
    let mut case = likely_case();
    case.measurements[0].history = vec![0.02, 0.03, f64::NAN, -0.1, 1.1];
    assert_eq!(
        outcome(&case.judge(None), Test::NormalBand),
        Outcome::NotMeasured
    );
}
