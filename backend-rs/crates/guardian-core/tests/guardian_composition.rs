//! What composition and the report do beyond the recorded Python cases (`golden.rs`): the device rows built from the
//! outage phase, and the report's outage sites, which have no Python equivalent.

use guardian_core::guardian::composition::{DeviceSeverity, Inputs, compose, device_rows};
use guardian_core::guardian::contracts::{
    AgentConclusion, Band, Conclusion, Confidence, Coverage, DeviceImpact, Evidence, ExpectedDevice,
};
use guardian_core::guardian::outage::OutageReplay;
use guardian_core::guardian::report::{ReportedRun, render_report};
use serde_json::{Value, json};

const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const OTHER: &str = "a1b2c3d4-0000-1111-2222-333344445555";

fn expected(mac: &str, site: &str) -> ExpectedDevice {
    ExpectedDevice {
        mac: mac.to_string(),
        site_id: site.to_string(),
        device_type: None,
    }
}

fn outage(sites: Value, impacted: Value) -> OutageReplay {
    serde_json::from_value(json!({"sites": sites, "impacted": impacted})).unwrap()
}

fn site(id: Option<&str>, peak: &str, current: &str) -> Value {
    json!({"site_id": id, "state": "final", "status": "satisfied", "peak": peak, "current": current})
}

fn row(mac: &str, site: &str, peak: Band, current: Band) -> DeviceSeverity {
    DeviceSeverity {
        mac: mac.to_string(),
        site_id: site.to_string(),
        name: String::new(),
        peak,
        current,
    }
}

#[test]
fn device_rows_come_from_expected_devices_and_outage_verdicts() {
    let replay = outage(
        json!([
            site(Some(SITE), "critical", "warning"),
            site(Some(OTHER), "warning", "critical"),
            site(None, "warning", "warning")
        ]),
        json!([
            ["000000000001", SITE, "critical"],
            ["000000000002", OTHER, "warning"],
            ["000000000003", SITE, "warning"],
            ["000000000001", OTHER, "warning"],
            [
                "000000000002",
                "b0b0b0b0-0000-1111-2222-333344445555",
                "warning"
            ],
            ["0000000000ff", SITE, "critical"],
            ["000000000004", null, "warning"]
        ]),
    );
    let rows = device_rows(
        &[
            expected("000000000001", SITE),
            expected("000000000002", OTHER),
            expected("000000000003", SITE),
            expected("000000000004", SITE),
            expected("000000000005", OTHER),
            expected("000000000001", OTHER),
        ],
        &replay,
    );
    assert_eq!(
        rows,
        [
            // The worst of its two sites, its current capped by each verdict's severity.
            row("000000000001", SITE, Band::Critical, Band::Warning),
            // A site whose current passes the verdict's severity is held to that severity, and a later naming at a
            // quiet site does not lower it.
            row("000000000002", OTHER, Band::Warning, Band::Warning),
            row("000000000003", SITE, Band::Warning, Band::Warning),
            // A device named with no site takes the unknown-site entry's current.
            row("000000000004", SITE, Band::Warning, Band::Warning),
            row("000000000005", OTHER, Band::None, Band::None),
        ]
    );
    let none = device_rows(&[expected("000000000009", SITE)], &OutageReplay::default());
    assert_eq!(none, [row("000000000009", SITE, Band::None, Band::None)]);
}

#[test]
fn a_device_a_rule_names_is_listed_from_its_expected_row() {
    let rows = device_rows(&[expected("000000000001", SITE)], &OutageReplay::default());
    let rule = Conclusion {
        peak: Band::Warning,
        current: Band::Info,
        impacted_devices: vec![
            DeviceImpact {
                mac: "000000000001".into(),
                severity: Band::Warning,
                evidence_ids: vec![],
            },
            DeviceImpact {
                mac: "0000000000aa".into(),
                severity: Band::Warning,
                evidence_ids: vec![],
            },
        ],
        ..Conclusion::default()
    };
    let rules = indexmap::IndexMap::from([("switch-port".to_string(), rule)]);
    let verdict = compose(
        Coverage::Complete,
        &Inputs {
            rules: Some(&rules),
            devices: &rows,
            ..Inputs::default()
        },
    )
    .unwrap();
    assert_eq!(verdict.impacted_devices.len(), 1);
    let device = &verdict.impacted_devices[0];
    assert_eq!(
        (device.site_id.as_str(), device.peak, device.current),
        (SITE, Band::Warning, Band::Info)
    );
    assert_eq!(verdict.sources, ["rule:switch-port"]);
    assert_eq!(
        verdict.gaps.last().unwrap().text,
        "1 impacted device named by a conclusion could not be listed: no site identifies them"
    );
    assert_eq!(
        verdict.summary,
        "Peak impact warning (coverage complete); current none; 1 impacted device."
    );
}

#[test]
fn a_gap_over_its_bound_is_cut_with_an_ellipsis() {
    let gaps = vec!["x".repeat(600)];
    let verdict = compose(
        Coverage::Partial,
        &Inputs {
            core_gaps: &gaps,
            ..Inputs::default()
        },
    )
    .unwrap();
    let text = &verdict.gaps[0].text;
    assert_eq!(text.chars().count(), 500);
    assert!(text.ends_with("x…"));
    assert_eq!(
        verdict.summary,
        "No service impact was established (coverage partial)."
    );
}

fn monitoring_item(id: &str, representation: &str, payload: Value) -> Value {
    json!({"id": id, "source": "monitoring", "kind": "service_health", "title": "Outage evaluation",
           "captured_at": "2026-09-16T05:11:35Z", "collection": "complete", "representation": representation,
           "payload": payload})
}

fn run(monitoring: Option<Value>, evidence: Vec<Value>) -> ReportedRun {
    let evidence: Vec<Evidence> = evidence
        .into_iter()
        .map(|item| serde_json::from_value(item).unwrap())
        .collect();
    serde_json::from_value(json!({
        "audit_id": "audit-1", "kind": "early", "attempt": 1, "state": "running",
        "started_at": "2026-09-16T04:41:35Z", "monitoring": monitoring, "evidence": evidence,
        "steps": [], "deadline_at": null,
    }))
    .unwrap()
}

#[test]
fn the_report_lists_the_outage_sites_and_counts_the_digest() {
    let monitoring = json!({"statuses": {"O1": {"status": "satisfied", "evidence_ids": ["E1"]}}});
    let report = render_report(&run(
        Some(monitoring.clone()),
        vec![
            monitoring_item("E1", "full", site(Some(SITE), "warning", "none")),
            monitoring_item(
                "E2",
                "digest",
                json!({"sites": {"satisfied:none": 3, "unsatisfied:warning": 2}}),
            ),
            monitoring_item("E3", "full", json!({"not": "a site"})),
            json!({"id": "E4", "source": "rule:dns", "kind": "service_health", "title": "t",
                   "captured_at": "2026-09-16T05:11:35Z", "collection": "complete", "representation": "full",
                   "payload": site(Some(OTHER), "none", "none")}),
        ],
    ));
    assert_eq!(report.sites.items.len(), 1);
    assert_eq!(report.sites.items[0].site_id.as_deref(), Some(SITE));
    // Five sites in the digest, and one item this backend did not write.
    assert_eq!((report.sites.omitted, report.sites.explanation), (6, None));
    let explained = |monitoring: Option<Value>, evidence: Vec<Value>| {
        render_report(&run(monitoring, evidence))
            .sites
            .explanation
            .unwrap()
    };
    assert_eq!(
        explained(None, vec![]),
        "No outage phase is recorded on this run."
    );
    assert_eq!(
        explained(Some(monitoring.clone()), vec![]),
        "The outage phase recorded no site while resolving 1 obligation(s)."
    );
    assert_eq!(
        explained(
            Some(monitoring),
            vec![monitoring_item(
                "E1",
                "digest",
                json!({"sites": {"a": 4, "b": "x"}})
            )]
        ),
        "The outage phase counted 4 site(s) in a digest and recorded none in full."
    );
    let report = render_report(&run(None, vec![]));
    assert_eq!(
        report.header_note.as_deref(),
        Some("This attempt composed no verdict: it is still running")
    );
}

fn agent(concluded: bool, peak: Option<Band>, current: Option<Band>) -> AgentConclusion {
    AgentConclusion {
        concluded,
        reason: (!concluded).then(|| "provider_error".to_string()),
        peak,
        current,
        confidence: concluded.then_some(Confidence::Medium),
        summary: String::new(),
        evidence_ids: vec!["E1".to_string()],
        findings: vec![],
        impacted_devices: vec![],
        gaps: vec![],
    }
}

fn health() -> Vec<Evidence> {
    vec![serde_json::from_value(monitoring_item("E1", "full", json!({}))).unwrap()]
}

#[test]
fn an_agent_that_sets_only_the_current_band_is_a_source() {
    let monitoring = Conclusion {
        peak: Band::Critical,
        current: Band::None,
        ..Conclusion::default()
    };
    let report = agent(true, Some(Band::Warning), Some(Band::Info));
    let evidence = health();
    let verdict = compose(
        Coverage::Complete,
        &Inputs {
            monitoring: Some(&monitoring),
            agent: Some(&report),
            evidence: &evidence,
            ..Inputs::default()
        },
    )
    .unwrap();
    assert_eq!(
        (verdict.peak, verdict.current),
        (Band::Critical, Band::Info)
    );
    assert_eq!(verdict.sources, ["monitoring", "agent"]);
    assert_eq!(verdict.confidence, Confidence::Low);
}

#[test]
fn an_agent_that_did_not_conclude_never_raises_confidence() {
    let report = agent(false, None, None);
    let evidence = health();
    let verdict = compose(
        Coverage::Complete,
        &Inputs {
            agent: Some(&report),
            evidence: &evidence,
            ..Inputs::default()
        },
    )
    .unwrap();
    assert_eq!(verdict.confidence, Confidence::Low);
    assert_eq!(
        verdict.gaps[0].text,
        "AI agent did not conclude: provider_error"
    );
}

#[test]
fn report_explanations_are_one_bounded_line() {
    let mut reported = run(None, vec![]);
    let mut stopped = agent(false, None, None);
    stopped.reason = Some("deadline   passed\u{a0}early".to_string());
    reported.agent = Some(stopped);
    assert_eq!(
        render_report(&reported).summary.ai_note.as_deref(),
        Some("The AI agent did not conclude: deadline passed early")
    );
    reported.failure_reason = Some(String::new());
    assert_eq!(
        render_report(&reported).header_note.as_deref(),
        Some("This attempt composed no verdict: it is still running")
    );
    let prefix = "This attempt composed no verdict: ";
    reported.failure_reason = Some("r".repeat(500 - prefix.len()));
    let note = render_report(&reported).header_note.unwrap();
    assert_eq!((note.chars().count(), note.ends_with('r')), (500, true));
    reported.failure_reason = Some("r".repeat(501 - prefix.len()));
    let note = render_report(&reported).header_note.unwrap();
    assert_eq!((note.chars().count(), note.ends_with("r…")), (500, true));
}
