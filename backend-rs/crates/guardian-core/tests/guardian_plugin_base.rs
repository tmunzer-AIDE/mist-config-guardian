//! The plug-in boundary: each phase of each plug-in isolated, and every way a plug-in can overstep it reported as one
//! bounded gap for that plug-in, in the words Python uses.

use guardian_core::guardian::change::{ChangeSet, ObjectChange, Scope, build_change_set};
use guardian_core::guardian::contracts::{
    Band, Conclusion, DeviceImpact, EvidenceKind, Exclusion, Finding, Obligation, ObligationKind,
    ObligationRole, ObligationStatus, RulePlan, Target,
};
use guardian_core::guardian::evidence::EvidenceRegistry;
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::plugins::base::{
    self, PlanTarget, PluginError, PluginPlan, RulePlugin, RuleReading, RuleRun,
};
use guardian_core::guardian::reader::{
    BoxFuture, Deadlines, Reader, ReaderSetup, RuleRead, RuleTransport, SiteAuthority,
    TransportError, evidence_windows,
};
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::sync::Mutex;

const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const NAMED: &str = "5c5b35000001";

type Plan = fn() -> Result<Option<PluginPlan>, PluginError>;
type Evaluate = fn(&PluginPlan, &[RuleReading]) -> Result<Conclusion, PluginError>;

#[derive(Clone, Copy)]
enum Collect {
    Nothing,
    /// One read, answered by the transport, or failing when the answer is a string.
    Read(&'static str),
    /// One read, then a failure.
    Fail,
}

struct Fake {
    id: &'static str,
    reads: i64,
    plan: Plan,
    collect: Collect,
    evaluate: Evaluate,
    seen: Mutex<Option<usize>>,
}

fn fake(id: &'static str, plan: Plan, collect: Collect, evaluate: Evaluate) -> Fake {
    Fake {
        id,
        reads: 1,
        plan,
        collect,
        evaluate,
        seen: Mutex::new(None),
    }
}

impl RulePlugin for Fake {
    fn id(&self) -> &'static str {
        self.id
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn max_reads(&self) -> i64 {
        self.reads
    }

    fn agent_hint(&self) -> &'static str {
        "hint"
    }

    fn plan(
        &self,
        _change: &ChangeSet,
        _devices: &[guardian_core::guardian::contracts::ExpectedDevice],
    ) -> Result<Option<PluginPlan>, PluginError> {
        (self.plan)().map(|plan| {
            plan.map(|mut plan| {
                for item in &mut plan.rule.obligations {
                    if item.owner == "self" {
                        item.owner = self.id.to_string();
                    }
                }
                plan
            })
        })
    }

    fn collect<'a, 'r: 'a>(
        &'a self,
        _plan: &'a PluginPlan,
        reader: &'a mut Reader<'r>,
    ) -> BoxFuture<'a, Result<Vec<RuleReading>, PluginError>> {
        Box::pin(async move {
            let request = RuleRead {
                plugin: self.id.to_string(),
                title: "Devices".into(),
                kind: EvidenceKind::ServiceHealth,
                path: format!("/api/v1/sites/{SITE}/stats/devices"),
                params: IndexMap::new(),
                site_id: Some(SITE.into()),
                device_macs: Vec::new(),
                window: None,
                omit_fields: Vec::new(),
                org_neutral: false,
            };
            match self.collect {
                Collect::Nothing => Ok(Vec::new()),
                Collect::Read(_) => Ok(vec![base::read(reader, request).await?]),
                Collect::Fail => {
                    base::read(reader, request).await?;
                    Err(PluginError("boom".into()))
                }
            }
        })
    }

    fn evaluate(
        &self,
        plan: &PluginPlan,
        readings: &[RuleReading],
    ) -> Result<Conclusion, PluginError> {
        *self.seen.lock().unwrap() = Some(readings.len());
        (self.evaluate)(plan, readings)
    }
}

struct Answer(Mutex<Vec<Value>>);

impl RuleTransport for &Answer {
    fn fetch<'a>(
        &'a self,
        _path: &'a str,
        _params: &'a IndexMap<String, String>,
        _timeout: f64,
        _max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        let answer = self.0.lock().unwrap().remove(0);
        let outcome = match answer {
            Value::String(text) => Err(TransportError(text)),
            other => Ok(other),
        };
        Box::pin(std::future::ready(outcome))
    }
}

/// A change with one atom, `A1`, which changed the path `enabled`.
fn change() -> ChangeSet {
    let document =
        |value: Value| guardian_core::capture::json_to_bson(value.as_object().unwrap()).unwrap();
    build_change_set(vec![ObjectChange {
        logical_object_id: "lo1".into(),
        scope: Scope::Site,
        object_type: "wlans".into(),
        name: "Corp".into(),
        version: 1,
        before: document(json!({"enabled": true})),
        after: document(json!({"enabled": false})),
        site_id: Some(SITE.into()),
        device_mac: None,
        mist_id: None,
    }])
    .unwrap()
}

fn obligation(owner: &str, change_ref: Option<&str>, path: &[&str]) -> Obligation {
    Obligation {
        id: "O1".into(),
        owner: owner.into(),
        change_ref: change_ref.map(str::to_string),
        paths: vec![path.iter().map(|s| s.to_string()).collect()],
        role: ObligationRole::Observation,
        kind: ObligationKind::Rule,
        target: Target {
            device_mac: Some(NAMED.into()),
            site_id: Some(SITE.into()),
            ..Target::default()
        },
        metric: None,
        empty_policy: None,
    }
}

fn plan_of(obligations: Vec<Obligation>) -> Result<Option<PluginPlan>, PluginError> {
    Ok(Some(PluginPlan {
        rule: RulePlan {
            obligations: base::numbered(obligations),
            ..RulePlan::default()
        },
        gaps: Vec::new(),
        target: PlanTarget::Rule,
    }))
}

fn own_plan() -> Result<Option<PluginPlan>, PluginError> {
    plan_of(vec![obligation("self", Some("A1"), &["enabled"])])
}

fn quiet(_plan: &PluginPlan, _readings: &[RuleReading]) -> Result<Conclusion, PluginError> {
    Ok(Conclusion::default())
}

/// Every own obligation satisfied by every reading, with a finding and the named device.
fn cite_all(plan: &PluginPlan, readings: &[RuleReading]) -> Result<Conclusion, PluginError> {
    let cited: Vec<String> = readings.iter().map(|r| r.id().to_string()).collect();
    Ok(Conclusion {
        statuses: base::obligation_ids(&plan.rule)
            .into_iter()
            .map(|id| (id, ObligationStatus::satisfied(cited.clone())))
            .collect(),
        peak: Band::Warning,
        current: Band::Warning,
        findings: vec![Finding {
            text: "found".into(),
            severity: Band::Warning,
            evidence_ids: cited.clone(),
        }],
        impacted_devices: vec![DeviceImpact {
            mac: NAMED.into(),
            severity: Band::Warning,
            evidence_ids: cited,
        }],
        gaps: vec!["own gap".into()],
    })
}

fn run_with(plugins: &[&dyn RulePlugin], answers: Vec<Value>) -> RuleRun {
    let answer = Answer(Mutex::new(answers));
    let mut registry = EvidenceRegistry::new();
    let changed_at = Moment::parse("2026-09-16T04:41:35Z").unwrap();
    let mut reader = Reader::new(
        ReaderSetup {
            org_id: "4ac1dcf4-9d8b-7211-65c4-057819f0862b".into(),
            authority: SiteAuthority {
                site_ids: [SITE.to_string()].into_iter().collect(),
                org_wide: false,
            },
            windows: evidence_windows(changed_at, changed_at),
            deadlines: Deadlines {
                rule: 1000.0,
                agent: 1000.0,
            },
            rule_allowances: base::rule_allowances(plugins).unwrap(),
            mcp: None,
            rules: Some(Box::new(&answer) as Box<dyn RuleTransport>),
            clock: Box::new(|| 0.0),
            secrets: Vec::new(),
        },
        &mut registry,
    );
    let change = change();
    let mut future = std::pin::pin!(base::run_rules(plugins, &change, &[], &mut reader));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(run) => run,
        std::task::Poll::Pending => panic!("a scripted transport never waits"),
    }
}

fn run_one(plugin: &Fake) -> RuleRun {
    let answers = match plugin.collect {
        Collect::Nothing => Vec::new(),
        Collect::Read(text) if !text.is_empty() => vec![json!(text)],
        _ => vec![json!({"results": [{"mac": NAMED}]})],
    };
    run_with(&[plugin as &dyn RulePlugin], answers)
}

fn gaps(run: &RuleRun, id: &str) -> Vec<String> {
    run.conclusions[id].gaps.clone()
}

#[test]
fn allowances_stay_within_the_attempt_budget() {
    let mut a = fake("alpha", own_plan, Collect::Nothing, quiet);
    let mut b = fake("beta", own_plan, Collect::Nothing, quiet);
    a.reads = 4;
    b.reads = 4;
    assert_eq!(
        base::rule_allowances(&[&a as &dyn RulePlugin, &b])
            .unwrap()
            .values()
            .sum::<i64>(),
        8
    );
    b.reads = 5;
    assert_eq!(
        base::rule_allowances(&[&a as &dyn RulePlugin, &b])
            .unwrap_err()
            .0,
        "The plug-ins declare 9 reads, above the attempt's 8"
    );
}

#[test]
fn plug_ins_run_in_id_order_and_a_quiet_one_leaves_no_conclusion() {
    let a = fake("alpha", own_plan, Collect::Nothing, quiet);
    let b = fake("beta", own_plan, Collect::Nothing, quiet);
    let c = fake("gamma", || Ok(None), Collect::Nothing, quiet);
    let run = run_with(&[&c as &dyn RulePlugin, &b, &a], Vec::new());
    assert_eq!(run.plans.keys().collect::<Vec<_>>(), ["alpha", "beta"]);
    assert_eq!(
        run.conclusions.keys().collect::<Vec<_>>(),
        ["alpha", "beta"]
    );
    assert_eq!(run.evidence.keys().collect::<Vec<_>>(), ["alpha", "beta"]);
    assert!(c.seen.lock().unwrap().is_none());
}

#[test]
fn a_kept_conclusion_carries_its_evidence_and_gaps() {
    let a = fake("alpha", own_plan, Collect::Read(""), cite_all);
    let run = run_one(&a);
    assert_eq!(gaps(&run, "alpha"), ["own gap"]);
    assert_eq!(run.conclusions["alpha"].statuses.len(), 1);
    assert_eq!(run.evidence["alpha"].len(), 1);
    assert_eq!(run.conclusions["alpha"].impacted_devices[0].mac, NAMED);
}

#[test]
fn planning_failures_are_one_gap_and_no_plan() {
    let cases: [(Plan, &str); 6] = [
        (
            || Err(PluginError("nope".into())),
            "alpha planning failed: nope",
        ),
        (
            || plan_of(vec![obligation("beta", Some("A1"), &["enabled"])]),
            "alpha planning failed: alpha planned an item owned by beta",
        ),
        (
            || plan_of(vec![obligation("self", Some("A9"), &["enabled"])]),
            "alpha planning failed: alpha refers to A9, which is not an atom of this change",
        ),
        (
            || plan_of(vec![obligation("self", Some("A1"), &["ssid"])]),
            "alpha planning failed: alpha claims ssid, which A1 did not change",
        ),
        (
            || plan_of(vec![obligation("self", Some("A1"), &["enabled", "deeper"])]),
            "alpha planning failed: alpha claims enabled.deeper, which A1 did not change",
        ),
        (
            || {
                let mut plan = own_plan()?.unwrap();
                plan.rule.exclusions.push(Exclusion {
                    owner: "alpha".into(),
                    change_ref: "A1".into(),
                    paths: vec![vec!["ssid".into()]],
                    target: Target::default(),
                    reason: "not mine".into(),
                });
                Ok(Some(plan))
            },
            "alpha planning failed: alpha claims ssid, which A1 did not change",
        ),
    ];
    for (plan, gap) in cases {
        let a = fake("alpha", plan, Collect::Nothing, quiet);
        let run = run_one(&a);
        assert!(run.plans.is_empty(), "{gap}");
        assert!(run.evidence.is_empty(), "{gap}");
        assert_eq!(gaps(&run, "alpha"), [gap]);
        assert!(run.conclusions["alpha"].statuses.is_empty());
    }
    // A plan that breaks its own contract is refused the same way.
    let a = fake(
        "alpha",
        || {
            let mut plan = own_plan()?.unwrap();
            plan.rule.obligations[0].id = "not an id".into();
            Ok(Some(plan))
        },
        Collect::Nothing,
        quiet,
    );
    let run = run_one(&a);
    assert!(run.plans.is_empty());
    assert!(gaps(&run, "alpha")[0].starts_with("alpha planning failed: "));
}

#[test]
fn a_failed_collection_is_still_evaluated_with_no_readings() {
    let a = fake("alpha", own_plan, Collect::Fail, quiet);
    let run = run_one(&a);
    assert_eq!(gaps(&run, "alpha"), ["alpha collection failed: boom"]);
    assert_eq!(*a.seen.lock().unwrap(), Some(0));
    assert!(run.evidence["alpha"].is_empty());
    assert!(run.plans.contains_key("alpha"));
    // The collection gap comes before the plug-in's own, and all of them stay within the cap.
    let a = fake("alpha", own_plan, Collect::Fail, |_, _| {
        Ok(Conclusion {
            gaps: (1..=10).map(|n| format!("gap {n}")).collect(),
            ..Conclusion::default()
        })
    });
    let run = run_one(&a);
    let made = gaps(&run, "alpha");
    assert_eq!(made.len(), 8);
    assert_eq!(made[0], "alpha collection failed: boom");
    assert_eq!(made[7], "gap 7");
}

#[test]
fn evaluation_failures_are_one_gap_and_an_empty_conclusion() {
    let cases: [(Evaluate, &str); 5] = [
        (
            |_, _| Err(PluginError("bad".into())),
            "alpha evaluation failed: bad",
        ),
        (
            |_, _| {
                Ok(Conclusion {
                    statuses: [("O9".to_string(), ObligationStatus::satisfied(Vec::new()))]
                        .into_iter()
                        .collect(),
                    ..Conclusion::default()
                })
            },
            "alpha evaluation failed: alpha reported a status for an obligation it does not own",
        ),
        (
            |_, _| {
                Ok(Conclusion {
                    findings: vec![Finding {
                        text: "x".into(),
                        severity: Band::None,
                        evidence_ids: vec!["E9".into()],
                    }],
                    ..Conclusion::default()
                })
            },
            "alpha evaluation failed: alpha cited evidence it did not collect, or evidence that failed to collect",
        ),
        (
            |_, readings| {
                Ok(Conclusion {
                    peak: Band::Warning,
                    impacted_devices: vec![DeviceImpact {
                        mac: "5c5b35000009".into(),
                        severity: Band::Warning,
                        evidence_ids: readings.iter().map(|r| r.id().to_string()).collect(),
                    }],
                    ..Conclusion::default()
                })
            },
            "alpha evaluation failed: alpha reported 5c5b35000009, which the evidence it cites does not name",
        ),
        (
            |_, _| {
                Ok(Conclusion {
                    statuses: [(
                        "O1".to_string(),
                        ObligationStatus::satisfied(vec!["E1".into()]),
                    )]
                    .into_iter()
                    .collect(),
                    ..Conclusion::default()
                })
            },
            "",
        ),
    ];
    for (evaluate, gap) in cases {
        let a = fake("alpha", own_plan, Collect::Read(""), evaluate);
        let run = run_one(&a);
        if gap.is_empty() {
            assert!(gaps(&run, "alpha").is_empty());
            continue;
        }
        assert_eq!(gaps(&run, "alpha"), [gap]);
        assert!(run.conclusions["alpha"].statuses.is_empty());
        assert!(run.conclusions["alpha"].findings.is_empty());
        assert_eq!(run.evidence["alpha"].len(), 1);
    }
    // Citing a read that failed to collect, or a device listed by no evidence at all.
    let a = fake("alpha", own_plan, Collect::Read("down"), cite_all);
    let run = run_one(&a);
    assert_eq!(
        gaps(&run, "alpha"),
        [
            "alpha evaluation failed: alpha cited evidence it did not collect, or evidence that failed to collect"
        ]
    );
    let a = fake("alpha", own_plan, Collect::Nothing, |_, _| {
        Ok(Conclusion {
            peak: Band::Warning,
            impacted_devices: vec![DeviceImpact {
                mac: NAMED.into(),
                severity: Band::Warning,
                evidence_ids: Vec::new(),
            }],
            ..Conclusion::default()
        })
    });
    assert_eq!(
        gaps(&run_one(&a), "alpha"),
        [format!(
            "alpha evaluation failed: alpha reported {NAMED}, which the evidence it cites does not name"
        )]
    );
    // A status for a monitoring obligation is not the plug-in's to report.
    let a = fake(
        "alpha",
        || {
            let mut plan = own_plan()?.unwrap();
            plan.rule.obligations[0].kind = ObligationKind::Monitoring;
            plan.rule.obligations[0].metric = Some("ap-health".into());
            plan.rule.obligations[0].empty_policy =
                Some(guardian_core::guardian::contracts::EmptyPolicy::Incomplete);
            Ok(Some(plan))
        },
        Collect::Nothing,
        |_, _| {
            Ok(Conclusion {
                statuses: [("O1".to_string(), ObligationStatus::satisfied(Vec::new()))]
                    .into_iter()
                    .collect(),
                ..Conclusion::default()
            })
        },
    );
    assert_eq!(
        gaps(&run_one(&a), "alpha"),
        ["alpha evaluation failed: alpha reported a status for an obligation it does not own"]
    );
    // A conclusion that breaks its own contract.
    let a = fake("alpha", own_plan, Collect::Read(""), |_, readings| {
        let mut conclusion = cite_all(&own_plan()?.unwrap(), readings)?;
        conclusion.peak = Band::None;
        conclusion.current = Band::None;
        Ok(conclusion)
    });
    assert!(gaps(&run_one(&a), "alpha")[0].starts_with("alpha evaluation failed: "));
}

#[test]
fn shared_helpers_round_and_bound_like_python() {
    use guardian_core::guardian::contracts::EvidenceWindow;
    let window = |start: i64, end: i64| EvidenceWindow {
        start: Moment::from_micros(start),
        end: Moment::from_micros(end),
    };
    // `timedelta / 2` rounds half to even at the microsecond.
    assert_eq!(base::changed_at(&window(0, 3)).micros(), 2);
    assert_eq!(base::changed_at(&window(0, 5)).micros(), 2);
    assert_eq!(base::changed_at(&window(10, 14)).micros(), 12);
    assert_eq!(base::text(&"a".repeat(500)), "a".repeat(500));
    assert_eq!(
        base::text(&"a".repeat(501)),
        format!("{}…", "a".repeat(499))
    );
    assert_eq!(base::identifier(&"i".repeat(130)).len(), 128);
    // `datetime.fromtimestamp` rounds half to even, and refuses years outside 1 to 9999.
    assert_eq!(base::moment_from_seconds(0.0000005).unwrap().micros(), 0);
    assert_eq!(base::moment_from_seconds(0.0000015).unwrap().micros(), 2);
    assert_eq!(base::moment_from_seconds(-0.25).unwrap().micros(), -250_000);
    assert!(base::moment_from_seconds(253_402_300_799.0).is_some());
    assert!(base::moment_from_seconds(253_402_300_800.0).is_none());
    assert!(base::moment_from_seconds(-62_135_596_801.0).is_none());
    assert!(base::moment_from_seconds(f64::NAN).is_none());
    let mut plan = own_plan().unwrap().unwrap().rule;
    let mut monitoring = plan.obligations[0].clone();
    monitoring.id = "O2".into();
    monitoring.kind = ObligationKind::Monitoring;
    plan.obligations.push(monitoring);
    assert_eq!(base::obligation_ids(&plan), ["O1"]);
}
