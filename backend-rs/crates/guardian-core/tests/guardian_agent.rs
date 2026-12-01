//! The agent loop's rules, each stated once against a scripted model and a scripted MCP transport. The recorded
//! Python runs (`golden.rs`) cover the same loop broadly; these pin the exact texts, orders and bounds.

use guardian_core::guardian::agent::{
    AgentBounds, AgentInputs, AgentRejection, AgentRun, DROPPED_TOOL, HINTS_BUDGET, ModelClient,
    ModelError, NO_CAPABILITY, NO_MCP_ENDPOINT, NO_RUNTIME, SYSTEM_PROMPT, availability,
    build_prompt, run_agent, skipped, tools_view,
};
use guardian_core::guardian::contracts::{
    Band, Confidence, Coverage, Evidence, EvidenceCollection, EvidenceKind, EvidenceRepresentation,
    EvidenceScope,
};
use guardian_core::guardian::evidence::{Bounded, EvidenceRegistry, PROMPT_CAP};
use guardian_core::guardian::ledger::DeterministicView;
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::reader::{
    BoxFuture, Deadlines, McpTransport, ReadWindows, Reader, ReaderSetup, SiteAuthority,
    ToolCatalogue, TransportError, evidence_windows,
};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const ORG: &str = "4ac1dcf4-9d8b-7211-65c4-057819f0862b";
const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const MAC: &str = "aabbccddeeff";
const SECRET: &str = "s3cr3t-T0KEN-value";

fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a scripted transport never waits"),
    }
}

fn tool(name: &str, discriminator: &str) -> Value {
    json!({"name": name, "annotations": {"readOnlyHint": true}, "inputSchema": {"type": "object", "properties": {
        discriminator: {"type": "string"}, "org_id": {"type": "string"}, "site_id": {"type": "string"},
        "start_time": {"type": "string"}, "end_time": {"type": "string"}, "filters": {"type": "object"},
    }}})
}

fn catalogue() -> Value {
    json!({"tools": [tool("search_mist_data", "search_type"), tool("get_mist_stats", "stats_type")]})
}

/// The MCP side: what it lists, what every call answers, and what it was asked.
struct Mcp {
    tools: Value,
    answer: Value,
    requests: Mutex<Vec<Value>>,
}

struct Scripted<'a>(&'a Mcp);

impl McpTransport for Scripted<'_> {
    fn list_tools(&self, _: f64, _: usize) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.0.requests.lock().unwrap().push(json!("list_tools"));
        Box::pin(std::future::ready(Ok(self.0.tools.clone())))
    }

    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: &'a Map<String, Value>,
        _: f64,
        _: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.0
            .requests
            .lock()
            .unwrap()
            .push(json!([name, arguments]));
        Box::pin(std::future::ready(Ok(self.0.answer.clone())))
    }
}

/// The model: one scripted answer per turn, `Err` being a provider failure, and every user prompt it saw.
/// Answers still to give, and the prompts seen so far.
type Turns = (VecDeque<Result<String, String>>, Vec<String>);

struct Model(Mutex<Turns>);

impl Model {
    fn new(answers: Vec<Result<String, String>>) -> Self {
        Self(Mutex::new((answers.into(), Vec::new())))
    }

    fn prompts(&self) -> Vec<String> {
        self.0.lock().unwrap().1.clone()
    }
}

impl ModelClient for Model {
    fn complete<'a>(
        &'a self,
        _: &'a str,
        user: &'a str,
    ) -> BoxFuture<'a, Result<String, ModelError>> {
        let mut state = self.0.lock().unwrap();
        state.1.push(user.to_string());
        let answer = state
            .0
            .pop_front()
            .expect("a scripted answer")
            .map_err(ModelError);
        Box::pin(std::future::ready(answer))
    }
}

fn windows() -> ReadWindows {
    let changed_at = Moment::parse("2026-09-16T04:41:35Z").unwrap();
    evidence_windows(changed_at, Moment::parse("2026-09-16T05:41:35Z").unwrap())
}

fn evidence(
    registry: &mut EvidenceRegistry,
    source: &str,
    kind: EvidenceKind,
    collection: EvidenceCollection,
    payload: Value,
) -> String {
    let id = registry.reserve(source).unwrap();
    let detail = if collection == EvidenceCollection::Error {
        "The read failed."
    } else {
        ""
    };
    registry
        .record(Evidence {
            id: id.clone(),
            source: source.to_string(),
            kind,
            title: "seeded".to_string(),
            captured_at: windows().as_of,
            window: None,
            scope: EvidenceScope::default(),
            collection,
            representation: EvidenceRepresentation::Full,
            payload: payload.as_object().unwrap().clone(),
            detail: detail.to_string(),
        })
        .unwrap();
    id
}

fn health(registry: &mut EvidenceRegistry) -> String {
    evidence(
        registry,
        "monitoring",
        EvidenceKind::ServiceHealth,
        EvidenceCollection::Complete,
        json!({"rows": [{"mac": "AA:BB:CC:DD:EE:FF"}]}),
    )
}

fn inputs(coverage: Coverage) -> AgentInputs {
    AgentInputs {
        change: Bounded::default(),
        deterministic: DeterministicView {
            coverage,
            unsatisfied: Bounded::default(),
        },
        hints: IndexMap::new(),
    }
}

/// What one scripted run is given besides the model's answers.
struct Setup {
    registry: EvidenceRegistry,
    inputs: AgentInputs,
    mcp: Mcp,
    deadline: f64,
    reader_deadline: f64,
    catalogue_budget: i64,
    secrets: Vec<String>,
}

impl Setup {
    fn new() -> Self {
        Self {
            registry: EvidenceRegistry::new(),
            inputs: inputs(Coverage::Complete),
            mcp: Mcp {
                tools: catalogue(),
                answer: json!({"structuredContent": {"results": [{"mac": MAC}]}}),
                requests: Mutex::new(Vec::new()),
            },
            deadline: 1_000.0,
            reader_deadline: 1_000.0,
            catalogue_budget: 8_000,
            secrets: vec![SECRET.to_string()],
        }
    }

    /// Run the agent with a clock that advances one second per reading.
    fn run(&mut self, model: Option<&Model>) -> AgentRun {
        let now = Arc::new(Mutex::new(0.0_f64));
        let reader_now = Arc::clone(&now);
        let mut reader = Reader::new(
            ReaderSetup {
                org_id: ORG.to_string(),
                authority: SiteAuthority {
                    site_ids: [SITE.to_string()].into_iter().collect(),
                    org_wide: false,
                },
                windows: windows(),
                deadlines: Deadlines {
                    rule: 100.0,
                    agent: self.reader_deadline,
                },
                rule_allowances: IndexMap::new(),
                mcp: Some(Box::new(Scripted(&self.mcp))),
                rules: None,
                clock: Box::new(move || *reader_now.lock().unwrap()),
                secrets: self.secrets.clone(),
            },
            &mut self.registry,
        );
        let clock = move || {
            let mut now = now.lock().unwrap();
            *now += 1.0;
            *now
        };
        let bounds = AgentBounds {
            deadline: self.deadline,
            clock: &clock,
            secrets: &self.secrets,
            catalogue_budget: self.catalogue_budget,
        };
        ready(run_agent(
            model.map(|model| model as &dyn ModelClient),
            &mut reader,
            &self.inputs,
            &bounds,
        ))
    }

    fn requests(&self) -> Vec<Value> {
        self.mcp.requests.lock().unwrap().clone()
    }
}

fn answer(value: Value) -> Result<String, String> {
    Ok(value.to_string())
}

fn report(peak: &str, current: &str, evidence: &[&str]) -> Value {
    json!({"action": "report", "peak_impact": peak, "current_impact": current, "confidence": "low",
           "summary": "Clients lost service.", "evidence": evidence})
}

fn search() -> Value {
    let (start, end) = windows().epochs(guardian_core::guardian::reader::WindowName::After);
    json!({"action": "call", "tool": "search_mist_data", "arguments": {
        "search_type": "wireless_clients", "site_id": SITE, "start_time": start, "end_time": end}})
}

fn feedback(prompt: &str) -> &str {
    prompt.split("\n## feedback\n").nth(1).unwrap_or("")
}

#[test]
fn availability_names_the_first_missing_piece() {
    assert_eq!(availability(false, false, false), Some(NO_RUNTIME));
    assert_eq!(availability(true, false, false), Some(NO_MCP_ENDPOINT));
    assert_eq!(availability(true, true, false), Some(NO_CAPABILITY));
    assert_eq!(availability(true, true, true), None);
    let skip = skipped(&"why ".repeat(100), &["".into(), " a\ngap ".into()]);
    assert!(!skip.concluded && skip.reason.as_ref().unwrap().chars().count() <= 300);
    assert_eq!(skip.gaps, ["a gap"]);
}

#[test]
fn without_a_client_nothing_is_asked() {
    let mut setup = Setup::new();
    let run = setup.run(None);
    assert_eq!(run.conclusion, skipped(NO_RUNTIME, &[]));
    assert!(run.steps.is_empty() && run.turns == 0 && setup.requests().is_empty());
}

#[test]
fn an_accepted_report_is_redacted_and_normalized() {
    let mut setup = Setup::new();
    let e1 = health(&mut setup.registry);
    let mut action = report("warning", "info", &[&e1]);
    action["confidence"] = json!("medium");
    action["summary"] = json!(format!(" Lost\nservice {SECRET} "));
    action["findings"] = json!([{"text": "AP down", "impact": "warning", "evidence": [e1]},
                                {"text": "  ", "impact": "info"}]);
    action["impacted_devices"] =
        json!([{"mac": "AA-BB-CC-DD-EE-FF", "impact": "info", "evidence": [e1]}]);
    action["gaps"] = json!(["  first  ", ""]);
    let model = Model::new(vec![answer(action)]);
    let run = setup.run(Some(&model));
    let conclusion = serde_json::to_value(&run.conclusion).unwrap();
    assert_eq!(
        conclusion,
        json!({"concluded": true, "reason": null, "peak": "warning", "current": "info", "confidence": "medium",
               "summary": "Lost service [redacted]", "evidence_ids": ["E1"],
               "findings": [{"text": "AP down", "severity": "warning", "evidence_ids": ["E1"]}],
               "impacted_devices": [{"mac": MAC, "severity": "info", "evidence_ids": ["E1"]}],
               "gaps": ["first"]})
    );
    assert_eq!(run.turns, 1);
    let step = &run.steps[0];
    assert_eq!(
        (step.rejection, step.tool.as_deref(), step.detail.as_str()),
        (None, None, "")
    );
    assert_eq!(step.visible_evidence_ids, ["E1"]);
    assert_eq!(
        step.prompt_size as usize,
        SYSTEM_PROMPT.len() + model.prompts()[0].len()
    );
    assert!(!step.output.contains(SECRET));
}

#[test]
fn reports_are_checked_in_order_and_each_rejection_is_fed_back() {
    let mut setup = Setup::new();
    setup.inputs = inputs(Coverage::Partial);
    let e1 = health(&mut setup.registry);
    let e2 = evidence(
        &mut setup.registry,
        "rule:dns",
        EvidenceKind::ServiceHealth,
        EvidenceCollection::Error,
        json!({}),
    );
    let e3 = evidence(
        &mut setup.registry,
        "deployment",
        EvidenceKind::Deployment,
        EvidenceCollection::Complete,
        json!({"device": "001122334455"}),
    );
    let mut device_high = report("info", "info", &["E9"]);
    device_high["impacted_devices"] = json!([{"mac": MAC, "impact": "warning"}]);
    let mut error_cited = report("info", "info", &[&e1]);
    error_cited["findings"] = json!([{"text": "t", "impact": "info", "evidence": [e2]}]);
    let mut uncited = report("warning", "info", &[&e1]);
    uncited["findings"] = json!([{"text": "t", "impact": "critical"}]);
    let mut unnamed = report("warning", "info", &[&e1]);
    unnamed["impacted_devices"] =
        json!([{"mac": "001122334455", "impact": "info", "evidence": [e1]}]);
    let mut bad_mac = report("warning", "info", &[&e1]);
    bad_mac["impacted_devices"] = json!([{"mac": "not-a-mac", "impact": "info", "evidence": [e1]}]);
    let model = Model::new(vec![
        answer(report("info", "warning", &["E9"])),
        answer(device_high),
        answer(report("info", "info", &["E9"])),
        answer(error_cited),
        answer(report("none", "none", &[&e1])),
        answer(report("warning", "info", &[&e3])),
        answer(uncited),
        answer(unnamed),
        answer(bad_mac),
        answer(report("info", "info", &[&e3])),
    ]);
    let run = setup.run(Some(&model));
    let expected = [
        (
            AgentRejection::SeverityOrder,
            "current_impact warning is above peak_impact info.",
        ),
        (
            AgentRejection::SeverityOrder,
            "Impacted device 1 is above peak_impact info.",
        ),
        (
            AgentRejection::CitationInvalid,
            "The report cites E9: no evidence carries that id.",
        ),
        (
            AgentRejection::CitationInvalid,
            "The finding 1 cites E2: that read failed, so it is not citable.",
        ),
        (
            AgentRejection::CoverageRequired,
            "Deterministic coverage is partial, so peak_impact none is not open.",
        ),
        (
            AgentRejection::CitationRequired,
            "That claim needs at least one cited service_health evidence item.",
        ),
        (
            AgentRejection::CitationRequired,
            "Finding 1 is critical and cites nothing.",
        ),
        (
            AgentRejection::DeviceNotInEvidence,
            "Impacted device 1 is not named by the evidence it cites.",
        ),
        (
            AgentRejection::DeviceNotInEvidence,
            "Impacted device 1 is not named by the evidence it cites.",
        ),
    ];
    let prompts = model.prompts();
    for (index, (rejection, detail)) in expected.iter().enumerate() {
        let step = &run.steps[index];
        assert_eq!(
            (step.rejection, step.detail.as_str()),
            (Some(*rejection), *detail)
        );
        let told = format!("Action rejected ({}): {detail}", rejection.as_str());
        assert_eq!(feedback(&prompts[index + 1]), told);
    }
    // Info with low confidence rests on any citable evidence, so the last report is accepted.
    assert!(run.conclusion.concluded);
    assert_eq!(run.conclusion.peak, Some(Band::Info));
    assert_eq!(run.conclusion.confidence, Some(Confidence::Low));
    assert_eq!(run.turns, 10);
}

#[test]
fn a_clean_none_needs_complete_coverage_and_health() {
    let mut setup = Setup::new();
    let e1 = health(&mut setup.registry);
    let model = Model::new(vec![answer(report("none", "none", &[&e1]))]);
    let run = setup.run(Some(&model));
    assert_eq!(run.conclusion.peak, Some(Band::None));
}

#[test]
fn a_call_is_recorded_timed_and_fed_back() {
    let mut setup = Setup::new();
    let e1 = health(&mut setup.registry);
    let model = Model::new(vec![
        answer(search()),
        answer(report("info", "info", &[&e1, "E2"])),
    ]);
    let run = setup.run(Some(&model));
    let step = &run.steps[0];
    assert_eq!(step.tool.as_deref(), Some("search_mist_data"));
    assert_eq!(step.evidence_id.as_deref(), Some("E2"));
    assert_eq!(step.collection, Some(EvidenceCollection::Complete));
    // The clock is read before and after the call, one second apart.
    assert_eq!(step.duration_ms, 1_000);
    let prompts = model.prompts();
    assert!(
        prompts[0].contains("mcp_calls_left: 7\n") && prompts[1].contains("mcp_calls_left: 6\n")
    );
    let recorded = setup.registry.get("E2").unwrap();
    let told = format!(
        "The call was recorded as E2 (complete). {}",
        recorded.detail
    );
    assert_eq!(feedback(&prompts[1]), told.trim());
    assert_eq!(run.conclusion.evidence_ids, ["E1", "E2"]);
    assert_eq!(setup.requests().len(), 2);
}

#[test]
fn stored_arguments_are_redacted_or_measured() {
    let mut setup = Setup::new();
    let mut secret = search();
    secret["arguments"]["filters"] = json!({"password": "x", "note": format!("token {SECRET}")});
    let mut large = search();
    for index in 0..30 {
        large["arguments"][format!("k{index:02}")] = json!("v".repeat(30));
    }
    let mut answers = vec![answer(secret), answer(large)];
    answers.extend(vec![Ok("no".to_string()); 8]);
    let model = Model::new(answers);
    let run = setup.run(Some(&model));
    assert_eq!(
        run.steps[0].arguments["filters"],
        json!({"password": "[redacted]", "note": "token [redacted]"})
    );
    let omitted = &run.steps[1].arguments["omitted"];
    assert!(omitted["bytes"].as_i64().unwrap() > 1_000);
    let keys = omitted["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 20);
    assert_eq!(keys[0], "end_time");
    assert_eq!(keys[1], "k00");
    assert_eq!(run.steps[1].arguments.len(), 1);
}

#[test]
fn only_a_report_is_accepted_in_the_last_three_turns() {
    let mut setup = Setup::new();
    let mut answers = vec![Ok("not json".to_string()); 6];
    answers.push(answer(search()));
    answers.push(answer(search()));
    answers.extend(vec![Ok("{}".to_string()); 2]);
    let model = Model::new(answers);
    let run = setup.run(Some(&model));
    assert_eq!(run.steps[6].evidence_id.as_deref(), Some("E1"));
    let late = &run.steps[7];
    assert_eq!(late.rejection, Some(AgentRejection::ReportRequired));
    assert_eq!(
        late.detail,
        "Only 3 turn(s) remain, so only a report is accepted now."
    );
    assert_eq!(late.tool.as_deref(), Some("search_mist_data"));
    assert_eq!(late.arguments["search_type"], "wireless_clients");
    assert_eq!(setup.requests().len(), 2);
    assert_eq!(run.steps[0].detail, "The answer was not one JSON object.");
    assert_eq!(run.steps[9].rejection, Some(AgentRejection::SchemaMismatch));
    assert_eq!(
        run.conclusion.reason.as_deref(),
        Some("The agent did not report within its 10 model turns")
    );
    assert_eq!(run.turns, 10);
}

#[test]
fn the_agent_deadline_ends_the_loop_before_a_turn() {
    let mut setup = Setup::new();
    setup.deadline = 2.5;
    let model = Model::new(vec![Ok("x".into()), Ok("y".into())]);
    let run = setup.run(Some(&model));
    assert_eq!(run.turns, 2);
    assert_eq!(
        run.conclusion.reason.as_deref(),
        Some("The agent phase deadline passed after 2 model turn(s)")
    );
}

#[test]
fn a_call_past_the_reader_deadline_is_recorded_and_ends_the_loop() {
    let mut setup = Setup::new();
    // Discovery happens before the first clock reading; the call starts after the Reader's deadline.
    setup.reader_deadline = 1.5;
    let model = Model::new(vec![answer(search())]);
    let run = setup.run(Some(&model));
    let step = &run.steps[0];
    assert_eq!(
        (step.action, step.tool.as_deref()),
        (guardian_core::guardian::agent::ActionKind::Call, None)
    );
    assert!(!step.detail.is_empty());
    assert_eq!(run.conclusion.reason.as_deref(), Some(step.detail.as_str()));
    assert_eq!(setup.requests().len(), 1);
}

#[test]
fn a_provider_failure_is_redacted_and_ends_the_loop() {
    let mut setup = Setup::new();
    let model = Model::new(vec![Err(format!(
        "HTTP 500 Bearer abc.def {SECRET}\nretry"
    ))]);
    let run = setup.run(Some(&model));
    let reason = "The provider failed: HTTP 500 Bearer [redacted] [redacted] retry";
    assert_eq!(run.conclusion.reason.as_deref(), Some(reason));
    assert_eq!(
        (run.steps[0].detail.as_str(), run.steps[0].output.as_str()),
        (reason, "")
    );
    assert_eq!(
        run.steps[0].action,
        guardian_core::guardian::agent::ActionKind::Invalid
    );
}

#[test]
fn model_output_is_stored_within_its_budget() {
    let mut setup = Setup::new();
    setup.deadline = 1.5;
    let model = Model::new(vec![Ok(format!("{SECRET} {}", "é".repeat(2_000)))]);
    let run = setup.run(Some(&model));
    let output = &run.steps[0].output;
    assert!(output.starts_with("[redacted] é"));
    assert_eq!(output.len(), 2_999);
}

#[test]
fn a_catalogue_over_budget_is_a_gap_of_the_conclusion() {
    let mut setup = Setup::new();
    let e1 = health(&mut setup.registry);
    setup.catalogue_budget = 400;
    let mut action = report("info", "info", &[&e1]);
    action["gaps"] = json!(["mine"]);
    let model = Model::new(vec![answer(action)]);
    let run = setup.run(Some(&model));
    assert_eq!(
        run.conclusion.gaps,
        [
            "mine",
            "MCP tools were not offered to the agent because the catalogue did not fit: search_mist_data"
        ]
    );
    let prompt = &model.prompts()[0];
    assert!(prompt.contains(&format!(
        "## tools not available\n{{\"search_mist_data\":\"{DROPPED_TOOL}\"}}"
    )));
    assert!(prompt.contains("\"name\":\"get_mist_stats\""));
}

#[test]
fn the_catalogue_view_keeps_name_order_and_merges_what_is_unavailable() {
    let catalogue = guardian_core::guardian::reader::catalogue(&json!({"tools": [
        tool("search_mist_data", "search_type"), tool("get_mist_stats", "stats_type"),
        {"name": "get_mist_insights", "annotations": {"readOnlyHint": false},
         "inputSchema": {"type": "object"}}]}));
    let full = tools_view(&catalogue, 8_000);
    let names: Vec<&str> = full
        .shown
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["get_mist_stats", "search_mist_data"]);
    assert_eq!(
        full.unavailable.keys().collect::<Vec<_>>(),
        ["get_mist_insights"]
    );
    let exact = guardian_core::guardian::evidence::json_size(&full.shown);
    assert_eq!(tools_view(&catalogue, exact).dropped, Vec::<String>::new());
    let tight = tools_view(&catalogue, exact - 1);
    assert_eq!(tight.dropped, ["search_mist_data"]);
    assert_eq!(
        tight.unavailable.keys().collect::<Vec<_>>(),
        ["get_mist_insights", "search_mist_data"]
    );
    assert_eq!(tools_view(&ToolCatalogue::default(), 0).text(), "[]");
}

fn item(number: usize, source: &str, kind: EvidenceKind, bytes: usize) -> Evidence {
    Evidence {
        id: format!("E{number}"),
        source: source.to_string(),
        kind,
        title: "seeded".to_string(),
        captured_at: windows().as_of,
        window: None,
        scope: EvidenceScope::default(),
        collection: EvidenceCollection::Complete,
        representation: EvidenceRepresentation::Full,
        payload: json!({"pad": "p".repeat(bytes)})
            .as_object()
            .unwrap()
            .clone(),
        detail: String::new(),
    }
}

#[test]
fn withholding_takes_mcp_before_rule_payloads_oldest_first() {
    // Rule and MCP items interleave by E-id; MCP ones go first, each family oldest first.
    let mut evidence = Vec::new();
    let (mut monitoring, mut rules, mut calls) = (Vec::new(), Vec::new(), Vec::new());
    for number in 1..=4 {
        evidence.push(item(
            number,
            "monitoring",
            EvidenceKind::ServiceHealth,
            4_000,
        ));
        monitoring.push(format!("E{number}"));
    }
    for number in 5..=19 {
        if number % 2 == 0 {
            evidence.push(item(
                number,
                "mcp:search_mist_data",
                EvidenceKind::ServiceHealth,
                6_000,
            ));
            calls.push(format!("E{number}"));
        } else {
            evidence.push(item(number, "rule:dns", EvidenceKind::Configuration, 5_000));
            rules.push(format!("E{number}"));
        }
    }
    let prompt = build_prompt(
        &inputs(Coverage::Complete),
        None,
        &evidence,
        &windows(),
        10,
        7,
        "",
    );
    assert!(prompt.size() <= PROMPT_CAP);
    assert!(!prompt.withheld.is_empty() && prompt.withheld.len() < calls.len());
    assert_eq!(prompt.withheld, calls[..prompt.withheld.len()]);
    // One fewer withheld item would not fit.
    let shown: Vec<Evidence> = evidence
        .iter()
        .filter(|e| !prompt.withheld[1..].contains(&e.id))
        .cloned()
        .collect();
    let looser = build_prompt(
        &inputs(Coverage::Complete),
        None,
        &shown,
        &windows(),
        10,
        7,
        "",
    );
    assert_eq!(looser.withheld, prompt.withheld[..1]);
    for identity in &prompt.withheld {
        assert!(
            prompt
                .user
                .contains(&format!("\n{identity}: withheld (not citable)"))
        );
        assert!(!prompt.visible.contains(identity));
    }
    assert!(monitoring.iter().all(|id| prompt.visible.contains(id)));
    assert_eq!(prompt.visible.len() + prompt.withheld.len(), evidence.len());
    // Without withheld candidates the fixed part is the whole prompt.
    let small = build_prompt(
        &inputs(Coverage::Complete),
        None,
        &evidence[..4],
        &windows(),
        10,
        7,
        "",
    );
    assert!(small.withheld.is_empty() && small.fixed_size == small.size());
    assert!(prompt.fixed_size < prompt.size());
    // With the cap unreachable, every candidate is withheld, MCP first, and the fixed part stays.
    let mut overfull = evidence.clone();
    for item in overfull.iter_mut().take(4) {
        item.payload
            .insert("more".into(), json!("m".repeat(20_000)));
    }
    let squeezed = build_prompt(
        &inputs(Coverage::Complete),
        None,
        &overfull,
        &windows(),
        10,
        7,
        "",
    );
    let mut all = calls.clone();
    all.extend(rules.iter().cloned());
    assert_eq!(squeezed.withheld, all);
    assert!(squeezed.size() > PROMPT_CAP);
    assert_eq!(squeezed.visible, monitoring);
}

#[test]
fn hints_put_impact_rules_first_and_stop_at_the_first_that_does_not_fit() {
    let mut inputs = inputs(Coverage::Complete);
    inputs.hints.insert("b".into(), "x".repeat(400));
    inputs
        .hints
        .insert("impact-rules-b".into(), "y".repeat(400));
    inputs.hints.insert(
        "impact-rules-a".into(),
        format!("first\n{}", "z".repeat(300)),
    );
    inputs.hints.insert("c".into(), "small".into());
    inputs.hints.insert("a".into(), "w".repeat(600));
    let prompt = build_prompt(&inputs, None, &[], &windows(), 10, 7, "");
    let section = prompt.user.split("## plug-in hints\n").nth(1).unwrap();
    let hints: IndexMap<String, String> =
        serde_json::from_str(section.split('\n').next().unwrap()).unwrap();
    // "a" is bounded to 500 bytes and fits; "b" would pass the budget, so "c" after it is left out too.
    assert_eq!(
        hints.keys().collect::<Vec<_>>(),
        ["impact-rules-a", "impact-rules-b", "a"]
    );
    assert_eq!(
        hints["impact-rules-a"],
        format!("first {}", "z".repeat(300))
    );
    assert_eq!(hints["a"].len(), 500);
    assert!(section.split('\n').next().unwrap().len() as i64 <= HINTS_BUDGET);
    let mut long = inputs.clone();
    long.hints = IndexMap::from([(format!("impact-rules-{}", "k".repeat(200)), "v".into())]);
    let prompt = build_prompt(&long, None, &[], &windows(), 10, 7, "");
    assert!(
        prompt
            .user
            .contains(&format!("{{\"impact-rules-{}\":\"v\"}}", "k".repeat(115)))
    );
}

#[test]
fn the_prompt_frame_lists_its_sections_in_order() {
    let mut registry = EvidenceRegistry::new();
    let id = health(&mut registry);
    let feedback = format!("line one\nline two {}", "f".repeat(2_000));
    let prompt = build_prompt(
        &inputs(Coverage::Partial),
        None,
        &registry.evidence(),
        &windows(),
        4,
        2,
        &feedback,
    );
    let (start, end) = windows().epochs(guardian_core::guardian::reader::WindowName::Before);
    let lines: Vec<&str> = prompt.user.split('\n').collect();
    assert_eq!(
        lines[..4],
        [
            "# Guardian investigation",
            "turns_left: 4",
            "mcp_calls_left: 2",
            lines[3],
        ]
    );
    assert!(lines[3].starts_with(&format!(
        "windows: {{\"before\":[{start},{end}],\"after\":["
    )));
    assert_eq!(lines[4..6], ["## tools", "[]"]);
    assert_eq!(lines[6], "## change");
    assert_eq!(lines[7], "{\"items\":[],\"omitted\":{}}");
    assert_eq!(lines[8], "## deterministic conclusion");
    assert_eq!(
        lines[9],
        "{\"coverage\":\"partial\",\"unsatisfied\":{\"items\":[],\"omitted\":{}}}"
    );
    assert_eq!(lines[10], "## evidence");
    assert!(lines[11].starts_with(&format!("{{\"id\":\"{id}\"")));
    assert_eq!(lines[12], "## feedback");
    assert_eq!(lines[13].len(), 1_000);
    assert!(lines[13].starts_with("line one line two f"));
    assert_eq!(lines.len(), 14);
    assert_eq!(prompt.system, SYSTEM_PROMPT);
    assert_eq!(prompt.hash().len(), 64);
}

#[test]
fn a_trimmed_report_keeps_one_health_citation_for_its_bands() {
    let mut setup = Setup::new();
    let e1 = health(&mut setup.registry);
    let e2 = evidence(
        &mut setup.registry,
        "rule:dns",
        EvidenceKind::Configuration,
        EvidenceCollection::Complete,
        json!({}),
    );
    let mut action = report("warning", "warning", &[]);
    let mut findings: Vec<Value> = (0..16)
        .map(|index| json!({"text": format!("{index:02}{}", "f".repeat(480)), "impact": "warning", "evidence": [e2]}))
        .collect();
    findings.push(
        json!({"text": format!("health {}", "h".repeat(480)), "impact": "info", "evidence": [e1]}),
    );
    action["findings"] = json!(findings);
    action["gaps"] = json!(["kept gap?"]);
    let model = Model::new(vec![answer(action)]);
    let run = setup.run(Some(&model));
    let conclusion = &run.conclusion;
    assert!(conclusion.concluded, "{:?}", run.steps);
    assert_eq!(conclusion.evidence_ids, ["E1"]);
    assert!(
        conclusion
            .findings
            .iter()
            .all(|f| f.severity == Band::Warning)
    );
    assert!(conclusion.findings.len() < 16);
    // Findings are kept in the order the budget ranks them: worst first, then input order.
    assert!(conclusion.findings[0].text.starts_with("00"));
    let dropped = 17 - conclusion.findings.len();
    assert_eq!(
        conclusion.gaps.last().unwrap(),
        &format!(
            "{dropped} finding(s) and 0 gap(s) were not stored: the report exceeded its own byte budget"
        )
    );
    assert!(guardian_core::guardian::evidence::json_size(conclusion) <= 8_000);
}

#[test]
fn stored_arguments_are_kept_up_to_exactly_their_budget() {
    let mut setup = Setup::new();
    let with_note = |bytes: usize| {
        let mut action = search();
        action["arguments"]["filters"] = json!({"note": "n".repeat(bytes)});
        action
    };
    let base = guardian_core::guardian::evidence::json_size(&with_note(0)["arguments"]) as usize;
    let fits = with_note(1_000 - base);
    let mut answers = vec![answer(fits.clone()), answer(with_note(1_001 - base))];
    answers.extend(vec![Ok("no".to_string()); 8]);
    let model = Model::new(answers);
    let run = setup.run(Some(&model));
    assert_eq!(
        Value::Object(run.steps[0].arguments.clone()),
        fits["arguments"]
    );
    assert_eq!(run.steps[1].arguments["omitted"]["bytes"], 1_001);
}

#[test]
fn a_withheld_item_cannot_be_cited() {
    let mut setup = Setup::new();
    let e1 = health(&mut setup.registry);
    let mut rules = Vec::new();
    for _ in 0..8 {
        rules.push(evidence(
            &mut setup.registry,
            "rule:dns",
            EvidenceKind::ServiceHealth,
            EvidenceCollection::Complete,
            json!({"pad": "p".repeat(3_600)}),
        ));
    }
    // A change view large enough that the rule payloads no longer fit beside it.
    let atom: guardian_core::guardian::change::AtomView = serde_json::from_value(json!({
        "id": "A1", "object_type": "wlans", "attribute": "auth", "path_count": 1, "paths_complete": true,
        "name": "c".repeat(75_000)}))
    .unwrap();
    setup.inputs.change = Bounded::new(&[atom], &Default::default());
    let model = Model::new(vec![
        answer(report("info", "info", &[&e1, &rules[0]])),
        answer(report("info", "info", &[&e1, &rules[7]])),
    ]);
    let run = setup.run(Some(&model));
    let first = &run.steps[0];
    assert_eq!(first.withheld_evidence_ids[0], rules[0]);
    assert!(!first.withheld_evidence_ids.contains(&rules[7]));
    assert_eq!(first.rejection, Some(AgentRejection::CitationInvalid));
    assert_eq!(
        first.detail,
        format!(
            "The report cites {}: it was withheld from this turn, so it is not citable.",
            rules[0]
        )
    );
    assert!(run.conclusion.concluded);
}
