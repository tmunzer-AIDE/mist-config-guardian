//! The Reader's edges that the recorded Python sessions (`golden.rs`) reach too rarely to pin down: validation
//! locations, result shapes, bounds and caching, each stated once against scripted transports.

use guardian_core::guardian::contracts::{
    Evidence, EvidenceCollection, EvidenceKind, EvidenceRepresentation,
};
use guardian_core::guardian::evidence::{EvidenceRegistry, MCP_EVIDENCE_ITEM_BUDGET, json_size};
use guardian_core::guardian::moment::Moment;
use guardian_core::guardian::payloads;
use guardian_core::guardian::reader::{
    BoxFuture, Deadlines, McpTransport, ReadError, Reader, ReaderSetup, RejectionCategory,
    RuleRead, RuleTransport, SiteAuthority, TransportError, evidence_windows,
};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};
use std::sync::Mutex;

const ORG: &str = "4ac1dcf4-9d8b-7211-65c4-057819f0862b";
const SITE: &str = "978c48e6-6ef6-11e6-8bbf-02e208b2d34f";
const OTHER_SITE: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_ORG: &str = "00000000-0000-0000-0000-0000000000ff";

/// A scripted transport: the catalogue it lists, the answer it gives every call, and what it was asked.
struct Script {
    tools: Value,
    answer: Value,
    requests: Mutex<Vec<Value>>,
}

impl Script {
    fn new(tools: Value, answer: Value) -> Self {
        Self {
            tools,
            answer,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }
}

struct Scripted<'a>(&'a Script);

fn ready_value(value: &Value) -> BoxFuture<'static, Result<Value, TransportError>> {
    let value = value.clone();
    Box::pin(std::future::ready(Ok(value)))
}

impl McpTransport for Scripted<'_> {
    fn list_tools(&self, _: f64, _: usize) -> BoxFuture<'_, Result<Value, TransportError>> {
        ready_value(&self.0.tools)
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
        ready_value(&self.0.answer)
    }
}

impl RuleTransport for Scripted<'_> {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a IndexMap<String, String>,
        _: f64,
        _: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>> {
        self.0.requests.lock().unwrap().push(json!([path, params]));
        ready_value(&self.0.answer)
    }
}

fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a scripted transport never waits"),
    }
}

fn tool(name: &str, properties: Value) -> Value {
    json!({"name": name, "annotations": {"readOnlyHint": true},
           "inputSchema": {"type": "object", "properties": properties}})
}

fn ranged(discriminator: &str, extra: Value) -> Value {
    let mut properties = json!({
        discriminator: {"type": "string"}, "org_id": {"type": "string"}, "site_id": {"type": "string"},
        "start_time": {"type": "string"}, "end_time": {"type": "string"}, "limit": {"type": "integer"},
        "filters": {"type": "object"}, "params": {"type": "object"},
    });
    properties
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    properties
}

/// The five allowlisted tools with plain schemas.
fn catalogue() -> Value {
    json!({"tools": [
        tool("get_mist_config", json!({"resource_type": {"type": "string"}, "org_id": {"type": "string"},
                                       "site_id": {"type": "string"}, "limit": {"type": "integer"}})),
        tool("get_mist_constants", json!({"constant_type": {"type": "string"}})),
        tool("search_mist_data", ranged("search_type", json!({}))),
        tool("get_mist_stats", ranged("stats_type", json!({}))),
        tool("get_mist_insights", ranged("insight_type", json!({}))),
    ]})
}

struct Run {
    evidence: Vec<Result<Evidence, ReadError>>,
    requests: Vec<Value>,
    mcp_calls: i64,
    full: Vec<Map<String, Value>>,
}

/// Each MCP call in turn against one Reader whose transport lists `tools` and answers `answer`.
fn calls(tools: Value, answer: Value, calls: &[(&str, Value)]) -> Run {
    let script = Script::new(tools, answer);
    let mut registry = EvidenceRegistry::new();
    let mut reader = reader(&script, &mut registry, false);
    let evidence = calls
        .iter()
        .map(|(name, arguments)| ready(reader.call(name, arguments.as_object().unwrap())))
        .collect();
    let mcp_calls = reader.budget().mcp_calls;
    Run {
        evidence,
        requests: script.requests(),
        mcp_calls,
        full: Vec::new(),
    }
}

/// One rule read against a Reader whose rule transport answers `answer`.
fn read(answer: Value, request: Value) -> Run {
    let script = Script::new(json!({"tools": []}), answer);
    let mut registry = EvidenceRegistry::new();
    let mut reader = reader(&script, &mut registry, false);
    let request: RuleRead = serde_json::from_value(request).unwrap();
    let evidence = ready(reader.read(&request));
    let full = evidence
        .as_ref()
        .map(|e| reader.full_result(e))
        .unwrap_or_default();
    Run {
        evidence: vec![evidence],
        requests: script.requests(),
        mcp_calls: 0,
        full: vec![full],
    }
}

fn reader<'r>(
    script: &'r Script,
    registry: &'r mut EvidenceRegistry,
    org_wide: bool,
) -> Reader<'r> {
    let changed_at = Moment::parse("2026-09-16T04:00:00Z").unwrap();
    let as_of = Moment::parse("2026-09-16T05:00:00Z").unwrap();
    Reader::new(
        ReaderSetup {
            org_id: ORG.into(),
            authority: SiteAuthority {
                site_ids: [SITE.to_string()].into(),
                org_wide,
            },
            windows: evidence_windows(changed_at, as_of),
            deadlines: Deadlines {
                rule: 100.0,
                agent: 100.0,
            },
            rule_allowances: [("dns".to_string(), 5)].into(),
            mcp: Some(Box::new(Scripted(script))),
            rules: Some(Box::new(Scripted(script))),
            clock: Box::new(|| 0.0),
            secrets: Vec::new(),
        },
        registry,
    )
}

fn rule(params: Value) -> Value {
    json!({"plugin": "dns", "title": "DNS servers", "kind": "configuration",
           "path": format!("/api/v1/sites/{SITE}/devices"), "params": params})
}

fn evidence(result: &Result<Evidence, ReadError>) -> &Evidence {
    result.as_ref().unwrap()
}

fn rejected(result: &Result<Evidence, ReadError>) -> (RejectionCategory, String) {
    match result {
        Err(ReadError::Rejected { category, detail }) => (*category, detail.clone()),
        other => panic!("{other:?}"),
    }
}

fn config(arguments: Value) -> (&'static str, Value) {
    ("get_mist_config", arguments)
}

// -- validation ------------------------------------------------------------------------------------------------

fn located(properties: Value, extra: Value, arguments: Value) -> String {
    let mut schema = tool(
        "get_mist_config",
        json!({"resource_type": {"type": "string"}, "org_id": {"type": "string"}, "site_id": {"type": "string"}}),
    );
    let fields = schema["inputSchema"]["properties"].as_object_mut().unwrap();
    fields.extend(properties.as_object().unwrap().clone());
    schema["inputSchema"]
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let run = calls(json!({"tools": [schema]}), json!({}), &[config(arguments)]);
    let (category, detail) = rejected(&run.evidence[0]);
    assert_eq!(category, RejectionCategory::ArgumentInvalid);
    detail
}

#[test]
fn a_schema_error_is_located_where_python_reports_the_first_one() {
    let at = |s: &str| format!("The arguments do not match the discovered schema at {s}.");
    let tags = json!({"tags": {"type": "array", "items": {"type": "string"}}});
    assert_eq!(
        located(
            tags.clone(),
            json!({}),
            json!({"resource_type": "sites", "tags": ["a", 5, 6]})
        ),
        at("tags.1")
    );
    // Properties are walked in the schema's order, whatever the order of the arguments.
    let both = json!({"limit": {"type": "integer"}, "tags": {"type": "array", "items": {"type": "string"}}});
    assert_eq!(
        located(
            both,
            json!({}),
            json!({"tags": [5], "resource_type": "sites", "limit": "x"})
        ),
        at("limit")
    );
    let reversed = json!({"tags": {"type": "array", "items": {"type": "string"}}, "limit": {"type": "integer"}});
    assert_eq!(
        located(
            reversed,
            json!({}),
            json!({"limit": "x", "resource_type": "sites", "tags": [5]})
        ),
        at("tags.0")
    );
    // A name an argument could forge into prose is not repeated, and an error of the whole request says so.
    assert_eq!(
        located(
            json!({"bad key!": {"type": "string"}}),
            json!({}),
            json!({"resource_type": "sites", "bad key!": 5})
        ),
        at("?")
    );
    assert_eq!(
        located(
            json!({"limit": {"type": "integer"}}),
            json!({"required": ["limit"]}),
            json!({"resource_type": "sites"})
        ),
        at("the request")
    );
}

#[test]
fn an_advertised_schema_that_contradicts_the_freeze_is_refused() {
    let tools = json!({"tools": [tool("get_mist_constants",
        json!({"constant_type": {"type": "string"}, "org_id": {"type": "string"}}))]});
    let script = Script::new(tools, json!({}));
    let mut registry = EvidenceRegistry::new();
    let found = ready(reader(&script, &mut registry, false).tools());
    assert_eq!(
        found.rejected["get_mist_constants"],
        "The advertised schema contradicts the frozen allowlist: it has org_id, which the freeze says this tool does not take."
    );
}

#[test]
fn only_the_first_hundred_catalogue_entries_are_read() {
    let mut tools: Vec<Value> = (0..100)
        .map(|i| tool(&format!("other_{i}"), json!({})))
        .collect();
    tools.extend(catalogue()["tools"].as_array().unwrap().clone());
    let script = Script::new(json!({ "tools": tools }), json!({}));
    let mut registry = EvidenceRegistry::new();
    let found = ready(reader(&script, &mut registry, false).tools());
    assert!(found.tools.is_empty() && found.rejected.is_empty());
}

#[test]
fn a_schema_the_meta_schema_refuses_is_refused() {
    for property in [
        json!({"minLength": -1}),
        json!({"type": 5}),
        json!({"required": "x"}),
    ] {
        let tools = json!({"tools": [tool("get_mist_constants",
            json!({"constant_type": {"type": "string"}, "x": property}))]});
        let script = Script::new(tools, json!({}));
        let mut registry = EvidenceRegistry::new();
        let found = ready(reader(&script, &mut registry, false).tools());
        assert_eq!(
            found.rejected["get_mist_constants"], "The input schema is not a valid JSON Schema.",
            "{property}"
        );
    }
}

#[test]
fn the_prompt_schema_drops_prose_and_the_injected_organization() {
    let mut tools = catalogue();
    tools["tools"][0]["inputSchema"]["description"] = json!("Reads configuration");
    tools["tools"][0]["inputSchema"]["properties"]["limit"]["title"] = json!("Limit");
    let script = Script::new(tools, json!({}));
    let mut registry = EvidenceRegistry::new();
    let found = ready(reader(&script, &mut registry, false).tools());
    assert_eq!(
        Value::Object(found.tools["get_mist_config"].prompt_schema.clone()),
        json!({"type": "object", "properties": {"resource_type": {"type": "string"},
               "site_id": {"type": "string"}, "limit": {"type": "integer"}}})
    );
}

#[test]
fn nested_filters_are_scoped_like_top_level_arguments() {
    let search = |filters: Value| {
        let window = window_arguments();
        let mut arguments = json!({"search_type": "alarms", "site_id": SITE, "filters": filters});
        arguments.as_object_mut().unwrap().extend(window);
        ("search_mist_data", arguments)
    };
    let mut deep = json!({"leaf": 1});
    for _ in 0..12 {
        deep = json!({ "d": deep });
    }
    let run = calls(
        catalogue(),
        json!({"structuredContent": {}}),
        &[
            search(deep),
            search(json!({"start": 5})),
            search(json!({"scope": "org", "scope_id": OTHER_ORG})),
            search(json!({"scope": "site", "scope_id": OTHER_SITE})),
        ],
    );
    let found: Vec<_> = run.evidence.iter().map(rejected).collect();
    assert_eq!(
        found,
        vec![
            (RejectionCategory::ArgumentInvalid, "Arguments nested deeper than 12 levels are not accepted.".into()),
            (
                RejectionCategory::ArgumentInvalid,
                "A nested filter carries no time range; the Reader sets the window for the whole call.".into()
            ),
            (RejectionCategory::OutOfScope, "Guardian reads one organization; another was requested.".into()),
            (RejectionCategory::OutOfScope, "That site is outside this investigation's site authority.".into()),
        ]
    );
    // A leaf twelve levels down is still read.
    let mut deep = json!({"leaf": 1});
    for _ in 0..11 {
        deep = json!({ "d": deep });
    }
    let run = calls(
        catalogue(),
        json!({"structuredContent": {}}),
        &[search(deep)],
    );
    assert!(run.evidence[0].is_ok());
}

/// The before window, as epoch seconds.
fn window_arguments() -> Map<String, Value> {
    let start = Moment::parse("2026-09-16T03:00:00Z").unwrap().micros() / 1_000_000;
    let end = Moment::parse("2026-09-16T04:00:00Z").unwrap().micros() / 1_000_000;
    json!({"start_time": start.to_string(), "end_time": end.to_string()})
        .as_object()
        .unwrap()
        .clone()
}

#[test]
fn a_numeric_time_argument_is_sent_as_a_number() {
    let mut tools = catalogue();
    tools["tools"][2]["inputSchema"]["properties"]["start_time"] = json!({"type": "number"});
    tools["tools"][2]["inputSchema"]["properties"]["end_time"] = json!({"type": "integer"});
    let mut arguments = json!({"search_type": "alarms", "site_id": SITE});
    arguments
        .as_object_mut()
        .unwrap()
        .extend(window_arguments());
    let run = calls(
        tools,
        json!({"structuredContent": {}}),
        &[("search_mist_data", arguments)],
    );
    let sent = &run.requests[0][1];
    assert!(
        sent["start_time"].is_i64() && sent["end_time"].is_i64(),
        "{sent}"
    );
}

// -- results ---------------------------------------------------------------------------------------------------

#[test]
fn tool_results_and_their_error_flags_are_read_structurally() {
    let detail = |answer: Value| {
        let run = calls(
            catalogue(),
            answer,
            &[config(json!({"resource_type": "sites"}))],
        );
        let evidence = evidence(&run.evidence[0]).clone();
        (evidence.collection, evidence.detail)
    };
    let failed = |text: &str| (EvidenceCollection::Error, text.to_string());
    let ok = (EvidenceCollection::Complete, String::new());
    assert_eq!(
        detail(json!({"content": [{"text": 0}, {"text": ""}, {"text": "x"}]})),
        failed("The tool returned no JSON result. x")
    );
    assert_eq!(
        detail(json!({"structuredContent": {"error": "boom"}})),
        failed("The tool reported an error. {'error': 'boom'}")
    );
    assert_eq!(
        detail(json!({"structuredContent": {"success": false}})),
        failed("The tool reported an error. {'success': False}")
    );
    assert_eq!(
        detail(json!({"structuredContent": {"status": "error"}})),
        failed("The tool reported an error. {'status': 'error'}")
    );
    for answer in [
        json!({"structuredContent": {"error": "", "success": true, "status": "ok"}}),
        json!({"structuredContent": {"success": null, "status": "Error"}}),
        json!({"content": [{"text": "{\"a\": 1}"}]}),
    ] {
        assert_eq!(detail(answer), ok);
    }
}

#[test]
fn a_page_as_long_as_its_limit_is_partial() {
    let rows = |n: usize| json!({"structuredContent": {"result": vec![json!({}); n]}});
    let collection = |limit: Value, answer: Value| {
        let run = calls(
            catalogue(),
            answer,
            &[config(json!({"resource_type": "sites", "limit": limit}))],
        );
        evidence(&run.evidence[0]).collection
    };
    // The limit applies to a bare list only, so the call's result is a bare list.
    let bare = |n: usize| json!({"structuredContent": null, "content": [{"text": serde_json::to_string(&vec![json!({}); n]).unwrap()}]});
    assert_eq!(collection(json!(2), bare(2)), EvidenceCollection::Partial);
    assert_eq!(collection(json!(3), bare(2)), EvidenceCollection::Complete);
    assert_eq!(
        collection(json!(5.0), bare(3)),
        EvidenceCollection::Complete
    );
    assert_eq!(collection(json!(3.0), bare(3)), EvidenceCollection::Partial);
    assert_eq!(collection(json!(2), rows(2)), EvidenceCollection::Complete);

    let rule_collection = |limit: &str, n: usize| {
        let run = read(
            json!(vec![json!({"mac": "aabbccddeeff"}); n]),
            rule(json!({"limit": limit})),
        );
        evidence(&run.evidence[0]).collection
    };
    assert_eq!(rule_collection("4", 4), EvidenceCollection::Partial);
    assert_eq!(rule_collection("5", 4), EvidenceCollection::Complete);
    assert_eq!(rule_collection("all", 4), EvidenceCollection::Complete);
    assert_eq!(rule_collection("1_0", 10), EvidenceCollection::Partial);
    assert_eq!(rule_collection("1__0", 10), EvidenceCollection::Complete);
    assert_eq!(rule_collection(" -3 ", 10), EvidenceCollection::Partial);
}

#[test]
fn a_total_above_the_rows_received_is_partial() {
    let collection =
        |answer: Value| evidence(&read(answer, rule(json!({}))).evidence[0]).collection;
    assert_eq!(
        collection(json!({"data": [{}, {}], "total": 5})),
        EvidenceCollection::Partial
    );
    assert_eq!(
        collection(json!({"data": [{}, {}], "total": 2})),
        EvidenceCollection::Complete
    );
    assert_eq!(
        collection(json!({"results": [{}], "total": 2})),
        EvidenceCollection::Partial
    );
    assert_eq!(
        collection(json!({"count": 1, "total": 2})),
        EvidenceCollection::Partial
    );
}

#[test]
fn a_result_whose_every_row_is_foreign_is_an_error() {
    let run = read(
        json!({"results": [{"site_id": OTHER_SITE}, {"site_id": OTHER_SITE}]}),
        rule(json!({})),
    );
    let found = evidence(&run.evidence[0]);
    assert_eq!(found.collection, EvidenceCollection::Error);
    assert_eq!(
        found.detail,
        "All 2 rows named an organization or a site outside this investigation's authority."
    );
    let run = read(
        json!({"results": [{"site_id": OTHER_SITE}, {"site_id": SITE}]}),
        rule(json!({})),
    );
    let found = evidence(&run.evidence[0]);
    assert_eq!(found.collection, EvidenceCollection::Partial);
    assert_eq!(
        run.full[0],
        *json!({"results": [{"site_id": SITE}]}).as_object().unwrap()
    );
}

#[test]
fn a_result_that_exceeds_any_bound_is_a_digest_even_when_small() {
    let representation =
        |answer: Value| evidence(&read(answer, rule(json!({}))).evidence[0]).representation;
    assert_eq!(
        representation(json!({"results": vec![json!(1); 50]})),
        EvidenceRepresentation::Full
    );
    assert_eq!(
        representation(json!({"results": vec![json!(1); 51]})),
        EvidenceRepresentation::Digest
    );
    let fields = |n: usize| Value::Object((0..n).map(|i| (format!("f{i}"), json!(1))).collect());
    assert_eq!(representation(fields(100)), EvidenceRepresentation::Full);
    let found = read(fields(101), rule(json!({})));
    let digest = evidence(&found.evidence[0]);
    assert_eq!(digest.representation, EvidenceRepresentation::Digest);
    // The digest lists the hundred fields the stored result kept.
    assert_eq!(
        digest.payload["digest"]["keys"].as_object().unwrap().len(),
        100
    );
    // The result a plug-in judges from keeps them all.
    assert_eq!(found.full[0].len(), 101);
}

#[test]
fn a_digest_keeps_the_rows_that_fit_then_only_the_counts() {
    let row = |size: usize| json!({"note": "x".repeat(size)});
    let long = "k".repeat(130);
    let found = read(json!({ long.clone(): vec![row(1900); 3] }), rule(json!({})));
    let digest = evidence(&found.evidence[0]);
    assert_eq!(digest.representation, EvidenceRepresentation::Digest);
    assert_eq!(digest.payload["digest"]["rows_shown"], 0);
    let rows = digest.payload["digest"]["rows"].as_object().unwrap();
    assert_eq!(
        rows.keys().next().unwrap().chars().count(),
        payloads::MAX_KEY
    );
}

#[test]
fn a_result_exactly_at_the_item_budget_is_kept_whole() {
    let mut kept = None;
    for size in 3_000..4_100 {
        let run = calls(
            catalogue(),
            json!({"structuredContent": {"a": "x".repeat(size / 2), "b": "y".repeat(size - size / 2)}}),
            &[config(json!({"resource_type": "sites"}))],
        );
        let found = evidence(&run.evidence[0]).clone();
        if json_size(&found) == MCP_EVIDENCE_ITEM_BUDGET {
            kept = Some(found);
            break;
        }
    }
    let kept = kept.expect("one size lands on the budget");
    assert_eq!(kept.representation, EvidenceRepresentation::Full);
    assert_eq!(kept.kind, EvidenceKind::Configuration);
}

#[test]
fn a_repeated_call_is_cached_whatever_its_argument_order() {
    let run = calls(
        catalogue(),
        json!({"structuredContent": {}}),
        &[
            config(json!({"resource_type": "sites", "limit": 5})),
            config(json!({"limit": 5, "resource_type": "sites"})),
        ],
    );
    assert_eq!(run.mcp_calls, 1);
    assert_eq!(evidence(&run.evidence[0]).id, evidence(&run.evidence[1]).id);
}

#[test]
fn rule_reads_send_the_window_and_their_parameters() {
    let mut request = rule(json!({"type": "ap"}));
    request["window"] = json!("before");
    let run = read(json!([]), request);
    let start = Moment::parse("2026-09-16T03:00:00Z").unwrap().micros() / 1_000_000;
    let end = Moment::parse("2026-09-16T04:00:00Z").unwrap().micros() / 1_000_000;
    assert_eq!(
        run.requests,
        vec![json!([format!("/api/v1/sites/{SITE}/devices"),
                    {"type": "ap", "start": start.to_string(), "end": end.to_string()}])]
    );
}
