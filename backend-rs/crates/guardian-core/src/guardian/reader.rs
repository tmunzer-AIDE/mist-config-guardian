//! `guardian/reader.py`: the single guarded path for every external read an attempt makes.
//!
//! Rule plug-ins and the MCP agent never reach a network themselves. They ask the Reader, which checks the phase
//! deadline, charges the per-attempt budget, assigns the E-id at reservation, enforces the organization and the site
//! authority fixed at attempt start, redacts what comes back and bounds it into one [`Evidence`] item. Both
//! transports are injected, so the Reader holds no client, no settings and no database.
//!
//! - **Allowlist.** An MCP tool, and the discriminating argument that decides its evidence kind, must be in the frozen
//!   table in [`super::mcp_allowlist`] *and* in the catalogue discovered for this attempt.
//! - **Schema.** Arguments validate against the discovered input schema, whose `$ref`s must be local.
//! - **Organization.** Guardian injects `org_id`; another organization is rejected, in an argument and in a result.
//! - **Site.** Authority is fixed when the attempt starts. An org-wide result can never add a site to a site-scoped
//!   investigation, and service-health reads of a site-scoped investigation name one of its sites.
//! - **Time.** A historical read asks for exactly `before`, exactly `after`, or the two combined.
//! - **Transport.** At most 1 MB of wire bytes, separate from the 4 KB an evidence item may keep.
//! - **Cache.** Only a successful call is cached, keyed by tool and canonical arguments; a hit returns the same E-id
//!   at no budget cost, and a failed call stays retryable.

use super::contracts::{
    Checked, ContractError, Evidence, EvidenceCollection, EvidenceKind, EvidenceRepresentation,
    EvidenceScope, EvidenceWindow, MAX_DETAIL_CHARS, MAX_MCP_CALLS, MAX_RULE_READS, RunBudget,
    Validate, check_identifier, check_pattern, check_text,
};
use super::evidence::{
    EvidenceError, EvidenceRegistry, MCP_EVIDENCE_ITEM_BUDGET, RULE_EVIDENCE_ITEM_BUDGET, json_size,
};
use super::mcp_allowlist::{self, AllowedTool};
use super::moment::Moment;
use super::payloads::{self, prefix};
use crate::capture::{py_str, py_strip, truthy};
use chrono::TimeDelta;
use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

pub const CALL_TIMEOUT_CEILING: f64 = 20.0;
pub const MAX_TRANSPORT_BYTES: usize = 1_000_000;
pub const MAX_CATALOGUE_TOOLS: usize = 100;
pub const MAX_OMITTED_FIELDS: usize = 8;
/// The longest evidence window, in seconds.
pub const WINDOW_CAP: i64 = 3_600;

const REJECTED_ARGUMENTS: [(&str, &str); 3] = [
    (
        "duration",
        "Ask for one of the fixed windows with start_time and end_time; duration is not accepted.",
    ),
    (
        "next_cursor",
        "A cursor ignores every other argument, including scope; narrow the query instead.",
    ),
    (
        "page",
        "Paging is not available in an attempt; narrow the query instead.",
    ),
];
/// Time parameters a plug-in may not set, and the same names refused inside a free-form nested argument object.
const TIME_PARAMS: [&str; 5] = ["start", "end", "start_time", "end_time", "duration"];
const TIME_ARGUMENTS: [&str; 2] = ["start_time", "end_time"];
/// The only route a rule read may take without naming an organization or a site: Mist's platform constants.
pub const ORG_NEUTRAL_PREFIX: &str = "/api/v1/const/";
const SITE_OUTSIDE: &str = "That site is outside this investigation's site authority.";
const OTHER_ORG: &str = "Guardian reads one organization; another was requested.";
const CREDENTIAL_ARGUMENTS: &str = "Credential arguments are not accepted.";

fn path_scope() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"/(orgs|sites)/([^/]+)").expect("a valid pattern"))
}

fn safe_location() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$").expect("a valid pattern"))
}

fn epoch_seconds() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"^-?[0-9]{1,18}$").expect("a valid pattern"))
}

fn read_path() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"^/[A-Za-z0-9/_.\-]*$").expect("a valid pattern"))
}

// Names ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    Rule,
    Agent,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Rule => "rule",
            Phase::Agent => "agent",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowName {
    Before,
    After,
    Combined,
}

pub const WINDOW_NAMES: [WindowName; 3] =
    [WindowName::Before, WindowName::After, WindowName::Combined];

impl WindowName {
    pub fn as_str(self) -> &'static str {
        match self {
            WindowName::Before => "before",
            WindowName::After => "after",
            WindowName::Combined => "combined",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCategory {
    ToolNotAllowed,
    ArgumentInvalid,
    OutOfScope,
    CallBudget,
}

impl RejectionCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            RejectionCategory::ToolNotAllowed => "tool_not_allowed",
            RejectionCategory::ArgumentInvalid => "argument_invalid",
            RejectionCategory::OutOfScope => "out_of_scope",
            RejectionCategory::CallBudget => "call_budget",
        }
    }
}

// Errors --------------------------------------------------------------------------------------------------------------

/// `TransportError`: an injected transport could not deliver a result. Its text is redacted before it is stored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TransportError(pub String);

/// Why the Reader did not return evidence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// `ReadRejectedError`: a read the Reader refuses to make; `category` is what the agent is told.
    #[error("{}: {detail}", category.as_str())]
    Rejected {
        category: RejectionCategory,
        detail: String,
    },
    /// `DeadlineExpiredError`: the phase deadline has passed, so no external call may start.
    #[error("{0}")]
    DeadlineExpired(String),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

fn rejected(detail: &str, category: RejectionCategory) -> ReadError {
    ReadError::Rejected {
        category,
        detail: payloads::redact_text(detail, &[], MAX_DETAIL_CHARS),
    }
}

// Windows and authority -----------------------------------------------------------------------------------------------

/// `ReadWindows`: the attempt's fixed evidence windows. Every historical read uses one of them, unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadWindows {
    pub changed_at: Moment,
    pub as_of: Moment,
    /// In microseconds.
    pub duration: i64,
    pub before: EvidenceWindow,
    pub after: EvidenceWindow,
    pub combined: EvidenceWindow,
}

impl ReadWindows {
    pub fn named(&self, name: WindowName) -> EvidenceWindow {
        match name {
            WindowName::Before => self.before,
            WindowName::After => self.after,
            WindowName::Combined => self.combined,
        }
    }

    /// Each window as the pair of epoch seconds the agent is given.
    pub fn epochs(&self, name: WindowName) -> (i64, i64) {
        epochs(&self.named(name))
    }

    /// `match`: the window a requested range is exactly, or none for every other range.
    pub fn matching(
        &self,
        start: Option<&Value>,
        end: Option<&Value>,
    ) -> Option<(WindowName, EvidenceWindow)> {
        let requested = (seconds(start)?, seconds(end)?);
        WINDOW_NAMES.into_iter().find_map(|name| {
            let (s, e) = self.epochs(name);
            (requested == (i128::from(s), i128::from(e))).then(|| (name, self.named(name)))
        })
    }
}

/// `evidence_windows`: `duration = min(60 min, as_of - changed_at)`, with equal windows on each side of the change.
pub fn evidence_windows(changed_at: Moment, as_of: Moment) -> ReadWindows {
    let duration = (as_of.micros() - changed_at.micros()).clamp(0, WINDOW_CAP * 1_000_000);
    let shift = |micros: i64| changed_at.plus(TimeDelta::microseconds(micros));
    ReadWindows {
        changed_at,
        as_of,
        duration,
        before: EvidenceWindow {
            start: shift(-duration),
            end: changed_at,
        },
        after: EvidenceWindow {
            start: changed_at,
            end: shift(duration),
        },
        combined: EvidenceWindow {
            start: shift(-duration),
            end: shift(duration),
        },
    }
}

/// `SiteAuthority`: the sites an attempt may read, fixed when it starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteAuthority {
    pub site_ids: BTreeSet<String>,
    pub org_wide: bool,
}

impl SiteAuthority {
    /// Whether a site was authorized at attempt start. Nothing a result says can add one.
    pub fn allows(&self, site_id: &str) -> bool {
        self.site_ids.contains(site_id)
    }
}

// Tools ---------------------------------------------------------------------------------------------------------------

/// `ToolSpec`: one discovered, allowlisted, read-only tool, with the scope facts frozen in the allowlist.
pub struct ToolSpec {
    pub name: String,
    pub discriminator: String,
    pub input_schema: Value,
    pub prompt_schema: Map<String, Value>,
    pub validator: jsonschema::Validator,
    pub properties: Map<String, Value>,
    pub requires_org: bool,
    pub site_scopable: bool,
    pub time_ranged: bool,
}

impl std::fmt::Debug for ToolSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolSpec")
            .field("name", &self.name)
            .field("discriminator", &self.discriminator)
            .field("prompt_schema", &self.prompt_schema)
            .finish_non_exhaustive()
    }
}

/// `ToolCatalogue`: what this attempt may call, and why anything discovered was left out.
#[derive(Debug, Clone, Default)]
pub struct ToolCatalogue {
    pub tools: IndexMap<String, Arc<ToolSpec>>,
    pub rejected: IndexMap<String, String>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The MCP client the Reader is given. It bounds the wire itself.
pub trait McpTransport: Send + Sync {
    /// The raw `tools/list` result.
    fn list_tools(
        &self,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Value, TransportError>>;
    /// The raw `tools/call` result.
    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: &'a Map<String, Value>,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>>;
}

/// The bounded Mist read a rule plug-in needs. It bounds the wire itself.
pub trait RuleTransport: Send + Sync {
    /// One parsed Mist response.
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        params: &'a IndexMap<String, String>,
        timeout: f64,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Value, TransportError>>;
}

// Rule reads ----------------------------------------------------------------------------------------------------------

/// `RuleRead`: one read a rule plug-in asks for. The Reader owns the time range; the plug-in names which window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRead {
    pub plugin: String,
    pub title: String,
    pub kind: EvidenceKind,
    pub path: String,
    #[serde(default)]
    pub params: IndexMap<String, String>,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default)]
    pub device_macs: Vec<String>,
    #[serde(default)]
    pub window: Option<WindowName>,
    /// Field names this read must never keep, removed from the result before it is measured, stored or returned.
    #[serde(default)]
    pub omit_fields: Vec<String>,
    /// Platform constants belong to no organization; every other read names one of Guardian's own scopes.
    #[serde(default)]
    pub org_neutral: bool,
}

impl Validate for RuleRead {
    fn validate(&self) -> Checked {
        check_pattern("plugin id", &self.plugin)?;
        check_text("title", &self.title)?;
        if self.kind == EvidenceKind::Deployment {
            return Err(ContractError(
                "A rule read is service_health, configuration or reference".into(),
            ));
        }
        if !(1..=300).contains(&self.path.chars().count()) || !read_path().is_match(&self.path) {
            return Err(ContractError("A read path is one plain route".into()));
        }
        if let Some(site) = &self.site_id {
            check_identifier("site id", site)?;
        }
        for mac in &self.device_macs {
            check_pattern("device mac", mac)?;
        }
        if self.omit_fields.len() > MAX_OMITTED_FIELDS {
            return Err(ContractError(format!(
                "At most {MAX_OMITTED_FIELDS} omitted fields"
            )));
        }
        for field in &self.omit_fields {
            check_identifier("omitted field", field)?;
        }
        if self.path.contains("..") || self.path.contains("//") {
            return Err(ContractError("A read path names one plain route".into()));
        }
        Ok(())
    }
}

// The Reader ----------------------------------------------------------------------------------------------------------

/// The phase deadlines, on the Reader's clock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Deadlines {
    pub rule: f64,
    pub agent: f64,
}

/// Everything about one read that is fixed before it is made, and identical for its success and its failure.
struct Envelope {
    identity: String,
    source: String,
    kind: EvidenceKind,
    title: String,
    captured_at: Moment,
    window: Option<EvidenceWindow>,
    scope: EvidenceScope,
}

impl Envelope {
    fn evidence(
        &self,
        collection: EvidenceCollection,
        representation: EvidenceRepresentation,
        payload: Map<String, Value>,
        detail: String,
    ) -> Evidence {
        Evidence {
            id: self.identity.clone(),
            source: self.source.clone(),
            kind: self.kind,
            title: self.title.clone(),
            captured_at: self.captured_at,
            window: self.window,
            scope: self.scope.clone(),
            collection,
            representation,
            payload,
            detail,
        }
    }
}

pub type Clock = Box<dyn Fn() -> f64 + Send + Sync>;

/// A call's arguments as sent, and the window they read.
type Prepared = (
    Map<String, Value>,
    Option<EvidenceWindow>,
    Option<WindowName>,
);

/// One attempt's bounded, tenant-safe access to Mist, through injected transports.
pub struct Reader<'r> {
    org_id: String,
    authority: SiteAuthority,
    windows: ReadWindows,
    registry: &'r mut EvidenceRegistry,
    deadlines: Deadlines,
    rule_allowances: IndexMap<String, i64>,
    mcp: Option<Box<dyn McpTransport + 'r>>,
    rules: Option<Box<dyn RuleTransport + 'r>>,
    clock: Clock,
    secrets: Vec<String>,
    catalogue: Option<ToolCatalogue>,
    catalogue_calls: i64,
    mcp_calls: i64,
    rule_reads: i64,
    plugin_reads: HashMap<String, i64>,
    dropped: IndexMap<String, String>,
    cache: HashMap<String, Evidence>,
    results: HashMap<String, Map<String, Value>>,
}

/// What a Reader is built from.
pub struct ReaderSetup<'r> {
    pub org_id: String,
    pub authority: SiteAuthority,
    pub windows: ReadWindows,
    pub deadlines: Deadlines,
    pub rule_allowances: IndexMap<String, i64>,
    pub mcp: Option<Box<dyn McpTransport + 'r>>,
    pub rules: Option<Box<dyn RuleTransport + 'r>>,
    pub clock: Clock,
    pub secrets: Vec<String>,
}

impl<'r> Reader<'r> {
    pub fn new(setup: ReaderSetup<'r>, registry: &'r mut EvidenceRegistry) -> Self {
        Self {
            org_id: setup.org_id,
            authority: setup.authority,
            windows: setup.windows,
            registry,
            deadlines: setup.deadlines,
            rule_allowances: setup.rule_allowances,
            mcp: setup.mcp,
            rules: setup.rules,
            clock: setup.clock,
            secrets: setup.secrets,
            catalogue: None,
            catalogue_calls: 0,
            mcp_calls: 0,
            rule_reads: 0,
            plugin_reads: HashMap::new(),
            dropped: IndexMap::new(),
            cache: HashMap::new(),
            results: HashMap::new(),
        }
    }

    /// The organization Guardian injects into every read.
    pub fn org_id(&self) -> &str {
        &self.org_id
    }

    /// The site authority fixed at attempt start; it never grows.
    pub fn authority(&self) -> &SiteAuthority {
        &self.authority
    }

    pub fn windows(&self) -> &ReadWindows {
        &self.windows
    }

    /// What this attempt has spent. Model turns belong to the agent loop, not to the Reader.
    pub fn budget(&self) -> RunBudget {
        RunBudget {
            model_turns: 0,
            mcp_calls: self.mcp_calls,
            rule_reads: self.rule_reads,
        }
    }

    /// Catalogue discoveries, tracked apart from the attempt's MCP call budget.
    pub fn catalogue_calls(&self) -> i64 {
        self.catalogue_calls
    }

    pub fn registry(&self) -> &EvidenceRegistry {
        self.registry
    }

    pub fn registry_mut(&mut self) -> &mut EvidenceRegistry {
        self.registry
    }

    // -- MCP ------------------------------------------------------------------------------------------------------

    /// Discover the allowlisted tools once per attempt; a failure leaves an empty, explained catalogue.
    pub async fn tools(&mut self) -> ToolCatalogue {
        if let Some(catalogue) = &self.catalogue {
            return catalogue.clone();
        }
        self.catalogue_calls += 1;
        let discovered = match (&self.mcp, self.timeout(Phase::Agent)) {
            (None, _) => Err("No MCP transport is configured for this attempt.".to_string()),
            (Some(_), Err(error)) => Err(error.to_string()),
            (Some(mcp), Ok(timeout)) => mcp
                .list_tools(timeout, MAX_TRANSPORT_BYTES)
                .await
                .map_err(|error| error.0),
        };
        let catalogue = match discovered {
            Err(text) => {
                let mut rejected = IndexMap::new();
                rejected.insert("*".to_string(), detail(&text));
                ToolCatalogue {
                    tools: IndexMap::new(),
                    rejected,
                }
            }
            Ok(result) => dropping(&catalogue(&result), &self.dropped),
        };
        self.catalogue = Some(catalogue.clone());
        catalogue
    }

    /// `drop_tools`: take tools out of this attempt's catalogue; calling one is then rejected like any other tool
    /// outside the allowlist, and the catalogue says why.
    pub fn drop_tools(&mut self, names: &[String], reason: &str) -> ToolCatalogue {
        for name in names {
            self.dropped.insert(name.clone(), reason.to_string());
        }
        if let Some(catalogue) = &self.catalogue {
            self.catalogue = Some(dropping(catalogue, &self.dropped));
        }
        self.catalogue.clone().unwrap_or_else(|| ToolCatalogue {
            tools: IndexMap::new(),
            rejected: self.dropped.clone(),
        })
    }

    /// `call`: make one allowlisted MCP call and record what it returned as evidence.
    pub async fn call(
        &mut self,
        tool: &str,
        arguments: &Map<String, Value>,
    ) -> Result<Evidence, ReadError> {
        let catalogue = self.tools().await;
        let kind = mcp_allowlist::evidence_kind(tool, arguments);
        let (Some(kind), Some(spec)) = (kind, catalogue.tools.get(tool)) else {
            return Err(rejected(
                &format!("{tool} is not an allowlisted read discovered for this attempt."),
                RejectionCategory::ToolNotAllowed,
            ));
        };
        let (prepared, window, name) = self.mcp_arguments(spec, arguments, kind)?;
        let key = canonical(tool, &prepared);
        if let Some(cached) = self.cache.get(&key) {
            return Ok(cached.clone());
        }
        let timeout = self.timeout(Phase::Agent)?;
        if self.mcp_calls >= MAX_MCP_CALLS {
            return Err(rejected(
                &format!("This attempt's {MAX_MCP_CALLS} MCP calls are spent."),
                RejectionCategory::CallBudget,
            ));
        }
        self.mcp_calls += 1;
        let source = format!("mcp:{tool}");
        let discriminator = prepared
            .get(&spec.discriminator)
            .map(py_str)
            .unwrap_or_default();
        let envelope = Envelope {
            identity: self.registry.reserve(&source)?,
            source,
            kind,
            title: format!("{tool} {discriminator}")
                + &name
                    .map(|n| format!(" ({})", n.as_str()))
                    .unwrap_or_default(),
            captured_at: self.windows.as_of,
            window,
            scope: EvidenceScope {
                site_ids: match prepared.get("site_id") {
                    Some(Value::String(site)) => vec![site.clone()],
                    _ => Vec::new(),
                },
                device_macs: Vec::new(),
            },
        };
        let result = match &self.mcp {
            None => Err(TransportError(
                "No MCP transport is configured for this attempt.".into(),
            )),
            Some(mcp) => {
                mcp.call_tool(tool, &prepared, timeout, MAX_TRANSPORT_BYTES)
                    .await
            }
        };
        let result = match result {
            Err(error) => return self.failed(&envelope, &detail(&error.0)),
            Ok(result) => result,
        };
        match tool_result(&result) {
            Err(failure) => self.failed(&envelope, &failure),
            Ok(raw) => self.recorded(
                &envelope,
                &raw,
                MCP_EVIDENCE_ITEM_BUDGET,
                Some(key),
                row_limit(prepared.get("limit")),
                false,
            ),
        }
    }

    /// `full_result`: the whole validated result behind one rule read, for evaluation only; empty for anything else.
    pub fn full_result(&self, evidence: &Evidence) -> Map<String, Value> {
        self.results.get(&evidence.id).cloned().unwrap_or_default()
    }

    // -- rule reads -----------------------------------------------------------------------------------------------

    /// `read`: make one bounded Mist read for a rule plug-in and record it as that plug-in's evidence.
    pub async fn read(&mut self, request: &RuleRead) -> Result<Evidence, ReadError> {
        let params = self.rule_params(request)?;
        let timeout = self.timeout(Phase::Rule)?;
        let spent = self.plugin_reads.get(&request.plugin).copied().unwrap_or(0);
        match self.rule_allowances.get(&request.plugin) {
            Some(allowance) if spent < *allowance => {}
            _ => {
                return Err(rejected(
                    &format!(
                        "Plug-in {} has spent its reads for this attempt.",
                        request.plugin
                    ),
                    RejectionCategory::CallBudget,
                ));
            }
        }
        if self.rule_reads >= MAX_RULE_READS {
            return Err(rejected(
                &format!("This attempt's {MAX_RULE_READS} rule reads are spent."),
                RejectionCategory::CallBudget,
            ));
        }
        self.rule_reads += 1;
        *self.plugin_reads.entry(request.plugin.clone()).or_default() += 1;
        let source = format!("rule:{}", request.plugin);
        let envelope = Envelope {
            identity: self.registry.reserve(&source)?,
            source,
            kind: request.kind,
            title: request.title.clone(),
            captured_at: self.windows.as_of,
            window: request.window.map(|name| self.windows.named(name)),
            scope: EvidenceScope {
                site_ids: request.site_id.iter().cloned().collect(),
                device_macs: request.device_macs.clone(),
            },
        };
        let raw = match &self.rules {
            None => Err(TransportError(
                "No Mist transport is configured for this attempt.".into(),
            )),
            Some(rules) => {
                rules
                    .fetch(&request.path, &params, timeout, MAX_TRANSPORT_BYTES)
                    .await
            }
        };
        match raw {
            Err(error) => self.failed(&envelope, &detail(&error.0)),
            Ok(raw) => self.recorded(
                &envelope,
                &payloads::without_fields(&raw, &request.omit_fields),
                RULE_EVIDENCE_ITEM_BUDGET,
                None,
                params
                    .get("limit")
                    .and_then(|limit| row_limit(Some(&Value::String(limit.clone())))),
                true,
            ),
        }
    }

    // -- internals ------------------------------------------------------------------------------------------------

    /// The call timeout, and the deadline check: no external call starts after its phase has ended.
    fn timeout(&self, phase: Phase) -> Result<f64, ReadError> {
        let deadline = match phase {
            Phase::Rule => self.deadlines.rule,
            Phase::Agent => self.deadlines.agent,
        };
        let remaining = deadline - (self.clock)();
        if remaining <= 0.0 {
            return Err(ReadError::DeadlineExpired(format!(
                "The {} phase deadline has passed.",
                phase.as_str()
            )));
        }
        Ok(CALL_TIMEOUT_CEILING.min(remaining))
    }

    fn mcp_arguments(
        &self,
        spec: &ToolSpec,
        arguments: &Map<String, Value>,
        kind: EvidenceKind,
    ) -> Result<Prepared, ReadError> {
        let mut prepared = Map::new();
        for (name, value) in arguments {
            argument_allowed(spec, name)?;
            prepared.insert(name.clone(), value.clone());
        }
        // Whatever the freeze says the tool takes, an organization that reaches the arguments is compared.
        if let Some(supplied) = prepared.get("org_id").filter(|v| !v.is_null())
            && py_str(supplied) != self.org_id
        {
            return Err(rejected(OTHER_ORG, RejectionCategory::OutOfScope));
        }
        if spec.requires_org {
            prepared.insert("org_id".to_string(), Value::String(self.org_id.clone()));
        }
        for value in prepared.values() {
            self.check_nested(value, 0)?;
        }
        self.check_site(spec, &prepared, kind)?;
        let (window, name) = self.check_window(spec, &mut prepared)?;
        if let Some(location) = first_error(spec, &prepared) {
            return Err(rejected(
                &format!("The arguments do not match the discovered schema at {location}."),
                RejectionCategory::ArgumentInvalid,
            ));
        }
        Ok((prepared, window, name))
    }

    /// Scope a free-form nested argument object exactly like a top-level argument.
    fn check_nested(&self, value: &Value, depth: usize) -> Result<(), ReadError> {
        if depth > payloads::MAX_DEPTH {
            return Err(rejected(
                &format!(
                    "Arguments nested deeper than {} levels are not accepted.",
                    payloads::MAX_DEPTH
                ),
                RejectionCategory::ArgumentInvalid,
            ));
        }
        match value {
            Value::Array(items) => {
                for item in items {
                    self.check_nested(item, depth + 1)?;
                }
                Ok(())
            }
            Value::Object(map) => {
                let scope = match map.get("scope") {
                    Some(scope) if truthy(scope) => py_str(scope),
                    _ => String::new(),
                };
                for (key, nested) in map {
                    self.check_nested_key(key, nested, &scope)?;
                    self.check_nested(nested, depth + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn check_nested_key(&self, key: &str, nested: &Value, scope: &str) -> Result<(), ReadError> {
        if TIME_PARAMS.contains(&key) {
            return Err(rejected(
                "A nested filter carries no time range; the Reader sets the window for the whole call.",
                RejectionCategory::ArgumentInvalid,
            ));
        }
        if payloads::secret_name(key) {
            return Err(rejected(
                CREDENTIAL_ARGUMENTS,
                RejectionCategory::ArgumentInvalid,
            ));
        }
        if (key == "org_id" || (key == "scope_id" && scope == "org"))
            && identities(nested)
                .iter()
                .any(|identity| *identity != self.org_id)
        {
            return Err(rejected(OTHER_ORG, RejectionCategory::OutOfScope));
        }
        if (key == "site_id" || (key == "scope_id" && scope == "site"))
            && !identities(nested)
                .iter()
                .all(|identity| self.authority.allows(identity))
        {
            return Err(rejected(SITE_OUTSIDE, RejectionCategory::OutOfScope));
        }
        Ok(())
    }

    fn check_site(
        &self,
        spec: &ToolSpec,
        prepared: &Map<String, Value>,
        kind: EvidenceKind,
    ) -> Result<(), ReadError> {
        let site = prepared.get("site_id").filter(|v| !v.is_null());
        if let Some(site) = site
            && !self.authority.allows(&py_str(site))
        {
            return Err(rejected(SITE_OUTSIDE, RejectionCategory::OutOfScope));
        }
        if site.is_none()
            && spec.site_scopable
            && kind == EvidenceKind::ServiceHealth
            && !self.authority.org_wide
        {
            return Err(rejected(
                "A site-scoped investigation reads service health one authorized site at a time.",
                RejectionCategory::OutOfScope,
            ));
        }
        Ok(())
    }

    fn check_window(
        &self,
        spec: &ToolSpec,
        prepared: &mut Map<String, Value>,
    ) -> Result<(Option<EvidenceWindow>, Option<WindowName>), ReadError> {
        if !spec.time_ranged {
            if TIME_ARGUMENTS
                .iter()
                .any(|name| prepared.contains_key(*name))
            {
                return Err(rejected(
                    "This read takes no time range, so it reads current state and cannot be given one.",
                    RejectionCategory::OutOfScope,
                ));
            }
            return Ok((None, None));
        }
        let Some((name, window)) = self
            .windows
            .matching(prepared.get("start_time"), prepared.get("end_time"))
        else {
            return Err(rejected(
                "A historical read asks for exactly the before window, the after window, or the two combined.",
                RejectionCategory::OutOfScope,
            ));
        };
        let (start, end) = epochs(&window);
        for (argument, value) in TIME_ARGUMENTS.into_iter().zip([start, end]) {
            let schema = spec.properties.get(argument);
            prepared.insert(argument.to_string(), as_schema_type(schema, value));
        }
        Ok((Some(window), Some(name)))
    }

    fn rule_params(&self, request: &RuleRead) -> Result<IndexMap<String, String>, ReadError> {
        for name in request.params.keys() {
            if TIME_PARAMS.contains(&name.as_str()) {
                return Err(rejected(
                    "A plug-in names the window it reads; the Reader sets the time range.",
                    RejectionCategory::ArgumentInvalid,
                ));
            }
            if payloads::secret_name(name) {
                return Err(rejected(
                    "Credential parameters are not accepted.",
                    RejectionCategory::ArgumentInvalid,
                ));
            }
        }
        self.check_rule_scope(request)?;
        let mut params = request.params.clone();
        if let Some(window) = request.window {
            let (start, end) = self.windows.epochs(window);
            params.insert("start".to_string(), start.to_string());
            params.insert("end".to_string(), end.to_string());
        }
        Ok(params)
    }

    fn check_rule_scope(&self, request: &RuleRead) -> Result<(), ReadError> {
        // Only a path segment puts a read inside an organization or a site.
        let routed: Vec<(String, String)> = path_scope()
            .captures_iter(&request.path)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        let mut identities = routed.clone();
        identities.extend(
            request
                .params
                .iter()
                .filter(|(name, _)| *name == "org_id")
                .map(|(_, value)| ("orgs".to_string(), value.clone())),
        );
        identities.extend(
            request
                .params
                .iter()
                .filter(|(name, _)| *name == "site_id")
                .map(|(_, value)| ("sites".to_string(), value.clone())),
        );
        if let Some(site) = request.site_id.as_ref().filter(|s| !s.is_empty()) {
            identities.push(("sites".to_string(), site.clone()));
        }
        if request.org_neutral {
            if !request.path.starts_with(ORG_NEUTRAL_PREFIX)
                || request.kind != EvidenceKind::Reference
            {
                return Err(rejected(
                    &format!(
                        "Only a reference read under {ORG_NEUTRAL_PREFIX} may be organization neutral."
                    ),
                    RejectionCategory::OutOfScope,
                ));
            }
        } else if routed.is_empty() {
            return Err(rejected(
                "A rule read names one of this investigation's organizations or sites in its path.",
                RejectionCategory::OutOfScope,
            ));
        }
        for (collection, identity) in identities {
            if collection == "orgs" && identity != self.org_id {
                return Err(rejected(OTHER_ORG, RejectionCategory::OutOfScope));
            }
            if collection == "sites" && !self.authority.allows(&identity) {
                return Err(rejected(SITE_OUTSIDE, RejectionCategory::OutOfScope));
            }
        }
        Ok(())
    }

    /// Keep what this investigation may see, redact it, and bound it into the largest form that fits.
    fn recorded(
        &mut self,
        envelope: &Envelope,
        raw: &Value,
        budget: i64,
        cache_key: Option<String>,
        limit: Option<i64>,
        keep: bool,
    ) -> Result<Evidence, ReadError> {
        let (kept, omitted) = self.within_authority(raw, 0);
        if let Some(foreign) = self.foreign(&kept, 0) {
            return self.failed(envelope, foreign);
        }
        if omitted > 0 && !holds_rows(&kept, 0) {
            return self.failed(
                envelope,
                &format!(
                    "All {omitted} rows named an organization or a site outside this investigation's authority."
                ),
            );
        }
        let note = if omitted > 0 {
            format!(
                "{omitted} rows outside this investigation's organization or site authority were left out."
            )
        } else {
            String::new()
        };
        let redacted = payloads::redact(&kept, &self.secrets, true);
        let collection = if omitted > 0 || payloads::has_more(raw, limit) {
            EvidenceCollection::Partial
        } else {
            EvidenceCollection::Complete
        };
        let rows = payloads::row_counts(raw);
        let mut chosen: Option<Evidence> = None;
        for (candidate, representation, detail) in payloads::shrink(
            &payloads::payload_of(redacted),
            Some(&rows),
            omitted == 0 && !payloads::omits(raw),
        ) {
            let text = [note.as_str(), detail.as_str()]
                .iter()
                .filter(|part| !part.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            let evidence = envelope.evidence(
                collection,
                representation,
                candidate,
                prefix(&text, MAX_DETAIL_CHARS),
            );
            let fits = json_size(&evidence) <= budget;
            chosen = Some(evidence);
            if fits {
                break;
            }
        }
        let Some(chosen) = chosen else {
            return self.failed(envelope, "The result could not be bounded.");
        };
        let recorded = self.registry.record(chosen)?;
        if let Some(key) = cache_key {
            self.cache.insert(key, recorded.clone());
        }
        if keep {
            // What the plug-in judges from: the same result, with the same secrets gone, without the storage bounds.
            self.results.insert(
                recorded.id.clone(),
                payloads::payload_of(payloads::redact(&kept, &self.secrets, false)),
            );
        }
        Ok(recorded)
    }

    /// Error evidence: it keeps its E-id and its reason, and it can never satisfy an obligation.
    fn failed(&mut self, envelope: &Envelope, detail: &str) -> Result<Evidence, ReadError> {
        let text = payloads::redact_text(detail, &self.secrets, MAX_DETAIL_CHARS);
        let text = if text.is_empty() {
            "The read failed.".to_string()
        } else {
            text
        };
        Ok(self.registry.record(envelope.evidence(
            EvidenceCollection::Error,
            EvidenceRepresentation::Full,
            Map::new(),
            text,
        ))?)
    }

    /// The result without the rows outside this organization or its sites, and how many were left out.
    fn within_authority(&self, raw: &Value, depth: usize) -> (Value, usize) {
        if depth > payloads::MAX_DEPTH {
            return (raw.clone(), 0);
        }
        match raw {
            Value::Array(items) => {
                let mut kept = Vec::new();
                let mut omitted = 0;
                for item in items {
                    if item.is_object() && self.foreign(item, 0).is_some() {
                        omitted += 1;
                        continue;
                    }
                    let (filtered, dropped) = self.within_authority(item, depth + 1);
                    kept.push(filtered);
                    omitted += dropped;
                }
                (Value::Array(kept), omitted)
            }
            Value::Object(map) => {
                let mut result = Map::new();
                let mut omitted = 0;
                for (key, value) in map {
                    let (filtered, dropped) = self.within_authority(value, depth + 1);
                    result.insert(key.clone(), filtered);
                    omitted += dropped;
                }
                (Value::Object(result), omitted)
            }
            other => (other.clone(), 0),
        }
    }

    /// The first reason a value leaves this investigation's organization or its authorized sites.
    fn foreign(&self, value: &Value, depth: usize) -> Option<&'static str> {
        if depth > payloads::MAX_DEPTH {
            return None;
        }
        match value {
            Value::Object(map) => {
                if let Some(Value::String(organization)) = map.get("org_id")
                    && !organization.is_empty()
                    && *organization != self.org_id
                {
                    return Some("The result carried a foreign organization identity.");
                }
                if let Some(Value::String(site)) = map.get("site_id")
                    && !site.is_empty()
                    && !self.authority.org_wide
                    && !self.authority.allows(site)
                {
                    return Some(
                        "The result named a site outside this investigation's site authority.",
                    );
                }
                map.values().find_map(|item| self.foreign(item, depth + 1))
            }
            Value::Array(items) => items.iter().find_map(|item| self.foreign(item, depth + 1)),
            _ => None,
        }
    }
}

fn argument_allowed(spec: &ToolSpec, name: &str) -> Result<(), ReadError> {
    if let Some((_, reason)) = REJECTED_ARGUMENTS
        .iter()
        .find(|(argument, _)| *argument == name)
    {
        return Err(rejected(reason, RejectionCategory::ArgumentInvalid));
    }
    if payloads::secret_name(name) {
        return Err(rejected(
            CREDENTIAL_ARGUMENTS,
            RejectionCategory::ArgumentInvalid,
        ));
    }
    if !spec.properties.contains_key(name) {
        return Err(rejected(
            &format!("{name} is not an argument of {}.", spec.name),
            RejectionCategory::ArgumentInvalid,
        ));
    }
    Ok(())
}

/// The identities one nested scope key names, whether it holds one or a list of them.
fn identities(value: &Value) -> Vec<&str> {
    let values: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    values
        .into_iter()
        .filter_map(|item| item.as_str().filter(|s| !s.is_empty()))
        .collect()
}

/// Whether any list in the result still holds a row, which is what authority filtering takes away.
fn holds_rows(value: &Value, depth: usize) -> bool {
    if depth > payloads::MAX_DEPTH {
        return false;
    }
    match value {
        Value::Array(items) => items
            .iter()
            .any(|item| item.is_object() || holds_rows(item, depth + 1)),
        Value::Object(map) => map.values().any(|item| holds_rows(item, depth + 1)),
        _ => false,
    }
}

fn dropping(catalogue: &ToolCatalogue, dropped: &IndexMap<String, String>) -> ToolCatalogue {
    if dropped.is_empty() {
        return catalogue.clone();
    }
    let mut rejected = catalogue.rejected.clone();
    for (name, reason) in dropped {
        if catalogue.tools.contains_key(name) {
            rejected.insert(name.clone(), reason.clone());
        }
    }
    ToolCatalogue {
        tools: catalogue
            .tools
            .iter()
            .filter(|(name, _)| !dropped.contains_key(*name))
            .map(|(name, spec)| (name.clone(), spec.clone()))
            .collect(),
        rejected,
    }
}

/// `_catalogue`: the allowlisted tools of a `tools/list` result, and why any of them cannot be used.
pub fn catalogue(result: &Value) -> ToolCatalogue {
    let Some(Value::Array(rows)) = result.as_object().and_then(|r| r.get("tools")) else {
        let mut rejected = IndexMap::new();
        rejected.insert(
            "*".to_string(),
            "The MCP catalogue was not a list of tools.".to_string(),
        );
        return ToolCatalogue {
            tools: IndexMap::new(),
            rejected,
        };
    };
    let mut tools = IndexMap::new();
    let mut rejected = IndexMap::new();
    for row in rows.iter().take(MAX_CATALOGUE_TOOLS) {
        let Some(entry) = row
            .get("name")
            .and_then(Value::as_str)
            .and_then(mcp_allowlist::allowed)
        else {
            continue;
        };
        match tool_spec(entry, row) {
            Ok(spec) => {
                tools.insert(entry.name.to_string(), Arc::new(spec));
            }
            Err(reason) => {
                rejected.insert(entry.name.to_string(), reason);
            }
        }
    }
    ToolCatalogue { tools, rejected }
}

fn tool_spec(entry: &AllowedTool, row: &Value) -> Result<ToolSpec, String> {
    if row
        .get("annotations")
        .and_then(|a| a.as_object())
        .and_then(|a| a.get("readOnlyHint"))
        != Some(&Value::Bool(true))
    {
        return Err("The catalogue does not mark this tool read-only.".into());
    }
    let schema = match row.get("inputSchema") {
        Some(schema @ Value::Object(_)) => schema,
        _ => return Err("The tool has no input schema object.".into()),
    };
    if !payloads::local_references_only(schema) {
        return Err("The input schema carries a nonlocal reference.".into());
    }
    // Building checks the schema against the draft 2020-12 meta-schema first, as Python's `check_schema` does.
    let validator = jsonschema::draft202012::options()
        .should_validate_formats(false)
        .build(schema)
        .map_err(|_| "The input schema is not a valid JSON Schema.".to_string())?;
    let properties: Map<String, Value> = match schema.get("properties") {
        // A property's own schema is only read for its `type`, which a boolean schema does not have.
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };
    if !properties.contains_key(entry.discriminator) {
        return Err("The input schema has no discriminating argument.".into());
    }
    if let Some(disagreement) = contradicted(entry, &properties) {
        return Err(format!(
            "The advertised schema contradicts the frozen allowlist: {disagreement}."
        ));
    }
    let prompt_schema = match payloads::compact_schema(schema, &["org_id"]) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    Ok(ToolSpec {
        name: entry.name.to_string(),
        discriminator: entry.discriminator.to_string(),
        input_schema: schema.clone(),
        prompt_schema,
        validator,
        properties,
        requires_org: entry.requires_org,
        site_scopable: entry.site_scopable,
        time_ranged: entry.time_ranged,
    })
}

/// How the advertised schema disagrees with the frozen scope facts, if it does, as one whole clause.
fn contradicted(entry: &AllowedTool, properties: &Map<String, Value>) -> Option<String> {
    for (argument, frozen) in [
        ("org_id", entry.requires_org),
        ("site_id", entry.site_scopable),
        ("start_time", entry.time_ranged),
        ("end_time", entry.time_ranged),
    ] {
        if frozen && !properties.contains_key(argument) {
            return Some(format!(
                "it has no {argument}, which the freeze says this tool takes"
            ));
        }
        if !frozen && properties.contains_key(argument) {
            return Some(format!(
                "it has {argument}, which the freeze says this tool does not take"
            ));
        }
    }
    None
}

/// The location of the error Python's `validator.validate` raises: the first in its walk of the schema, which follows
/// each schema object's key order, and an array's element order.
fn first_error(spec: &ToolSpec, instance: &Map<String, Value>) -> Option<String> {
    let instance = Value::Object(instance.clone());
    let mut best: Option<(Vec<usize>, Vec<Segment>)> = None;
    for error in spec.validator.iter_errors(&instance) {
        let order = walk_order(
            &spec.input_schema,
            error.schema_path().as_str(),
            error.instance_path().as_str(),
        );
        let segments = instance_segments(&instance, error.instance_path().as_str());
        if best.as_ref().is_none_or(|(o, _)| order < *o) {
            best = Some((order, segments));
        }
    }
    best.map(|(_, segments)| location(&segments))
}

/// One step of an instance path: an object key or an array index, as Python's error path tells them apart.
enum Segment {
    Key(String),
    Index(String),
}

fn instance_segments(instance: &Value, pointer: &str) -> Vec<Segment> {
    let mut node = Some(instance);
    pointer_segments(pointer)
        .into_iter()
        .map(|segment| match node {
            Some(Value::Array(items)) => {
                node = segment.parse::<usize>().ok().and_then(|i| items.get(i));
                Segment::Index(segment)
            }
            Some(Value::Object(map)) => {
                node = map.get(&segment);
                Segment::Key(segment)
            }
            _ => {
                node = None;
                Segment::Key(segment)
            }
        })
        .collect()
}

fn pointer_segments(pointer: &str) -> Vec<String> {
    if pointer.is_empty() {
        return Vec::new();
    }
    pointer
        .trim_start_matches('/')
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect()
}

/// An ordering key for one error: each schema segment's position among its object's keys, and array indices as
/// they are, with the instance indices after so that elements of one `items` keep their order.
fn walk_order(schema: &Value, schema_path: &str, instance_path: &str) -> Vec<usize> {
    let mut order = Vec::new();
    let mut node = schema;
    for segment in pointer_segments(schema_path) {
        match node {
            Value::Object(map) => {
                order.push(map.keys().position(|k| *k == segment).unwrap_or(usize::MAX));
                match map.get(&segment) {
                    Some(next) => node = next,
                    None => break,
                }
            }
            Value::Array(items) => {
                let index: usize = segment.parse().unwrap_or(usize::MAX);
                order.push(index);
                match items.get(index) {
                    Some(next) => node = next,
                    None => break,
                }
            }
            _ => break,
        }
    }
    order.push(usize::MAX - 1);
    order.extend(
        pointer_segments(instance_path)
            .iter()
            .map(|s| s.parse::<usize>().unwrap_or(0)),
    );
    order
}

/// `_location`: a validation path an argument name cannot forge into prose.
fn location(parts: &[Segment]) -> String {
    let rendered: Vec<String> = parts
        .iter()
        .map(|part| match part {
            Segment::Index(index) => index.clone(),
            Segment::Key(key) if safe_location().is_match(key) => key.clone(),
            Segment::Key(_) => "?".to_string(),
        })
        .collect();
    if rendered.is_empty() {
        "the request".to_string()
    } else {
        rendered.join(".")
    }
}

/// `_tool_result`: the JSON a tool returned, or the reason it is not usable evidence.
fn tool_result(result: &Value) -> Result<Value, String> {
    let map = result.as_object();
    let text = match map.and_then(|m| m.get("content")) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_object())
            .filter_map(|item| item.get("text").filter(|t| truthy(t)))
            .map(py_str)
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    };
    let raw = match map
        .and_then(|m| m.get("structuredContent"))
        .filter(|v| !v.is_null())
    {
        Some(raw) => raw.clone(),
        None => match crate::pyjson::loads(&text) {
            Ok(raw) => raw,
            Err(_) => return Err(format!("The tool returned no JSON result. {text}")),
        },
    };
    let flagged = map.and_then(|m| m.get("isError")).is_some_and(truthy);
    if flagged || error_signal(&raw) {
        let shown = if text.is_empty() {
            prefix(&py_str(&raw), 500)
        } else {
            text
        };
        return Err(format!("The tool reported an error. {shown}"));
    }
    Ok(raw)
}

/// Structural error flags only; no untrusted text is read here.
fn error_signal(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    map.get("error").is_some_and(truthy)
        || map.get("success") == Some(&Value::Bool(false))
        || map.get("status") == Some(&Value::String("error".into()))
}

/// `_row_limit`: the row limit a read asked for, when it named one.
fn row_limit(limit: Option<&Value>) -> Option<i64> {
    match limit? {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f.trunc() as i64)
        }),
        Value::String(text) => python_int(text),
        _ => None,
    }
}

/// Python's `int(text)` for a decimal string: surrounding whitespace, a sign, and underscores between digits.
fn python_int(text: &str) -> Option<i64> {
    let text = py_strip(text);
    let (sign, digits) = match text.strip_prefix(['+', '-']) {
        Some(rest) => (if text.starts_with('-') { -1 } else { 1 }, rest),
        None => (1, text),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    digits
        .replace('_', "")
        .parse::<i64>()
        .ok()
        .map(|n| sign * n)
}

fn detail(text: &str) -> String {
    payloads::redact_text(text, &[], MAX_DETAIL_CHARS)
}

/// A cache key: the tool and its arguments with every object's keys sorted.
fn canonical(tool: &str, arguments: &Map<String, Value>) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                Value::Object(
                    keys.into_iter()
                        .map(|k| (k.clone(), sorted(&map[k])))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&Value::Array(vec![
        Value::String(tool.to_string()),
        sorted(&Value::Object(arguments.clone())),
    ]))
    .unwrap_or_default()
}

/// A window as the pair of epoch seconds, truncated like Python's `int(timestamp())`.
pub fn epochs(window: &EvidenceWindow) -> (i64, i64) {
    let seconds = |m: Moment| {
        let micros = m.micros();
        // Truncation toward zero.
        micros / 1_000_000
    };
    (seconds(window.start), seconds(window.end))
}

/// `_seconds`: epoch seconds from an integer or a plain numeric string; anything else is not a time.
fn seconds(value: Option<&Value>) -> Option<i128> {
    match value? {
        Value::Number(n) if n.is_i64() => n.as_i64().map(i128::from),
        Value::Number(n) if n.is_u64() => n.as_u64().map(i128::from),
        Value::Number(n) => {
            let f = n.as_f64()?;
            (f.is_finite() && f.fract() == 0.0 && f.abs() < 1e30).then_some(f as i128)
        }
        Value::String(text) => {
            let stripped = py_strip(text);
            epoch_seconds()
                .is_match(stripped)
                .then(|| stripped.parse::<i128>().ok())
                .flatten()
        }
        _ => None,
    }
}

fn as_schema_type(schema: Option<&Value>, value: i64) -> Value {
    match schema.and_then(|s| s.get("type")) {
        Some(Value::String(kind)) if kind == "integer" || kind == "number" => Value::from(value),
        _ => Value::String(value.to_string()),
    }
}
