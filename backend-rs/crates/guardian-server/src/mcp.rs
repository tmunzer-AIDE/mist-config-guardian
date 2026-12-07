//! Guardian as a read-only MCP server: `POST /mcp` lets an AI client ask what changed, what a change broke and
//! what a configuration looked like, with an access token an administrator created (`api::mcp_tokens`).
//!
//! Every tool is one of the application's own `GET` routes, called in-process as a viewer. Nothing here can write:
//! a tool is a path template and its query parameters, and only `GET` is ever sent.
//!
//! The endpoint speaks both eras of the Streamable HTTP transport on one path. A request carrying the per-request
//! `_meta` of revision 2026-07-28 is served statelessly under that revision, with its header checks; an
//! `initialize` handshake selects the earlier revisions, served without a session since no tool keeps state.

use crate::api::mcp_tokens::PREFIX;
use crate::api::tokens::digest;
use crate::api::{Authenticated, bearer, users};
use crate::http::AppState;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_store::documents::api_token::ApiToken;
use guardian_store::documents::user::UserRole;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The revision without a handshake: version, client and capabilities travel in each request's `_meta`.
const MODERN: &str = "2026-07-28";
/// The handshake revisions, newest first.
const LEGACY: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
const HEADER_MISMATCH: i64 = -32020;
const UNSUPPORTED_VERSION: i64 = -32022;

/// The largest request body read.
const MAX_BODY: usize = 256 * 1024;
/// The longest tool answer sent; longer ones are cut, with a note that says so.
const MAX_ANSWER: usize = 200_000;
/// Tool calls one token may make a minute.
const CALLS_PER_MINUTE: u32 = 120;
/// How long a client may keep the tool list.
const LIST_TTL_MS: i64 = 3_600_000;

const INSTRUCTIONS: &str = "Mist Config Guardian keeps every version of a Juniper Mist organization's \
configuration, records who changed what, and measures whether a change degraded the network. Everything here is \
read-only. Start with list_organizations to get an organization_id, then get_overview. Changes are identified by \
change_group_id, configuration objects by logical_object_id and their versions by version id. Times are ISO 8601 \
in UTC.";

/// What the MCP endpoint needs: the application's state, its API routes to call, and each token's recent calls.
#[derive(Clone)]
pub struct McpState {
    pub app: AppState,
    pub api: Router,
    calls: Arc<Mutex<HashMap<ObjectId, (i64, u32)>>>,
}

impl McpState {
    pub fn new(app: AppState, api: Router) -> Self {
        Self {
            app,
            api,
            calls: Arc::default(),
        }
    }

    /// Count a call against the token's minute, and say whether it is within the limit.
    fn allow(&self, token: ObjectId) -> bool {
        let minute = chrono::Utc::now().timestamp() / 60;
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        calls.retain(|_, (at, _)| *at == minute);
        let entry = calls.entry(token).or_insert((minute, 0));
        entry.1 += 1;
        entry.1 <= CALLS_PER_MINUTE
    }
}

/// How a query parameter is described to the client.
#[derive(Clone, Copy)]
enum Kind {
    Text,
    Integer,
    Boolean,
    Choice(&'static [&'static str]),
}

struct Param {
    name: &'static str,
    kind: Kind,
    required: bool,
    description: &'static str,
}

const fn opt(name: &'static str, kind: Kind, description: &'static str) -> Param {
    Param {
        name,
        kind,
        required: false,
        description,
    }
}

const fn req(name: &'static str, kind: Kind, description: &'static str) -> Param {
    Param {
        name,
        kind,
        required: true,
        description,
    }
}

/// One tool: a `GET` route of the API. `{name}` segments of the path are required identifiers.
struct Tool {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    path: &'static str,
    query: &'static [Param],
}

const RANGES: &[&str] = &["24h", "7d", "30d"];
const SKIP: Param = opt("skip", Kind::Integer, "Rows to skip, for paging.");
const LIMIT: Param = opt("limit", Kind::Integer, "Rows to return.");
const RANGE: Param = opt(
    "range",
    Kind::Choice(RANGES),
    "How far back to look. Defaults to 7d.",
);

const TOOLS: &[Tool] = &[
    Tool {
        name: "list_organizations",
        title: "List organizations",
        description: "The Mist organizations Guardian watches, with each one's id, name, credential and webhook \
                      state. Call this first: every other tool needs an organization_id from it.",
        path: "/organizations",
        query: &[SKIP, LIMIT],
    },
    Tool {
        name: "get_overview",
        title: "Organization overview",
        description: "One organization at a glance: counts of recent changes and of changes that degraded the \
                      network, the latest activity, pending approvals, failed restores, and the safety net \
                      (last backup, webhook, reconciliation and credential state).",
        path: "/organizations/{organization_id}/overview",
        query: &[RANGE],
    },
    Tool {
        name: "list_changes",
        title: "List configuration changes",
        description: "Configuration changes made in Mist, newest first: who made each one, when, what objects it \
                      touched and its impact severity. Filter by actor, by text, or by severity.",
        path: "/organizations/{organization_id}/change-groups",
        query: &[
            RANGE,
            opt(
                "severity",
                Kind::Choice(&["any", "critical", "warning", "none"]),
                "Only changes with this impact severity.",
            ),
            opt(
                "actor",
                Kind::Text,
                "Only changes by this administrator (name or email).",
            ),
            opt("q", Kind::Text, "Only changes whose text matches."),
            SKIP,
            LIMIT,
        ],
    },
    Tool {
        name: "get_change",
        title: "Get one change",
        description: "One change in full: its audit events, the objects and versions it wrote (with the version \
                      ids to compare), the sites it reached and its device events.",
        path: "/organizations/{organization_id}/change-groups/{change_group_id}",
        query: &[],
    },
    Tool {
        name: "list_impact",
        title: "List changes by measured impact",
        description: "Changes with the verdict of outage detection. The default grade, attention, is every change \
                      flagged as likely or possibly degrading the network, ongoing or recovered. Use grade=all for \
                      every evaluated change.",
        path: "/organizations/{organization_id}/outages",
        query: &[
            RANGE,
            opt(
                "grade",
                Kind::Choice(&[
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
                ]),
                "Which verdicts to list. Defaults to attention.",
            ),
            SKIP,
            LIMIT,
        ],
    },
    Tool {
        name: "get_impact",
        title: "Get one change's impact evidence",
        description: "Why a change was or was not flagged: at each site, the service-level signals before and \
                      after the push, the tests each signal passed or failed, the classifier that moved, the \
                      devices it reached, other changes that overlap, and operator feedback.",
        path: "/organizations/{organization_id}/outages/{change_group_id}",
        query: &[],
    },
    Tool {
        name: "get_investigation",
        title: "Get the AI investigation of a change",
        description: "Guardian AI's investigation of a change, when one ran: its verdict, reasoning and evidence. \
                      Answers not found when no investigation exists.",
        path: "/organizations/{organization_id}/change-groups/{change_group_id}/guardian",
        query: &[],
    },
    Tool {
        name: "search",
        title: "Search",
        description: "Find configuration objects, changes and administrators by text.",
        path: "/organizations/{organization_id}/search",
        query: &[
            req(
                "q",
                Kind::Text,
                "The text to look for, at least two characters.",
            ),
            LIMIT,
        ],
    },
    Tool {
        name: "list_objects",
        title: "List configuration objects",
        description: "The configuration objects Guardian holds (WLANs, templates, sites, devices, policies and \
                      so on), each with its logical_object_id and latest version.",
        path: "/organizations/{organization_id}/objects",
        query: &[
            opt(
                "object_type",
                Kind::Text,
                "Only this Mist object type, for example wlans or networktemplates.",
            ),
            opt(
                "scope",
                Kind::Choice(&["org", "site"]),
                "Only organization-level or only site-level objects.",
            ),
            opt("site_id", Kind::Text, "Only objects of this Mist site id."),
            opt("q", Kind::Text, "Only objects whose name matches."),
            opt(
                "include_deleted",
                Kind::Boolean,
                "Also list objects deleted in Mist.",
            ),
            SKIP,
            LIMIT,
        ],
    },
    Tool {
        name: "get_object",
        title: "Get one configuration object",
        description: "One configuration object with its current content.",
        path: "/organizations/{organization_id}/objects/{logical_object_id}",
        query: &[],
    },
    Tool {
        name: "list_object_versions",
        title: "List an object's versions",
        description: "Every stored version of one configuration object, newest first, with the version ids that \
                      compare_versions takes and who wrote each one.",
        path: "/organizations/{organization_id}/objects/{logical_object_id}/versions",
        query: &[SKIP, LIMIT],
    },
    Tool {
        name: "compare_versions",
        title: "Compare two versions",
        description: "What differs between two versions of an object: each added, removed and changed field. \
                      Pass the older version as from_version_id.",
        path: "/organizations/{organization_id}/diff",
        query: &[
            req("from_version_id", Kind::Text, "The older version's id."),
            req("to_version_id", Kind::Text, "The newer version's id."),
        ],
    },
    Tool {
        name: "get_object_at",
        title: "Get an object as it was",
        description: "One configuration object as it was at a past instant.",
        path: "/organizations/{organization_id}/point-in-time/objects/{logical_object_id}",
        query: &[req(
            "at",
            Kind::Text,
            "The instant, ISO 8601, for example 2026-12-01T08:00:00Z.",
        )],
    },
    Tool {
        name: "list_config_findings",
        title: "List configuration findings",
        description: "What Guardian's built-in configuration checks find in the organization now: each rule \
                      (what it looks for, why it matters, how to fix it, whether it is switched on) and each \
                      open or accepted finding with the object it is on and who last changed it.",
        path: "/organizations/{organization_id}/policy",
        query: &[],
    },
    Tool {
        name: "list_backups",
        title: "List backups",
        description: "The snapshots and reconciliations Guardian ran: when, their status, and how many versions \
                      each created or objects it found deleted.",
        path: "/organizations/{organization_id}/snapshots",
        query: &[SKIP, LIMIT],
    },
];

impl Tool {
    /// The `{name}` segments of the path, in order.
    fn identifiers(&self) -> impl Iterator<Item = &'static str> {
        self.path
            .split('/')
            .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
    }

    fn definition(&self) -> Value {
        let mut properties = Map::new();
        let mut required = Vec::new();
        for name in self.identifiers() {
            properties.insert(
                name.into(),
                json!({ "type": "string", "description": identifier_description(name) }),
            );
            required.push(name);
        }
        for param in self.query {
            let mut schema = match param.kind {
                Kind::Text => json!({ "type": "string" }),
                Kind::Integer => json!({ "type": "integer", "minimum": 0 }),
                Kind::Boolean => json!({ "type": "boolean" }),
                Kind::Choice(choices) => json!({ "type": "string", "enum": choices }),
            };
            schema["description"] = json!(param.description);
            properties.insert(param.name.into(), schema);
            if param.required {
                required.push(param.name);
            }
        }
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false,
            },
            "annotations": {
                "title": self.title,
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        })
    }

    /// The API path and query of a call, or what is wrong with its arguments.
    fn request(&self, arguments: &Map<String, Value>) -> Result<String, String> {
        let identifiers: Vec<&str> = self.identifiers().collect();
        if let Some(unknown) = arguments
            .keys()
            .find(|k| !identifiers.contains(&k.as_str()) && self.query.iter().all(|p| p.name != *k))
        {
            return Err(format!("Unknown argument: {unknown}"));
        }
        let mut path = self.path.to_string();
        for name in identifiers {
            let value = arguments
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{name} is required"))?;
            // Identifiers are object ids; anything else never reaches the path.
            if ObjectId::parse_str(value).is_err() {
                return Err(format!("{name} must be a 24-character id"));
            }
            path = path.replace(&format!("{{{name}}}"), value);
        }
        let mut query = form_urlencoded::Serializer::new(String::new());
        for param in self.query {
            let text = match arguments.get(param.name) {
                None | Some(Value::Null) if param.required => {
                    return Err(format!("{} is required", param.name));
                }
                None | Some(Value::Null) => continue,
                Some(Value::String(text)) => text.clone(),
                Some(Value::Bool(flag)) => flag.to_string(),
                Some(Value::Number(number)) => number.to_string(),
                Some(_) => return Err(format!("{} must be a single value", param.name)),
            };
            query.append_pair(param.name, &text);
        }
        let query = query.finish();
        Ok(if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        })
    }
}

fn identifier_description(name: &str) -> &'static str {
    match name {
        "organization_id" => "The organization's id, from list_organizations.",
        "change_group_id" => "The change's id, from list_changes or list_impact.",
        "logical_object_id" => "The configuration object's id, from list_objects or search.",
        _ => "An id.",
    }
}

fn server_info() -> Value {
    json!({ "name": "mist-config-guardian", "title": "Mist Config Guardian", "version": env!("CARGO_PKG_VERSION") })
}

fn rpc_error(status: StatusCode, id: Value, code: i64, message: impl Into<String>) -> Response {
    rpc_error_with(status, id, code, message, None)
}

fn rpc_error_with(
    status: StatusCode,
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> Response {
    let mut error = json!({ "code": code, "message": message.into() });
    if let Some(data) = data {
        error["data"] = data;
    }
    (
        status,
        Json(json!({ "jsonrpc": "2.0", "id": id, "error": error })),
    )
        .into_response()
}

fn rpc_result(id: Value, result: Value) -> Response {
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(json!({ "detail": "A valid access token is required" })),
    )
        .into_response()
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string())
}

/// A mirrored header's value, decoded when it uses the Base64 sentinel form.
fn mirrored(value: &str) -> Option<String> {
    match value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    {
        Some(encoded) => base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok()),
        None => Some(value.to_string()),
    }
}

/// Whether a browser's `Origin` may call the endpoint: the application's own origins only. Other clients send none.
fn origin_allowed(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(origin) = header_value(headers, "origin") else {
        return true;
    };
    let origin = origin.trim_end_matches('/');
    let own = state
        .settings
        .cors_origins
        .iter()
        .any(|o| o.trim_end_matches('/').eq_ignore_ascii_case(origin));
    let same_host = header_value(headers, "host").is_some_and(|host| {
        origin
            .split_once("://")
            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(&host))
    });
    own || same_host
}

/// The token a request presents and the viewer it reads as, or `None` when it presents no live token.
async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> anyhow::Result<Option<(ApiToken, Authenticated)>> {
    let Some(services) = &state.services else {
        return Ok(None);
    };
    let Some(presented) = bearer(headers).filter(|t| t.starts_with(PREFIX)) else {
        return Ok(None);
    };
    let tokens = services.store.collection::<ApiToken>();
    let Some(token) = tokens
        .find_one(doc! { "token_hash": digest(&presented) })
        .await?
    else {
        return Ok(None);
    };
    let now = DateTime::now();
    if token
        .expires_at
        .is_some_and(|at| at.timestamp_millis() <= now.timestamp_millis())
    {
        return Ok(None);
    }
    let Some(mut user) = users::get(&services.store, token.created_by)
        .await
        .map_err(|_| anyhow::anyhow!("reading the token's owner failed"))?
        .filter(|u| u.is_active && u.role == UserRole::Administrator)
    else {
        return Ok(None);
    };
    // Whoever created it, a token only ever reads.
    user.role = UserRole::Viewer;
    if token
        .last_used_at
        .is_none_or(|at| now.timestamp_millis() - at.timestamp_millis() >= 60_000)
    {
        tokens
            .update_one(
                doc! { "_id": token.id },
                doc! { "$set": { "last_used_at": now } },
            )
            .await?;
    }
    Ok(Some((
        token,
        Authenticated {
            user,
            session: None,
        },
    )))
}

/// `GET` and `DELETE /mcp`: there is no stream to open and no session to end.
pub async fn not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        Json(json!({ "detail": "The MCP endpoint accepts POST only" })),
    )
        .into_response()
}

/// `POST /mcp`: one JSON-RPC request or notification.
pub async fn endpoint(State(mcp): State<McpState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let headers = parts.headers;
    if !origin_allowed(&mcp.app, &headers) {
        return rpc_error(
            StatusCode::FORBIDDEN,
            Value::Null,
            INVALID_REQUEST,
            "This origin may not call the MCP endpoint",
        );
    }
    let (token, viewer) = match authenticate(&mcp.app, &headers).await {
        Ok(Some(found)) => found,
        Ok(None) => return unauthorized(),
        Err(error) => {
            tracing::error!(error = format!("{error:#}"), "MCP sign-in failed");
            return rpc_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                Value::Null,
                INTERNAL_ERROR,
                "Internal error",
            );
        }
    };
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return rpc_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            Value::Null,
            INVALID_REQUEST,
            "The request is too large",
        );
    };
    let Ok(message) = serde_json::from_slice::<Value>(&bytes) else {
        return rpc_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            PARSE_ERROR,
            "The body is not JSON",
        );
    };
    let Some(method) = message
        .as_object()
        .filter(|m| m.get("jsonrpc").and_then(Value::as_str) == Some("2.0"))
        .and_then(|m| m.get("method"))
        .and_then(Value::as_str)
    else {
        return rpc_error(
            StatusCode::BAD_REQUEST,
            Value::Null,
            INVALID_REQUEST,
            "The body must be one JSON-RPC 2.0 request or notification",
        );
    };
    let empty = Map::new();
    let params = message
        .get("params")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let Some(id) = message
        .get("id")
        .filter(|id| id.is_string() || id.is_number())
        .cloned()
    else {
        // A notification: nothing to answer.
        return StatusCode::ACCEPTED.into_response();
    };

    let body_version = params
        .get("_meta")
        .and_then(|m| m.get(META_VERSION))
        .and_then(Value::as_str);
    let header_version = header_value(&headers, "mcp-protocol-version");
    let modern = body_version.is_some()
        || (method != "initialize" && header_version.as_deref() == Some(MODERN));
    if modern {
        if let Err(refusal) = check_modern(&headers, method, params, body_version, &id) {
            return *refusal;
        }
    } else if method != "initialize"
        && let Some(version) = &header_version
        && !LEGACY.contains(&version.as_str())
    {
        return unsupported(id, version);
    }

    let result = match method {
        "server/discover" if modern => json!({
            "supportedVersions": [MODERN],
            "capabilities": { "tools": {} },
            "_meta": { META_SERVER: server_info() },
            "instructions": INSTRUCTIONS,
            "ttlMs": LIST_TTL_MS,
            "cacheScope": "public",
        }),
        "initialize" if !modern => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            json!({
                "protocolVersion": requested.filter(|v| LEGACY.contains(v)).unwrap_or(LEGACY[0]),
                "capabilities": { "tools": {} },
                "serverInfo": server_info(),
                "instructions": INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" => {
            let mut result =
                json!({ "tools": TOOLS.iter().map(Tool::definition).collect::<Vec<_>>() });
            if modern {
                result["ttlMs"] = json!(LIST_TTL_MS);
                result["cacheScope"] = json!("public");
            }
            result
        }
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(tool) = TOOLS.iter().find(|t| t.name == name) else {
                return rpc_error(
                    StatusCode::OK,
                    id,
                    INVALID_PARAMS,
                    format!("Unknown tool: {name}"),
                );
            };
            let arguments = match params.get("arguments") {
                None | Some(Value::Null) => &empty,
                Some(Value::Object(arguments)) => arguments,
                Some(_) => {
                    return rpc_error(
                        StatusCode::OK,
                        id,
                        INVALID_PARAMS,
                        "arguments must be an object",
                    );
                }
            };
            if !mcp.allow(token.id) {
                tool_result(
                    "Too many calls with this token in the last minute. Wait before calling again."
                        .into(),
                    true,
                )
            } else {
                call(&mcp, tool, arguments, &token, viewer).await
            }
        }
        _ => {
            // The modern revision answers an unknown method with 404, so that a client can tell this server
            // from one that does not host the endpoint at all.
            let status = if modern {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            };
            return rpc_error(
                status,
                id,
                METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            );
        }
    };
    let mut result = result;
    if modern {
        result["resultType"] = json!("complete");
    }
    rpc_result(id, result)
}

fn unsupported(id: Value, requested: &str) -> Response {
    let mut supported = vec![MODERN];
    supported.extend_from_slice(LEGACY);
    rpc_error_with(
        StatusCode::BAD_REQUEST,
        id,
        UNSUPPORTED_VERSION,
        "Unsupported protocol version",
        Some(json!({ "supported": supported, "requested": requested })),
    )
}

/// The checks revision 2026-07-28 asks of every request: a supported version, and headers that mirror the body.
fn check_modern(
    headers: &HeaderMap,
    method: &str,
    params: &Map<String, Value>,
    body_version: Option<&str>,
    id: &Value,
) -> Result<(), Box<Response>> {
    let mismatch = |message: String| {
        Box::new(rpc_error(
            StatusCode::BAD_REQUEST,
            id.clone(),
            HEADER_MISMATCH,
            format!("Header mismatch: {message}"),
        ))
    };
    let header_version = header_value(headers, "mcp-protocol-version")
        .ok_or_else(|| mismatch("the MCP-Protocol-Version header is missing".into()))?;
    let body_version = body_version
        .ok_or_else(|| mismatch(format!("the request's _meta does not carry {META_VERSION}")))?;
    if header_version != body_version {
        return Err(mismatch(format!(
            "MCP-Protocol-Version header value '{header_version}' does not match body value '{body_version}'"
        )));
    }
    if body_version != MODERN {
        return Err(Box::new(unsupported(id.clone(), body_version)));
    }
    let header_method = header_value(headers, "mcp-method")
        .ok_or_else(|| mismatch("the Mcp-Method header is missing".into()))?;
    if header_method != method {
        return Err(mismatch(format!(
            "Mcp-Method header value '{header_method}' does not match body value '{method}'"
        )));
    }
    if method == "tools/call" {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let header_name = header_value(headers, "mcp-name")
            .ok_or_else(|| mismatch("the Mcp-Name header is missing".into()))?;
        if mirrored(&header_name).as_deref() != Some(name) {
            return Err(mismatch(format!(
                "Mcp-Name header value '{header_name}' does not match body value '{name}'"
            )));
        }
    }
    Ok(())
}

fn tool_result(text: String, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

/// Whether the token may read the organization a call names.
fn may_read(token: &ApiToken, arguments: &Map<String, Value>) -> bool {
    token.organization_ids.is_empty()
        || arguments
            .get("organization_id")
            .and_then(Value::as_str)
            .and_then(|id| ObjectId::parse_str(id).ok())
            .is_none_or(|id| token.organization_ids.contains(&id))
}

/// Run a tool: the API route it stands for, as the token's viewer.
async fn call(
    mcp: &McpState,
    tool: &Tool,
    arguments: &Map<String, Value>,
    token: &ApiToken,
    viewer: Authenticated,
) -> Value {
    let target = match tool.request(arguments) {
        Ok(target) => target,
        Err(problem) => return tool_result(problem, true),
    };
    if !may_read(token, arguments) {
        return tool_result(
            "This access token may not read that organization.".into(),
            true,
        );
    }
    let mut request = match axum::http::Request::builder()
        .method(Method::GET)
        .uri(&target)
        .body(Body::empty())
    {
        Ok(request) => request,
        Err(_) => return tool_result("The arguments do not form a valid request.".into(), true),
    };
    request.extensions_mut().insert(viewer);
    let response = match tower::Service::call(&mut mcp.api.clone(), request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let status = response.status();
    let Ok(bytes) = axum::body::to_bytes(response.into_body(), usize::MAX).await else {
        return tool_result("Guardian could not produce an answer.".into(), true);
    };
    tracing::info!(tool = tool.name, token = %token.id, status = status.as_u16(), "MCP tool call");
    let mut payload: Value = match serde_json::from_slice(&bytes) {
        Ok(payload) => payload,
        Err(_) if status.is_success() => {
            return tool_result(String::from_utf8_lossy(&bytes).into_owned(), false);
        }
        Err(_) => return tool_result(format!("Guardian answered HTTP {}.", status.as_u16()), true),
    };
    if !status.is_success() {
        let detail = match &payload["detail"] {
            Value::String(detail) => detail.clone(),
            Value::Null => format!("Guardian answered HTTP {}.", status.as_u16()),
            other => other.to_string(),
        };
        return tool_result(detail, true);
    }
    if tool.name == "list_organizations"
        && !token.organization_ids.is_empty()
        && let Some(items) = payload["items"].as_array_mut()
    {
        items.retain(|item| {
            item["id"]
                .as_str()
                .and_then(|id| ObjectId::parse_str(id).ok())
                .is_some_and(|id| token.organization_ids.contains(&id))
        });
        let total = items.len();
        payload["total"] = json!(total);
    }
    let mut text = payload.to_string();
    if text.len() > MAX_ANSWER {
        let mut end = MAX_ANSWER;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str(
            "\n[Cut: the answer was longer than this tool sends. Narrow it with a filter, a smaller limit, or skip.]",
        );
    }
    tool_result(text, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str) -> &'static Tool {
        TOOLS.iter().find(|t| t.name == name).unwrap()
    }

    fn arguments(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    const ORG: &str = "64b000000000000000000001";

    #[test]
    fn every_tool_is_a_named_read_with_a_closed_schema() {
        let mut names = std::collections::BTreeSet::new();
        for tool in TOOLS {
            assert!(names.insert(tool.name), "{} is declared twice", tool.name);
            assert!(tool.path.starts_with('/'));
            let definition = tool.definition();
            assert_eq!(definition["annotations"]["readOnlyHint"], true);
            assert_eq!(definition["inputSchema"]["type"], "object");
            assert_eq!(definition["inputSchema"]["additionalProperties"], false);
            for name in tool.identifiers() {
                assert!(
                    definition["inputSchema"]["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(name))
                );
            }
        }
    }

    #[test]
    fn a_call_becomes_a_path_and_an_encoded_query() {
        let target = tool("list_changes")
            .request(&arguments(json!({
                "organization_id": ORG, "range": "24h", "q": "guest wifi & more", "limit": 5,
            })))
            .unwrap();
        assert_eq!(
            target,
            format!("/organizations/{ORG}/change-groups?range=24h&q=guest+wifi+%26+more&limit=5")
        );
        assert_eq!(
            tool("list_organizations").request(&Map::new()).unwrap(),
            "/organizations"
        );
        let flagged = tool("list_objects")
            .request(&arguments(
                json!({ "organization_id": ORG, "include_deleted": true }),
            ))
            .unwrap();
        assert!(flagged.ends_with("?include_deleted=true"));
    }

    #[test]
    fn identifiers_must_be_ids_and_arguments_must_be_known() {
        let get = tool("get_change");
        for bad in ["../users", "abc", "64b000000000000000000001/x", ""] {
            let refused = get
                .request(&arguments(
                    json!({ "organization_id": ORG, "change_group_id": bad }),
                ))
                .unwrap_err();
            assert_eq!(refused, "change_group_id must be a 24-character id");
        }
        assert_eq!(
            get.request(&arguments(json!({ "organization_id": ORG })))
                .unwrap_err(),
            "change_group_id is required"
        );
        assert_eq!(
            tool("get_overview")
                .request(&arguments(json!({ "organization_id": ORG, "as_of": "x" })))
                .unwrap_err(),
            "Unknown argument: as_of"
        );
        assert_eq!(
            tool("search")
                .request(&arguments(json!({ "organization_id": ORG })))
                .unwrap_err(),
            "q is required"
        );
    }

    #[test]
    fn mirrored_headers_decode_the_base64_form() {
        assert_eq!(mirrored("get_change").as_deref(), Some("get_change"));
        assert_eq!(
            mirrored("=?base64?Z2V0X2NoYW5nZQ==?=").as_deref(),
            Some("get_change")
        );
        assert_eq!(mirrored("=?base64?***?="), None);
    }
}
