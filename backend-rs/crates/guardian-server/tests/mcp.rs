//! The read-only MCP endpoint against a real database: managing access tokens, signing in with one, both protocol
//! eras, the tools reading the application's own routes, and what a token may not do. This backend's own, so there
//! is no recording to replay. Set `GUARDIAN_TEST_MONGODB_URL`.

use axum::body::Body;
use axum::http::Request;
use bson::oid::ObjectId;
use bson::{DateTime, Document, doc};
use guardian_core::vault::Vault;
use guardian_server::api::tokens;
use guardian_server::config::Settings;
use guardian_server::http::{AppState, Services, router};
use guardian_store::Store;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "65a1f0000000000000000041";
const VIEWER: &str = "65a1f0000000000000000042";

struct World {
    app: axum::Router,
    store: Store,
    settings: Settings,
    lab: ObjectId,
    other: ObjectId,
}

/// What an MCP request sends beside its body.
#[derive(Default, Clone)]
struct Call<'a> {
    token: Option<&'a str>,
    headers: Vec<(&'a str, &'a str)>,
}

impl World {
    async fn send(&self, request: Request<Body>) -> (u16, Value, axum::http::HeaderMap) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            headers,
        )
    }

    /// An API call as a signed-in user.
    async fn api(&self, method: &str, path: &str, user: &str, body: Option<Value>) -> (u16, Value) {
        let token = tokens::encode(
            &tokens::claims(user, tokens::ISSUER, 3600, None),
            &self.settings.secret_key,
        );
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let (status, payload, _) = self.send(request.body(body).unwrap()).await;
        (status, payload)
    }

    async fn mcp(&self, call: &Call<'_>, body: Value) -> (u16, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(token) = call.token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in &call.headers {
            request = request.header(*name, *value);
        }
        let (status, payload, _) = self
            .send(request.body(Body::from(body.to_string())).unwrap())
            .await;
        (status, payload)
    }

    /// A tool call in the handshake era; the tool's text and whether it is an error.
    async fn tool(&self, token: &str, name: &str, arguments: Value) -> (String, bool) {
        let call = Call {
            token: Some(token),
            headers: vec![("mcp-protocol-version", "2025-11-25")],
        };
        let (status, payload) = self
            .mcp(
                &call,
                json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                        "params": { "name": name, "arguments": arguments } }),
            )
            .await;
        assert_eq!(status, 200, "{payload}");
        let result = &payload["result"];
        (
            result["content"][0]["text"].as_str().unwrap().to_string(),
            result["isError"].as_bool().unwrap(),
        )
    }

    async fn new_token(&self, body: Value) -> String {
        let (status, created) = self
            .api("POST", "/settings/mcp-tokens", ADMIN, Some(body))
            .await;
        assert_eq!(status, 201, "{created}");
        created["token"].as_str().unwrap().to_string()
    }
}

async fn world(name: &str) -> Option<World> {
    let Ok(url) = std::env::var("GUARDIAN_TEST_MONGODB_URL") else {
        eprintln!("GUARDIAN_TEST_MONGODB_URL is not set; skipping");
        return None;
    };
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../guardian-core/tests/data/api.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let mut environment: HashMap<String, String> = fixture["environment"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    environment.insert(
        "PUBLIC_BASE_URL".into(),
        "https://guardian.example.net".into(),
    );
    environment.insert("CORS_ORIGINS".into(), "https://guardian.example.net".into());
    let settings = Settings::from_lookup(|name| environment.get(name).cloned()).unwrap();
    let store = Store::connect(
        &url,
        &format!("guardian_mcp_{name}"),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    store.database().drop().await.unwrap();
    store.ensure_indexes(&[]).await.unwrap();
    let db = store.database();
    let now = DateTime::now();
    for (user, role) in [(ADMIN, "administrator"), (VIEWER, "viewer")] {
        db.collection::<Document>("users")
            .insert_one(doc! {
                "_id": ObjectId::parse_str(user).unwrap(), "created_at": now, "updated_at": now,
                "email": format!("{role}@example.net"), "display_name": format!("The {role}"),
                "password_hash": "unused", "role": role, "is_active": true, "status": "active",
                "preferences": { "timezone": "UTC", "clock": "24h", "landing_page": "overview" },
            })
            .await
            .unwrap();
    }
    let (lab, other) = (ObjectId::new(), ObjectId::new());
    for (id, name) in [(lab, "Lab"), (other, "Other")] {
        db.collection::<Document>("organizations")
            .insert_one(doc! {
                "_id": id, "created_at": now, "updated_at": now, "mist_org_id": format!("org-{name}"),
                "name": name, "status": "verified", "encrypted_service_token": "unused",
                "service_token_last_four": "abcd",
            })
            .await
            .unwrap();
    }
    let app = router(AppState {
        settings: Arc::new(settings.clone()),
        ready: Arc::new(AtomicBool::new(true)),
        services: Some(Arc::new(Services {
            store: store.clone(),
            vault: Vault::new(&settings.credential_encryption_key),
            queue: guardian_jobs::JobQueue::new(db, "mcp-test", Duration::from_secs(30)),
            mist: guardian_server::mist::MistEndpoint::default(),
            ai_summaries: Default::default(),
        })),
    });
    Some(World {
        app,
        store,
        settings,
        lab,
        other,
    })
}

#[tokio::test]
async fn administrators_create_list_and_revoke_tokens_shown_once() {
    let Some(world) = world("tokens").await else {
        return;
    };
    let path = "/settings/mcp-tokens";
    assert_eq!(world.api("GET", path, VIEWER, None).await.0, 403);
    assert_eq!(
        world
            .api("POST", path, VIEWER, Some(json!({ "name": "x" })))
            .await
            .0,
        403
    );
    for refused in [
        json!({}),
        json!({ "name": "  " }),
        json!({ "name": "x", "expires_in_days": 0 }),
        json!({ "name": "x", "organization_ids": ["nope"] }),
        json!({ "name": "x", "organization_ids": [ObjectId::new().to_hex()] }),
    ] {
        let (status, _) = world.api("POST", path, ADMIN, Some(refused.clone())).await;
        assert_eq!(status, 422, "{refused}");
    }

    let (status, created) = world
        .api(
            "POST",
            path,
            ADMIN,
            Some(json!({ "name": " Claude ", "organization_ids": [world.lab.to_hex()], "expires_in_days": 30 })),
        )
        .await;
    assert_eq!(status, 201);
    let token = created["token"].as_str().unwrap();
    assert!(token.starts_with("mcg_") && token.len() > 40);
    assert_eq!(created["name"], "Claude");
    assert_eq!(created["last_four"], token[token.len() - 4..]);
    assert_eq!(created["organization_ids"], json!([world.lab.to_hex()]));
    assert!(created["expires_at"].is_string());

    let stored = world
        .store
        .raw("api_tokens")
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.get_str("token_hash").unwrap(), tokens::digest(token));
    assert!(
        !stored.to_string().contains(token),
        "the token itself is never stored"
    );

    let (status, listed) = world.api("GET", path, ADMIN, None).await;
    assert_eq!(status, 200);
    assert_eq!(listed["endpoint"], "https://guardian.example.net/mcp");
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert!(listed["items"][0].get("token").is_none());
    assert_eq!(listed["items"][0]["last_used_at"], Value::Null);

    let id = created["id"].as_str().unwrap();
    assert_eq!(
        world
            .api("DELETE", &format!("{path}/{id}"), ADMIN, None)
            .await
            .0,
        204
    );
    assert_eq!(
        world
            .api("DELETE", &format!("{path}/{id}"), ADMIN, None)
            .await
            .0,
        404
    );
    let call = Call {
        token: Some(token),
        ..Call::default()
    };
    let (status, _) = world
        .mcp(
            &call,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        )
        .await;
    assert_eq!(status, 401, "a revoked token stops working at once");
}

#[tokio::test]
async fn only_a_live_token_of_an_active_administrator_signs_in() {
    let Some(world) = world("signin").await else {
        return;
    };
    let token = world.new_token(json!({ "name": "t" })).await;
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });
    let with = |token: &'static str| Call {
        token: Some(token),
        ..Call::default()
    };

    let (status, _) = world.mcp(&Call::default(), ping.clone()).await;
    assert_eq!(status, 401);
    assert_eq!(world.mcp(&with("mcg_wrong"), ping.clone()).await.0, 401);
    // A signed-in user's own bearer token is not an MCP access token.
    let session = tokens::encode(
        &tokens::claims(ADMIN, tokens::ISSUER, 3600, None),
        &world.settings.secret_key,
    );
    let call = Call {
        token: Some(&session),
        ..Call::default()
    };
    assert_eq!(world.mcp(&call, ping.clone()).await.0, 401);

    let call = Call {
        token: Some(&token),
        ..Call::default()
    };
    let (status, pong) = world.mcp(&call, ping.clone()).await;
    assert_eq!((status, &pong["result"]), (200, &json!({})));
    let stored = world
        .store
        .raw("api_tokens")
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert!(stored.get_datetime("last_used_at").is_ok());

    // Another site's page may not call the endpoint with a token it got hold of; the application's own may.
    let mut foreign = call.clone();
    foreign.headers = vec![("origin", "https://evil.example")];
    assert_eq!(world.mcp(&foreign, ping.clone()).await.0, 403);
    let mut own = call.clone();
    own.headers = vec![("origin", "https://guardian.example.net")];
    assert_eq!(world.mcp(&own, ping.clone()).await.0, 200);

    // Expired.
    world
        .store
        .raw("api_tokens")
        .update_one(
            doc! {},
            doc! { "$set": { "expires_at": DateTime::from_millis(DateTime::now().timestamp_millis() - 1000) } },
        )
        .await
        .unwrap();
    assert_eq!(world.mcp(&call, ping.clone()).await.0, 401);
    world
        .store
        .raw("api_tokens")
        .update_one(doc! {}, doc! { "$set": { "expires_at": null } })
        .await
        .unwrap();
    assert_eq!(world.mcp(&call, ping.clone()).await.0, 200);

    // Its creator no longer an administrator, then deactivated.
    let admin = doc! { "_id": ObjectId::parse_str(ADMIN).unwrap() };
    for change in [
        doc! { "role": "operator" },
        doc! { "role": "administrator", "is_active": false },
    ] {
        world
            .store
            .raw("users")
            .update_one(admin.clone(), doc! { "$set": change })
            .await
            .unwrap();
        assert_eq!(world.mcp(&call, ping.clone()).await.0, 401);
    }
}

#[tokio::test]
async fn the_handshake_era_initializes_lists_and_calls() {
    let Some(world) = world("legacy").await else {
        return;
    };
    let token = world.new_token(json!({ "name": "t" })).await;
    let call = Call {
        token: Some(&token),
        ..Call::default()
    };
    for (requested, answered) in [
        ("2025-06-18", "2025-06-18"),
        ("2025-11-25", "2025-11-25"),
        ("2024-11-05", "2025-11-25"),
    ] {
        let (status, payload) = world
            .mcp(
                &call,
                json!({ "jsonrpc": "2.0", "id": "a", "method": "initialize", "params": {
                    "protocolVersion": requested, "capabilities": {},
                    "clientInfo": { "name": "test", "version": "1" } } }),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(payload["id"], "a");
        let result = &payload["result"];
        assert_eq!(result["protocolVersion"], answered);
        assert_eq!(result["capabilities"], json!({ "tools": {} }));
        assert_eq!(result["serverInfo"]["name"], "mist-config-guardian");
        assert!(
            result["instructions"]
                .as_str()
                .unwrap()
                .contains("read-only")
        );
        assert!(result.get("resultType").is_none());
    }

    let (status, payload) = world
        .mcp(
            &call,
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;
    assert_eq!((status, payload), (202, Value::Null));

    let mut versioned = call.clone();
    versioned.headers = vec![("mcp-protocol-version", "2025-06-18")];
    let (status, payload) = world
        .mcp(
            &versioned,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await;
    assert_eq!(status, 200);
    let tools = payload["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 15);
    assert!(
        tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true)
    );
    assert!(payload["result"].get("ttlMs").is_none());

    let (status, payload) = world
        .mcp(
            &versioned,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list" }),
        )
        .await;
    assert_eq!((status, &payload["error"]["code"]), (200, &json!(-32601)));
    let (status, payload) = world
        .mcp(
            &versioned,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "delete_everything" } }),
        )
        .await;
    assert_eq!((status, &payload["error"]["code"]), (200, &json!(-32602)));

    let mut unknown = call.clone();
    unknown.headers = vec![("mcp-protocol-version", "1999-01-01")];
    let (status, payload) = world
        .mcp(
            &unknown,
            json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }),
        )
        .await;
    assert_eq!((status, &payload["error"]["code"]), (400, &json!(-32022)));

    for bad in [
        "not json".to_string(),
        json!([]).to_string(),
        json!({ "id": 1 }).to_string(),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(bad))
            .unwrap();
        assert_eq!(world.send(request).await.0, 400);
    }
    for method in ["GET", "DELETE"] {
        let request = Request::builder()
            .method(method)
            .uri("/mcp")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, headers) = world.send(request).await;
        assert_eq!(status, 405);
        assert_eq!(headers["allow"], "POST");
    }
}

#[tokio::test]
async fn the_per_request_era_discovers_and_checks_its_headers() {
    let Some(world) = world("modern").await else {
        return;
    };
    let token = world.new_token(json!({ "name": "t" })).await;
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    let headers = |method: &'static str| Call {
        token: Some(&token),
        headers: vec![
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", method),
        ],
    };

    let (status, payload) = world
        .mcp(
            &headers("server/discover"),
            json!({ "jsonrpc": "2.0", "id": "d", "method": "server/discover", "params": { "_meta": meta } }),
        )
        .await;
    assert_eq!(status, 200, "{payload}");
    let result = &payload["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(result["capabilities"], json!({ "tools": {} }));
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "mist-config-guardian"
    );
    assert!(result["ttlMs"].as_i64().unwrap() > 0);
    assert_eq!(result["cacheScope"], "public");

    let (status, payload) = world
        .mcp(
            &headers("tools/list"),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "_meta": meta } }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(payload["result"]["resultType"], "complete");
    assert_eq!(payload["result"]["cacheScope"], "public");
    assert!(!payload["result"]["tools"].as_array().unwrap().is_empty());

    let call_body = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "list_organizations", "arguments": {}, "_meta": meta } });
    let mut named = headers("tools/call");
    named.headers.push(("mcp-name", "list_organizations"));
    let (status, payload) = world.mcp(&named, call_body.clone()).await;
    assert_eq!(status, 200, "{payload}");
    assert_eq!(payload["result"]["resultType"], "complete");
    assert_eq!(payload["result"]["isError"], false);
    let mut encoded = headers("tools/call");
    encoded
        .headers
        .push(("mcp-name", "=?base64?bGlzdF9vcmdhbml6YXRpb25z?="));
    assert_eq!(world.mcp(&encoded, call_body.clone()).await.0, 200);

    // Headers that are missing or disagree with the body.
    let mut wrong_name = headers("tools/call");
    wrong_name.headers.push(("mcp-name", "get_change"));
    let wrong_method = {
        let mut call = headers("tools/list");
        call.headers.push(("mcp-name", "list_organizations"));
        call
    };
    let no_version = Call {
        token: Some(&token),
        headers: vec![
            ("mcp-method", "tools/call"),
            ("mcp-name", "list_organizations"),
        ],
    };
    for call in [headers("tools/call"), wrong_name, wrong_method, no_version] {
        let (status, payload) = world.mcp(&call, call_body.clone()).await;
        assert_eq!(
            (status, &payload["error"]["code"]),
            (400, &json!(-32020)),
            "{payload}"
        );
    }
    // The header says this revision but the body carries no metadata.
    let (status, payload) = world
        .mcp(
            &headers("tools/list"),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        )
        .await;
    assert_eq!((status, &payload["error"]["code"]), (400, &json!(-32020)));

    // A version this server does not speak.
    let future = json!({ "io.modelcontextprotocol/protocolVersion": "2030-01-01" });
    let call = Call {
        token: Some(&token),
        headers: vec![
            ("mcp-protocol-version", "2030-01-01"),
            ("mcp-method", "tools/list"),
        ],
    };
    let (status, payload) = world
        .mcp(
            &call,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": { "_meta": future } }),
        )
        .await;
    assert_eq!((status, &payload["error"]["code"]), (400, &json!(-32022)));
    assert_eq!(payload["error"]["data"]["requested"], "2030-01-01");
    assert_eq!(payload["error"]["data"]["supported"][0], "2026-07-28");

    // Unknown methods answer 404 with a JSON-RPC error; the handshake is not part of this revision.
    for method in ["resources/list", "initialize"] {
        let call = Call {
            token: Some(&token),
            headers: vec![
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", method),
            ],
        };
        let (status, payload) = world
            .mcp(
                &call,
                json!({ "jsonrpc": "2.0", "id": 5, "method": method, "params": { "_meta": meta } }),
            )
            .await;
        assert_eq!(
            (status, &payload["error"]["code"]),
            (404, &json!(-32601)),
            "{method}"
        );
    }
}

#[tokio::test]
async fn tools_read_the_applications_own_routes_as_a_viewer() {
    let Some(world) = world("tools").await else {
        return;
    };
    let token = world.new_token(json!({ "name": "t" })).await;
    let lab = world.lab.to_hex();

    let (text, error) = world.tool(&token, "list_organizations", json!({})).await;
    assert!(!error, "{text}");
    let listed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(listed["total"], 2);
    let names: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Lab", "Other"]);
    assert!(!text.contains("encrypted_service_token"));

    let (_, direct) = world
        .api(
            "GET",
            &format!("/organizations/{lab}/overview?range=24h"),
            VIEWER,
            None,
        )
        .await;
    let (text, error) = world
        .tool(
            &token,
            "get_overview",
            json!({ "organization_id": lab, "range": "24h" }),
        )
        .await;
    assert!(!error, "{text}");
    let overview: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(overview["safety_net"], direct["safety_net"]);
    assert!(overview.get("safety_net").is_some());

    for (tool, arguments) in [
        (
            "list_changes",
            json!({ "organization_id": lab, "limit": 5 }),
        ),
        (
            "list_impact",
            json!({ "organization_id": lab, "grade": "all" }),
        ),
        (
            "list_objects",
            json!({ "organization_id": lab, "include_deleted": true }),
        ),
        ("list_backups", json!({ "organization_id": lab })),
        ("list_config_findings", json!({ "organization_id": lab })),
        ("search", json!({ "organization_id": lab, "q": "corp" })),
    ] {
        let (text, error) = world.tool(&token, tool, arguments).await;
        assert!(!error, "{tool}: {text}");
        assert!(
            serde_json::from_str::<Value>(&text).is_ok(),
            "{tool}: {text}"
        );
    }

    // What the application refuses comes back as the tool's error, for the model to correct.
    let missing = ObjectId::new().to_hex();
    let (text, error) = world
        .tool(
            &token,
            "get_change",
            json!({ "organization_id": lab, "change_group_id": missing }),
        )
        .await;
    assert!(error);
    assert_eq!(text, "Change group not found");
    let (text, error) = world
        .tool(
            &token,
            "list_changes",
            json!({ "organization_id": lab, "range": "1y" }),
        )
        .await;
    assert!(error, "{text}");
    assert!(text.contains("range"), "{text}");
    let (text, error) = world
        .tool(
            &token,
            "get_change",
            json!({ "organization_id": lab, "change_group_id": "../../users" }),
        )
        .await;
    assert!(error);
    assert_eq!(text, "change_group_id must be a 24-character id");
    let (text, error) = world
        .tool(
            &token,
            "get_overview",
            json!({ "organization_id": lab, "extra": 1 }),
        )
        .await;
    assert!(error);
    assert_eq!(text, "Unknown argument: extra");
}

#[tokio::test]
async fn a_token_limited_to_organizations_reads_only_those() {
    let Some(world) = world("scope").await else {
        return;
    };
    let token = world
        .new_token(json!({ "name": "lab only", "organization_ids": [world.lab.to_hex()] }))
        .await;
    let (text, error) = world.tool(&token, "list_organizations", json!({})).await;
    assert!(!error);
    let listed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(listed["total"], 1);
    assert_eq!(listed["items"][0]["name"], "Lab");

    let (text, error) = world
        .tool(
            &token,
            "get_overview",
            json!({ "organization_id": world.lab.to_hex() }),
        )
        .await;
    assert!(!error, "{text}");
    for tool in ["get_overview", "list_changes", "list_objects"] {
        let (text, error) = world
            .tool(
                &token,
                tool,
                json!({ "organization_id": world.other.to_hex() }),
            )
            .await;
        assert!(error);
        assert_eq!(text, "This access token may not read that organization.");
    }
}

#[tokio::test]
async fn a_token_is_slowed_past_its_calls_a_minute() {
    let Some(world) = world("limit").await else {
        return;
    };
    let token = world.new_token(json!({ "name": "t" })).await;
    let minute = || DateTime::now().timestamp_millis() / 60_000;
    let started = minute();
    let mut refused = 0;
    for _ in 0..125 {
        let (text, error) = world.tool(&token, "list_organizations", json!({})).await;
        if error {
            assert!(text.starts_with("Too many calls"), "{text}");
            refused += 1;
        }
    }
    // A minute boundary inside the loop starts a new count; only a run within one minute has an exact number.
    if minute() == started {
        assert_eq!(refused, 5);
    }
}
