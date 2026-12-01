//! The Mist MCP client and the rule transport against a server on loopback: what they send, how they bound what
//! they read, and how each failure reads.

use guardian_core::guardian::reader::{McpTransport, RuleTransport, TransportError};
use guardian_server::mist_mcp::{GuardianMcpTransport, MistMcpClient};
use guardian_server::mist_rules::MistRuleTransport;
use guardian_store::documents::organization::MistCloudRegion;
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// How the server answers one request.
enum Answer {
    /// A status, extra headers and a body sent at once.
    Reply(u16, Vec<(&'static str, String)>, Vec<u8>),
    /// A 200 whose body arrives in chunks, `count` of them or forever, each after `pause`.
    Chunks {
        content_type: &'static str,
        chunk: Vec<u8>,
        count: Option<usize>,
        pause: Duration,
    },
}

fn json_reply(body: &Value) -> Answer {
    Answer::Reply(
        200,
        vec![("content-type", "application/json".into())],
        serde_json::to_vec(body).unwrap(),
    )
}

fn accepted() -> Answer {
    Answer::Reply(202, vec![], vec![])
}

/// One received request: its first line, its headers and its body.
#[derive(Debug, Clone)]
struct Received {
    line: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Server {
    origin: String,
    received: Arc<Mutex<Vec<Received>>>,
    /// Chunks the server managed to write, across every streamed answer.
    sent: Arc<AtomicUsize>,
}

/// A server on loopback answering requests in order with `answers`.
async fn server(answers: Vec<Answer>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let received: Arc<Mutex<Vec<Received>>> = Arc::default();
    let sent = Arc::new(AtomicUsize::new(0));
    let answers = Arc::new(Mutex::new(VecDeque::from(answers)));
    let (log, written) = (received.clone(), sent.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (log, written, answers) = (log.clone(), written.clone(), answers.clone());
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).await.unwrap();
                    let header = header.trim_end().to_string();
                    if header.is_empty() {
                        break;
                    }
                    let (name, value) = header.split_once(':').unwrap();
                    headers.push((name.trim().to_lowercase(), value.trim().to_string()));
                }
                let length: usize = headers
                    .iter()
                    .find(|(n, _)| n == "content-length")
                    .map_or(0, |(_, v)| v.parse().unwrap());
                let mut content = vec![0; length];
                reader.read_exact(&mut content).await.unwrap();
                log.lock().unwrap().push(Received {
                    line: line.trim_end().to_string(),
                    headers,
                    body: serde_json::from_slice(&content).unwrap_or(Value::Null),
                });
                let answer = answers
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("an answer is scripted");
                let mut stream = reader.into_inner();
                match answer {
                    Answer::Reply(status, extra, body) => {
                        let mut head = format!(
                            "HTTP/1.1 {status} Scripted\r\ncontent-length: {}\r\nconnection: close\r\n",
                            body.len()
                        );
                        for (name, value) in extra {
                            head.push_str(&format!("{name}: {value}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                    Answer::Chunks {
                        content_type,
                        chunk,
                        count,
                        pause,
                    } => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
                        );
                        if stream.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        let mut index = 0;
                        while count.is_none_or(|count| index < count) {
                            tokio::time::sleep(pause).await;
                            let framed = [
                                format!("{:x}\r\n", chunk.len()).into_bytes(),
                                chunk.clone(),
                                b"\r\n".to_vec(),
                            ]
                            .concat();
                            if stream.write_all(&framed).await.is_err()
                                || stream.flush().await.is_err()
                            {
                                return;
                            }
                            written.fetch_add(1, Ordering::SeqCst);
                            index += 1;
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    Server {
        origin,
        received,
        sent,
    }
}

/// The two exchanges every session opens with.
fn handshake() -> Vec<Answer> {
    vec![
        Answer::Reply(
            200,
            vec![
                ("content-type", "application/json".into()),
                ("mcp-session-id", "session-1".into()),
            ],
            br#"{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18"}}"#.to_vec(),
        ),
        accepted(),
    ]
}

async fn connected(server: &Server, max_wire_bytes: usize) -> MistMcpClient {
    MistMcpClient::connect(
        &format!("{}/mcp/mist?cloud=api.eu.mist.com", server.origin),
        "service-token",
        "api.mist.com",
        max_wire_bytes,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_session_opens_with_initialize_and_then_sends_its_session_and_version() {
    let mut answers = handshake();
    answers.push(json_reply(
        &json!({"jsonrpc": "2.0", "id": 3, "result": {"tools": []}}),
    ));
    let server = server(answers).await;
    let client = connected(&server, 4096).await;

    assert_eq!(
        client.list_tools(None).await.unwrap(),
        *json!({"tools": []}).as_object().unwrap()
    );

    let received = server.received.lock().unwrap().clone();
    assert_eq!(received.len(), 3);
    assert!(
        received
            .iter()
            .all(|r| r.line == "POST /mcp/mist?cloud=api.mist.com HTTP/1.1")
    );
    assert_eq!(
        received[0].body,
        json!({"jsonrpc": "2.0", "method": "initialize", "id": 1, "params": {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "mist-config-guardian", "version": "1"}}})
    );
    assert_eq!(
        received[1].body,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
    );
    assert_eq!(received[2].body["id"], 3);
    assert_eq!(received[2].body["method"], "tools/list");
    for request in &received {
        assert_eq!(
            request.header("authorization"),
            Some("Bearer service-token")
        );
        assert_eq!(
            request.header("accept"),
            Some("application/json, text/event-stream")
        );
        assert_eq!(
            request.header("x-mist-base-url"),
            Some("https://api.mist.com")
        );
    }
    assert_eq!(received[0].header("mcp-protocol-version"), None);
    assert_eq!(received[0].header("mcp-session-id"), None);
    assert_eq!(
        received[1].header("mcp-protocol-version"),
        Some("2025-06-18")
    );
    assert_eq!(received[2].header("mcp-session-id"), Some("session-1"));
}

#[tokio::test]
async fn a_streamed_answer_is_the_event_with_this_requests_id() {
    let mut answers = handshake();
    answers.push(Answer::Reply(
        200,
        vec![("content-type", "text/event-stream".into())],
        b": ping\r\n\r\ndata: {\"id\": 1, \"result\": {\"other\": true}}\r\n\r\nevent: message\ndata: {\"jsonrpc\": \"2.0\",\ndata:  \"id\": 3, \"result\": {\"content\": []}}\n\nunfinished".to_vec(),
    ));
    let server = server(answers).await;
    let client = connected(&server, 4096).await;
    let result = client
        .call_tool(
            "search_mist_data",
            json!({"search_type": "alarms"}).as_object().unwrap(),
            Some(3.0),
        )
        .await
        .unwrap();

    assert_eq!(Value::Object(result), json!({"content": []}));
    let call = server.received.lock().unwrap()[2].body.clone();
    assert_eq!(
        call["params"],
        json!({"name": "search_mist_data", "arguments": {"search_type": "alarms"}})
    );
}

#[tokio::test]
async fn a_stream_that_never_answers_this_request_is_an_invalid_response() {
    let mut answers = handshake();
    answers.push(Answer::Reply(
        200,
        vec![("content-type", "text/event-stream".into())],
        b"data: {\"id\": 9, \"result\": {}}\n\n".to_vec(),
    ));
    let server = server(answers).await;
    let error = connected(&server, 4096)
        .await
        .list_tools(Some(3.0))
        .await
        .unwrap_err();
    assert_eq!(error.code, "invalid_response");
}

#[tokio::test]
async fn an_event_stream_is_never_read_as_plain_json() {
    let mut answers = handshake();
    answers.push(Answer::Reply(
        200,
        vec![("content-type", "text/event-stream".into())],
        br#"{"jsonrpc": "2.0", "id": 3, "result": {}}"#.to_vec(),
    ));
    let server = server(answers).await;
    let error = connected(&server, 4096)
        .await
        .list_tools(Some(3.0))
        .await
        .unwrap_err();
    assert_eq!(error.code, "invalid_response");
}

#[tokio::test]
async fn the_client_reads_at_most_the_wire_bound_it_is_given() {
    let mut answers = handshake();
    answers.push(Answer::Reply(200, vec![], vec![b'x'; 2048]));
    let server = server(answers).await;
    let error = connected(&server, 1024)
        .await
        .call_tool("search_mist_data", &serde_json::Map::new(), Some(3.0))
        .await
        .unwrap_err();
    assert_eq!(error.code, "response_limit");
}

#[tokio::test]
async fn an_endless_heartbeat_stream_ends_at_the_wall_clock_bound() {
    let mut answers = handshake();
    answers.push(Answer::Chunks {
        content_type: "text/event-stream",
        chunk: b": ping\n\n".to_vec(),
        count: None,
        pause: Duration::from_millis(5),
    });
    let server = server(answers).await;
    let client = connected(&server, 1_000_000).await;
    let started = Instant::now();
    let error = client
        .call_tool("search_mist_data", &serde_json::Map::new(), Some(0.2))
        .await
        .unwrap_err();
    assert_eq!(error.code, "transport");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn errors_statuses_and_foreign_answers_each_have_their_code() {
    let cases: Vec<(Answer, &str, &str)> = vec![
        (
            json_reply(
                &json!({"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": "no such tool"}}),
            ),
            "tool_error",
            "no such tool",
        ),
        (
            json_reply(&json!({"jsonrpc": "2.0", "id": 4, "result": {}})),
            "invalid_response",
            "",
        ),
        (
            json_reply(&json!({"jsonrpc": "2.0", "id": 3, "result": "text"})),
            "invalid_response",
            "",
        ),
        (json_reply(&json!([1, 2])), "invalid_response", ""),
        (
            Answer::Reply(200, vec![], b"not json".to_vec()),
            "invalid_response",
            "",
        ),
        (Answer::Reply(503, vec![], b"{}".to_vec()), "transport", ""),
        (
            Answer::Reply(307, vec![("location", "https://elsewhere".into())], vec![]),
            "transport",
            "",
        ),
    ];
    for (answer, code, detail) in cases {
        let mut answers = handshake();
        answers.push(answer);
        let server = server(answers).await;
        let error = connected(&server, 4096)
            .await
            .list_tools(Some(3.0))
            .await
            .unwrap_err();
        assert_eq!((error.code, error.detail.as_str()), (code, detail));
    }
}

#[tokio::test]
async fn a_failed_handshake_opens_no_session() {
    let server = server(vec![Answer::Reply(401, vec![], vec![])]).await;
    let error =
        MistMcpClient::connect(&format!("{}/mcp", server.origin), "t", "api.mist.com", 4096)
            .await
            .err()
            .unwrap();
    assert_eq!(error.code, "transport");
    let error = MistMcpClient::connect("https://user@h/mcp", "t", "api.mist.com", 4096)
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, "invalid_response");
}

#[tokio::test]
async fn the_reader_transport_names_the_code_and_bounds_the_result() {
    let mut answers = handshake();
    answers.push(json_reply(
        &json!({"jsonrpc": "2.0", "id": 3, "error": {"message": "boom"}}),
    ));
    answers.push(json_reply(
        &json!({"jsonrpc": "2.0", "id": 4, "result": {"tools": ["x".repeat(200)]}}),
    ));
    answers.push(json_reply(
        &json!({"jsonrpc": "2.0", "id": 5, "result": {"content": []}}),
    ));
    let server = server(answers).await;
    let transport = GuardianMcpTransport::new(connected(&server, 100_000).await);

    assert_eq!(
        transport.list_tools(5.0, 1000).await.unwrap_err(),
        TransportError("tool_error: boom".into())
    );
    assert_eq!(
        transport.list_tools(5.0, 100).await.unwrap_err(),
        TransportError("The result is above the 100-byte transport bound.".into())
    );
    let arguments = json!({"stats_type": "org"});
    assert_eq!(
        transport
            .call_tool("get_mist_stats", arguments.as_object().unwrap(), 5.0, 1000)
            .await
            .unwrap(),
        json!({"content": []})
    );
}

fn rules(server: &Server) -> MistRuleTransport {
    MistRuleTransport::new(
        "service-token",
        MistCloudRegion::Global01,
        Some(&server.origin),
    )
}

#[tokio::test]
async fn a_rule_read_returns_its_parsed_result_with_the_token_and_parameters() {
    let server = server(vec![json_reply(&json!({"results": [], "total": 0}))]).await;
    let params: IndexMap<String, String> = [
        ("type".to_string(), "ap".to_string()),
        ("start".to_string(), "17".to_string()),
    ]
    .into();
    let result = rules(&server)
        .fetch("/api/v1/sites/s1/stats/devices", &params, 1.0, 1000)
        .await
        .unwrap();

    assert_eq!(result, json!({"results": [], "total": 0}));
    let received = server.received.lock().unwrap()[0].clone();
    assert_eq!(
        received.line,
        "GET /api/v1/sites/s1/stats/devices?type=ap&start=17 HTTP/1.1"
    );
    assert_eq!(
        received.header("authorization"),
        Some("Token service-token")
    );
}

#[tokio::test]
async fn a_rule_read_is_bounded_while_it_streams() {
    let server = server(vec![Answer::Chunks {
        content_type: "application/json",
        chunk: vec![b'x'; 64],
        count: Some(10),
        pause: Duration::from_millis(20),
    }])
    .await;
    let error = rules(&server)
        .fetch("/api/v1/self", &IndexMap::new(), 1.0, 100)
        .await
        .unwrap_err();

    assert_eq!(
        error,
        TransportError("The response is above the 100-byte transport bound.".into())
    );
    // The read stopped once the bound was passed rather than buffering the whole body first.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(server.sent.load(Ordering::SeqCst) < 10);
}

#[tokio::test]
async fn a_refused_rule_read_reads_like_httpx() {
    let server = server(vec![
        Answer::Reply(404, vec![], b"{}".to_vec()),
        Answer::Reply(200, vec![], b"<html>".to_vec()),
    ])
    .await;
    let params: IndexMap<String, String> = [("limit".to_string(), "a b".to_string())].into();
    let error = rules(&server)
        .fetch("/api/v1/self", &params, 1.0, 1000)
        .await
        .unwrap_err();
    assert_eq!(
        error.0,
        format!(
            "Client error '404 Not Found' for url '{}/api/v1/self?limit=a+b'\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/404",
            server.origin
        )
    );
    let error = rules(&server)
        .fetch("/api/v1/self", &IndexMap::new(), 1.0, 1000)
        .await
        .unwrap_err();
    assert_eq!(error.0, "The response is not JSON.");
}

#[tokio::test]
async fn an_unreachable_mist_is_a_transport_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let transport = MistRuleTransport::new("t", MistCloudRegion::Global01, Some(&origin));
    let error = transport
        .fetch("/api/v1/self", &IndexMap::new(), 1.0, 1000)
        .await
        .unwrap_err();
    assert_eq!(error.0, "All connection attempts failed");
}
