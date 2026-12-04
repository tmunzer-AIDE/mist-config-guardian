//! The provider client against a provider on loopback: what it sends, and how each failure reads. The answers to
//! well-formed and malformed envelopes are compared with Python's in the API replay (`tests/api.rs`); this covers
//! what that replay cannot script: connections that fail, stall or run long.

use guardian_server::ai_provider::{Message, Provider, ResponseFormat};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// How the provider answers one request.
#[derive(Clone)]
enum Answer {
    /// A status and a body, optionally after a pause.
    Reply(u16, Vec<u8>, Duration),
    /// Close the connection without answering.
    Drop,
}

fn reply(status: u16, body: &Value) -> Answer {
    Answer::Reply(status, serde_json::to_vec(body).unwrap(), Duration::ZERO)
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

/// A provider on loopback answering every request with `answer`, and what it received.
async fn provider(answer: Answer) -> (String, Arc<Mutex<Vec<Received>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let received: Arc<Mutex<Vec<Received>>> = Arc::default();
    let log = received.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (answer, log) = (answer.clone(), log.clone());
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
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
                let mut stream = reader.into_inner();
                if let Answer::Reply(status, body, pause) = answer {
                    tokio::time::sleep(pause).await;
                    let head = format!(
                        "HTTP/1.1 {status} Scripted\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (origin, received)
}

fn client(base_url: &str, key: &str) -> Provider {
    Provider::new(base_url, "gpt-test", key, Duration::from_secs(5), 1500)
}

fn ok_completion() -> Value {
    json!({
        "model": "gpt-test-2024",
        "choices": [{ "message": { "content": "OK" }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 1 },
    })
}

fn messages() -> Vec<Message> {
    vec![Message::new("system", "s"), Message::new("user", "u")]
}

#[tokio::test]
async fn a_completion_sends_the_bounded_request_and_reads_the_usage() {
    let (origin, received) = provider(reply(200, &ok_completion())).await;
    let provider = client(&format!("{origin}/v1/"), "sk-test");
    let completion = provider
        .complete(&messages(), None, &ResponseFormat::Text)
        .await
        .unwrap();
    assert_eq!(completion.content, "OK");
    assert_eq!(completion.model, "gpt-test-2024");
    assert_eq!(completion.request_tokens, Some(12));
    assert_eq!(completion.response_tokens, Some(1));
    assert_eq!(completion.finish_reason.as_deref(), Some("stop"));
    let request = received.lock().unwrap()[0].clone();
    assert_eq!(request.line, "POST /v1/chat/completions HTTP/1.1");
    assert_eq!(request.header("authorization"), Some("Bearer sk-test"));
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(
        request.body,
        json!({
            "model": "gpt-test", "temperature": 0, "max_tokens": 1500,
            "messages": [{ "role": "system", "content": "s" }, { "role": "user", "content": "u" }],
        })
    );
    // A bound of 0 is no bound, and a JSON format is named in the request.
    provider
        .complete(&messages(), Some(0), &ResponseFormat::JsonObject)
        .await
        .unwrap();
    provider
        .complete(&messages(), Some(16), &ResponseFormat::Text)
        .await
        .unwrap();
    let requests = received.lock().unwrap().clone();
    assert_eq!(requests[1].body["max_tokens"], 1500);
    assert_eq!(
        requests[1].body["response_format"],
        json!({ "type": "json_object" })
    );
    assert_eq!(requests[2].body["max_tokens"], 16);
    assert!(requests[2].body.get("response_format").is_none());
}

#[tokio::test]
async fn without_a_key_no_authorization_is_sent() {
    let (origin, received) = provider(reply(200, &json!({ "data": [] }))).await;
    assert_eq!(client(&origin, "").list_models().await.unwrap(), vec![]);
    let request = received.lock().unwrap()[0].clone();
    assert_eq!(request.line, "GET /models HTTP/1.1");
    assert_eq!(request.header("authorization"), None);
}

#[tokio::test]
async fn a_key_that_cannot_be_a_header_fails_before_any_request() {
    let (origin, received) = provider(reply(200, &ok_completion())).await;
    let (ok, detail) = client(&origin, "sk-café").test_connection().await;
    assert!(!ok);
    assert_eq!(
        detail,
        "The API key contains characters that cannot be sent in a request header."
    );
    let error = client(&origin, "sk-test\n")
        .list_models()
        .await
        .unwrap_err();
    assert_eq!(
        error.0,
        "The provider could not be reached: LocalProtocolError."
    );
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn transport_failures_name_what_httpx_would() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let (ok, detail) = client(&closed, "k").test_connection().await;
    assert!(!ok);
    assert_eq!(detail, "The provider could not be reached: ConnectError.");

    let (dropping, received) = provider(Answer::Drop).await;
    let (_, detail) = client(&dropping, "k").test_connection().await;
    assert_eq!(
        detail,
        "The provider could not be reached: RemoteProtocolError."
    );
    assert_eq!(received.lock().unwrap().len(), 1);

    let error = client("http://exa mple.test", "k")
        .list_models()
        .await
        .unwrap_err();
    assert_eq!(
        error.0,
        "The provider could not be reached: UnsupportedProtocol."
    );
}

#[tokio::test]
async fn a_provider_that_stalls_times_out_with_the_configured_seconds() {
    let body = serde_json::to_vec(&ok_completion()).unwrap();
    let (origin, _) = provider(Answer::Reply(200, body, Duration::from_secs(3))).await;
    let provider = Provider::new(&origin, "m", "k", Duration::from_millis(250), 1500);
    let (ok, detail) = provider.test_connection().await;
    assert!(!ok);
    assert_eq!(detail, "The provider did not respond within 0.25 seconds.");
}

#[tokio::test]
async fn a_completion_longer_than_the_limit_is_refused() {
    let body = serde_json::to_vec(&ok_completion()).unwrap();
    let size = body.len();
    let (origin, _) = provider(Answer::Reply(200, body, Duration::ZERO)).await;
    let refused = client(&origin, "k")
        .with_max_response_bytes(size - 1)
        .complete(&messages(), None, &ResponseFormat::Text)
        .await
        .unwrap_err();
    assert_eq!(refused.0, "The provider response exceeded the byte limit.");
    let exact = client(&origin, "k")
        .with_max_response_bytes(size)
        .complete(&messages(), None, &ResponseFormat::Text)
        .await
        .unwrap();
    assert_eq!(exact.content, "OK");
}

#[tokio::test]
async fn a_body_with_a_byte_order_mark_is_read() {
    let mut body = b"\xef\xbb\xbf".to_vec();
    body.extend(serde_json::to_vec(&ok_completion()).unwrap());
    let (origin, _) = provider(Answer::Reply(200, body, Duration::ZERO)).await;
    let (ok, detail) = client(&origin, "k").test_connection().await;
    assert!(ok, "{detail}");
    assert_eq!(detail, "Connected to gpt-test-2024.");
}

#[tokio::test]
async fn statuses_are_refused_before_the_body_is_read() {
    let (origin, _) = provider(Answer::Reply(404, b"not json".to_vec(), Duration::ZERO)).await;
    let (ok, detail) = client(&origin, "k").test_connection().await;
    assert!(!ok);
    assert_eq!(
        detail,
        "The provider does not expose model 'gpt-test' at this base URL (HTTP 404)."
    );
}

#[tokio::test]
async fn only_the_first_choice_and_a_plain_finish_reason_are_kept() {
    let envelope = json!({
        "choices": [
            { "message": { "content": "first" }, "finish_reason": "x".repeat(33) },
            { "message": { "content": "second" }, "finish_reason": "stop" },
        ],
    });
    let (origin, _) = provider(reply(200, &envelope)).await;
    let completion = client(&origin, "k")
        .complete(&messages(), None, &ResponseFormat::Text)
        .await
        .unwrap();
    assert_eq!(completion.content, "first");
    assert_eq!(completion.finish_reason, None);
    assert_eq!(completion.model, "gpt-test");
    let spaced =
        json!({ "choices": [{ "message": { "content": "c" }, "finish_reason": "end turn" }] });
    let (origin, _) = provider(reply(200, &spaced)).await;
    let completion = client(&origin, "k")
        .complete(&messages(), None, &ResponseFormat::Text)
        .await
        .unwrap();
    assert_eq!(completion.finish_reason, None);
}

#[tokio::test]
async fn a_decision_adds_the_model_keeps_text_out_of_previews_and_returns_the_answer() {
    let answer =
        json!({"object": "decision", "model": "gemma", "results": [{"decision": {"x": "a"}}]});
    let (origin, received) = provider(reply(200, &answer)).await;
    let request = json!({"mode": "tree", "schema": {"x": {"type": "enum", "choices": ["a"], "description": "d"}},
                         "contexts": ["c"]});
    let got = client(&origin, "sk-test")
        .decide(&request, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(got, answer);
    let seen = received.lock().unwrap();
    assert_eq!(seen[0].line, "POST /decision HTTP/1.1");
    assert_eq!(seen[0].header("authorization"), Some("Bearer sk-test"));
    assert_eq!(seen[0].header("x-oracle-omit-preview"), Some("1"));
    assert_eq!(seen[0].body["model"], "gpt-test");
    assert_eq!(seen[0].body["contexts"], json!(["c"]));
}

#[tokio::test]
async fn a_decision_that_is_not_an_object_or_too_slow_is_refused() {
    let (origin, _) = provider(reply(200, &json!([1, 2]))).await;
    let error = client(&origin, "")
        .decide(&json!({}), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(error.0, "The provider returned an unusable response.");
    let slow = Answer::Reply(200, b"{}".to_vec(), Duration::from_secs(3));
    let (origin, _) = provider(slow).await;
    assert!(
        client(&origin, "")
            .decide(&json!({}), Duration::from_millis(300))
            .await
            .is_err()
    );
}
