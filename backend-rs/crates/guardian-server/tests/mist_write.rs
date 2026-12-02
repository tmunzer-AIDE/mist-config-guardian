//! The restore's Mist write client, against a scripted Mist: Python's `test_mist_mutation.py`, case for case. Each
//! request is answered with the next scripted step, a status or a dropped connection, and the waits between attempts
//! are recorded instead of slept.

use guardian_core::registry::{ObjectDefinition, get_definition};
use guardian_server::mist::MistEndpoint;
use guardian_server::mist_write::{Assignment, MistWriteError, MistWriter, Sleep, WriteErrorKind};
use guardian_store::documents::organization::MistCloudRegion;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
enum Step {
    Answer(u16, Vec<(&'static str, String)>, String),
    /// Close the connection without an answer, as a timeout or a refused connection leaves it.
    Drop,
}

fn status(code: u16) -> Step {
    Step::Answer(code, Vec::new(), String::new())
}

fn json_answer(code: u16, body: Value) -> Step {
    Step::Answer(code, Vec::new(), body.to_string())
}

#[derive(Debug, Clone)]
struct Received {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

struct Mist {
    origin: String,
    received: Arc<Mutex<Vec<Received>>>,
}

async fn mist(steps: Vec<Step>) -> Mist {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let steps = Arc::new(Mutex::new(VecDeque::from(steps)));
    let received: Arc<Mutex<Vec<Received>>> = Arc::default();
    let log = received.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buffer = [0u8; 4096];
            let (head, body) = loop {
                let read = socket.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break (String::new(), String::new());
                }
                raw.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    let length: usize = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if rest.len() >= length {
                        break (head.to_string(), rest[..length].to_string());
                    }
                }
            };
            if head.is_empty() {
                continue;
            }
            let mut lines = head.lines();
            let request_line: Vec<&str> = lines.next().unwrap().split(' ').collect();
            log.lock().unwrap().push(Received {
                method: request_line[0].to_string(),
                target: request_line[1].to_string(),
                headers: lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(n, v)| (n.to_lowercase(), v.trim().to_string()))
                    .collect(),
                body,
            });
            let step = steps.lock().unwrap().pop_front().unwrap_or(status(500));
            match step {
                Step::Drop => drop(socket),
                Step::Answer(code, headers, body) => {
                    let mut answer = format!(
                        "HTTP/1.1 {code} Status\r\nconnection: close\r\ncontent-length: {}\r\n",
                        body.len()
                    );
                    if !body.is_empty() {
                        answer.push_str("content-type: application/json\r\n");
                    }
                    for (name, value) in headers {
                        answer.push_str(&format!("{name}: {value}\r\n"));
                    }
                    answer.push_str("\r\n");
                    answer.push_str(&body);
                    let _ = socket.write_all(answer.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            }
        }
    });
    Mist { origin, received }
}

struct Client {
    writer: MistWriter,
    delays: Arc<Mutex<Vec<f64>>>,
    mist: Mist,
}

async fn client(steps: Vec<Step>) -> Client {
    client_with("temporary-admin-token", steps).await
}

async fn client_with(credential: &str, steps: Vec<Step>) -> Client {
    let mist = mist(steps).await;
    let delays: Arc<Mutex<Vec<f64>>> = Arc::default();
    let recorded = delays.clone();
    let sleep: Sleep = Arc::new(move |delay: Duration| {
        recorded.lock().unwrap().push(delay.as_secs_f64());
        Box::pin(async {})
    });
    let writer = MistWriter::new(
        credential,
        MistCloudRegion::Global01,
        &MistEndpoint {
            base_url_override: Some(mist.origin.clone()),
            use_proxy: false,
            ..Default::default()
        },
    )
    .unwrap()
    .with_sleep(sleep);
    Client {
        writer,
        delays,
        mist,
    }
}

impl Client {
    fn requests(&self) -> Vec<Received> {
        self.mist.received.lock().unwrap().clone()
    }

    fn delays(&self) -> Vec<f64> {
        self.delays.lock().unwrap().clone()
    }
}

fn networks() -> &'static ObjectDefinition {
    get_definition("org", "networks").unwrap()
}

fn corp() -> Map<String, Value> {
    match json!({ "name": "Corp" }) {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

const NETWORKS: &str = "/api/v1/orgs/org-1/networks";
const NETWORK: &str = "/api/v1/orgs/org-1/networks/network-1";

async fn update(client: &Client) -> Result<Option<Map<String, Value>>, MistWriteError> {
    client
        .writer
        .update(networks(), "network-1", &corp(), "org-1", None)
        .await
}

async fn delete(client: &Client) -> Result<(), MistWriteError> {
    client
        .writer
        .delete(networks(), "network-1", "org-1", None)
        .await
}

async fn write(client: &Client, method: &str) -> Result<(), MistWriteError> {
    if method == "PUT" {
        update(client).await.map(|_| ())
    } else {
        delete(client).await
    }
}

#[tokio::test]
async fn a_create_uses_the_administrator_token_and_sends_the_configuration() {
    let client = client(vec![json_answer(
        201,
        json!({ "id": "network-1", "name": "Corporate" }),
    )])
    .await;
    let configuration = match json!({ "name": "Corporate" }) {
        Value::Object(map) => map,
        _ => unreachable!(),
    };
    let created = client
        .writer
        .create(networks(), &configuration, "org-1", None)
        .await
        .unwrap();
    assert_eq!(created["id"], "network-1");
    let requests = client.requests();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, NETWORKS);
    assert!(
        requests[0]
            .headers
            .contains(&("authorization".into(), "Token temporary-admin-token".into()))
    );
    assert!(
        requests[0]
            .headers
            .contains(&("content-type".into(), "application/json".into()))
    );
    assert_eq!(
        serde_json::from_str::<Value>(&requests[0].body).unwrap(),
        json!({ "name": "Corporate" })
    );
}

#[tokio::test]
async fn an_error_never_carries_the_answer_body() {
    let client = client(vec![Step::Answer(
        400,
        Vec::new(),
        "sensitive upstream response".into(),
    )])
    .await;
    let error = delete(&client).await.unwrap_err();
    assert_eq!(error.message, "Mist failed to delete networks (400)");
    assert!(!error.message.contains("sensitive"));
}

#[tokio::test]
async fn a_missing_object_reads_as_none() {
    let client = client(vec![status(404)]).await;
    let current = client
        .writer
        .get_current(networks(), "network-1", "org-1", None)
        .await
        .unwrap();
    assert_eq!(current, None);
    assert_eq!(client.requests()[0].target, NETWORK);
}

#[tokio::test]
async fn a_site_is_read_written_and_deleted_at_its_own_path() {
    // Sites are listed under the organization, but Mist answers 404 for /orgs/{org}/sites/{id}.
    let sites = get_definition("org", "sites").unwrap();
    let client = client(vec![
        json_answer(200, json!({ "id": "site-1", "name": "HQ" })),
        json_answer(200, json!({ "id": "site-1", "name": "Corp" })),
        status(200),
        json_answer(201, json!({ "id": "site-2", "name": "Corp" })),
    ])
    .await;
    let current = client
        .writer
        .get_current(sites, "site-1", "org-1", None)
        .await
        .unwrap();
    assert_eq!(current.unwrap()["name"], "HQ");
    client
        .writer
        .update(sites, "site-1", &corp(), "org-1", None)
        .await
        .unwrap();
    client
        .writer
        .delete(sites, "site-1", "org-1", None)
        .await
        .unwrap();
    client
        .writer
        .create(sites, &corp(), "org-1", None)
        .await
        .unwrap();
    let requests: Vec<(String, String)> = client
        .requests()
        .into_iter()
        .map(|request| (request.method, request.target))
        .collect();
    let expected = [
        ("GET", "/api/v1/sites/site-1"),
        ("PUT", "/api/v1/sites/site-1"),
        ("DELETE", "/api/v1/sites/site-1"),
        ("POST", "/api/v1/orgs/org-1/sites"),
    ];
    assert_eq!(
        requests,
        expected.map(|(method, target)| (method.to_string(), target.to_string()))
    );
}

#[tokio::test]
async fn a_throttled_update_is_retried_after_the_advertised_delay() {
    let client = client(vec![
        Step::Answer(429, vec![("Retry-After", "7".into())], String::new()),
        json_answer(200, json!({ "id": "network-1" })),
    ])
    .await;
    let result = update(&client).await.unwrap();
    assert_eq!(Value::Object(result.unwrap()), json!({ "id": "network-1" }));
    assert_eq!(client.delays(), vec![7.0]);
}

#[tokio::test]
async fn retry_after_is_capped() {
    let client = client(vec![
        Step::Answer(503, vec![("Retry-After", "600".into())], String::new()),
        json_answer(200, json!({ "id": "network-1" })),
    ])
    .await;
    client
        .writer
        .get_current(networks(), "network-1", "org-1", None)
        .await
        .unwrap();
    assert_eq!(client.delays(), vec![30.0]);
}

#[tokio::test]
async fn a_delete_gives_up_after_three_attempts_with_an_unknown_outcome() {
    for code in [502, 503, 504] {
        let client = client(vec![status(code), status(code), status(code)]).await;
        let error = delete(&client).await.unwrap_err();
        assert_eq!(error.kind, WriteErrorKind::Status);
        assert!(error.outcome_unknown);
        assert_eq!(error.status_code, Some(code));
        assert_eq!(client.requests().len(), 3);
        assert_eq!(client.delays(), vec![0.5, 1.0]);
    }
}

#[tokio::test]
async fn a_create_that_times_out_is_not_retried_and_may_have_happened() {
    let client = client(vec![Step::Drop]).await;
    let error = client
        .writer
        .create(networks(), &corp(), "org-1", None)
        .await
        .unwrap_err();
    assert_eq!(error.kind, WriteErrorKind::Transport);
    assert!(error.outcome_unknown);
    assert_eq!(error.message, "Unable to reach Mist to create networks");
    assert_eq!(client.requests().len(), 1);
    assert!(client.delays().is_empty());
}

#[tokio::test]
async fn a_create_answered_with_a_server_error_is_not_retried() {
    let client = client(vec![status(503)]).await;
    let error = client
        .writer
        .create(networks(), &corp(), "org-1", None)
        .await
        .unwrap_err();
    assert_eq!(error.kind, WriteErrorKind::Status);
    assert!(error.outcome_unknown);
    assert_eq!(client.requests().len(), 1);
}

#[tokio::test]
async fn a_throttled_create_is_retried_because_mist_did_not_process_it() {
    let client = client(vec![
        status(429),
        json_answer(201, json!({ "id": "network-1", "name": "Corp" })),
    ])
    .await;
    let created = client
        .writer
        .create(networks(), &corp(), "org-1", None)
        .await
        .unwrap();
    assert_eq!(created["id"], "network-1");
    assert_eq!(client.delays(), vec![0.5]);
}

#[tokio::test]
async fn a_create_without_an_object_in_the_answer_may_have_happened() {
    let client = client(vec![status(201)]).await;
    let error = client
        .writer
        .create(networks(), &corp(), "org-1", None)
        .await
        .unwrap_err();
    assert_eq!(error.message, "Mist did not return the created networks");
    assert!(error.outcome_unknown);
    let client = self::client(vec![Step::Answer(200, Vec::new(), "{not json".into())]).await;
    let error = update(&client).await.unwrap_err();
    assert_eq!(
        error.message,
        "Mist returned invalid JSON after update of networks"
    );
    assert!(error.outcome_unknown);
}

#[tokio::test]
async fn a_read_that_cannot_reach_mist_is_retried_and_changed_nothing() {
    let client = client(vec![Step::Drop, Step::Drop, Step::Drop]).await;
    let error = client
        .writer
        .get_current(networks(), "network-1", "org-1", None)
        .await
        .unwrap_err();
    assert_eq!(error.kind, WriteErrorKind::Transport);
    assert!(!error.outcome_unknown);
    assert_eq!(client.requests().len(), 3);
}

#[tokio::test]
async fn a_retried_delete_that_finds_the_object_gone_has_completed() {
    for (steps, delays) in [
        (vec![status(503), status(404)], vec![0.5]),
        (vec![status(502), status(503), status(404)], vec![0.5, 1.0]),
        (vec![Step::Drop, status(404)], vec![0.5]),
    ] {
        let count = steps.len();
        let client = client(steps).await;
        delete(&client).await.unwrap();
        assert_eq!(client.requests().len(), count);
        assert_eq!(client.delays(), delays);
    }
}

#[tokio::test]
async fn a_retried_write_that_succeeds_after_an_ambiguous_attempt_has_completed() {
    for (method, mut steps, delays) in [
        ("PUT", vec![status(503)], vec![0.5]),
        ("PUT", vec![Step::Drop], vec![0.5]),
        ("DELETE", vec![status(503)], vec![0.5]),
        ("DELETE", vec![status(502), status(504)], vec![0.5, 1.0]),
    ] {
        let count = steps.len() + 1;
        steps.push(if method == "PUT" {
            json_answer(200, json!({ "id": "network-1", "name": "Corp" }))
        } else {
            status(204)
        });
        let client = client(steps).await;
        write(&client, method).await.unwrap();
        assert_eq!(client.requests().len(), count);
        assert_eq!(client.delays(), delays);
    }
}

#[tokio::test]
async fn a_write_that_fails_after_an_ambiguous_attempt_may_have_been_applied() {
    for (method, steps, code) in [
        ("PUT", vec![status(503), status(404)], 404),
        ("PUT", vec![Step::Drop, status(409)], 409),
        ("DELETE", vec![status(503), status(400)], 400),
        ("PUT", vec![status(503), status(429), status(429)], 429),
    ] {
        let count = steps.len();
        let client = client(steps).await;
        let error = write(&client, method).await.unwrap_err();
        assert!(error.outcome_unknown, "{method} {code}");
        assert_eq!(error.status_code, Some(code));
        assert_eq!(client.requests().len(), count);
    }
}

#[tokio::test]
async fn a_delete_answered_404_without_an_ambiguous_attempt_is_a_plain_failure() {
    for steps in [vec![status(404)], vec![status(429), status(404)]] {
        let count = steps.len();
        let client = client(steps).await;
        let error = delete(&client).await.unwrap_err();
        // A 429 proves Mist did not process the request, so the 404 is the object's real state.
        assert!(!error.outcome_unknown);
        assert_eq!(error.status_code, Some(404));
        assert_eq!(client.requests().len(), count);
    }
}

#[tokio::test]
async fn a_rejected_update_is_not_retried_and_was_not_applied() {
    let client = client(vec![Step::Answer(
        400,
        Vec::new(),
        "sensitive upstream response".into(),
    )])
    .await;
    let error = update(&client).await.unwrap_err();
    assert!(!error.outcome_unknown);
    assert!(!error.message.contains("sensitive"));
    assert_eq!(client.requests().len(), 1);
}

#[tokio::test]
async fn a_listing_reads_every_page() {
    let headers = vec![
        ("X-Page-Total", "2".to_string()),
        ("X-Page-Limit", "1".to_string()),
    ];
    let client = client(vec![
        Step::Answer(
            200,
            headers.clone(),
            json!([{ "id": "network-1", "name": "Corp" }]).to_string(),
        ),
        Step::Answer(
            200,
            headers,
            json!([{ "id": "network-2", "name": "Guest" }]).to_string(),
        ),
    ])
    .await;
    let listed = client
        .writer
        .list_objects(networks(), "org-1", None)
        .await
        .unwrap();
    let ids: Vec<&str> = listed
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["network-1", "network-2"]);
    let targets: Vec<String> = client.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        vec![
            format!("{NETWORKS}?limit=1000&page=1"),
            format!("{NETWORKS}?limit=1000&page=2")
        ]
    );
}

#[tokio::test]
async fn a_listing_honours_the_definitions_filter_and_envelope() {
    let definition = get_definition("org", "deviceprofiles").unwrap();
    assert!(!definition.request_params.is_empty());
    let mut enveloped = definition.clone();
    enveloped.response_items_key = Some("results".into());
    let client = client(vec![json_answer(
        200,
        json!({ "results": [{ "id": "p-1", "name": "Lobby" }] }),
    )])
    .await;
    let listed = client
        .writer
        .list_objects(&enveloped, "org-1", None)
        .await
        .unwrap();
    assert_eq!(
        Value::Object(listed[0].clone()),
        json!({ "id": "p-1", "name": "Lobby" })
    );
    let query: Vec<String> = definition
        .request_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .chain(["limit=1000".to_string(), "page=1".to_string()])
        .collect();
    assert_eq!(
        client.requests()[0].target,
        format!("/api/v1/orgs/org-1/deviceprofiles?{}", query.join("&"))
    );
}

#[tokio::test]
async fn a_listing_mist_refuses_is_a_plain_failure() {
    let client = client(vec![Step::Answer(403, Vec::new(), "private".into())]).await;
    let error = client
        .writer
        .list_objects(networks(), "org-1", None)
        .await
        .unwrap_err();
    assert_eq!(error.message, "Mist failed to list networks (403)");
    assert!(!error.outcome_unknown);
}

#[tokio::test]
async fn a_login_session_signs_with_its_cookie_and_signs_out_when_closed() {
    let session = format!(
        "mist-session:{}",
        json!({ "cookie": "sessionid=s; csrftoken=c", "csrf": "c", "origin": "https://manage.mist.com" })
    );
    let client = client_with(
        &session,
        vec![json_answer(200, json!({ "id": "network-1" })), status(200)],
    )
    .await;
    update(&client).await.unwrap();
    let requests = client.requests();
    client.writer.close().await;
    let headers = &requests[0].headers;
    assert!(headers.contains(&("cookie".into(), "sessionid=s; csrftoken=c".into())));
    assert!(headers.contains(&("x-csrftoken".into(), "c".into())));
    assert!(headers.contains(&("referer".into(), "https://manage.mist.com/".into())));
    assert!(!headers.iter().any(|(name, _)| name == "authorization"));
    let all = client.mist.received.lock().unwrap().clone();
    assert_eq!(all.len(), 2);
    assert_eq!(
        (all[1].method.as_str(), all[1].target.as_str()),
        ("POST", "/api/v1/logout")
    );
    // A token is not a session: closing sends nothing.
    let token = self::client(vec![]).await;
    let Client { writer, mist, .. } = token;
    writer.close().await;
    assert!(mist.received.lock().unwrap().is_empty());
}

async fn assign(client: &Client) -> Result<Assignment, MistWriteError> {
    client
        .writer
        .assign_to_site("org-1", "site-new", "5c5b35000001")
        .await
}

#[tokio::test]
async fn a_device_is_assigned_through_the_inventory_without_moving_one_elsewhere() {
    let client = client(vec![json_answer(
        200,
        json!({ "op": "assign", "success": ["5C5B35000001"], "error": [], "reason": [] }),
    )])
    .await;
    assert_eq!(assign(&client).await.unwrap(), Assignment::Assigned);
    let request = &client.requests()[0];
    assert_eq!(
        (request.method.as_str(), request.target.as_str()),
        ("PUT", "/api/v1/orgs/org-1/inventory")
    );
    let body: Value = serde_json::from_str(&request.body).unwrap();
    assert_eq!(
        body,
        json!({ "op": "assign", "site_id": "site-new", "macs": ["5c5b35000001"], "no_reassign": true })
    );
}

#[tokio::test]
async fn a_device_mist_keeps_elsewhere_is_refused_with_its_reason() {
    for (answer, reason) in [
        (
            json!({ "op": "assign", "success": [], "error": ["5c5b35000001"], "reason": ["already assigned", "to another site"] }),
            "already assigned; to another site",
        ),
        (
            json!({ "op": "assign", "success": ["aabbccddeeff"], "error": [] }),
            "Mist did not assign it",
        ),
    ] {
        let client = client(vec![json_answer(200, answer)]).await;
        assert_eq!(
            assign(&client).await.unwrap(),
            Assignment::Refused(reason.into())
        );
    }
}

#[tokio::test]
async fn a_device_refused_after_an_ambiguous_attempt_may_have_been_assigned() {
    let client = client(vec![
        status(503),
        json_answer(
            200,
            json!({ "op": "assign", "success": [], "error": ["5c5b35000001"], "reason": ["already assigned"] }),
        ),
    ])
    .await;
    let error = assign(&client).await.unwrap_err();
    assert!(error.outcome_unknown);
    assert_eq!(client.requests().len(), 2);
    // An answer that is not an inventory change is a failure Mist may still have applied.
    let failing = self::client(vec![status(500)]).await;
    let error = assign(&failing).await.unwrap_err();
    assert!(error.outcome_unknown);
    assert_eq!(error.status_code, Some(500));
}

fn slot(
    scope: &str,
    object_type: &str,
    name: &str,
) -> &'static guardian_server::side_content::Slot {
    guardian_server::side_content::SLOTS
        .iter()
        .find(|s| s.scope.as_str() == scope && s.object_type == object_type && s.name == name)
        .unwrap()
}

#[tokio::test]
async fn an_image_is_uploaded_to_its_slot_as_one_file() {
    let client = client(vec![json_answer(200, json!({ "id": "map-1" }))]).await;
    client
        .writer
        .write_side_content(
            slot("site", "maps", "image"),
            "map-1",
            "org-1",
            Some("site-1"),
            "image/gif",
            b"GIF89a-floorplan",
        )
        .await
        .unwrap();
    let requests = client.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        (requests[0].method.as_str(), requests[0].target.as_str()),
        ("POST", "/api/v1/sites/site-1/maps/map-1/image")
    );
    let content_type = requests[0]
        .headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map(|(_, value)| value.clone())
        .unwrap();
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    assert!(boundary.starts_with("guardian-"), "{content_type}");
    assert_eq!(
        requests[0].body,
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"image.gif\"\r\nContent-Type: image/gif\r\n\r\nGIF89a-floorplan\r\n--{boundary}--\r\n"
        )
    );
    assert!(
        requests[0]
            .headers
            .contains(&("authorization".into(), "Token temporary-admin-token".into()))
    );
}

#[tokio::test]
async fn a_portal_template_is_put_in_the_form_its_endpoint_takes() {
    // A WLAN takes it under portal_template; a portal takes it as it is, whichever form was read back.
    for (scope, object_type, stored, path, sent) in [
        (
            "org",
            "wlans",
            json!({ "title": "Welcome" }),
            "/api/v1/orgs/org-1/wlans/obj-1/portal_template",
            json!({ "portal_template": { "title": "Welcome" } }),
        ),
        (
            "site",
            "wlans",
            json!({ "portal_template": { "title": "Welcome" } }),
            "/api/v1/sites/site-1/wlans/obj-1/portal_template",
            json!({ "portal_template": { "title": "Welcome" } }),
        ),
        (
            "org",
            "wlans",
            json!({ "portal_template": { "title": "Welcome" }, "locale": "fr" }),
            "/api/v1/orgs/org-1/wlans/obj-1/portal_template",
            json!({ "portal_template": { "portal_template": { "title": "Welcome" }, "locale": "fr" } }),
        ),
        (
            "org",
            "pskportals",
            json!({ "portal_template": { "color": "#123" } }),
            "/api/v1/orgs/org-1/pskportals/obj-1/portal_template",
            json!({ "color": "#123" }),
        ),
        (
            "org",
            "nacportals",
            json!({ "color": "#123", "logo": "x" }),
            "/api/v1/orgs/org-1/nacportals/obj-1/portal_template",
            json!({ "color": "#123", "logo": "x" }),
        ),
    ] {
        let client = client(vec![json_answer(200, json!({}))]).await;
        client
            .writer
            .write_side_content(
                slot(scope, object_type, "portal_template"),
                "obj-1",
                "org-1",
                Some("site-1"),
                "application/json",
                stored.to_string().as_bytes(),
            )
            .await
            .unwrap();
        let requests = client.requests();
        assert_eq!(
            (requests[0].method.as_str(), requests[0].target.as_str()),
            ("PUT", path)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&requests[0].body).unwrap(),
            sent
        );
    }
}

#[tokio::test]
async fn side_content_mist_refuses_or_cannot_address_is_an_error() {
    let refusing = client(vec![status(400)]).await;
    let refused = refusing
        .writer
        .write_side_content(
            slot("site", "devices", "image2"),
            "device-1",
            "org-1",
            Some("site-1"),
            "image/png",
            b"photo",
        )
        .await
        .unwrap_err();
    assert_eq!(refused.message, "Mist failed to upload image2 (400)");
    assert_eq!(
        refusing.requests()[0].target,
        "/api/v1/sites/site-1/devices/device-1/image2"
    );
    let unaddressed = refusing
        .writer
        .write_side_content(
            slot("site", "maps", "image"),
            "map-1",
            "org-1",
            None,
            "image/png",
            b"floor",
        )
        .await
        .unwrap_err();
    assert_eq!(unaddressed.message, "site_id is required for maps");
    let not_json = refusing
        .writer
        .write_side_content(
            slot("org", "wlans", "portal_template"),
            "wlan-1",
            "org-1",
            None,
            "application/json",
            b"[1]",
        )
        .await
        .unwrap_err();
    assert_eq!(
        not_json.message,
        "The stored portal template is not a JSON object"
    );
    // A failed upload is a write: Mist may hold it after a server error.
    let failing = client(vec![status(502)]).await;
    let unknown = failing
        .writer
        .write_side_content(
            slot("org", "wlans", "portal_image"),
            "wlan-1",
            "org-1",
            None,
            "image/png",
            b"guest",
        )
        .await
        .unwrap_err();
    assert!(unknown.outcome_unknown);
    assert_eq!(
        failing.requests().len(),
        1,
        "a POST is not retried after a server error"
    );
}
