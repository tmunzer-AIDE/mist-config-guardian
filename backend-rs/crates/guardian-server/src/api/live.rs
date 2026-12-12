//! Instrument Live. Send complete snapshots on change so a reconnect or a
//! missed update never needs a replay log. Reuse REST authorization and views.
use super::{
    ApiError, ApiResult, Authenticated, Authorized, Viewer, point_in_time, restores, services,
    sessions::SessionService,
};
use crate::http::AppState;
use axum::extract::{
    Path, RawQuery, State, WebSocketUpgrade,
    ws::{CloseFrame, Message, WebSocket},
};
use axum::http::{HeaderMap, Request};
use axum::response::Response;
use bson::oid::ObjectId;
use serde_json::{Value, json};
use std::collections::HashMap;
use tokio::time::{Duration, Instant, MissedTickBehavior, interval, timeout};

pub async fn connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    Authorized(viewer): Viewer,
) -> ApiResult<Response> {
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !(origin.starts_with("https://") || origin.starts_with("http://"))
        || !(state
            .settings
            .cors_origins
            .iter()
            .any(|o| o.trim_end_matches('/') == origin)
            || state.settings.public_base_url().as_deref() == Some(origin))
    {
        return Err(ApiError::forbidden("Unknown browser origin"));
    }
    let session = viewer
        .session
        .ok_or_else(|| ApiError::unauthorized("Browser session required"))?;
    Ok(ws
        .max_message_size(2048)
        .max_frame_size(2048)
        .on_upgrade(move |socket| serve(socket, state, session.id)))
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(
    tag = "topic",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Topic {
    Workspace { org: String },
    Timeline { org: String, range: String },
    Restore { org: String, id: String },
}

impl Topic {
    fn valid(&self) -> bool {
        match self {
            Self::Workspace { org } => ObjectId::parse_str(org).is_ok(),
            Self::Timeline { org, range } => {
                ObjectId::parse_str(org).is_ok() && matches!(range.as_str(), "24h" | "7d" | "30d")
            }
            Self::Restore { org, id } => {
                ObjectId::parse_str(org).is_ok() && ObjectId::parse_str(id).is_ok()
            }
        }
    }

    async fn read(&self, state: &AppState, viewer: Authenticated) -> ApiResult<Value> {
        let result = match self {
            Self::Workspace { org } => return workspace(state, org, viewer).await,
            Self::Timeline { org, range } => {
                point_in_time::markers(
                    State(state.clone()),
                    Path(org.clone()),
                    RawQuery(Some(format!("range={range}"))),
                    HeaderMap::new(),
                    Authorized(viewer),
                )
                .await?
            }
            Self::Restore { org, id } => {
                let (mut parts, ()) = Request::new(()).into_parts();
                parts.extensions.insert(viewer);
                restores::detail(State(state.clone()), Path((org.clone(), id.clone())), parts)
                    .await?
            }
        };
        Ok(result.0)
    }
}

pub async fn current(
    State(state): State<AppState>,
    Path(org): Path<String>,
    Authorized(viewer): Viewer,
) -> ApiResult<axum::Json<Value>> {
    workspace(&state, &org, viewer).await.map(axum::Json)
}

/// Send revisions only. Clients fetch the selected window through the usual REST views.
async fn workspace(state: &AppState, id: &str, viewer: Authenticated) -> ApiResult<Value> {
    use super::{diagnostics, notifications};
    use bson::doc;
    let user = viewer.user.id;
    let unread = notifications::unread_count(
        State(state.clone()),
        Path(id.to_owned()),
        Authorized(viewer),
    )
    .await?
    .0;
    let org = ObjectId::parse_str(id).map_err(|_| ApiError::forbidden("Invalid organization"))?;
    let store = &services(state)?.store;
    let data = store
        .raw(diagnostics::COLLECTION)
        .find_one(doc! {"_id":org})
        .projection(doc! {"changes":1,"impact":1,"overview":1,"restore.checked_at":1})
        .await?
        .unwrap_or_default();
    let backup = store
        .raw("snapshot_manifests")
        .find_one(doc! {"organization_id":org,"kind":{"$in":["manual","initial","reconciliation"]}})
        .sort(doc! {"created_at":-1})
        .projection(doc! {"status":1,"kind":1})
        .await?
        .unwrap_or_default();
    let newest = store
        .raw("notifications")
        .find_one(notifications::visibility(org, user, false))
        .sort(doc! {"created_at":-1})
        .projection(doc! {"_id":1})
        .await?;
    Ok(json!({
        "changes":data.get_i64("changes").unwrap_or_default(),"impact":data.get_i64("impact").unwrap_or_default(),
        "overview":data.get_i64("overview").unwrap_or_default(),
        "checked_at":data.get_document("restore").ok().and_then(|d|d.get_str("checked_at").ok()),
        "backup_id":backup.get_object_id("_id").ok().map(|id|id.to_hex()),
        "backup_status":backup.get_str("status").ok(),"backup_kind":backup.get_str("kind").ok(),
        "unread":unread["unread"],"notification":newest.and_then(|d|d.get_object_id("_id").ok()).map(|id|id.to_hex())
    }))
}

struct Subscription {
    topic: Topic,
    next: Instant,
    last: Option<[u8; 32]>,
    seq: u64,
}

async fn send(socket: &mut WebSocket, data: Value) -> bool {
    matches!(
        timeout(
            Duration::from_secs(5),
            socket.send(Message::Text(data.to_string().into()))
        )
        .await,
        Ok(Ok(()))
    )
}

async fn serve(mut socket: WebSocket, state: AppState, session: ObjectId) {
    use sha2::{Digest, Sha256};
    let Ok(svc) = services(&state) else { return };
    let sessions = SessionService::new(&svc.store, &state.settings);
    let mut subs: HashMap<String, Subscription> = HashMap::new();
    let mut tick = interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_input = Instant::now();
    loop {
        let event = tokio::select! {
            incoming = socket.recv() => Some(incoming),
            _ = tick.tick() => None,
        };
        if let Some(incoming) = event {
            let Some(Ok(frame)) = incoming else { break };
            last_input = Instant::now();
            let text = match frame {
                Message::Text(t) => t,
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => break,
            };
            let Ok(mut msg) = serde_json::from_str::<Value>(&text) else {
                break;
            };
            if msg["op"] == "ping" {
                if !send(&mut socket, json!({"op":"pong"})).await {
                    break;
                }
                continue;
            }
            let Some(id) = msg["id"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .map(str::to_owned)
            else {
                break;
            };
            if msg["op"] == "unsub" {
                subs.remove(&id);
                continue;
            }
            if msg["op"] != "sub" {
                break;
            }
            let topic = serde_json::from_value::<Topic>(
                json!({"topic":msg["topic"].take(),"params":msg["params"].take()}),
            );
            match topic {
                Ok(topic) if topic.valid() && (subs.len() < 3 || subs.contains_key(&id)) => {
                    subs.insert(
                        id,
                        Subscription {
                            topic,
                            next: Instant::now(),
                            last: None,
                            seq: 0,
                        },
                    );
                }
                _ => {
                    if !send(
                        &mut socket,
                        json!({"op":"err","id":id,"code":"invalid_subscription"}),
                    )
                    .await
                    {
                        break;
                    }
                }
            }
            continue;
        }
        if last_input.elapsed() > Duration::from_secs(45) {
            break;
        }
        let now = Instant::now();
        if subs.values().all(|s| s.next > now) {
            continue;
        }
        let viewer = match sessions.passive(session).await {
            Ok(Some(v)) => v,
            Ok(None) => {
                let _ = timeout(
                    Duration::from_secs(5),
                    socket.send(Message::Close(Some(CloseFrame {
                        code: 4401,
                        reason: "Session expired".into(),
                    }))),
                )
                .await;
                break;
            }
            Err(_) => break,
        };
        for (id, sub) in &mut subs {
            if sub.next > now {
                continue;
            }
            sub.next = now
                + Duration::from_secs(match sub.topic {
                    Topic::Timeline { .. } => 60,
                    Topic::Workspace { .. } => 12,
                    Topic::Restore { .. } => 2,
                });
            let Ok(Ok(data)) = timeout(
                Duration::from_secs(6),
                sub.topic.read(&state, viewer.clone()),
            )
            .await
            else {
                send(
                    &mut socket,
                    json!({"op":"err","id":id,"code":"unavailable"}),
                )
                .await;
                // Let the client fall back to HTTP if a live feed fails mid-stream.
                if sub.last.is_some() {
                    return;
                }
                continue;
            };
            // Timeline bounds advance even on a quiet network. Patch just the
            // two bounds when all markers stayed the same.
            let timeline = matches!(sub.topic, Topic::Timeline { .. });
            let body = if timeline { &data["items"] } else { &data };
            let digest: [u8; 32] = Sha256::digest(body.to_string().as_bytes()).into();
            let (op, payload) = if sub.last != Some(digest) {
                ("snap", data)
            } else if timeline {
                (
                    "upd",
                    json!({"range_start":data["range_start"],"range_end":data["range_end"]}),
                )
            } else {
                continue;
            };
            sub.last = Some(digest);
            sub.seq += 1;
            if !send(
                &mut socket,
                json!({"op":op,"id":id,"seq":sub.seq,"data":payload}),
            )
            .await
            {
                return;
            }
        }
    }
}
