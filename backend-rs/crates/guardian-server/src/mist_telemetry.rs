//! Read-only operational snapshots from the documented Mist stats endpoints (`integrations/mist_telemetry.py`).
//!
//! A capture reads each source of a device at once; a source that fails, or that cannot be read completely, is
//! recorded as an error rather than as empty, so a later comparison never mistakes it for something removed. Only
//! allowlisted operational fields are kept, never configuration or secrets.
//!
//! Python appends to `available` and `errors` as its concurrent reads finish, so their order there depends on the
//! network; here they follow the order the sources are read in (the paged sources, then the device record), and the
//! sources a device type does not support come first, in name order.

use crate::mist::{MistEndpoint, region_base_url};
use bson::{Bson, DateTime, Document};
use guardian_store::documents::monitoring::{DeviceStateObservation, DeviceType};
use guardian_store::documents::organization::MistCloudRegion;
use indexmap::IndexMap;
use reqwest::Url;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::time::Duration;

const PAGE_SIZE: usize = 1000;
const MAX_PAGES: usize = 5;

const DEVICE_FIELDS: &[&str] = &[
    "id",
    "mac",
    "name",
    "type",
    "model",
    "status",
    "uptime",
    "last_seen",
    "num_clients",
    "num_wlans",
    "cpu_util",
    "cpu_user",
    "cpu_system",
    "mem_used_kb",
    "mem_total_kb",
    "version",
];

fn fields(source: &str) -> &'static [&'static str] {
    match source {
        "radios" => &[
            "band",
            "channel",
            "bandwidth",
            "power",
            "noise_floor",
            "num_clients",
            "num_wlans",
            "util_all",
            "util_non_wifi",
            "util_tx",
            "util_rx_in_bss",
            "rx_bytes",
            "tx_bytes",
        ],
        "wlans" => &["id", "ssid", "enabled"],
        "clients" => &[
            "mac",
            "ap_mac",
            "device_mac",
            "wlan_id",
            "ssid",
            "port_id",
            "last_seen",
            "timestamp",
            "rssi",
            "snr",
            "rx_bps",
            "tx_bps",
            "auth_state",
        ],
        "ports" => &[
            "timestamp",
            "port_id",
            "up",
            "active",
            "disabled",
            "speed",
            "mac_count",
            "rx_errors",
            "tx_errors",
            "rx_bytes",
            "tx_bytes",
            "rx_bps",
            "tx_bps",
            "poe_on",
            "loss",
            "latency",
            "jitter",
        ],
        "bgp" => &[
            "neighbor",
            "vrf_name",
            "node",
            "up",
            "state",
            "rx_routes",
            "tx_routes",
            "uptime",
            "timestamp",
        ],
        "ospf" => &[
            "peer_ip",
            "port_id",
            "vrf_name",
            "up",
            "state",
            "priority",
            "timestamp",
        ],
        "tunnels" => &[
            "tunnel_name",
            "wan_name",
            "node",
            "peer_ip",
            "up",
            "uptime",
            "rx_bytes",
            "tx_bytes",
            "last_flapped",
        ],
        "vpn_peers" => &[
            "peer_mac",
            "peer_port_id",
            "port_id",
            "peer_router_name",
            "up",
            "is_active",
            "loss",
            "latency",
            "jitter",
            "uptime",
        ],
        _ => &[],
    }
}

/// The field that identifies one record of a paged source.
fn identity(source: &str) -> &'static str {
    match source {
        "wlans" => "id",
        "clients" => "mac",
        "ports" => "port_id",
        "bgp" => "neighbor",
        "ospf" => "peer_ip",
        "tunnels" => "tunnel_name",
        _ => "peer_mac",
    }
}

const UNSUPPORTED: &str = "Unsupported source for this device type.";
const DEVICE_MISSING: &str = "Device statistics were not returned.";
const DEVICE_UNAVAILABLE: &str =
    "Device statistics unavailable; check Mist permissions and connectivity.";
const RADIOS_UNAVAILABLE: &str = "RF statistics unavailable for this device.";
const NOT_A_LIST: &str = "This telemetry source did not return a supported list.";
const NO_IDENTITY: &str = "Records lack resource identities; collection cannot be compared.";
const LIMIT_REACHED: &str =
    "Collection limit reached; missing entries cannot be treated as removed.";
const UNEXPECTED: &str = "Unexpected response; this telemetry source is unavailable.";
const FOREIGN_CURSOR: &str = "Unexpected pagination destination; collection incomplete.";
const INCOMPLETE: &str = "Collection incomplete; missing entries cannot be treated as removed.";
const TABLE_UNAVAILABLE: &str =
    "Telemetry unavailable; check Mist permissions, licensing and connectivity.";

/// `device_id`: Mist infrastructure UUIDs encode the normalized device MAC.
pub fn device_id(mac: &str) -> String {
    format!(
        "00000000-0000-0000-1000-{}",
        mac.replace([':', '-'], "").to_lowercase()
    )
}

/// The HTTP session both stats clients use: the read-only token, 30 s timeouts, no redirects followed (httpx's
/// defaults), and the region host unless the endpoint overrides it.
pub(crate) fn stats_http(
    token: &str,
    region: MistCloudRegion,
    endpoint: &MistEndpoint,
) -> anyhow::Result<(reqwest::Client, String)> {
    let mut headers = reqwest::header::HeaderMap::new();
    let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Token {token}"))
        .map_err(|_| anyhow::anyhow!("Illegal header value"))?;
    authorization.set_sensitive(true);
    headers.insert(reqwest::header::AUTHORIZATION, authorization);
    let mut builder = reqwest::Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(30));
    if !endpoint.use_proxy {
        builder = builder.no_proxy();
    }
    let base_url = endpoint
        .base_url_override
        .clone()
        .unwrap_or_else(|| region_base_url(region).to_string());
    Ok((builder.build()?, base_url.trim_end_matches('/').to_string()))
}

/// What a read gave: the JSON body of a 2xx answer, or why there is none.
pub(crate) enum Read {
    Json(Value, Url),
    Status(u16),
    /// The connection failed, timed out, or the body was not JSON.
    Unavailable,
}

pub(crate) async fn get_json(
    http: &reqwest::Client,
    url: &str,
    query: Option<&[(String, String)]>,
) -> Read {
    let mut request = http.get(url);
    if let Some(query) = query {
        request = request.query(query);
    }
    let Ok(response) = request.send().await else {
        return Read::Unavailable;
    };
    let status = response.status();
    let final_url = response.url().clone();
    if !status.is_success() {
        return Read::Status(status.as_u16());
    }
    match response.bytes().await {
        Ok(body) => match serde_json::from_slice(&body) {
            Ok(value) => Read::Json(value, final_url),
            Err(_) => Read::Unavailable,
        },
        Err(_) => Read::Unavailable,
    }
}

/// Python's truth value of a JSON value.
pub(crate) fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

/// `isinstance(value, int)`, where a boolean counts as an integer.
fn py_int(value: Option<&Value>) -> Option<i128> {
    match value? {
        Value::Bool(b) => Some(i128::from(*b)),
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from)),
        _ => None,
    }
}

/// A scalar as PyMongo stores it: integers as int32 when they fit, else int64.
fn scalar(value: &Value) -> Option<Bson> {
    Some(match value {
        Value::Bool(b) => Bson::Boolean(*b),
        Value::String(s) => Bson::String(s.clone()),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i32::try_from(i).map_or(Bson::Int64(i), Bson::Int32),
            None => Bson::Double(n.as_f64()?),
        },
        _ => return None,
    })
}

/// `_select`: the allowlisted scalar fields of a record, in allowlist order.
fn select(record: &Map<String, Value>, allowed: &[&str]) -> Document {
    let mut out = Document::new();
    for key in allowed {
        if let Some(value) = record.get(*key).and_then(scalar) {
            out.insert(*key, value);
        }
    }
    out
}

/// Query parameters, in the order they are sent.
type Query = Vec<(String, String)>;

/// One source's outcome, merged into the observation in reading order.
#[derive(Default)]
struct Outcome {
    rows: Vec<(String, Vec<Document>)>,
    device: Option<Document>,
    available: Vec<String>,
    errors: Vec<(String, String)>,
}

impl Outcome {
    fn error(&mut self, source: &str, message: &str) {
        self.errors.push((source.to_string(), message.to_string()));
    }

    /// `_store_rows`.
    fn store_rows(&mut self, source: &str, rows: Option<&Value>) {
        let Some(Value::Array(rows)) = rows else {
            return self.error(source, NOT_A_LIST);
        };
        let Some(rows) = rows
            .iter()
            .map(Value::as_object)
            .collect::<Option<Vec<_>>>()
        else {
            return self.error(source, NOT_A_LIST);
        };
        self.store_records(source, &rows);
    }

    fn store_records(&mut self, source: &str, rows: &[&Map<String, Value>]) {
        let key = identity(source);
        if rows
            .iter()
            .any(|row| !matches!(row.get(key), Some(Value::String(s)) if !s.is_empty()))
        {
            return self.error(source, NO_IDENTITY);
        }
        let limit = PAGE_SIZE * MAX_PAGES;
        let kept = rows
            .iter()
            .take(limit)
            .map(|row| select(row, fields(source)))
            .collect();
        self.rows.push((source.to_string(), kept));
        if rows.len() > limit {
            self.error(source, LIMIT_REACHED);
        } else {
            self.available.push(source.to_string());
        }
    }
}

/// `MistTelemetryClient`.
pub struct TelemetryClient {
    http: reqwest::Client,
    base_url: String,
}

impl TelemetryClient {
    pub fn new(
        token: &str,
        region: MistCloudRegion,
        endpoint: &MistEndpoint,
    ) -> anyhow::Result<Self> {
        let (http, base_url) = stats_http(token, region, endpoint)?;
        Ok(Self { http, base_url })
    }

    /// `capture`: the selected sources of one device, or every source its type has when `sources` is none.
    pub async fn capture(
        &self,
        site_id: &str,
        device_mac: &str,
        device_type: DeviceType,
        sources: Option<&BTreeSet<String>>,
    ) -> DeviceStateObservation {
        let captured_at = DateTime::now();
        let base = format!("/api/v1/sites/{site_id}");
        let path = format!("{base}/stats/devices/{}", device_id(device_mac));
        let mut embedded: Vec<&str> = vec!["device"];
        let mut tables: Vec<(&str, String, Query)> = Vec::new();
        if device_type == DeviceType::Ap {
            embedded.push("radios");
            tables.push(("wlans", format!("{base}/wlans/derived"), Vec::new()));
            tables.push(("clients", format!("{path}/clients"), Vec::new()));
        } else {
            let now = captured_at.timestamp_millis().div_euclid(1000);
            let window = [
                ("start".to_string(), (now - 300).to_string()),
                ("end".to_string(), now.to_string()),
            ];
            let by_mac = |extra: bool| {
                let mut params = vec![("mac".to_string(), device_mac.to_string())];
                if extra {
                    params.extend(window.iter().cloned());
                }
                params
            };
            tables.push(("ports", format!("{base}/stats/ports/search"), by_mac(false)));
            tables.push((
                "bgp",
                format!("{base}/stats/bgp_peers/search"),
                by_mac(true),
            ));
            tables.push((
                "ospf",
                format!("{base}/stats/ospf_peers/search"),
                by_mac(true),
            ));
            if device_type == DeviceType::Switch {
                let mut params = vec![("device_mac".to_string(), device_mac.to_string())];
                params.extend(window.iter().cloned());
                tables.push(("clients", format!("{base}/wired_clients/search"), params));
            } else {
                embedded.extend(["tunnels", "vpn_peers"]);
            }
        }
        let selected: BTreeSet<String> = match sources {
            Some(sources) => sources.clone(),
            None => embedded
                .iter()
                .map(|s| s.to_string())
                .chain(tables.iter().map(|(key, ..)| key.to_string()))
                .collect(),
        };
        let mut errors = IndexMap::new();
        for source in &selected {
            if !embedded.contains(&source.as_str()) && !tables.iter().any(|(key, ..)| key == source)
            {
                errors.insert(source.clone(), UNSUPPORTED.to_string());
            }
        }
        let table_reads = tables
            .iter()
            .filter(|(key, ..)| selected.contains(*key))
            .map(|(key, url, params)| self.table(key, url, params));
        let wants_device = embedded.iter().any(|source| selected.contains(*source));
        let (mut outcomes, device) =
            futures_util::join!(futures_util::future::join_all(table_reads), async {
                if wants_device {
                    Some(self.device(&path, device_type, &selected).await)
                } else {
                    None
                }
            });
        outcomes.extend(device);
        let mut state = DeviceStateObservation {
            captured_at,
            device: Document::new(),
            radios: Vec::new(),
            wlans: Vec::new(),
            clients: Vec::new(),
            ports: Vec::new(),
            bgp: Vec::new(),
            ospf: Vec::new(),
            tunnels: Vec::new(),
            vpn_peers: Vec::new(),
            available: Vec::new(),
            errors,
        };
        for outcome in outcomes {
            if let Some(device) = outcome.device {
                state.device = device;
            }
            for (source, rows) in outcome.rows {
                *match source.as_str() {
                    "radios" => &mut state.radios,
                    "wlans" => &mut state.wlans,
                    "clients" => &mut state.clients,
                    "ports" => &mut state.ports,
                    "bgp" => &mut state.bgp,
                    "ospf" => &mut state.ospf,
                    "tunnels" => &mut state.tunnels,
                    _ => &mut state.vpn_peers,
                } = rows;
            }
            state.available.extend(outcome.available);
            state.errors.extend(outcome.errors);
        }
        state
    }

    /// `_device`: the device record, and the sources it embeds.
    async fn device(&self, path: &str, kind: DeviceType, selected: &BTreeSet<String>) -> Outcome {
        let mut outcome = Outcome::default();
        let wanted: Vec<&str> = ["tunnels", "vpn_peers"]
            .into_iter()
            .filter(|key| selected.contains(*key))
            .collect();
        let params = if kind == DeviceType::Gateway && !wanted.is_empty() {
            vec![("fields".to_string(), wanted.join(","))]
        } else {
            Vec::new()
        };
        let record = match get_json(
            &self.http,
            &format!("{}{path}", self.base_url),
            Some(&params),
        )
        .await
        {
            Read::Json(Value::Object(record), _) => record,
            Read::Json(..) => {
                outcome.error("device", DEVICE_MISSING);
                return outcome;
            }
            Read::Status(_) | Read::Unavailable => {
                outcome.error("device", DEVICE_UNAVAILABLE);
                return outcome;
            }
        };
        if !truthy(record.get("mac")) {
            outcome.error("device", DEVICE_MISSING);
            return outcome;
        }
        let mut device = select(&record, DEVICE_FIELDS);
        for key in ["cpu_stat", "memory_stat"] {
            if let Some(Value::Object(stat)) = record.get(key) {
                device.insert(key, select(stat, &["usage", "idle", "user", "system"]));
            }
        }
        outcome.device = Some(device);
        outcome.available.push("device".into());
        if kind == DeviceType::Ap && selected.contains("radios") {
            match record.get("radio_stat") {
                Some(Value::Object(radios)) if radios.values().all(Value::is_object) => {
                    let rows = radios
                        .iter()
                        .filter_map(|(band, radio)| {
                            let mut radio = radio.as_object()?.clone();
                            radio.insert("band".into(), Value::String(band.clone()));
                            Some(select(&radio, fields("radios")))
                        })
                        .collect();
                    outcome.rows.push(("radios".into(), rows));
                    outcome.available.push("radios".into());
                }
                _ => outcome.error("radios", RADIOS_UNAVAILABLE),
            }
        }
        if kind == DeviceType::Gateway {
            for key in wanted {
                outcome.store_rows(key, record.get(key));
            }
        }
        outcome
    }

    /// `_table`: a paged source, followed through at most five pages.
    async fn table(&self, source: &str, path: &str, params: &[(String, String)]) -> Outcome {
        let mut outcome = Outcome::default();
        let mut rows: Vec<Map<String, Value>> = Vec::new();
        let mut next_url = format!("{}{path}", self.base_url);
        let with_limit = |page: Option<usize>| {
            let mut query = params.to_vec();
            query.push(("limit".into(), PAGE_SIZE.to_string()));
            if let Some(page) = page {
                query.push(("page".into(), page.to_string()));
            }
            query
        };
        let mut query = Some(with_limit(None));
        for page in 1..=MAX_PAGES {
            let (payload, current) = match get_json(&self.http, &next_url, query.as_deref()).await {
                Read::Json(payload, current) => (payload, current),
                Read::Status(_) | Read::Unavailable => {
                    outcome.error(source, TABLE_UNAVAILABLE);
                    return outcome;
                }
            };
            let object = payload.as_object();
            let batch = match object {
                Some(object) => object.get("results"),
                None => Some(&payload),
            };
            let Some(batch) = batch.and_then(Value::as_array).and_then(|batch| {
                batch
                    .iter()
                    .map(Value::as_object)
                    .collect::<Option<Vec<_>>>()
            }) else {
                outcome.error(source, UNEXPECTED);
                return outcome;
            };
            let batch_len = batch.len();
            rows.extend(batch.into_iter().cloned());
            let following = object.and_then(|object| object.get("next"));
            let total = object.and_then(|object| py_int(object.get("total")));
            if truthy(following) {
                match self.destination(following, &current, path) {
                    Some(destination) => {
                        next_url = destination;
                        query = None;
                    }
                    None => {
                        outcome.error(source, FOREIGN_CURSOR);
                        return outcome;
                    }
                }
            } else if total.is_some_and(|total| total > rows.len() as i128) {
                break;
            } else if batch_len < PAGE_SIZE {
                outcome.store_records(source, &rows.iter().collect::<Vec<_>>());
                return outcome;
            } else if object.is_some() {
                // Search results must give a cursor when more pages exist.
                if total.is_none() {
                    break;
                }
                outcome.store_records(source, &rows.iter().collect::<Vec<_>>());
                return outcome;
            } else {
                query = Some(with_limit(Some(page + 1)));
            }
        }
        outcome.error(source, INCOMPLETE);
        outcome
    }

    /// `_pagination_destination`: a cursor is followed only to the same scheme, host and path.
    fn destination(&self, following: Option<&Value>, current: &Url, path: &str) -> Option<String> {
        let Some(Value::String(following)) = following else {
            return None;
        };
        let resolved = current.join(following).ok()?;
        let origin = Url::parse(&format!("{}/", self.base_url)).ok()?;
        let authority = |url: &Url| {
            (
                url.username().to_string(),
                url.password().map(str::to_string),
                url.host_str().map(str::to_string),
                url.port(),
            )
        };
        (resolved.scheme() == origin.scheme()
            && authority(&resolved) == authority(&origin)
            && resolved.path() == path)
            .then(|| resolved.to_string())
    }
}
