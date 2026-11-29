//! The read-only Mist SLE client (`integrations/mist_sle.py`): the success rates of a site, or of one device, over a
//! window, read metric by metric after discovering which metrics that scope supports and has enabled.
//!
//! A bucket with no sampled traffic is a gap, not a 100% success, and a malformed answer is an error, not a quiet
//! site. Error texts carry the HTTP status and the path, never the provider's body.
//!
//! Python's `json` also accepts `NaN` and `Infinity`, which then fail the counter check as an invalid SLE response;
//! here such a body is not JSON and the metric is reported unavailable. Mist does not send them.

use crate::impact::py_round;
use crate::mist::MistEndpoint;
use crate::mist_telemetry::{Read, device_id, get_json, stats_http};
use bson::DateTime;
use guardian_store::documents::monitoring::{BaselineWindow, DeviceType, SleObservation, SleScope};
use guardian_store::documents::organization::MistCloudRegion;
use indexmap::IndexMap;
use serde_json::Value;
use std::time::Duration;

/// `_METRICS`: the metrics read for each device family, in the order they are stored.
pub fn metrics_of(device_type: DeviceType) -> &'static [&'static str] {
    match device_type {
        DeviceType::Ap => &[
            "time-to-connect",
            "failed-to-connect",
            "successful-connect",
            "throughput",
            "roaming",
            "capacity",
            "coverage",
            "ap-availability",
            "ap-health",
        ],
        DeviceType::Switch => &[
            "switch-bandwidth",
            "switch-throughput",
            "switch-health",
            "switch-stc",
            "switch-stc-new",
        ],
        DeviceType::Gateway => &[
            "gateway-health",
            "wan-link-health",
            "gateway-bandwidth",
            "application-health",
        ],
    }
}

/// `SlePayloadError`: the provider returned an invalid SLE measurement structure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SlePayloadError(pub &'static str);

/// A JSON number that is not a boolean, as Python's `isinstance(value, (int, float))` with `bool` excluded.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// `extract_sle_series`: one success rate per bucket, none for a bucket with no sampled events.
pub fn extract_sle_series(payload: &Value) -> Result<Vec<Option<f64>>, SlePayloadError> {
    let Some(sle) = payload.get("sle").filter(|sle| sle.is_object()) else {
        return Err(SlePayloadError("Missing SLE object"));
    };
    let Some(samples) = sle.get("samples").filter(|samples| samples.is_object()) else {
        return Err(SlePayloadError("Missing SLE samples"));
    };
    let (Some(Value::Array(totals)), Some(Value::Array(degraded))) =
        (samples.get("total"), samples.get("degraded"))
    else {
        return Err(SlePayloadError("Invalid SLE sample arrays"));
    };
    if totals.len() != degraded.len() {
        return Err(SlePayloadError("Invalid SLE sample arrays"));
    }
    let mut series = Vec::with_capacity(totals.len());
    for (total, failed) in totals.iter().zip(degraded) {
        if failed.is_null() && (total.is_null() || number(total) == Some(0.0)) {
            series.push(None);
            continue;
        }
        match (number(total), number(failed)) {
            (Some(total), Some(failed))
                if total.is_finite() && failed.is_finite() && 0.0 <= failed && failed <= total =>
            {
                series.push((total > 0.0).then(|| (total - failed) / total * 100.0));
            }
            _ => return Err(SlePayloadError("Invalid SLE sample counters")),
        }
    }
    Ok(series)
}

/// `extract_sle_value`: the mean bucket rate; none for a valid answer with no sampled events.
pub fn extract_sle_value(payload: &Value) -> Result<Option<f64>, SlePayloadError> {
    Ok(mean_of_series(&extract_sle_series(payload)?))
}

/// `mean_of_series`: the mean of the sampled buckets, rounded to two places as stored baselines are.
pub fn mean_of_series(series: &[Option<f64>]) -> Option<f64> {
    let rates: Vec<f64> = series.iter().flatten().copied().collect();
    if rates.is_empty() {
        return None;
    }
    Some(py_round(rates.iter().sum::<f64>() / rates.len() as f64, 2))
}

fn seconds_between(start: DateTime, end: DateTime) -> f64 {
    (end.timestamp_millis() - start.timestamp_millis()) as f64 / 1000.0
}

/// `anchor_tail`: the trailing buckets covering `anchor`, or the whole series.
pub fn anchor_tail(
    series: &[Option<f64>],
    start: DateTime,
    end: DateTime,
    anchor: Option<Duration>,
) -> &[Option<f64>] {
    let Some(anchor) = anchor else {
        return series;
    };
    if series.is_empty() {
        return series;
    }
    let span = seconds_between(start, end);
    let anchor = anchor.as_secs_f64();
    if span <= 0.0 || anchor >= span {
        return series;
    }
    let bucket = span / series.len() as f64;
    let count = ((anchor / bucket).ceil() as usize).max(1);
    &series[series.len().saturating_sub(count)..]
}

/// `anchor_value`: the mean inside `anchor` of the end, or of the whole window when that tail had no traffic. A
/// measured 0% stays a total outage.
pub fn anchor_value(
    series: &[Option<f64>],
    start: DateTime,
    end: DateTime,
    anchor: Option<Duration>,
) -> Option<f64> {
    mean_of_series(anchor_tail(series, start, end, anchor)).or_else(|| mean_of_series(series))
}

/// What one metric's read gave.
struct MetricRead {
    metric: &'static str,
    series: Vec<Option<f64>>,
    totals: Vec<f64>,
    error: Option<String>,
}

/// `MistSleClient`.
pub struct SleClient {
    http: reqwest::Client,
    base_url: String,
}

impl SleClient {
    pub fn new(
        token: &str,
        region: MistCloudRegion,
        endpoint: &MistEndpoint,
    ) -> anyhow::Result<Self> {
        let (http, base_url) = stats_http(token, region, endpoint)?;
        Ok(Self { http, base_url })
    }

    /// `capture`: the relevant metrics of a site, or of one device when `device_mac` is given, over `start` to `end`
    /// (the last hour to now by default). `anchor` narrows the values to the tail of the window while the trend keeps
    /// all of it.
    pub async fn capture(
        &self,
        site_id: &str,
        device_type: DeviceType,
        start: Option<DateTime>,
        end: Option<DateTime>,
        device_mac: Option<&str>,
        anchor: Option<Duration>,
    ) -> SleObservation {
        let end = end.unwrap_or_else(DateTime::now);
        let start =
            start.unwrap_or_else(|| DateTime::from_millis(end.timestamp_millis() - 3_600_000));
        let device_mac = device_mac.filter(|mac| !mac.is_empty());
        let (scope, scope_name, scope_id) = match device_mac {
            Some(mac) => (SleScope::Device, device_type.as_str(), device_id(mac)),
            None => (SleScope::Site, "site", site_id.to_string()),
        };
        let base_path = format!("/api/v1/sites/{site_id}/sle/{scope_name}/{scope_id}");
        let empty = |errors: Vec<String>| SleObservation {
            captured_at: DateTime::now(),
            scope,
            scope_id: Some(scope_id.clone()),
            window_start: Some(start),
            window_end: Some(end),
            values: IndexMap::new(),
            sample_counts: IndexMap::new(),
            no_data: Vec::new(),
            errors,
            requested_metrics: Vec::new(),
            metric_errors: IndexMap::new(),
            metric_states: IndexMap::new(),
            trend: IndexMap::new(),
            baseline_window: BaselineWindow::FullWindow,
        };
        let metrics = match self.discover_metrics(&base_path, device_type).await {
            Ok(metrics) => metrics,
            Err(error) => return empty(vec![error]),
        };
        let reads = futures_util::future::join_all(metrics.iter().map(|(metric, spelling)| {
            self.fetch_metric(
                metric,
                format!("{base_path}/metric/{spelling}/summary-trend"),
                start,
                end,
            )
        }))
        .await;
        let mut observation = empty(Vec::new());
        observation.requested_metrics = metrics.iter().map(|(m, _)| m.to_string()).collect();
        let mut narrowed = false;
        for read in &reads {
            let value = anchor_value(&read.series, start, end, anchor);
            match &read.error {
                Some(error) => {
                    observation
                        .metric_errors
                        .insert(read.metric.into(), error.clone());
                    observation.errors.push(error.clone());
                }
                None => {
                    let tail = anchor_tail(&read.series, start, end, anchor);
                    let tail_measured = mean_of_series(tail).is_some();
                    narrowed |= anchor.is_some() && tail_measured;
                    let counted = if tail_measured {
                        &read.totals[read.totals.len().saturating_sub(tail.len())..]
                    } else {
                        &read.totals[..]
                    };
                    observation
                        .sample_counts
                        .insert(read.metric.into(), counted.iter().sum());
                    if !read.series.is_empty() {
                        observation
                            .trend
                            .insert(read.metric.into(), read.series.clone());
                    }
                    if value.is_none() {
                        observation.no_data.push(read.metric.into());
                    }
                }
            }
            if let Some(value) = value {
                observation.values.insert(read.metric.into(), value);
            }
        }
        if narrowed {
            observation.baseline_window = BaselineWindow::LastHour;
        }
        observation.captured_at = DateTime::now();
        observation
    }

    /// `_discover_metrics`: only supported and enabled metrics, keeping the API's spelling for the request path.
    async fn discover_metrics(
        &self,
        base_path: &str,
        device_type: DeviceType,
    ) -> Result<Vec<(&'static str, String)>, String> {
        let url = format!("{}{base_path}/metrics", self.base_url);
        let payload = match get_json(&self.http, &url, None).await {
            Read::Json(payload, _) => payload,
            Read::Status(status) => {
                return Err(format!(
                    "metric discovery: HTTP {status} from the SLE metrics endpoint ({base_path}/metrics)"
                ));
            }
            Read::Unavailable => return Err("metric discovery: unavailable".into()),
        };
        let names = |key: &str| -> Option<Vec<String>> {
            payload
                .get(key)?
                .as_array()?
                .iter()
                .map(|value| value.as_str().map(str::to_string))
                .collect()
        };
        let (Some(supported), Some(enabled)) = (names("supported"), names("enabled")) else {
            return Err("metric discovery: invalid SLE metrics response".into());
        };
        let mut metrics = Vec::new();
        for metric in metrics_of(device_type) {
            let underscored = metric.replace('-', "_");
            for spelling in [metric.to_string(), underscored] {
                if supported.contains(&spelling) && enabled.contains(&spelling) {
                    metrics.push((*metric, spelling));
                    break;
                }
            }
        }
        if metrics.is_empty() {
            return Err(format!(
                "metric discovery: no supported and enabled {} SLE metrics",
                device_type.as_str()
            ));
        }
        Ok(metrics)
    }

    /// `_fetch_metric`: one metric's buckets and sample totals over the window.
    async fn fetch_metric(
        &self,
        metric: &'static str,
        path: String,
        start: DateTime,
        end: DateTime,
    ) -> MetricRead {
        let failed = |error: String| MetricRead {
            metric,
            series: Vec::new(),
            totals: Vec::new(),
            error: Some(error),
        };
        let query = [
            (
                "start".to_string(),
                start.timestamp_millis().div_euclid(1000).to_string(),
            ),
            (
                "end".to_string(),
                end.timestamp_millis().div_euclid(1000).to_string(),
            ),
        ];
        let payload = match get_json(
            &self.http,
            &format!("{}{path}", self.base_url),
            Some(&query),
        )
        .await
        {
            Read::Json(payload, _) => payload,
            Read::Status(status) => {
                return failed(format!(
                    "{metric}: HTTP {status} from the SLE endpoint ({path})"
                ));
            }
            Read::Unavailable => return failed(format!("{metric}: unavailable")),
        };
        let Ok(series) = extract_sle_series(&payload) else {
            return failed(format!("{metric}: invalid SLE response"));
        };
        let totals = payload["sle"]["samples"]["total"]
            .as_array()
            .map(|totals| {
                totals
                    .iter()
                    .map(|total| number(total).unwrap_or(0.0))
                    .collect()
            })
            .unwrap_or_default();
        MetricRead {
            metric,
            series,
            totals,
            error: None,
        }
    }
}
