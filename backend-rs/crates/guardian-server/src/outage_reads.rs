//! The Mist reads the redesigned outage detection measures with: site-level SLE series and their breakdowns.
//!
//! Python's per-device monitoring reads every metric of every device that received a push. The redesign reads at the
//! site: one summary gives a metric's buckets and every classifier's, an impact summary splits a window by WLAN or by
//! access point, and a device summary gives one device's buckets. Together they give the changed scope and its
//! untouched peers (the control group) in a few calls.
//!
//! Every read is read-only, uses the stats session ([`crate::mist_telemetry`]): 30 second timeouts, no redirects
//! followed, and reports a failure as an error naming the status and path, never the provider's body.

use crate::mist::MistEndpoint;
use crate::mist_telemetry::{Read, get_json, stats_http};
use guardian_core::outage_verdict::Bucket;
use guardian_store::documents::organization::MistCloudRegion;
use serde_json::Value;
use std::collections::BTreeSet;

/// What an SLE read is about: the whole site or one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SleTarget {
    Site,
    Ap(String),
    Switch(String),
    Gateway(String),
}

impl SleTarget {
    /// The path segment of a site SLE request, `{scope}/{scope_id}`.
    fn path(&self, site_id: &str) -> String {
        match self {
            Self::Site => format!("site/{site_id}"),
            Self::Ap(id) => format!("ap/{id}"),
            Self::Switch(id) => format!("switch/{id}"),
            Self::Gateway(id) => format!("gateway/{id}"),
        }
    }
}

/// One metric's buckets and each classifier's, as a summary returns them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Series {
    /// Seconds per bucket.
    pub interval: i64,
    pub buckets: Vec<Bucket>,
    /// Each classifier's degraded samples per bucket, aligned with `buckets`. Classifiers carry no totals.
    pub classifiers: Vec<(String, Vec<f64>)>,
}

/// How an impact summary splits a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactField {
    Wlan,
    Ap,
}

impl ImpactField {
    fn key(self) -> &'static str {
        match self {
            Self::Wlan => "wlan",
            Self::Ap => "ap",
        }
    }

    fn id_key(self) -> &'static str {
        match self {
            Self::Wlan => "wlan_id",
            Self::Ap => "ap_mac",
        }
    }
}

/// One row of an impact summary: a WLAN (its id and SSID) or an access point (its MAC and name).
#[derive(Debug, Clone, PartialEq)]
pub struct ImpactRow {
    pub id: String,
    pub name: String,
    pub total: f64,
    pub degraded: f64,
}

/// A JSON number, or `None` for null and anything else. Parsed JSON never holds a non-finite number.
fn number(value: &Value) -> Option<f64> {
    value.as_f64()
}

/// `start` and `interval` of a summary, which every bucket's start is computed from.
fn timing(payload: &Value, interval: &Value) -> Option<(i64, i64)> {
    let start = number(&payload["start"])?;
    let interval = number(interval)?;
    (interval >= 1.0).then_some((start.floor() as i64, interval as i64))
}

/// Parse a summary: buckets start at the summary's start plus a whole number of intervals, a null total is a bucket
/// with no samples, and a classifier's missing or null degraded count is zero.
pub fn parse_summary(payload: &Value) -> Result<Series, &'static str> {
    let sle = &payload["sle"];
    let (start, interval) = timing(payload, &sle["interval"]).ok_or("no start or interval")?;
    let samples = &sle["samples"];
    let totals = samples["total"].as_array().ok_or("no sample totals")?;
    let degraded = samples["degraded"]
        .as_array()
        .ok_or("no degraded samples")?;
    if totals.len() != degraded.len() {
        return Err("totals and degraded samples differ in length");
    }
    let buckets = totals
        .iter()
        .zip(degraded)
        .enumerate()
        .map(|(i, (total, degraded))| {
            let total = number(total).unwrap_or(0.0).max(0.0);
            Bucket {
                start: start + i as i64 * interval,
                total,
                degraded: number(degraded).unwrap_or(0.0).clamp(0.0, total),
            }
        })
        .collect::<Vec<_>>();
    let mut classifiers = Vec::new();
    for classifier in payload["classifiers"].as_array().into_iter().flatten() {
        let Some(name) = classifier["name"].as_str() else {
            continue;
        };
        let counts = classifier["samples"]["degraded"].as_array();
        let per_bucket = (0..buckets.len())
            .map(|i| {
                counts
                    .and_then(|c| c.get(i))
                    .and_then(number)
                    .unwrap_or(0.0)
                    .max(0.0)
            })
            .collect();
        classifiers.push((name.to_string(), per_bucket));
    }
    Ok(Series {
        interval,
        buckets,
        classifiers,
    })
}

/// Parse an impact summary's rows for one field. A row without its id is skipped; missing counts are zero.
pub fn parse_impact(payload: &Value, field: ImpactField) -> Result<Vec<ImpactRow>, &'static str> {
    let rows = payload[field.key()]
        .as_array()
        .ok_or("no breakdown for the field")?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let id = row[field.id_key()].as_str().filter(|id| !id.is_empty())?;
            let total = number(&row["total"]).unwrap_or(0.0).max(0.0);
            Some(ImpactRow {
                id: id.to_string(),
                name: row["name"].as_str().unwrap_or_default().to_string(),
                total,
                degraded: number(&row["degraded"]).unwrap_or(0.0).clamp(0.0, total),
            })
        })
        .collect())
}

/// The site-level SLE reads.
pub struct SleReads {
    organization: Option<bson::oid::ObjectId>,
    http: reqwest::Client,
    base_url: String,
}

impl SleReads {
    pub fn new(
        token: &str,
        region: MistCloudRegion,
        endpoint: &MistEndpoint,
    ) -> anyhow::Result<Self> {
        let (http, base_url) = stats_http(token, region, endpoint)?;
        Ok(Self {
            http,
            base_url,
            organization: None,
        })
    }

    pub(crate) fn for_org(mut self, id: bson::oid::ObjectId) -> Self {
        self.organization = Some(id);
        self
    }

    async fn get(&self, path: &str, query: &[(String, String)]) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let query = (!query.is_empty()).then_some(query);
        if let Some(org) = self.organization {
            crate::metrics::mist_request(org, true);
        }
        match get_json(&self.http, &url, query).await {
            Read::Json(payload, _) => Ok(payload),
            Read::Status(status) => Err(format!("HTTP {status} from {path}")),
            Read::Unavailable => Err(format!("{path} unavailable")),
        }
    }

    fn window(start: i64, end: i64) -> Vec<(String, String)> {
        vec![
            ("start".to_string(), start.to_string()),
            ("end".to_string(), end.to_string()),
        ]
    }

    /// The metrics the target both supports and has enabled, in the spelling the API uses.
    pub async fn metrics(
        &self,
        site_id: &str,
        target: &SleTarget,
    ) -> Result<BTreeSet<String>, String> {
        let path = format!(
            "/api/v1/sites/{site_id}/sle/{}/metrics",
            target.path(site_id)
        );
        let payload = self.get(&path, &[]).await?;
        let names = |key: &str| -> Option<BTreeSet<String>> {
            payload[key]
                .as_array()?
                .iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect()
        };
        match (names("supported"), names("enabled")) {
            (Some(supported), Some(enabled)) => {
                Ok(supported.intersection(&enabled).cloned().collect())
            }
            _ => Err(format!("invalid SLE metrics response from {path}")),
        }
    }

    /// One metric's buckets and classifiers over `[start, end)`, epoch seconds.
    pub async fn summary(
        &self,
        site_id: &str,
        target: &SleTarget,
        metric: &str,
        start: i64,
        end: i64,
    ) -> Result<Series, String> {
        let path = format!(
            "/api/v1/sites/{site_id}/sle/{}/metric/{metric}/summary",
            target.path(site_id)
        );
        let payload = self.get(&path, &Self::window(start, end)).await?;
        parse_summary(&payload).map_err(|why| format!("invalid SLE summary from {path}: {why}"))
    }

    /// A site metric's degraded and total samples over `[start, end)`, split by WLAN or by access point.
    pub async fn impact(
        &self,
        site_id: &str,
        metric: &str,
        field: ImpactField,
        start: i64,
        end: i64,
    ) -> Result<Vec<ImpactRow>, String> {
        let path =
            format!("/api/v1/sites/{site_id}/sle/site/{site_id}/metric/{metric}/impact-summary");
        let mut query = Self::window(start, end);
        query.push(("fields".to_string(), field.key().to_string()));
        let payload = self.get(&path, &query).await?;
        parse_impact(&payload, field)
            .map_err(|why| format!("invalid SLE impact summary from {path}: {why}"))
    }
}

/// Where the reads come from: Mist, or a scripted source in tests.
pub trait SleSource {
    fn metrics(
        &self,
        site_id: &str,
        target: &SleTarget,
    ) -> impl Future<Output = Result<BTreeSet<String>, String>> + Send;
    fn summary(
        &self,
        site_id: &str,
        target: &SleTarget,
        metric: &str,
        start: i64,
        end: i64,
    ) -> impl Future<Output = Result<Series, String>> + Send;
    fn impact(
        &self,
        site_id: &str,
        metric: &str,
        field: ImpactField,
        start: i64,
        end: i64,
    ) -> impl Future<Output = Result<Vec<ImpactRow>, String>> + Send;
}

impl SleSource for SleReads {
    fn metrics(
        &self,
        site_id: &str,
        target: &SleTarget,
    ) -> impl Future<Output = Result<BTreeSet<String>, String>> + Send {
        SleReads::metrics(self, site_id, target)
    }

    fn summary(
        &self,
        site_id: &str,
        target: &SleTarget,
        metric: &str,
        start: i64,
        end: i64,
    ) -> impl Future<Output = Result<Series, String>> + Send {
        SleReads::summary(self, site_id, target, metric, start, end)
    }

    fn impact(
        &self,
        site_id: &str,
        metric: &str,
        field: ImpactField,
        start: i64,
        end: i64,
    ) -> impl Future<Output = Result<Vec<ImpactRow>, String>> + Send {
        SleReads::impact(self, site_id, metric, field, start, end)
    }
}
