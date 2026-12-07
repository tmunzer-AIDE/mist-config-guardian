//! Turns a change's scope into the measurements its verdict is computed from ([`guardian_core::outage_verdict`]).
//!
//! For each watched signal the site supports, the changed scope and its untouched peers are read over two equal
//! windows around the push, plus the same window on previous days for the normal band:
//!
//! * a WLAN change splits the site's metric by WLAN, slice by slice: the changed SSID is the affected group and the
//!   site's other WLANs the control group;
//! * an access point change (radio, assignments) splits it by access point: the APs that received the change against
//!   the site's other APs;
//! * a switch or gateway change reads each device that received it, and the site minus those devices is the control
//!   group. Past a handful of devices, the whole site is read and no control group is claimed.
//!
//! Classifiers come from the summary of the same scope. A read that fails becomes that signal's error, so the verdict
//! reports not enough data instead of no impact.

use crate::outage_reads::{ImpactField, ImpactRow, Series, SleSource, SleTarget};
use guardian_core::change_scope::{Effect, Family, ScopeItem};
use guardian_core::outage_verdict::{Bucket, ClassifierShare, SignalMeasurement};
use std::collections::{BTreeMap, BTreeSet};

const DAY: i64 = 86_400;

/// A device that received the change, at this site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub family: Family,
    /// Mist's device id.
    pub id: String,
    /// Lower-case MAC without separators.
    pub mac: String,
}

/// How much to read. Times are in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Length of one impact-summary slice, and the granularity of the windows.
    pub slice: i64,
    /// Longest window on each side of the push.
    pub max_window: i64,
    /// Time after the push skipped while devices apply it; the verdict's thresholds use the same value.
    pub settle: i64,
    /// Previous days read for the normal band.
    pub history_days: i64,
    /// Most devices read one by one before falling back to the whole site.
    pub max_devices: usize,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            slice: 600,
            max_window: 3600,
            settle: 300,
            history_days: 3,
            max_devices: 10,
        }
    }
}

/// The family whose devices a metric is measured on.
fn metric_family(metric: &str) -> Family {
    if metric.starts_with("switch-") {
        Family::Switch
    } else if metric.starts_with("gateway-")
        || metric == "wan-link-health"
        || metric == "application-health"
    {
        Family::Gateway
    } else {
        Family::Ap
    }
}

/// The two equal windows around the push.
#[derive(Debug, Clone, Copy)]
struct Windows {
    before: (i64, i64),
    after: (i64, i64),
}

impl Windows {
    fn new(pushed_at: i64, now: i64, plan: &Plan) -> Option<Self> {
        let available = (now - pushed_at - plan.settle).min(plan.max_window);
        let length = available - available.rem_euclid(plan.slice);
        if length < plan.slice {
            return None;
        }
        let after_start = pushed_at + plan.settle;
        Some(Self {
            before: (pushed_at - length, pushed_at),
            after: (after_start, after_start + length),
        })
    }

    fn slices(&self, slice: i64) -> Vec<(i64, i64)> {
        [self.before, self.after]
            .iter()
            .flat_map(|(from, to)| {
                (*from..*to)
                    .step_by(slice as usize)
                    .map(move |s| (s, s + slice))
            })
            .collect()
    }

    fn shifted(window: (i64, i64), days: i64) -> (i64, i64) {
        (window.0 - days * DAY, window.1 - days * DAY)
    }
}

fn sum_in(buckets: &[Bucket], (from, to): (i64, i64)) -> (f64, f64) {
    buckets
        .iter()
        .filter(|b| b.start >= from && b.start < to)
        .fold((0.0, 0.0), |(t, d), b| (t + b.total, d + b.degraded))
}

fn classifier_shares(series: &Series, windows: &Windows) -> Vec<ClassifierShare> {
    let in_window = |counts: &[f64], (from, to): (i64, i64)| -> f64 {
        series
            .buckets
            .iter()
            .zip(counts)
            .filter(|(b, _)| b.start >= from && b.start < to)
            .map(|(_, c)| c)
            .sum()
    };
    series
        .classifiers
        .iter()
        .map(|(name, counts)| ClassifierShare {
            name: name.clone(),
            before: in_window(counts, windows.before),
            after: in_window(counts, windows.after),
        })
        .collect()
}

/// Buckets of several series summed by start.
fn add_series(into: &mut BTreeMap<i64, (f64, f64)>, buckets: &[Bucket]) {
    for b in buckets {
        let entry = into.entry(b.start).or_insert((0.0, 0.0));
        entry.0 += b.total;
        entry.1 += b.degraded;
    }
}

fn to_buckets(map: &BTreeMap<i64, (f64, f64)>) -> Vec<Bucket> {
    map.iter()
        .map(|(start, (total, degraded))| Bucket {
            start: *start,
            total: *total,
            degraded: *degraded,
        })
        .collect()
}

fn rate((total, degraded): (f64, f64)) -> Option<f64> {
    (total > 0.0).then(|| degraded / total)
}

/// Which rows of an impact summary are the changed scope.
enum Matcher {
    Ssid(String),
    Macs(BTreeSet<String>),
}

impl Matcher {
    fn field(&self) -> ImpactField {
        match self {
            Self::Ssid(_) => ImpactField::Wlan,
            Self::Macs(_) => ImpactField::Ap,
        }
    }

    fn matches(&self, row: &ImpactRow) -> bool {
        match self {
            Self::Ssid(ssid) => row.name == *ssid,
            Self::Macs(macs) => macs.contains(&row.id.replace([':', '-'], "").to_lowercase()),
        }
    }

    fn key(&self) -> String {
        match self {
            Self::Ssid(ssid) => format!("wlan:{ssid}"),
            Self::Macs(macs) => {
                format!("ap:{}", macs.iter().cloned().collect::<Vec<_>>().join(","))
            }
        }
    }
}

/// What one read strategy gave for one metric, before it is attached to a scope item.
#[derive(Clone)]
struct Reading {
    affected: Vec<Bucket>,
    control: Option<Vec<Bucket>>,
    history: Vec<f64>,
    classifiers: Vec<ClassifierShare>,
    error: Option<String>,
}

impl Reading {
    fn failed(error: String) -> Self {
        Self {
            affected: Vec::new(),
            control: None,
            history: Vec::new(),
            classifiers: Vec::new(),
            error: Some(error),
        }
    }
}

struct Collector<'a, S> {
    source: &'a S,
    site_id: &'a str,
    windows: Windows,
    plan: Plan,
}

impl<S: SleSource> Collector<'_, S> {
    /// Split the site's metric slice by slice, by WLAN or by AP.
    async fn by_impact(&self, metric: &str, matcher: &Matcher) -> Reading {
        let field = matcher.field();
        let mut affected = Vec::new();
        let mut control = Vec::new();
        for (from, to) in self.windows.slices(self.plan.slice) {
            let rows = match self
                .source
                .impact(self.site_id, metric, field, from, to)
                .await
            {
                Ok(rows) => rows,
                Err(error) => return Reading::failed(error),
            };
            let (mut mine, mut others) = ((0.0, 0.0), (0.0, 0.0));
            for row in &rows {
                let side = if matcher.matches(row) {
                    &mut mine
                } else {
                    &mut others
                };
                side.0 += row.total;
                side.1 += row.degraded;
            }
            affected.push(Bucket {
                start: from,
                total: mine.0,
                degraded: mine.1,
            });
            control.push(Bucket {
                start: from,
                total: others.0,
                degraded: others.1,
            });
        }
        let mut history = Vec::new();
        for days in 1..=self.plan.history_days {
            let (from, to) = Windows::shifted(self.windows.after, days);
            let rows = match self
                .source
                .impact(self.site_id, metric, field, from, to)
                .await
            {
                Ok(rows) => rows,
                Err(error) => return Reading::failed(error),
            };
            let mine = rows
                .iter()
                .filter(|r| matcher.matches(r))
                .fold((0.0, 0.0), |(t, d), r| (t + r.total, d + r.degraded));
            history.extend(rate(mine));
        }
        let classifiers = match self
            .source
            .summary(
                self.site_id,
                &SleTarget::Site,
                metric,
                self.windows.before.0,
                self.windows.after.1,
            )
            .await
        {
            Ok(series) => classifier_shares(&series, &self.windows),
            Err(error) => return Reading::failed(error),
        };
        Reading {
            affected,
            control: Some(control),
            history,
            classifiers,
            error: None,
        }
    }

    /// Read each device, and the site minus them as the control group; past the device limit, the whole site.
    /// Mist answers HTTP 400 when a metric the site lists has no per-device series (application-health on a gateway,
    /// for one); the reading then falls back to the whole site rather than failing the signal.
    async fn by_devices(&self, metric: &str, devices: &[&Device]) -> Reading {
        let targets: Vec<SleTarget> = if devices.is_empty() || devices.len() > self.plan.max_devices
        {
            vec![SleTarget::Site]
        } else {
            devices
                .iter()
                .map(|d| match d.family {
                    Family::Ap => SleTarget::Ap(d.id.clone()),
                    Family::Switch => SleTarget::Switch(d.id.clone()),
                    Family::Gateway => SleTarget::Gateway(d.id.clone()),
                })
                .collect()
        };
        let reading = self.by_targets(metric, &targets).await;
        match &reading.error {
            Some(error) if targets != [SleTarget::Site] && is_unsupported(error) => {
                tracing::debug!(
                    metric,
                    error,
                    "no per-device SLE series; reading the whole site"
                );
                self.by_targets(metric, &[SleTarget::Site]).await
            }
            _ => reading,
        }
    }

    async fn by_targets(&self, metric: &str, targets: &[SleTarget]) -> Reading {
        let (from, to) = (self.windows.before.0, self.windows.after.1);
        let history_from = self.windows.after.0 - self.plan.history_days * DAY;
        let whole_site = targets == [SleTarget::Site];
        let mut affected = BTreeMap::new();
        let mut past = BTreeMap::new();
        let mut classifiers: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        for target in targets {
            let series = match self
                .source
                .summary(self.site_id, target, metric, from, to)
                .await
            {
                Ok(series) => series,
                Err(error) => return Reading::failed(error),
            };
            add_series(&mut affected, &series.buckets);
            for share in classifier_shares(&series, &self.windows) {
                let entry = classifiers.entry(share.name).or_insert((0.0, 0.0));
                entry.0 += share.before;
                entry.1 += share.after;
            }
            if self.plan.history_days > 0 {
                match self
                    .source
                    .summary(
                        self.site_id,
                        target,
                        metric,
                        history_from,
                        self.windows.before.0,
                    )
                    .await
                {
                    Ok(series) => add_series(&mut past, &series.buckets),
                    Err(error) => return Reading::failed(error),
                }
            }
        }
        let control = if whole_site {
            None
        } else {
            match self
                .source
                .summary(self.site_id, &SleTarget::Site, metric, from, to)
                .await
            {
                Ok(site) => Some(
                    site.buckets
                        .iter()
                        .map(|b| {
                            let (total, degraded) =
                                affected.get(&b.start).copied().unwrap_or((0.0, 0.0));
                            let total = (b.total - total).max(0.0);
                            Bucket {
                                start: b.start,
                                total,
                                degraded: (b.degraded - degraded).clamp(0.0, total),
                            }
                        })
                        .collect(),
                ),
                Err(error) => return Reading::failed(error),
            }
        };
        let past = to_buckets(&past);
        let history = (1..=self.plan.history_days)
            .filter_map(|days| rate(sum_in(&past, Windows::shifted(self.windows.after, days))))
            .collect();
        Reading {
            affected: to_buckets(&affected),
            control,
            history,
            classifiers: classifiers
                .into_iter()
                .map(|(name, (before, after))| ClassifierShare {
                    name,
                    before,
                    after,
                })
                .collect(),
            error: None,
        }
    }
}

/// Whether a failed read is Mist refusing the request itself (HTTP 400), as it does for a metric a device has no
/// series for, rather than a server or network failure.
fn is_unsupported(error: &str) -> bool {
    error.starts_with("HTTP 400 ")
}

/// The measurements for every watched signal of a change's scope at one site. Signals whose metric the site does not
/// support are left out; the verdict then judges the ones that are. Objects Mist never pushes carry no signals.
pub async fn collect<S: SleSource>(
    source: &S,
    site_id: &str,
    scope: &[ScopeItem],
    devices: &[Device],
    pushed_at: i64,
    now: i64,
    plan: &Plan,
) -> Vec<SignalMeasurement> {
    let watched: Vec<(usize, &ScopeItem, &'static str)> = scope
        .iter()
        .enumerate()
        .flat_map(|(at, item)| item.signals.iter().map(move |s| (at, item, s.metric)))
        .collect();
    if watched.is_empty() {
        return Vec::new();
    }
    let failed_all = |error: String| {
        watched
            .iter()
            .map(|(at, _, metric)| SignalMeasurement {
                item: *at,
                metric: metric.to_string(),
                error: Some(error.clone()),
                ..SignalMeasurement::default()
            })
            .collect::<Vec<_>>()
    };
    let Some(windows) = Windows::new(pushed_at, now, plan) else {
        return failed_all("the window after the push is still too short".into());
    };
    let supported = match source.metrics(site_id, &SleTarget::Site).await {
        Ok(supported) => supported,
        Err(error) => return failed_all(error),
    };
    let collector = Collector {
        source,
        site_id,
        windows,
        plan: *plan,
    };
    let mut readings: BTreeMap<String, Reading> = BTreeMap::new();
    let mut measurements = Vec::new();
    for (at, item, metric) in watched {
        // Some sites list a metric with underscores; the request uses the spelling the site lists.
        let Some(spelling) = [metric.to_string(), metric.replace('-', "_")]
            .into_iter()
            .find(|s| supported.contains(s))
        else {
            continue;
        };
        let family = metric_family(metric);
        let wlan = matches!(item.effect, Effect::WlanAccess | Effect::WlanNetwork);
        let reached: Vec<&Device> = devices.iter().filter(|d| d.family == family).collect();
        let (key, matcher) = if wlan && let Some(ssid) = &item.ssid {
            let matcher = Matcher::Ssid(ssid.clone());
            (format!("{metric}|{}", matcher.key()), Some(matcher))
        } else if family == Family::Ap && !reached.is_empty() && reached.len() <= plan.max_devices {
            let matcher = Matcher::Macs(reached.iter().map(|d| d.mac.clone()).collect());
            (format!("{metric}|{}", matcher.key()), Some(matcher))
        } else {
            (format!("{metric}|devices:{family:?}"), None)
        };
        if !readings.contains_key(&key) {
            let read = match &matcher {
                Some(matcher) => collector.by_impact(&spelling, matcher).await,
                None => collector.by_devices(&spelling, &reached).await,
            };
            readings.insert(key.clone(), read);
        }
        let read = readings[&key].clone();
        measurements.push(SignalMeasurement {
            item: at,
            metric: metric.to_string(),
            affected: read.affected,
            control: read.control,
            history: read.history,
            classifiers: read.classifiers,
            error: read.error,
        });
    }
    measurements
}
