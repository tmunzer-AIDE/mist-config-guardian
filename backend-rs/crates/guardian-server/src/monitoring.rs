//! Device-event driven post-change monitoring (`services/monitoring.py`, `MonitoringEventService`).
//!
//! A device's pre-configuration event opens a monitoring session with an SLE baseline over the day before the change
//! and a snapshot of the device's state; a later trigger while the session runs adds a separate device comparison.
//! The configured event starts the hour of monitoring, failures, reverts and outages are recorded as incidents, and a
//! recovery event resolves the outage it answers. A device has at most one active session, which a unique partial
//! index keeps.

use crate::capture::{db_error, is_duplicate_key, service_token};
use crate::impact::{assess_impact, recovered_incidents, severity_rank, store_assessment};
use crate::mist::MistEndpoint;
use crate::mist_sle::SleClient;
use crate::mist_telemetry::TelemetryClient;
use bson::oid::ObjectId;
use bson::{DateTime, doc};
use guardian_core::capture::PyError;
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::monitoring::{
    DeviceStateComparison, DeviceStateObservation, DeviceType, ImpactAssessment, ImpactSeverity,
    MonitoringIncident, MonitoringSession, MonitoringStatus, MonitoringTimelineEvent,
    RelevancePlan, SleObservation,
};
use guardian_store::documents::organization::Organization;
use guardian_store::documents::webhook::WebhookReceipt;
use serde_json::{Map, Value};
use std::time::Duration;

const PRE_CONFIG_EVENTS: &[&str] = &[
    "AP_CONFIG_CHANGED_BY_RRM",
    "AP_CONFIG_CHANGED_BY_USER",
    "GW_CONFIG_CHANGED_BY_USER",
    "SW_CONFIG_CHANGED_BY_USER",
];
const CONFIGURED_EVENTS: &[&str] = &["AP_CONFIGURED", "GW_CONFIGURED", "SW_CONFIGURED"];
const FAILED_EVENTS: &[&str] = &["AP_CONFIG_FAILED", "GW_CONFIG_FAILED", "SW_CONFIG_FAILED"];
const INCIDENT_EVENTS: &[&str] = &[
    "AP_DISCONNECTED",
    "GW_BGP_NEIGHBOR_DOWN",
    "GW_DISCONNECTED",
    "GW_OSPF_NEIGHBOR_DOWN",
    "GW_TUNNEL_DOWN",
    "GW_VPN_PATH_DOWN",
    "SW_BGP_NEIGHBOR_DOWN",
    "SW_DISCONNECTED",
    "SW_OSPF_NEIGHBOR_DOWN",
    "SW_VC_PORT_DOWN",
];
const REVERT_EVENTS: &[&str] = &["GW_CONFIG_REVERTED", "SW_CONFIG_REVERTED"];

/// `_RESOLUTIONS`: the outage each recovery event answers.
fn resolution_of(event_type: &str) -> Option<&'static str> {
    Some(match event_type {
        "AP_CONNECTED" => "AP_DISCONNECTED",
        "GW_CONNECTED" => "GW_DISCONNECTED",
        "GW_TUNNEL_UP" => "GW_TUNNEL_DOWN",
        "GW_VPN_PATH_UP" => "GW_VPN_PATH_DOWN",
        "SW_CONNECTED" => "SW_DISCONNECTED",
        "SW_BGP_NEIGHBOR_UP" => "SW_BGP_NEIGHBOR_DOWN",
        "SW_OSPF_NEIGHBOR_UP" => "SW_OSPF_NEIGHBOR_DOWN",
        "GW_BGP_NEIGHBOR_UP" => "GW_BGP_NEIGHBOR_DOWN",
        "GW_OSPF_NEIGHBOR_UP" => "GW_OSPF_NEIGHBOR_DOWN",
        "SW_VC_PORT_UP" => "SW_VC_PORT_DOWN",
        _ => return None,
    })
}

const MONITORING_DURATION: i64 = 3_600_000;
const POLL_INTERVAL: i64 = 300_000;
const DEVICE_COMPARISON_DELAY: i64 = 300_000;
const BASELINE_ANCHOR: Duration = Duration::from_secs(3600);
const DAY: i64 = 86_400_000;
const OVERLAP_WARNING: &str = "Multiple configuration triggers overlap; device comparisons are separate, but SLE and incidents span the combined monitoring window.";
const MISSED_WARNING: &str = "Pre-change device event was missed. SLE baseline uses the preceding 24 hours; initial device state was captured after configuration and may already include its effects.";

fn plus(at: DateTime, millis: i64) -> DateTime {
    DateTime::from_millis(at.timestamp_millis() + millis)
}

/// `new_change_token`: a token no other write of a session has used.
pub fn new_change_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// `MonitoringSession.touch`: a new modification time, and a token marking this copy as a new write.
pub fn touch(session: &mut MonitoringSession) {
    session.updated_at = DateTime::now();
    session.change_token = Some(new_change_token());
}

/// `max_severity`: the more severe of the two, the left one on a tie.
pub fn max_severity(left: ImpactSeverity, right: ImpactSeverity) -> ImpactSeverity {
    if severity_rank(left) >= severity_rank(right) {
        left
    } else {
        right
    }
}

/// `device_type_from_event`: the device type from Mist's event prefix.
pub fn device_type_from_event(event_type: &str) -> DeviceType {
    if event_type.starts_with("AP_") {
        DeviceType::Ap
    } else if event_type.starts_with("GW_") {
        DeviceType::Gateway
    } else {
        DeviceType::Switch
    }
}

/// `_first_string`: the first of `keys` holding a non-empty string.
fn first_string<'a>(payload: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| payload.get(*key)?.as_str().filter(|s| !s.is_empty()))
}

/// Normalized fields from a Mist device event.
pub struct DeviceEvent<'a> {
    pub event_type: String,
    pub device_mac: String,
    pub site_id: String,
    pub payload: &'a Map<String, Value>,
}

/// `event_time`: the time the event reports when it lies within the day before its receipt (a minute of clock skew
/// allowed after it), else the receipt's time, so a retried processing gets the same answer.
pub fn event_time(event: &DeviceEvent<'_>, receipt: &WebhookReceipt) -> DateTime {
    // `payload.get("timestamp", payload.get("time"))`: a present `timestamp`, even null, hides `time`.
    let value = match event.payload.get("timestamp") {
        Some(value) => Some(value),
        None => event.payload.get("time"),
    };
    if let Some(Value::Number(number)) = value
        && let Some(seconds) = number.as_f64()
    {
        // `datetime.fromtimestamp` keeps microseconds; the bounds are checked at that precision, and the instant is
        // stored to the millisecond as PyMongo truncates it.
        let micros = (seconds * 1_000_000.0).round_ties_even();
        let created = receipt.created_at.timestamp_millis() as f64 * 1000.0;
        if micros.is_finite()
            && created - DAY as f64 * 1000.0 <= micros
            && micros <= created + 60_000_000.0
        {
            return DateTime::from_millis((micros / 1000.0).floor() as i64);
        }
    }
    receipt.created_at
}

/// `MonitoringEventService`: pairs pre- and post-configuration events and records incidents.
pub struct MonitoringEvents<'a> {
    pub store: &'a Store,
    pub vault: &'a Vault,
    pub mist: &'a MistEndpoint,
}

impl MonitoringEvents<'_> {
    fn sessions(&self) -> mongodb::Collection<MonitoringSession> {
        self.store.collection::<MonitoringSession>()
    }

    /// `handle`: apply one relevant device event, and return the session it changed for the caller to project.
    pub async fn handle(
        &self,
        receipt: &WebhookReceipt,
        payload: &Map<String, Value>,
        organization: &Organization,
    ) -> Result<Option<MonitoringSession>, PyError> {
        if receipt.topic != "device-events" {
            return Ok(None);
        }
        let (Some(event_type), Some(device_mac), Some(site_id)) = (
            first_string(payload, &["type", "event_type"]),
            first_string(payload, &["mac", "device_mac", "ap_mac"]),
            first_string(payload, &["site_id"]),
        ) else {
            return Ok(None);
        };
        let event = DeviceEvent {
            event_type: event_type.to_string(),
            device_mac: device_mac.replace([':', '-'], "").to_lowercase(),
            site_id: site_id.to_string(),
            payload,
        };
        if let Some(already) = self
            .sessions()
            .find_one(
                doc! { "organization_id": receipt.organization_id, "receipt_ids": receipt.id },
            )
            .await
            .map_err(db_error)?
        {
            return Ok(Some(already));
        }
        let session = self
            .active(receipt.organization_id, &event.device_mac)
            .await?;
        let kind = event.event_type.as_str();
        if PRE_CONFIG_EVENTS.contains(&kind) {
            return self
                .start_or_merge(receipt, organization, &event, session)
                .await
                .map(Some);
        }
        if CONFIGURED_EVENTS.contains(&kind) {
            return self
                .mark_configured(receipt, organization, &event, session)
                .await
                .map(Some);
        }
        let Some(mut session) = session else {
            return Ok(None);
        };
        if FAILED_EVENTS.contains(&kind)
            || INCIDENT_EVENTS.contains(&kind)
            || REVERT_EVENTS.contains(&kind)
        {
            link_receipt(&mut session, receipt);
            record_event(&mut session, &event, receipt);
            self.record_incident(&mut session, kind, event_time(&event, receipt))
                .await?;
            return Ok(Some(session));
        }
        if let Some(answered) = resolution_of(kind) {
            link_receipt(&mut session, receipt);
            record_event(&mut session, &event, receipt);
            resolve_incidents(&mut session, answered, event_time(&event, receipt));
            touch(&mut session);
            self.save(&session).await?;
            return Ok(Some(session));
        }
        if kind.contains("_CONFIG") {
            link_receipt(&mut session, receipt);
            record_event(&mut session, &event, receipt);
            touch(&mut session);
            self.save(&session).await?;
            return Ok(Some(session));
        }
        Ok(None)
    }

    async fn active(
        &self,
        organization_id: ObjectId,
        device_mac: &str,
    ) -> Result<Option<MonitoringSession>, PyError> {
        self.sessions()
            .find_one(doc! { "organization_id": organization_id, "device_mac": device_mac, "active": true })
            .await
            .map_err(db_error)
    }

    /// Beanie's `save`: the whole document replaces the stored one.
    async fn save(&self, session: &MonitoringSession) -> Result<(), PyError> {
        self.sessions()
            .replace_one(doc! { "_id": session.id }, session)
            .upsert(true)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    /// `_record_incident`.
    async fn record_incident(
        &self,
        session: &mut MonitoringSession,
        event_type: &str,
        occurred_at: DateTime,
    ) -> Result<(), PyError> {
        let failed = FAILED_EVENTS.contains(&event_type);
        let reverted = REVERT_EVENTS.contains(&event_type);
        let severity = if failed || reverted {
            ImpactSeverity::Critical
        } else {
            ImpactSeverity::Warning
        };
        session.incidents.push(MonitoringIncident {
            event_type: event_type.to_string(),
            occurred_at,
            severity,
            resolved: false,
            resolved_at: None,
        });
        let mut assessment = assess(session);
        session.peak_impact_severity =
            max_severity(session.peak_impact_severity, assessment.severity);
        if let Some(recovered) = recovered_incidents(&session.incidents, &session.timeline) {
            session.incidents = recovered;
            assessment = assess(session);
        }
        if failed && session.status == MonitoringStatus::AwaitingConfig {
            session.status = MonitoringStatus::Failed;
            session.active = false;
            session.completed_at = Some(DateTime::now());
            assessment.summary = "The configuration failed before monitoring could begin.".into();
        } else if reverted {
            // The reverted configuration is no longer under test: the active-device slot is released so a later
            // change gets a fresh baseline.
            session.status = MonitoringStatus::Failed;
            session.active = false;
            session.completed_at = Some(DateTime::now());
            session.next_poll_at = None;
            assessment.summary =
                "The configuration was reverted; monitoring for this change has ended.".into();
        }
        store_assessment(session, assessment);
        touch(session);
        self.save(session).await
    }

    /// `_start_or_merge`.
    async fn start_or_merge(
        &self,
        receipt: &WebhookReceipt,
        organization: &Organization,
        event: &DeviceEvent<'_>,
        session: Option<MonitoringSession>,
    ) -> Result<MonitoringSession, PyError> {
        let mut session = match session {
            Some(mut session) => {
                self.add_comparison(&mut session, organization, event, receipt)
                    .await?;
                session
            }
            None => self.open(receipt, organization, event).await?,
        };
        link_receipt(&mut session, receipt);
        record_event(&mut session, event, receipt);
        touch(&mut session);
        self.save(&session).await?;
        Ok(session)
    }

    /// The new session of `_start_or_merge`, or the one a concurrent delivery opened first.
    async fn open(
        &self,
        receipt: &WebhookReceipt,
        organization: &Organization,
        event: &DeviceEvent<'_>,
    ) -> Result<MonitoringSession, PyError> {
        let device_type = device_type_from_event(&event.event_type);
        let triggered_at = event_time(event, receipt);
        let (baseline, device_baseline) = futures_util::try_join!(
            self.capture(
                organization,
                &event.site_id,
                device_type,
                &event.device_mac,
                triggered_at
            ),
            self.capture_state(organization, &event.site_id, device_type, &event.device_mac),
        )?;
        let now = DateTime::now();
        let due = plus(device_baseline.captured_at, DEVICE_COMPARISON_DELAY);
        let mut session = MonitoringSession {
            id: ObjectId::new(),
            created_at: now,
            updated_at: now,
            organization_id: receipt.organization_id,
            audit_ids: receipt
                .audit_id
                .iter()
                .filter(|a| !a.is_empty())
                .cloned()
                .collect(),
            receipt_ids: vec![receipt.id],
            timeline: Vec::new(),
            site_id: event.site_id.clone(),
            device_mac: event.device_mac.clone(),
            device_name: first_string(event.payload, &["device_name", "ap", "switch_name"])
                .unwrap_or_default()
                .to_string(),
            device_type,
            status: MonitoringStatus::Monitoring,
            active: true,
            baseline: Some(baseline),
            change_triggered_at: Some(triggered_at),
            device_comparisons: vec![DeviceStateComparison {
                triggered_at,
                baseline: device_baseline,
                due_at: due,
                followup: None,
                findings: Vec::new(),
                latest: None,
                current_findings: None,
                recovered_at: None,
            }],
            device_findings: Vec::new(),
            observations: Vec::new(),
            incidents: Vec::new(),
            config_applied_at: None,
            monitoring_started_at: Some(now),
            monitoring_ends_at: Some(plus(now, MONITORING_DURATION)),
            next_poll_at: Some(due),
            impact_severity: ImpactSeverity::None,
            relevance_plan: RelevancePlan::legacy_all(),
            assessment: None,
            peak_impact_severity: ImpactSeverity::None,
            deterministic_summary: None,
            degraded_metrics: Vec::new(),
            ai_assessment: None,
            ai_assessment_error: None,
            completed_at: None,
            warnings: Vec::new(),
            change_token: None,
        };
        let assessment = assess_impact(
            session.baseline.as_ref(),
            None,
            &[],
            Some(&session.relevance_plan),
            &[],
        );
        store_assessment(&mut session, assessment);
        match self.sessions().insert_one(&session).await {
            Ok(_) => Ok(session),
            Err(error) if is_duplicate_key(&error) => {
                let Some(mut existing) = self
                    .active(receipt.organization_id, &event.device_mac)
                    .await?
                else {
                    return Err(db_error(error));
                };
                self.add_comparison(&mut existing, organization, event, receipt)
                    .await?;
                Ok(existing)
            }
            Err(error) => Err(db_error(error)),
        }
    }

    /// `_add_comparison`: another trigger while the session runs gets its own device comparison.
    async fn add_comparison(
        &self,
        session: &mut MonitoringSession,
        organization: &Organization,
        event: &DeviceEvent<'_>,
        receipt: &WebhookReceipt,
    ) -> Result<(), PyError> {
        let initial = self
            .capture_state(
                organization,
                &event.site_id,
                session.device_type,
                &event.device_mac,
            )
            .await?;
        let due = plus(initial.captured_at, DEVICE_COMPARISON_DELAY);
        session.device_comparisons.push(DeviceStateComparison {
            triggered_at: event_time(event, receipt),
            baseline: initial,
            due_at: due,
            followup: None,
            findings: Vec::new(),
            latest: None,
            current_findings: None,
            recovered_at: None,
        });
        session.status = MonitoringStatus::Monitoring;
        session.monitoring_started_at = session.monitoring_started_at.or(Some(DateTime::now()));
        session.monitoring_ends_at = Some(plus(DateTime::now(), MONITORING_DURATION));
        session.next_poll_at = Some(match session.next_poll_at {
            Some(next) => next.min(due),
            None => due,
        });
        if !session.warnings.iter().any(|w| w == OVERLAP_WARNING) {
            session.warnings.push(OVERLAP_WARNING.into());
        }
        Ok(())
    }

    /// `_mark_configured`: the configuration was applied, and the hour of monitoring starts now.
    async fn mark_configured(
        &self,
        receipt: &WebhookReceipt,
        organization: &Organization,
        event: &DeviceEvent<'_>,
        session: Option<MonitoringSession>,
    ) -> Result<MonitoringSession, PyError> {
        let mut session = match session {
            Some(session) => session,
            None => {
                let mut session = self
                    .start_or_merge(receipt, organization, event, None)
                    .await?;
                session.warnings.push(MISSED_WARNING.into());
                session
            }
        };
        let now = DateTime::now();
        session.status = MonitoringStatus::Monitoring;
        session.config_applied_at = session
            .config_applied_at
            .or(Some(event_time(event, receipt)));
        session.monitoring_started_at = Some(now);
        session.monitoring_ends_at = Some(plus(now, MONITORING_DURATION));
        let mut next = plus(now, POLL_INTERVAL);
        for comparison in &session.device_comparisons {
            if comparison.followup.is_none() {
                next = next.min(comparison.due_at);
            }
        }
        session.next_poll_at = Some(next);
        link_receipt(&mut session, receipt);
        record_event(&mut session, event, receipt);
        if let Some(recovered) = recovered_incidents(&session.incidents, &session.timeline) {
            session.incidents = recovered;
            let assessment = assess(&session);
            store_assessment(&mut session, assessment);
        }
        touch(&mut session);
        self.save(&session).await?;
        Ok(session)
    }

    /// `_capture`: the SLE baseline over the day before the change, its value anchored on the final hour.
    async fn capture(
        &self,
        organization: &Organization,
        site_id: &str,
        device_type: DeviceType,
        device_mac: &str,
        triggered_at: DateTime,
    ) -> Result<SleObservation, PyError> {
        let token = service_token(self.store, self.vault, organization).await?;
        let client = SleClient::new(&token, organization.cloud_region, self.mist)
            .map_err(|_| PyError::new("LocalProtocolError", "Illegal header value"))?;
        Ok(client
            .capture(
                site_id,
                device_type,
                Some(plus(triggered_at, -DAY)),
                Some(triggered_at),
                Some(device_mac),
                Some(BASELINE_ANCHOR),
            )
            .await)
    }

    /// `_capture_state`: a snapshot of the device's operational state.
    async fn capture_state(
        &self,
        organization: &Organization,
        site_id: &str,
        device_type: DeviceType,
        device_mac: &str,
    ) -> Result<DeviceStateObservation, PyError> {
        let token = service_token(self.store, self.vault, organization).await?;
        let client = TelemetryClient::new(&token, organization.cloud_region, self.mist)
            .map_err(|_| PyError::new("LocalProtocolError", "Illegal header value"))?;
        Ok(client.capture(site_id, device_mac, device_type, None).await)
    }
}

/// The session's assessment from its baseline, latest observation, incidents and findings.
fn assess(session: &MonitoringSession) -> ImpactAssessment {
    assess_impact(
        session.baseline.as_ref(),
        session.observations.last(),
        &session.incidents,
        Some(&session.relevance_plan),
        &session.device_findings,
    )
}

/// `_resolve_incidents`: the open outages this recovery answers, if they began by then.
fn resolve_incidents(session: &mut MonitoringSession, answered: &str, now: DateTime) {
    for incident in &mut session.incidents {
        if incident.event_type == answered && !incident.resolved && incident.occurred_at <= now {
            incident.resolved = true;
            incident.resolved_at = Some(now);
        }
    }
    let assessment = assess(session);
    store_assessment(session, assessment);
}

/// `_record_event`: the event on the session's timeline, once per receipt.
fn record_event(
    session: &mut MonitoringSession,
    event: &DeviceEvent<'_>,
    receipt: &WebhookReceipt,
) {
    let key = receipt.id.to_hex();
    if !session.timeline.iter().any(|item| item.key == key) {
        session.timeline.push(MonitoringTimelineEvent {
            key,
            event_type: event.event_type.clone(),
            occurred_at: event_time(event, receipt),
            received_at: receipt.created_at,
            audit_id: receipt.audit_id.clone(),
        });
    }
}

/// `_link_receipt`.
fn link_receipt(session: &mut MonitoringSession, receipt: &WebhookReceipt) {
    if !session.receipt_ids.contains(&receipt.id) {
        session.receipt_ids.push(receipt.id);
    }
    if let Some(audit_id) = receipt.audit_id.as_ref().filter(|a| !a.is_empty())
        && !session.audit_ids.contains(audit_id)
    {
        session.audit_ids.push(audit_id.clone());
    }
}
