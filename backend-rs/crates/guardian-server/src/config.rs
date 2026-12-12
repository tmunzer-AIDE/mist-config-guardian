//! Settings, read from the same environment variables and `.env` file as the Python backend (`config.py`).
//!
//! Only the settings this phase uses are read here; later phases add theirs. Variables that exist only for the Rust
//! service start with `GUARDIAN_`. The production checks of the Python settings apply unchanged.

use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Which parts of the service this process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    /// HTTP API, job runner and scheduler.
    All,
    /// HTTP API only.
    Api,
    /// Job runner and scheduler only.
    Worker,
}

impl Role {
    pub fn serves_http(self) -> bool {
        matches!(self, Self::All | Self::Api)
    }

    pub fn runs_jobs(self) -> bool {
        matches!(self, Self::All | Self::Worker)
    }
}

/// Application settings.
#[derive(Clone)]
pub struct Settings {
    pub app_name: String,
    pub environment: Environment,
    pub api_v1_prefix: String,
    pub mongodb_url: String,
    pub mongodb_db_name: String,
    pub mongodb_connect_timeout: Duration,
    pub credential_encryption_key: String,
    pub secret_key: String,
    pub bootstrap_admin_token: String,
    /// The bearer token `GET /metrics` asks for; empty turns the route off.
    pub metrics_token: String,
    pub guardian_enabled: bool,
    /// `AI_REQUEST_TIMEOUT_SECONDS`, default 45: how long a provider request may wait to connect and for each read.
    pub ai_request_timeout: Duration,
    /// `AI_MAX_RESPONSE_TOKENS`, default 1500: the response bound when the stored settings name none.
    pub ai_max_response_tokens: i64,
    /// `DELETION_TRACKING`, default off: record deletions beyond Python's site cascade (see
    /// `capture::Recorder::track_deletions`). Turned on once this backend replaces Python's capture.
    pub deletion_tracking: bool,
    /// `EXTENDED_COVERAGE`, default off: snapshots also collect the types Python never backed up
    /// (`guardian_core::registry::extended_definitions`). Turned on once this backend replaces Python's capture.
    pub extended_coverage: bool,
    /// `SIDE_CONTENT`, default off: snapshots also back up what objects keep behind a URL (floorplans, portal
    /// templates and images, device photos; `side_content`). Turned on once this backend replaces Python's capture.
    pub side_content: bool,
    /// `SIDE_CONTENT_HOSTS`, comma separated, default empty: when set, the only hosts side content is read from.
    pub side_content_hosts: Vec<String>,
    /// `OUTAGE_DETECTION`, default off: evaluate each change with the redesigned outage detection
    /// (`outage_evaluation`) and keep its verdicts in this backend's own collection. Python's monitoring is unchanged.
    pub outage_detection: bool,
    pub outage_evidence_days: u32,
    /// `MIST_MCP_URL`, default `https://mcp.ai.juniper.net/mcp/mist`: the Mist MCP endpoint Guardian's agent reads
    /// through; empty skips the agent.
    pub mist_mcp_url: String,
    /// `GUARDIAN_LISTEN`, default `0.0.0.0:8000`.
    pub listen: SocketAddr,
    /// `GUARDIAN_STATIC_DIR`: the built Angular application to serve, if any.
    pub static_dir: Option<PathBuf>,
    /// `GUARDIAN_JOB_CONCURRENCY`, default 4.
    pub job_concurrency: usize,
    /// `GUARDIAN_JOB_LEASE_SECONDS`, default 300.
    pub job_lease: Duration,
    /// `GUARDIAN_SHUTDOWN_GRACE_SECONDS`, default 30: how long running jobs may finish after a stop signal.
    pub shutdown_grace: Duration,
    /// `WEBHOOK_MAX_BODY_BYTES`, default 1 MiB: larger webhook deliveries are refused.
    pub webhook_max_body_bytes: usize,
    /// `CORS_ORIGINS`, comma separated.
    pub cors_origins: Vec<String>,
    /// `PUBLIC_BASE_URL`: the origin activation links are built from, when set.
    pub public_base_url_override: String,
    pub session_cookie_name: String,
    pub csrf_cookie_name: String,
    pub csrf_header_name: String,
    pub session_absolute_lifetime_days: i32,
    pub session_idle_timeout_minutes: i32,
    pub session_cookie_secure: bool,
    pub session_cookie_domain: Option<String>,
    /// `lax`, `strict` or `none`.
    pub session_cookie_same_site: String,
    pub totp_issuer: String,
    pub mfa_step_up_window_minutes: i32,
    pub mfa_challenge_max_attempts: i64,
    pub sign_in_throttle_window_minutes: i64,
    /// A running restore silent this long has no worker left, and its organization lease lasts exactly as long.
    pub restore_worker_heartbeat_timeout_minutes: i64,
    /// How long a delegated Mist administrator credential is kept for a restore before it is cleared.
    pub delegated_credential_ttl_minutes: i64,
    pub sign_in_failures_per_account: i64,
    pub sign_in_failures_per_address: i64,
    pub invitation_sends_per_target_per_minute: i64,
    pub invitation_sends_per_sender_per_hour: i64,
    pub webauthn_rp_id: String,
    pub webauthn_rp_name: String,
    pub webauthn_origin: String,
    /// The proxies whose `X-Forwarded-For` names the client, as uvicorn reads `FORWARDED_ALLOW_IPS`.
    pub forwarded_allow_ips: String,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("environment", &self.environment)
            .field("mongodb_db_name", &self.mongodb_db_name)
            .field("listen", &self.listen)
            .field("static_dir", &self.static_dir)
            .field("job_concurrency", &self.job_concurrency)
            .finish_non_exhaustive()
    }
}

/// Deployment environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Development,
    Test,
    Production,
}

impl Settings {
    /// Read settings from the process environment, after loading `.env` if present.
    pub fn from_env() -> Result<Self> {
        let _ = dotenvy::dotenv();
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read settings through `lookup`, which answers by upper-case variable name.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |name: &str, default: &str| lookup(name).unwrap_or_else(|| default.to_string());
        let environment = match get("ENVIRONMENT", "development").to_lowercase().as_str() {
            "development" => Environment::Development,
            "test" => Environment::Test,
            "production" => Environment::Production,
            other => bail!("ENVIRONMENT must be development, test or production, not {other:?}"),
        };
        let seconds = |name: &str, default: &str| -> Result<Duration> {
            let raw = get(name, default);
            let value: f64 = raw
                .parse()
                .with_context(|| format!("{name} must be a number of seconds, not {raw:?}"))?;
            if !(value.is_finite() && value > 0.0) {
                bail!("{name} must be positive");
            }
            Ok(Duration::from_secs_f64(value))
        };
        let settings = Self {
            app_name: get("APP_NAME", "Mist Config Guardian"),
            environment,
            api_v1_prefix: get("API_V1_PREFIX", "/api/v1"),
            mongodb_url: get("MONGODB_URL", "mongodb://localhost:27017"),
            mongodb_db_name: get("MONGODB_DB_NAME", "mist_config_guardian"),
            mongodb_connect_timeout: seconds("MONGODB_CONNECT_TIMEOUT_SECONDS", "5")?,
            credential_encryption_key: get(
                "CREDENTIAL_ENCRYPTION_KEY",
                "development-only-encryption-key",
            ),
            secret_key: get(
                "SECRET_KEY",
                "development-only-change-before-production-64-character-minimum-key",
            ),
            bootstrap_admin_token: get("BOOTSTRAP_ADMIN_TOKEN", ""),
            metrics_token: get("METRICS_TOKEN", ""),
            guardian_enabled: parse_bool(&get("GUARDIAN_ENABLED", "false"))
                .context("GUARDIAN_ENABLED")?,
            ai_request_timeout: seconds("AI_REQUEST_TIMEOUT_SECONDS", "45")?,
            ai_max_response_tokens: integer(&get, "AI_MAX_RESPONSE_TOKENS", "1500")?,
            deletion_tracking: parse_bool(&get("DELETION_TRACKING", "false"))
                .context("DELETION_TRACKING")?,
            extended_coverage: parse_bool(&get("EXTENDED_COVERAGE", "false"))
                .context("EXTENDED_COVERAGE")?,
            side_content: parse_bool(&get("SIDE_CONTENT", "false")).context("SIDE_CONTENT")?,
            side_content_hosts: get("SIDE_CONTENT_HOSTS", "")
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect(),
            outage_evidence_days: integer(&get, "OUTAGE_EVIDENCE_RETENTION_DAYS", "0")?,
            outage_detection: parse_bool(&get("OUTAGE_DETECTION", "false"))
                .context("OUTAGE_DETECTION")?,
            mist_mcp_url: get("MIST_MCP_URL", "https://mcp.ai.juniper.net/mcp/mist"),
            listen: get("GUARDIAN_LISTEN", "0.0.0.0:8000")
                .parse()
                .context("GUARDIAN_LISTEN must be host:port")?,
            static_dir: lookup("GUARDIAN_STATIC_DIR")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            job_concurrency: get("GUARDIAN_JOB_CONCURRENCY", "4")
                .parse()
                .context("GUARDIAN_JOB_CONCURRENCY")?,
            job_lease: seconds("GUARDIAN_JOB_LEASE_SECONDS", "300")?,
            shutdown_grace: seconds("GUARDIAN_SHUTDOWN_GRACE_SECONDS", "30")?,
            webhook_max_body_bytes: get("WEBHOOK_MAX_BODY_BYTES", "1048576")
                .parse()
                .context("WEBHOOK_MAX_BODY_BYTES")?,
            cors_origins: get(
                "CORS_ORIGINS",
                "http://localhost:4200,http://localhost:8080",
            )
            .split(',')
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .map(str::to_string)
            .collect(),
            public_base_url_override: get("PUBLIC_BASE_URL", ""),
            session_cookie_name: get("SESSION_COOKIE_NAME", "cg_session"),
            csrf_cookie_name: get("CSRF_COOKIE_NAME", "cg_csrf"),
            csrf_header_name: get("CSRF_HEADER_NAME", "X-CSRF-Token"),
            session_absolute_lifetime_days: integer(&get, "SESSION_ABSOLUTE_LIFETIME_DAYS", "30")?,
            session_idle_timeout_minutes: integer(&get, "SESSION_IDLE_TIMEOUT_MINUTES", "720")?,
            session_cookie_secure: lookup("SESSION_COOKIE_SECURE")
                .map(|v| parse_bool(&v))
                .transpose()
                .context("SESSION_COOKIE_SECURE")?
                .unwrap_or(environment == Environment::Production),
            session_cookie_domain: lookup("SESSION_COOKIE_DOMAIN").filter(|d| !d.is_empty()),
            session_cookie_same_site: get("SESSION_COOKIE_SAME_SITE", "lax").to_lowercase(),
            totp_issuer: get("TOTP_ISSUER", "Mist Config Guardian"),
            mfa_step_up_window_minutes: integer(&get, "MFA_STEP_UP_WINDOW_MINUTES", "10")?,
            mfa_challenge_max_attempts: integer(&get, "MFA_CHALLENGE_MAX_ATTEMPTS", "5")?,
            sign_in_throttle_window_minutes: integer(
                &get,
                "SIGN_IN_THROTTLE_WINDOW_MINUTES",
                "15",
            )?,
            restore_worker_heartbeat_timeout_minutes: integer(
                &get,
                "RESTORE_WORKER_HEARTBEAT_TIMEOUT_MINUTES",
                "15",
            )?,
            delegated_credential_ttl_minutes: integer(
                &get,
                "DELEGATED_CREDENTIAL_TTL_MINUTES",
                "15",
            )?,
            sign_in_failures_per_account: integer(&get, "SIGN_IN_FAILURES_PER_ACCOUNT", "10")?,
            sign_in_failures_per_address: integer(&get, "SIGN_IN_FAILURES_PER_ADDRESS", "100")?,
            invitation_sends_per_target_per_minute: integer(
                &get,
                "INVITATION_SENDS_PER_TARGET_PER_MINUTE",
                "1",
            )?,
            invitation_sends_per_sender_per_hour: integer(
                &get,
                "INVITATION_SENDS_PER_SENDER_PER_HOUR",
                "20",
            )?,
            webauthn_rp_id: get("WEBAUTHN_RP_ID", "localhost"),
            webauthn_rp_name: get("WEBAUTHN_RP_NAME", "Mist Config Guardian"),
            webauthn_origin: get("WEBAUTHN_ORIGIN", "http://localhost:4200"),
            forwarded_allow_ips: get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
        };
        if environment == Environment::Production
            && lookup("SESSION_COOKIE_SECURE").is_some()
            && !settings.session_cookie_secure
        {
            bail!("SESSION_COOKIE_SECURE cannot be disabled in production");
        }
        settings.validate()?;
        Ok(settings)
    }

    /// The production checks of `config.py`.
    fn validate(&self) -> Result<()> {
        if self.outage_evidence_days != 0 && !(31..=36500).contains(&self.outage_evidence_days) {
            bail!("OUTAGE_EVIDENCE_RETENTION_DAYS must be 0 (disabled) or 31–36500");
        }
        if self.environment == Environment::Production {
            if self.secret_key.starts_with("development-only") {
                bail!("SECRET_KEY must be replaced in production");
            }
            if self
                .credential_encryption_key
                .starts_with("development-only")
            {
                bail!("CREDENTIAL_ENCRYPTION_KEY must be replaced in production");
            }
            if self.bootstrap_admin_token.starts_with("development-only") {
                bail!("BOOTSTRAP_ADMIN_TOKEN must be replaced in production");
            }
        }
        if !matches!(
            self.session_cookie_same_site.as_str(),
            "lax" | "strict" | "none"
        ) {
            bail!("SESSION_COOKIE_SAME_SITE must be lax, strict or none");
        }
        if self.session_cookie_same_site == "none" && !self.session_cookie_secure {
            bail!("SESSION_COOKIE_SAME_SITE='none' requires SESSION_COOKIE_SECURE");
        }
        if !self.public_base_url_override.is_empty() {
            let ok = reqwest::Url::parse(&self.public_base_url_override).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some_and(|h| !h.is_empty())
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            });
            if !ok {
                bail!(
                    "PUBLIC_BASE_URL must be an absolute http(s) URL with no credentials, query, or fragment"
                );
            }
        }
        if self.environment == Environment::Production
            && let Some(base) = self.public_base_url()
            && !base.starts_with("https://")
        {
            bail!("PUBLIC_BASE_URL must use https in production");
        }
        if self.job_concurrency == 0 {
            bail!("GUARDIAN_JOB_CONCURRENCY must be at least 1");
        }
        // Near the one-minute heartbeat, the janitor would close runs still writing and let the next restore take
        // their organization mid-write.
        if self.restore_worker_heartbeat_timeout_minutes < MIN_RESTORE_HEARTBEAT_TIMEOUT_MINUTES {
            bail!(
                "RESTORE_WORKER_HEARTBEAT_TIMEOUT_MINUTES must be at least {MIN_RESTORE_HEARTBEAT_TIMEOUT_MINUTES}"
            );
        }
        Ok(())
    }
}

impl Settings {
    /// The canonical origin links are built from: `PUBLIC_BASE_URL`, or the one CORS origin when there is only one.
    pub fn public_base_url(&self) -> Option<String> {
        if !self.public_base_url_override.is_empty() {
            return Some(
                self.public_base_url_override
                    .trim_end_matches('/')
                    .to_string(),
            );
        }
        match self.cors_origins.as_slice() {
            [only] => Some(only.trim_end_matches('/').to_string()),
            _ => None,
        }
    }
}

const MIN_RESTORE_HEARTBEAT_TIMEOUT_MINUTES: i64 = 5;

/// An integer setting.
fn integer<T: std::str::FromStr>(
    get: &impl Fn(&str, &str) -> String,
    name: &str,
    default: &str,
) -> Result<T> {
    let raw = get(name, default);
    raw.trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("{name} must be an integer, not {raw:?}"))
}

/// Booleans as pydantic reads them from the environment.
fn parse_bool(raw: &str) -> Result<bool> {
    match raw.trim().to_lowercase().as_str() {
        "1" | "true" | "t" | "yes" | "y" | "on" => Ok(true),
        "0" | "false" | "f" | "no" | "n" | "off" | "" => Ok(false),
        other => bail!("not a boolean: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn settings(vars: &[(&str, &str)]) -> Result<Settings> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Settings::from_lookup(|name| map.get(name).cloned())
    }

    #[test]
    fn defaults_match_python() {
        let s = settings(&[]).unwrap();
        assert_eq!(s.mongodb_db_name, "mist_config_guardian");
        assert_eq!(s.api_v1_prefix, "/api/v1");
        assert_eq!(s.listen.port(), 8000);
        assert!(!s.guardian_enabled);
        assert_eq!(s.ai_request_timeout, Duration::from_secs(45));
        assert_eq!(s.ai_max_response_tokens, 1500);
        // This backend's own capture changes stay off until it replaces Python's capture.
        assert!(!s.deletion_tracking && !s.extended_coverage && !s.side_content);
        assert!(s.side_content_hosts.is_empty());
        assert!(!s.outage_detection);
        assert_eq!(s.mist_mcp_url, "https://mcp.ai.juniper.net/mcp/mist");
        assert!(
            settings(&[("OUTAGE_DETECTION", "true")])
                .unwrap()
                .outage_detection
        );
        let on = settings(&[("EXTENDED_COVERAGE", "true")]).unwrap();
        assert!(on.extended_coverage && !on.deletion_tracking && !on.side_content);
        let on = settings(&[
            ("SIDE_CONTENT", "true"),
            ("SIDE_CONTENT_HOSTS", " mist.com, ,s3.amazonaws.com "),
        ])
        .unwrap();
        assert!(on.side_content && !on.extended_coverage);
        assert_eq!(on.side_content_hosts, ["mist.com", "s3.amazonaws.com"]);
    }

    #[test]
    fn production_refuses_development_secrets() {
        let error = settings(&[("ENVIRONMENT", "production")])
            .unwrap_err()
            .to_string();
        assert!(error.contains("SECRET_KEY"), "{error}");
        let error = settings(&[("ENVIRONMENT", "production"), ("SECRET_KEY", "real")])
            .unwrap_err()
            .to_string();
        assert!(error.contains("CREDENTIAL_ENCRYPTION_KEY"), "{error}");
        assert!(
            settings(&[
                ("ENVIRONMENT", "production"),
                ("SECRET_KEY", "a"),
                ("CREDENTIAL_ENCRYPTION_KEY", "b")
            ])
            .is_ok()
        );
    }
}
