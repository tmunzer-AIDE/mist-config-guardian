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
    pub guardian_enabled: bool,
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
            guardian_enabled: parse_bool(&get("GUARDIAN_ENABLED", "false"))
                .context("GUARDIAN_ENABLED")?,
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
        };
        settings.validate()?;
        Ok(settings)
    }

    /// The production checks of `config.py`.
    fn validate(&self) -> Result<()> {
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
        if self.job_concurrency == 0 {
            bail!("GUARDIAN_JOB_CONCURRENCY must be at least 1");
        }
        Ok(())
    }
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
