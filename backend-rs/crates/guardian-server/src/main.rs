//! The Mist Config Guardian service.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use guardian_core::canonical::HashKey;
use guardian_core::vault::Vault;
use guardian_server::config::{Role, Settings};
use guardian_server::mist::MistEndpoint;
use guardian_server::processing::Processor;
use guardian_server::{gate, serve, shadow, verify};
use guardian_store::Store;
use guardian_store::documents::snapshot::SnapshotKind;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "guardian", version, about = "Mist Config Guardian")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the service: HTTP API, job runner and scheduler, or one role of them.
    Serve {
        #[arg(long, env = "GUARDIAN_ROLE", value_enum, default_value = "all")]
        role: Role,
        /// Register the test-only `selftest.sleep` job, for the kill test.
        #[arg(long, hide = true)]
        selftest_jobs: bool,
    },
    /// Check that a database written by the Python backend reads, decrypts and hashes identically in Rust. Writes
    /// nothing. Exits with status 2 when the gate fails.
    VerifyDb {
        /// Check at most this many documents per collection.
        #[arg(long)]
        limit: Option<i64>,
        /// Also write the full report as JSON to this file.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Copy the accounts, their passkeys and the application settings from the Python backend's database into this
    /// service's database (`MONGODB_DB_NAME`), replacing an earlier copy, then check that every account and passkey
    /// is one a sign-in here can use. Reads the Python database only. Exits with status 2 when a check fails.
    GateAccounts {
        /// The Python backend's database, on the same server.
        #[arg(long)]
        primary_db: String,
        /// Check this service's database as it is, without copying.
        #[arg(long)]
        check_only: bool,
    },
    /// Ask the Python API and this service the same read-only questions as every active account, and report each
    /// answer that differs. Run it right after `gate-accounts`. Exits with status 2 when anything differs.
    GateCompare {
        /// The Python API's base address, such as `http://config-guardian-mist-config-guardian-api:8000`.
        #[arg(long)]
        python_url: String,
        /// This service's base address.
        #[arg(long, default_value = "http://127.0.0.1:8000")]
        rust_url: String,
        /// Also write the full report as JSON to this file.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Take one snapshot of an organization now, as the `snapshots.collect` job does, and print its manifest. For a
    /// fresh database, such as the shadow run's, this records the baseline later webhooks compare against.
    Snapshot {
        /// The organization's database id.
        #[arg(long)]
        organization: String,
        /// `initial`, `manual` or `reconciliation`.
        #[arg(long, default_value = "manual")]
        kind: String,
    },
    /// Copy one organization from the Python backend's database into this service's database (`MONGODB_DB_NAME`),
    /// to start a shadow run. Reads the Python database only. When `GUARDIAN_SHADOW_WEBHOOK_SECRET` is set, the copy
    /// verifies deliveries with that secret, for a second webhook created with a new one.
    ShadowSeed {
        /// The Python backend's database, on the same server.
        #[arg(long)]
        primary_db: String,
        /// The organization's Mist id.
        #[arg(long)]
        organization: String,
    },
    /// Compare what this service and the Python backend recorded for one organization during a shadow run. Writes
    /// nothing. Exits with status 2 when an event was lost or anything differs.
    ShadowCompare {
        /// The Python backend's database, on the same server.
        #[arg(long)]
        primary_db: String,
        /// The organization's Mist id.
        #[arg(long)]
        organization: String,
        /// Start of the window (RFC 3339). Defaults to when this service's first snapshot completed.
        #[arg(long)]
        since: Option<String>,
        /// Leave out the newest receipts, still being delivered or processed.
        #[arg(long, default_value_t = 15)]
        settle_minutes: i64,
        /// Also write the full report as JSON to this file.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Replay the redesigned outage detection over past changes and compare it with Python's verdicts, to calibrate
    /// its thresholds. Reads the database (Python's works) and Mist's SLEs only; writes nothing but the local files.
    OutageReplay {
        /// The database to read, such as the Python backend's; `MONGODB_DB_NAME` when not given.
        #[arg(long)]
        db: Option<String>,
        /// Changes recorded from this instant (RFC 3339). Mist keeps SLEs for a limited time.
        #[arg(long)]
        since: String,
        /// Until this instant (RFC 3339); two hours ago when not given, so every check is over.
        #[arg(long)]
        until: Option<String>,
        /// Only this organization (its Mist id).
        #[arg(long)]
        organization: Option<String>,
        /// A JSON file of thresholds to try; a field left out keeps its default.
        #[arg(long)]
        thresholds: Option<PathBuf>,
        /// Keep the measurements in this file and reuse them, so other thresholds need no new Mist reads.
        #[arg(long)]
        cache: Option<PathBuf>,
        /// Also write the full report as JSON to this file.
        #[arg(long)]
        json: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    let code = match run().await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    };
    close_clients().await;
    code
}

/// The MongoDB clients a command connected, shut down before the runtime is dropped.
///
/// Dropping the runtime with a client still open cancels the driver's background tasks in no particular order: when
/// its connection pool's worker goes before a task that still asks the pool for a connection, the driver unwraps the
/// closed channel and the process aborts after the command has already printed its result (seen in CI on
/// `gate-compare`). An explicit shutdown stops those tasks first.
static CLIENTS: std::sync::Mutex<Vec<mongodb::Client>> = std::sync::Mutex::new(Vec::new());

/// `Store::connect`, remembering the client so that [`close_clients`] shuts it down.
async fn connect(settings: &Settings, database: &str) -> mongodb::error::Result<Store> {
    let store = Store::connect(
        &settings.mongodb_url,
        database,
        settings.mongodb_connect_timeout,
    )
    .await?;
    CLIENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(store.client().clone());
    Ok(store)
}

async fn close_clients() {
    let clients = std::mem::take(&mut *CLIENTS.lock().unwrap_or_else(|e| e.into_inner()));
    for client in clients {
        // A command never keeps a cursor or session past its end, so nothing is left to wait for.
        client.shutdown().immediate(true).await;
    }
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("GUARDIAN_LOG").unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("info,mongodb=warn,tower_http=warn")
    });
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if std::env::var("GUARDIAN_LOG_FORMAT").is_ok_and(|f| f == "json") {
        builder.json().init();
    } else {
        builder.init();
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let settings = Settings::from_env()?;
    match cli.command {
        Command::Serve {
            role,
            selftest_jobs,
        } => {
            serve::serve(settings, role, selftest_jobs).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::VerifyDb { limit, json } => {
            let store = connect(&settings, &settings.mongodb_db_name)
                .await
                .context("connecting to MongoDB")?;
            let report = verify::verify(&store, &settings, limit).await?;
            print!("{}", report.render());
            if let Some(path) = json {
                std::fs::write(&path, serde_json::to_vec_pretty(&report)?)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            Ok(if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Command::ShadowSeed {
            primary_db,
            organization,
        } => {
            let (primary, store) = shadow_stores(&settings, &primary_db).await?;
            store
                .ensure_indexes(&[])
                .await
                .context("creating indexes")?;
            let vault = Vault::new(&settings.credential_encryption_key);
            let secret = std::env::var("GUARDIAN_SHADOW_WEBHOOK_SECRET").ok();
            let (id, created) = shadow::seed(
                &primary,
                &store,
                &organization,
                secret.as_deref().map(|s| (s, &vault)),
            )
            .await?;
            if secret.is_some() {
                println!(
                    "the shadow copy verifies deliveries with the secret from GUARDIAN_SHADOW_WEBHOOK_SECRET"
                );
            }
            println!(
                "{} {id} into {}; take its first snapshot with: guardian snapshot --organization {id} --kind initial",
                if created {
                    "copied"
                } else {
                    "already present:"
                },
                settings.mongodb_db_name
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::ShadowCompare {
            primary_db,
            organization,
            since,
            settle_minutes,
            json,
        } => {
            let (primary, store) = shadow_stores(&settings, &primary_db).await?;
            let seeded = store
                .collection::<guardian_store::documents::organization::Organization>()
                .find_one(bson::doc! { "mist_org_id": &organization })
                .await?
                .context("the organization is not in the shadow database; run shadow-seed first")?;
            let since = match since {
                Some(text) => {
                    bson::DateTime::parse_rfc3339_str(&text).context("--since is not RFC 3339")?
                }
                None => seeded
                    .initial_snapshot_completed_at
                    .context("the shadow run has no completed first snapshot yet; pass --since")?,
            };
            let until = bson::DateTime::from_millis(
                bson::DateTime::now().timestamp_millis() - settle_minutes * 60_000,
            );
            let report = shadow::compare(&primary, &store, seeded.id, since, until).await?;
            print!("{}", report.render());
            if let Some(path) = json {
                std::fs::write(&path, serde_json::to_vec_pretty(&report)?)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            Ok(if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Command::OutageReplay {
            db,
            since,
            until,
            organization,
            thresholds,
            cache,
            json,
        } => {
            use guardian_server::outage_replay::{MeasurementCache, ReplayOptions, replay};
            let since =
                bson::DateTime::parse_rfc3339_str(&since).context("--since is not RFC 3339")?;
            let until = match until {
                Some(text) => {
                    bson::DateTime::parse_rfc3339_str(&text).context("--until is not RFC 3339")?
                }
                None => bson::DateTime::from_millis(
                    bson::DateTime::now().timestamp_millis() - 2 * 3_600_000,
                ),
            };
            let thresholds = match thresholds {
                Some(path) => serde_json::from_slice(
                    &std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
                )
                .with_context(|| format!("{} is not a thresholds file", path.display()))?,
                None => guardian_core::outage_verdict::Thresholds::default(),
            };
            let store = connect(
                &settings,
                db.as_deref().unwrap_or(&settings.mongodb_db_name),
            )
            .await
            .context("connecting to MongoDB")?;
            let evaluator = guardian_server::outage_evaluation::Evaluator::new(
                store,
                Vault::new(&settings.credential_encryption_key),
                MistEndpoint::default(),
            );
            let mut measurements = match &cache {
                Some(path) => MeasurementCache::load(path)
                    .with_context(|| format!("reading {}", path.display()))?,
                None => MeasurementCache::default(),
            };
            let options = ReplayOptions {
                since,
                until,
                organization,
                thresholds,
            };
            let report = replay(&evaluator, &options, &mut measurements)
                .await
                .map_err(|e| anyhow::anyhow!("{}: {}", e.kind, e.message))?;
            if let Some(path) = &cache {
                measurements
                    .save(path)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            print!("{}", report.render());
            if let Some(path) = json {
                std::fs::write(&path, serde_json::to_vec_pretty(&report)?)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::GateAccounts {
            primary_db,
            check_only,
        } => {
            let (primary, store) = shadow_stores(&settings, &primary_db).await?;
            if !check_only {
                for (name, count) in gate::copy_accounts(&primary, &store).await? {
                    println!("copied {count} documents of {name}");
                }
            }
            let vault = Vault::new(&settings.credential_encryption_key);
            let report = gate::check_accounts(&store, &vault).await?;
            print!("{}", report.render());
            Ok(if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Command::GateCompare {
            python_url,
            rust_url,
            json,
        } => {
            let store = connect(&settings, &settings.mongodb_db_name)
                .await
                .context("connecting to MongoDB")?;
            let report =
                gate::compare(&store, &settings.secret_key, &python_url, &rust_url).await?;
            print!("{}", report.render());
            if let Some(path) = json {
                std::fs::write(&path, serde_json::to_vec_pretty(&report)?)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            Ok(if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Command::Snapshot { organization, kind } => {
            let organization: bson::oid::ObjectId = organization
                .parse()
                .context("--organization is not an ObjectId")?;
            let kind = match kind.as_str() {
                "initial" => SnapshotKind::Initial,
                "manual" => SnapshotKind::Manual,
                "reconciliation" => SnapshotKind::Reconciliation,
                other => anyhow::bail!("unknown snapshot kind {other:?}"),
            };
            let store = connect(&settings, &settings.mongodb_db_name)
                .await
                .context("connecting to MongoDB")?;
            store
                .ensure_indexes(&[])
                .await
                .context("creating indexes")?;
            let processor = Processor {
                store,
                vault: Vault::new(&settings.credential_encryption_key),
                hash_key: HashKey::derive(&settings.credential_encryption_key),
                mist: MistEndpoint::default(),
                track_deletions: settings.deletion_tracking,
                extended_coverage: settings.extended_coverage,
                side_content: settings.side_content.then(|| {
                    guardian_server::side_content::SideContentSettings::new(
                        settings.side_content_hosts.clone(),
                    )
                }),
                guardian_enabled: settings.guardian_enabled,
            };
            let manifest = processor
                .run_snapshot(organization, kind, None)
                .await
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            println!(
                "{} {}: {} discovered, {} new versions, {} unchanged, {} errors",
                manifest.id,
                manifest.status.as_str(),
                manifest.discovered_objects,
                manifest.created_versions,
                manifest.unchanged_objects,
                manifest.errors.len()
            );
            for error in &manifest.errors {
                println!(
                    "  {} {}: {}",
                    error.object_type,
                    error.scope_id.as_deref().unwrap_or("org"),
                    error.message
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The Python backend's database and this service's, on the same server; refused when they are the same.
async fn shadow_stores(settings: &Settings, primary_db: &str) -> Result<(Store, Store)> {
    if primary_db == settings.mongodb_db_name {
        anyhow::bail!(
            "MONGODB_DB_NAME is the Python backend's database; the shadow run needs its own"
        );
    }
    let primary = connect(settings, primary_db)
        .await
        .context("connecting to the Python database")?;
    let shadow = connect(settings, &settings.mongodb_db_name)
        .await
        .context("connecting to the shadow database")?;
    Ok((primary, shadow))
}
