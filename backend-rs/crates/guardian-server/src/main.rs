//! The Mist Config Guardian service.

mod config;
mod http;
mod schedules;
mod serve;
mod verify;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{Role, Settings};
use guardian_store::Store;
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
}

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();
    match run().await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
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
            let store = Store::connect(
                &settings.mongodb_url,
                &settings.mongodb_db_name,
                settings.mongodb_connect_timeout,
            )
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
    }
}
