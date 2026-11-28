//! The Mist Config Guardian service.

mod config;
mod verify;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::Settings;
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
    /// Check that a database written by the Python backend reads, decrypts and hashes identically in Rust. Writes
    /// nothing. Exits non-zero when the gate fails.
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
    match run().await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let settings = Settings::from_env()?;
    match cli.command {
        Command::VerifyDb { limit, json } => {
            let store = Store::connect(&settings.mongodb_url, &settings.mongodb_db_name, settings.mongodb_connect_timeout)
                .await
                .context("connecting to MongoDB")?;
            let report = verify::verify(&store, &settings, limit).await?;
            print!("{}", report.render());
            if let Some(path) = json {
                std::fs::write(&path, serde_json::to_vec_pretty(&report)?).with_context(|| format!("writing {}", path.display()))?;
            }
            Ok(if report.passed() { ExitCode::SUCCESS } else { ExitCode::from(2) })
        }
    }
}
