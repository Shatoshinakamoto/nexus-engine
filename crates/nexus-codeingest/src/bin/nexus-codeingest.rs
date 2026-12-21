//! `nexus-codeingest`: learn code from folders and public repositories into a searchable, licence-aware database.
//!
//! ```text
//! nexus-codeingest learn <folder|https-url> --db code.db [--scratch DIR] [--host git.example.org]
//! nexus-codeingest search <words> --db code.db [--lang Rust] [--target-license MIT] [--limit 5]
//! ```
//!
//! Security: a thin CLI over the library; fetch, ingest and store keep their own controls (CWE-22, CWE-88, CWE-89, CWE-918, see their module headers).

use clap::{Parser, Subcommand};
use nexus_codeingest::fetch::{learn_remote, FetchOptions};
use nexus_codeingest::ingest::{ingest_dir, Limits};
use nexus_codeingest::store::Store;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "nexus-codeingest", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Learn from a local folder or a public https repository URL (the clone is deleted afterwards).
    Learn {
        source: String,
        #[arg(long)]
        db: PathBuf,
        /// Where temporary clones live (default: the system temp folder).
        #[arg(long)]
        scratch: Option<PathBuf>,
        /// Extra allowed git host (repeatable).
        #[arg(long = "host")]
        hosts: Vec<String>,
    },
    /// Search learned snippets, optionally only those reusable into a project with the given licence.
    Search {
        query: String,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long)]
        target_license: Option<String>,
        #[arg(long, default_value_t = 5)]
        limit: usize,
    },
}

fn run() -> Result<(), String> {
    match Cli::parse().cmd {
        Cmd::Learn {
            source,
            db,
            scratch,
            hosts,
        } => {
            let mut store = Store::open(&db)?;
            let report = if source.starts_with("https://") {
                let opts = FetchOptions {
                    extra_hosts: hosts,
                    ..FetchOptions::default()
                };
                learn_remote(
                    &source,
                    &scratch.unwrap_or_else(std::env::temp_dir),
                    &mut store,
                    &opts,
                )?
            } else {
                let p = PathBuf::from(&source);
                if !p.is_dir() {
                    return Err("source is neither an https URL nor a folder".into());
                }
                ingest_dir(&p, &source, "local", &mut store, &Limits::default())?
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Cmd::Search {
            query,
            db,
            lang,
            target_license,
            limit,
        } => {
            let store = Store::open(&db)?;
            let hits = store.search(&query, lang.as_deref(), target_license.as_deref(), limit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&hits).map_err(|e| e.to_string())?
            );
            Ok(())
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
