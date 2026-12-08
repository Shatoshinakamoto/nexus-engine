//! File: crates/nexus-sitelearn/src/bin/nexus_sitelearn.rs
//!
//! Purpose: the `nexus-sitelearn` command line (docs/commands/nexus-sitelearn.md): ask NEXUS to
//! learn a site into a catdb database, see what is learned and when it refreshes, run the
//! background updater, change a site's refresh window, pause, resume or forget a site.
//!
//! Inputs: flags; `--config` (sitelearn.json, default `<dir>/sitelearn.json`); `--dir` (the catdb
//! folder that holds the `.catdb` files and `sitelearn.ledger`).
//! Outputs: JSON on stdout; a fixed error code on stderr. Exit codes: 0 ok, 1 error, 2 usage.
//!
//! Security controls: runs as the normal user (no root); every limit comes from the validated
//! config (learning is off until `enabled: true`); fetched text never reaches stdout except the
//! provenance fields (link, title, hashes) of `pages`.
//!
//! Dependencies: clap, serde_json, tokio, nexus-sitelearn.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use nexus_sitelearn::{LearnRequest, SiteLearnConfig, SiteLearnError, SiteLearner};

#[derive(Parser)]
#[command(
    name = "nexus-sitelearn",
    about = "NEXUS site learning: polite background crawl of a site into a catdb database"
)]
struct Cli {
    /// Catdb folder (holds <name>.catdb and sitelearn.ledger), e.g. models/.nexus-catdb
    #[arg(long)]
    dir: PathBuf,
    /// Config file (default <dir>/sitelearn.json; missing = defaults, learning off).
    #[arg(long)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Ask to learn a site. Inside its refresh window this answers `already_learned` and fetches nothing.
    Learn {
        /// Any page of the site (its folder is the scope; GitHub links are scoped to the repository).
        url: String,
        /// Target catdb database name.
        #[arg(long)]
        catdb: String,
        /// Who is asking (provenance + daily quota).
        #[arg(long, default_value = "cli")]
        by: String,
        /// Category path (default web/<host>/<scope>).
        #[arg(long)]
        category: Option<String>,
        /// Learn the whole host, not only the link's folder.
        #[arg(long)]
        whole_host: bool,
        #[arg(long)]
        max_pages: Option<u32>,
        #[arg(long)]
        max_depth: Option<u32>,
        /// Refresh window in days (1..=365).
        #[arg(long)]
        refresh_days: Option<u32>,
        /// Do not refresh in the background.
        #[arg(long)]
        no_auto_refresh: bool,
    },
    /// List sites with status, pages learned, queue and next refresh.
    Status,
    /// Provenance of the pages learned from one site.
    Pages {
        site: i64,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run background ticks: once (default) or forever (`--forever`).
    Run {
        #[arg(long)]
        forever: bool,
    },
    /// Change a site's refresh window and background refresh.
    SetRefresh {
        site: i64,
        #[arg(long)]
        days: u32,
        #[arg(long)]
        no_auto_refresh: bool,
    },
    /// Pause a site's crawl.
    Pause { site: i64 },
    /// Resume a paused crawl.
    Resume { site: i64 },
    /// Remove a site; with --forget-passages also forget everything it taught.
    Forget {
        site: i64,
        #[arg(long)]
        forget_passages: bool,
    },
    /// What changed per refresh (new / changed / removed pages).
    Changes {
        site: i64,
        /// Only this generation (crawl number).
        #[arg(long)]
        generation: Option<i64>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Print this node's bundle signing public key (created on first use, file mode 0600).
    Key,
    /// Sign and write a bundle of one learned site so another node can import it (SL-7).
    Export {
        site: i64,
        /// Output file; must not exist yet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify and import a peer's bundle. Its key must be in `trusted_bundle_keys`.
    Import {
        file: PathBuf,
        #[arg(long)]
        catdb: String,
        #[arg(long)]
        category: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => {
            eprintln!("sitelearn: io");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run(cli)) {
        Ok(v) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            // SECURITY: fixed code only (CWE-209).
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<serde_json::Value, SiteLearnError> {
    std::fs::create_dir_all(&cli.dir).map_err(|_| SiteLearnError("io"))?;
    let cfg_path = cli
        .config
        .clone()
        .unwrap_or_else(|| cli.dir.join("sitelearn.json"));
    let cfg = SiteLearnConfig::load(&cfg_path)?;
    let mut sl = SiteLearner::open(cfg, &cli.dir)?;
    let v = match cli.cmd {
        Cmd::Learn {
            url,
            catdb,
            by,
            category,
            whole_host,
            max_pages,
            max_depth,
            refresh_days,
            no_auto_refresh,
        } => {
            let req = LearnRequest {
                url,
                requested_by: by,
                catdb,
                category,
                whole_host,
                max_pages,
                max_depth,
                refresh_days,
                auto_refresh: no_auto_refresh.then_some(false),
            };
            serde_json::to_value(sl.request(&req).await?)
        }
        Cmd::Status => serde_json::to_value(sl.ledger().sites()?),
        Cmd::Pages { site, limit } => serde_json::to_value(sl.ledger().pages(site, limit)?),
        Cmd::Run { forever } => {
            if forever {
                let (_tx, rx) = tokio::sync::watch::channel(false);
                sl.run(rx).await;
                return Ok(serde_json::json!({"stopped": true}));
            }
            let wait = Duration::from_secs(sl.config().tick_secs).mul_f32(0.8);
            serde_json::to_value(sl.tick(wait).await?)
        }
        Cmd::SetRefresh {
            site,
            days,
            no_auto_refresh,
        } => {
            sl.set_refresh(site, days, !no_auto_refresh)?;
            serde_json::to_value(sl.ledger().site(site)?)
        }
        Cmd::Pause { site } => {
            sl.pause(site, true)?;
            serde_json::to_value(sl.ledger().site(site)?)
        }
        Cmd::Resume { site } => {
            sl.pause(site, false)?;
            serde_json::to_value(sl.ledger().site(site)?)
        }
        Cmd::Forget {
            site,
            forget_passages,
        } => {
            let n = sl.forget_site(site, forget_passages)?;
            Ok(serde_json::json!({"forgotten_site": site, "passages_forgotten": n}))
        }
        Cmd::Changes {
            site,
            generation,
            limit,
        } => {
            let summary = sl.ledger().change_summary(
                site,
                generation.unwrap_or(sl.ledger().site(site)?.generation),
            )?;
            Ok(
                serde_json::json!({"summary": summary, "changes": sl.ledger().changes(site, generation, limit.min(10_000))?}),
            )
        }
        Cmd::Key => Ok(serde_json::json!({"public_key": sl.public_key()?})),
        Cmd::Export { site, out } => {
            let b = sl.export_bundle(site)?;
            let text = serde_json::to_vec(&b).map_err(|_| SiteLearnError("store"))?;
            // SECURITY: create_new refuses to overwrite or follow an existing path/symlink (CWE-59).
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .map_err(|_| SiteLearnError("io"))?;
            f.write_all(&text).map_err(|_| SiteLearnError("io"))?;
            Ok(serde_json::json!({"written": out, "bytes": text.len(), "public_key": b.public_key}))
        }
        Cmd::Import {
            file,
            catdb,
            category,
        } => {
            // SECURITY: size-capped read before parsing (CWE-400); the bundle is untrusted input.
            let m = std::fs::metadata(&file).map_err(|_| SiteLearnError("io"))?;
            if !m.is_file() || m.len() > nexus_sitelearn::bundle::MAX_BUNDLE_BYTES * 2 + 4096 {
                return Err(SiteLearnError("bad_bundle"));
            }
            let text = std::fs::read(&file).map_err(|_| SiteLearnError("io"))?;
            let b: nexus_sitelearn::bundle::SignedBundle =
                serde_json::from_slice(&text).map_err(|_| SiteLearnError("bad_bundle"))?;
            serde_json::to_value(sl.import_bundle(&b, &catdb, category.as_deref())?)
        }
    };
    v.map_err(|_| SiteLearnError("store"))
}
