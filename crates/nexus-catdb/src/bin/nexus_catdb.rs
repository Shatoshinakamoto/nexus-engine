//! File: crates/nexus-catdb/src/bin/nexus_catdb.rs
//!
//! Purpose: the `nexus-catdb` command line (docs/commands/nexus-catdb.md): create a category
//! database, add categories, teach and forget passages, route prompts, build routed context, and
//! use the research cache, with the same library the runtime's `/v1/nexus/catdb/*` routes use.
//!
//! Inputs: command-line flags; passage and page text from a file (`--file`) or stdin (`--file -`),
//! never from a flag, so large or private text does not show up in process lists (CWE-214).
//! Outputs: JSON on stdout; a fixed error code on stderr. Exit codes: 0 ok, 1 error, 2 usage.
//!
//! Security controls: runs as the normal user (no root); input files are read with a size cap
//! (CWE-400); the database file is created 0600 by the library; no network access (CWE-918).
//!
//! Dependencies: clap, serde_json, nexus-catdb.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nexus_catdb::{db::MAX_TEXT_BYTES, CatDb, CatDbError};

#[derive(Parser)]
#[command(
    name = "nexus-catdb",
    about = "NEXUS category database: routed context, teach/forget, research cache"
)]
struct Cli {
    /// Database file (created 0600 when missing), e.g. models/.nexus-catdb/notes.catdb
    #[arg(long)]
    db: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show counts and sizes.
    Stats,
    /// List categories with their passage and token counts.
    Categories,
    /// Add a category path such as science/space (missing parents are created).
    AddCategory { path: String },
    /// Teach a passage to a category (text from --file, `-` = stdin).
    Teach {
        #[arg(long)]
        category: String,
        #[arg(long)]
        file: String,
        /// Where the text came from (a link, a file name).
        #[arg(long, default_value = "cli")]
        source: String,
    },
    /// Forget one passage exactly (its counts and text leave the database).
    Forget { id: i64 },
    /// List passages, newest first.
    Passages {
        #[arg(long)]
        category: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Route a prompt down the category tree.
    Classify {
        prompt: String,
        #[arg(long, default_value_t = 3)]
        beam: usize,
    },
    /// Build the routed context block for a prompt.
    Context {
        prompt: String,
        #[arg(long, default_value_t = 4)]
        k: usize,
        #[arg(long, default_value_t = 4000)]
        max_chars: usize,
        #[arg(long, default_value_t = 2)]
        beam: usize,
    },
    /// Look a link up in the research cache (fresh = do not fetch again).
    ResearchLookup { url: String },
    /// Store what was read from a link and learn it into a category (text from --file).
    ResearchRemember {
        url: String,
        #[arg(long)]
        category: String,
        #[arg(long)]
        file: String,
        #[arg(long, default_value = "")]
        title: String,
        /// Days until the entry is stale (0 = never).
        #[arg(long, default_value_t = 0)]
        ttl_days: u32,
    },
    /// Compile the tree (or one category's sub-tree) into an arena `.dbrt` file
    /// (kind dbrt-from-catdb-v1). The output must not exist yet; it is created 0600.
    ExportDbrt {
        #[arg(long)]
        out: PathBuf,
        /// Only this category and its sub-categories (it becomes the root).
        #[arg(long)]
        category: Option<String>,
        /// Store weights as 32-bit floats (half the size).
        #[arg(long)]
        f32: bool,
    },
    /// Bind the database to a model name (its chats get this context), or clear with --clear.
    Bind {
        model: Option<String>,
        #[arg(long)]
        clear: bool,
    },
}

/// Reads text from a file or stdin with a size cap (CWE-400).
fn read_text(file: &str) -> Result<String, CatDbError> {
    let mut buf = Vec::new();
    let cap = (MAX_TEXT_BYTES + 1) as u64;
    if file == "-" {
        std::io::stdin()
            .take(cap)
            .read_to_end(&mut buf)
            .map_err(|_| CatDbError("io"))?;
    } else {
        std::fs::File::open(file)
            .map_err(|_| CatDbError("io"))?
            .take(cap)
            .read_to_end(&mut buf)
            .map_err(|_| CatDbError("io"))?;
    }
    String::from_utf8(buf).map_err(|_| CatDbError("bad_text"))
}

fn run(cli: Cli) -> Result<serde_json::Value, CatDbError> {
    let mut db = CatDb::open(&cli.db)?;
    let enc = |v: Result<serde_json::Value, serde_json::Error>| v.map_err(|_| CatDbError("encode"));
    match cli.cmd {
        Cmd::Stats => enc(serde_json::to_value(db.stats()?)),
        Cmd::Categories => enc(serde_json::to_value(db.categories()?)),
        Cmd::AddCategory { path } => Ok(serde_json::json!({"category": db.add_category(&path)?})),
        Cmd::Teach {
            category,
            file,
            source,
        } => {
            let text = read_text(&file)?;
            enc(serde_json::to_value(db.teach(&category, &text, &source)?))
        }
        Cmd::Forget { id } => Ok(serde_json::json!({"forgotten": id, "category": db.forget(id)?})),
        Cmd::Passages { category, limit } => enc(serde_json::to_value(db.passages(
            category.as_deref(),
            limit,
            0,
        )?)),
        Cmd::Classify { prompt, beam } => enc(serde_json::to_value(db.classify(&prompt, beam)?)),
        Cmd::Context {
            prompt,
            k,
            max_chars,
            beam,
        } => enc(serde_json::to_value(
            db.context(&prompt, k, max_chars, beam)?,
        )),
        Cmd::ResearchLookup { url } => enc(serde_json::to_value(db.research_lookup(&url)?)),
        Cmd::ResearchRemember {
            url,
            category,
            file,
            title,
            ttl_days,
        } => {
            let text = read_text(&file)?;
            enc(serde_json::to_value(db.research_remember(
                &url,
                &title,
                &text,
                &category,
                Some(ttl_days),
            )?))
        }
        Cmd::ExportDbrt { out, category, f32 } => enc(serde_json::to_value(db.export_dbrt(
            &out,
            &nexus_catdb::dbrt_export::DbrtExportOptions { category, f32 },
        )?)),
        Cmd::Bind { model, clear } => {
            if clear {
                db.set_bound_model(None)?;
            } else {
                db.set_bound_model(Some(model.as_deref().ok_or(CatDbError("bad_label"))?))?;
            }
            Ok(serde_json::json!({"bound_model": db.bound_model()?}))
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(2);
        }
    };
    match run(cli) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{{\"error\":\"{}\"}}", e.0);
            ExitCode::from(1)
        }
    }
}
