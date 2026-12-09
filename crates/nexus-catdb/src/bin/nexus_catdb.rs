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
    /// Experience memory: lessons learned from failures (LRN-1).
    #[command(subcommand)]
    Lessons(LessonCmd),
    /// Explain a routing decision: chosen vs runner-up per level and the tokens that decided it (LRN-11).
    Explain { prompt: String },
    /// Time travel: categories and their sizes at a past moment, from the operation log (LRN-11).
    At {
        /// `YYYY-MM-DDTHH:MM:SSZ` or unix seconds.
        when: String,
    },
    /// Create read-only inspection views (v_categories, v_lessons_by_tool, v_regressions, ...) (LRN-11).
    Views,
    /// Serve lesson and context tools over MCP (stdio). Write tools only with --allow-write.
    Mcp {
        /// Let agents record failures, fixes and verifications.
        #[arg(long)]
        allow_write: bool,
    },
    /// Bind the database to a model name (its chats get this context), or clear with --clear.
    Bind {
        model: Option<String>,
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Subcommand)]
enum LessonCmd {
    /// Record a failure (error text from --file, `-` = stdin).
    Fail {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        file: String,
        #[arg(long, default_value = "")]
        context: String,
    },
    /// Record what fixed a lesson (text from --file).
    Fix {
        signature: String,
        #[arg(long)]
        file: String,
        /// Who says so: person, agent or test.
        #[arg(long, default_value = "person")]
        source: String,
    },
    /// Mark a lesson verified: summarized, taught, raw errors cleared.
    Verify { signature: String },
    /// Look up the lesson for a tool + error (from --file) without recording.
    Lookup {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        file: String,
    },
    /// List lessons, newest first.
    List {
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Settle old lessons (unresolved / unverified) and clear their raw errors.
    Compact {
        #[arg(long, default_value_t = 30)]
        days: i64,
    },
    /// Delete one lesson with its samples and taught passage.
    Delete { signature: String },
    /// Learn from a HistoryTest archive: failed runs become lessons, later passes verify them (LRN-4).
    ImportHistory {
        /// The `HistoryTest/runs` folder.
        #[arg(long)]
        runs: PathBuf,
    },
    /// Counts and stored bytes.
    Stats,
    /// Merge lessons of one tool that share a fix into one family (LRN-6).
    Merge,
    /// What happened in the last N days: top lessons, regressions, verifications (LRN-6).
    Digest {
        #[arg(long, default_value_t = 30)]
        days: i64,
        #[arg(long, default_value_t = 10)]
        top: usize,
    },
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Serves MCP over stdio, one JSON message per line, at most 1 MiB per line (CWE-400).
fn serve_mcp(db: &mut CatDb, o: &nexus_catdb::mcp::McpOptions) -> Result<(), CatDbError> {
    use std::io::{BufRead, Write};
    let max = nexus_catdb::mcp::MAX_LINE_BYTES;
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut out = std::io::stdout().lock();
    loop {
        let mut buf = Vec::new();
        // SECURITY: bounded read per message (CWE-400).
        let n = (&mut reader)
            .take(max as u64 + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|_| CatDbError("io"))?;
        if n == 0 {
            return Ok(());
        }
        let answer = if buf.len() > max {
            loop {
                let mut skip = Vec::new();
                let m = (&mut reader)
                    .take(64 * 1024)
                    .read_until(b'\n', &mut skip)
                    .map_err(|_| CatDbError("io"))?;
                if m == 0 || skip.ends_with(b"\n") {
                    break;
                }
            }
            Some(
                serde_json::json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "message too large"}}),
            )
        } else if buf.iter().all(|b| b.is_ascii_whitespace()) {
            None
        } else {
            match serde_json::from_slice::<serde_json::Value>(&buf) {
                Ok(msg) => nexus_catdb::mcp::handle(db, o, &msg),
                Err(_) => Some(
                    serde_json::json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
                ),
            }
        };
        if let Some(a) = answer {
            let mut line = serde_json::to_vec(&a).map_err(|_| CatDbError("encode"))?;
            line.push(b'\n');
            out.write_all(&line)
                .and_then(|_| out.flush())
                .map_err(|_| CatDbError("io"))?;
        }
    }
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
        Cmd::Lessons(c) => {
            let lim = nexus_catdb::lessons::LessonLimits::default();
            match c {
                LessonCmd::Fail {
                    tool,
                    file,
                    context,
                } => {
                    let err = read_text(&file)?;
                    enc(serde_json::to_value(db.lesson_record_failure(
                        &tool,
                        &err,
                        &context,
                        now_secs(),
                        &lim,
                    )?))
                }
                LessonCmd::Fix {
                    signature,
                    file,
                    source,
                } => {
                    let fix = read_text(&file)?;
                    enc(serde_json::to_value(db.lesson_record_fix(
                        &signature,
                        &fix,
                        &source,
                        now_secs(),
                    )?))
                }
                LessonCmd::Verify { signature } => enc(serde_json::to_value(
                    db.lesson_verify(&signature, now_secs())?,
                )),
                LessonCmd::Lookup { tool, file } => {
                    let err = read_text(&file)?;
                    enc(serde_json::to_value(db.lesson_lookup(&tool, &err)?))
                }
                LessonCmd::List {
                    tool,
                    status,
                    limit,
                } => enc(serde_json::to_value(db.lessons_list(
                    tool.as_deref(),
                    status.as_deref(),
                    limit,
                )?)),
                LessonCmd::Compact { days } => {
                    let l = nexus_catdb::lessons::LessonLimits {
                        settle_after_days: days.clamp(0, 3650),
                        ..lim
                    };
                    enc(serde_json::to_value(db.lessons_compact(now_secs(), &l)?))
                }
                LessonCmd::Delete { signature } => {
                    db.lesson_delete(&signature)?;
                    Ok(serde_json::json!({"deleted": signature}))
                }
                LessonCmd::ImportHistory { runs } => enc(serde_json::to_value(
                    db.lessons_import_history(&runs, &lim)?,
                )),
                LessonCmd::Merge => {
                    enc(serde_json::to_value(db.lessons_merge_families(now_secs())?))
                }
                LessonCmd::Digest { days, top } => enc(serde_json::to_value(
                    db.lessons_digest(now_secs() - days.clamp(0, 3650) * 86_400, top)?,
                )),
                LessonCmd::Stats => enc(serde_json::to_value(db.lessons_stats()?)),
            }
        }
        Cmd::Explain { prompt } => enc(serde_json::to_value(db.explain(&prompt)?)),
        Cmd::At { when } => {
            let t = match when.parse::<i64>() {
                Ok(n) => n,
                Err(_) => nexus_catdb::lessons::parse_utc(&when).ok_or(CatDbError("bad_time"))?,
            };
            enc(serde_json::to_value(db.knowledge_at(t)?))
        }
        Cmd::Views => Ok(serde_json::json!({"views": db.install_views()?})),
        Cmd::Mcp { allow_write } => {
            let o = nexus_catdb::mcp::McpOptions {
                allow_write,
                ..Default::default()
            };
            serve_mcp(&mut db, &o)?;
            Ok(serde_json::Value::Null)
        }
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
        Ok(serde_json::Value::Null) => ExitCode::SUCCESS, // `mcp` ended: stdout belongs to the protocol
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
