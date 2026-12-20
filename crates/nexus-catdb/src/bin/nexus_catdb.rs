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
    /// Teach a passage to a category (text from --file, `-` = stdin). Office files, PDFs and e-books
    /// (by extension, or --format) are converted to Markdown first by the isolated `nexus-docconv`
    /// helper and taught as one passage per section, each citing the file (NTI-71). Markdown files
    /// (.md, .markdown, --format md) are taught the same way without conversion (NTI-107).
    Teach {
        #[arg(long)]
        category: String,
        #[arg(long)]
        file: String,
        /// Where the text came from (a link, a file name). Documents default to the file name.
        #[arg(long, default_value = "cli")]
        source: String,
        /// Document format when the extension does not say it (or for stdin): pdf, docx, xlsx, epub, ...
        #[arg(long)]
        format: Option<String>,
        /// Passage size for documents, in characters (500..=64000).
        #[arg(long, default_value_t = nexus_catdb::docs::DEFAULT_CHUNK_CHARS)]
        chunk_chars: usize,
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
    /// Other agents' local transcripts (NTI-84 / NTI-46): opt-in per source, read-only, redacted.
    #[command(subcommand)]
    Transcripts(TranscriptsCmd),
    /// Agent memories (NTI-58): list, show the history of a key, forget a key (person only).
    #[command(subcommand)]
    Memory(MemoryCmd),
    /// Specialist roles (NTI-12): import an agent roster (agency-agents shape), pick a specialist for a task.
    #[command(subcommand)]
    Roles(RolesCmd),
    /// Instruction skills (NTI-26): import a skill collection (folders with SKILL.md), suggest skills for a task.
    #[command(subcommand)]
    Skills(SkillsCmd),
    /// Notebook (NTI-107): answers from picked documents/categories only, citations attached by the system.
    #[command(subcommand)]
    Notebook(NotebookCmd),
    /// Explain a routing decision: chosen vs runner-up per level and the tokens that decided it (LRN-11).
    Explain { prompt: String },
    /// Time travel: categories and their sizes at a past moment, from the operation log (LRN-11).
    At {
        /// `YYYY-MM-DDTHH:MM:SSZ` or unix seconds.
        when: String,
    },
    /// Create read-only inspection views (v_categories, v_lessons_by_tool, v_regressions, ...) (LRN-11).
    Views,
    /// A person's vote on a routed answer: good reinforces the route, --category moves it (LRN-8).
    /// Person-only: not offered over MCP.
    Feedback {
        /// The question that was routed (from a file, `-` for stdin).
        #[arg(long)]
        file: String,
        /// The answer was right.
        #[arg(long, conflicts_with = "bad")]
        good: bool,
        /// The answer was wrong.
        #[arg(long)]
        bad: bool,
        /// The category it should have used (a/b/c).
        #[arg(long)]
        category: Option<String>,
    },
    /// Undo one feedback vote by its id (forgets the passage it taught) (LRN-8).
    FeedbackUndo { id: i64 },
    /// Print this node's lesson-bundle public key (hex), creating the key pair on first use (LRN-9).
    LessonsKey,
    /// Export verified lessons as a signed bundle (JSON to stdout) (LRN-9).
    LessonsExport {
        #[arg(long)]
        tool: Option<String>,
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
    /// Import a peer's signed lesson bundle; only from keys given with --trust (LRN-9).
    LessonsImport {
        /// Bundle file (`-` for stdin).
        #[arg(long)]
        file: String,
        /// Trusted publisher public key (hex, 64 chars); repeat for several.
        #[arg(long = "trust")]
        trust: Vec<String>,
    },
    /// Serve lesson, context and memory tools over MCP (stdio). Write tools only with --allow-write.
    Mcp {
        /// Let agents record failures, fixes and verifications, and remember / roll back memories.
        #[arg(long)]
        allow_write: bool,
        /// Include similar-lesson hints in lesson_lookup (off: measured precision 0.06 on real errors, LRN-PC-2).
        #[arg(long)]
        similar_hints: bool,
    },
    /// Bind the database to a model name (its chats get this context), or clear with --clear.
    Bind {
        model: Option<String>,
        #[arg(long)]
        clear: bool,
    },
}

/// The sources and local model of a notebook call (NTI-107).
#[derive(clap::Args)]
struct NotebookPick {
    /// A document to use, by the name it was taught under (its `#part-N` passages included); repeat for several.
    #[arg(long = "doc")]
    docs: Vec<String>,
    /// A category sub-tree to use (a/b); repeat for several.
    #[arg(long = "category")]
    categories: Vec<String>,
    /// Local model endpoint (loopback only), e.g. http://127.0.0.1:11436 (NEXUS runtime).
    #[arg(long, default_value = "http://127.0.0.1:11436")]
    endpoint: String,
    /// Model name as the endpoint knows it.
    #[arg(long)]
    model: String,
    /// Seconds per model call (5..600).
    #[arg(long, default_value_t = 300)]
    timeout: u64,
}

#[derive(Subcommand)]
enum NotebookCmd {
    /// Ask a question; prints the answer (sentences, system citations, shown passages) as JSON with a Markdown view.
    Ask {
        question: String,
        #[command(flatten)]
        pick: NotebookPick,
    },
    /// A short cited overview of the picked sources; --speak writes it as WAV through the runtime's native voice.
    Overview {
        #[command(flatten)]
        pick: NotebookPick,
        /// Write the spoken overview (cited sentences only) to this new file (created 0600, never overwritten).
        #[arg(long)]
        speak: Option<PathBuf>,
        /// Voice name for --speak.
        #[arg(long, default_value = "default")]
        voice: String,
    },
    /// Print one passage by id (what a citation opens).
    Passage { id: i64 },
}

#[derive(Subcommand)]
enum TranscriptsCmd {
    /// Each source: on/off, its usual folder, sessions imported.
    Status,
    /// Turn a source on (`claude-code`, `codex`). Nothing is imported until you do.
    Enable { source: String },
    /// Turn a source off (keeps what was imported; see `forget`).
    Disable { source: String },
    /// Import every source that is on (or one with --source), redacted, into `transcripts/<source>/<project>`;
    /// failed tool calls become lessons unless --no-lessons.
    Import {
        #[arg(long)]
        source: Option<String>,
        /// Read this folder instead of the source's usual one (needs --source).
        #[arg(long, requires = "source")]
        root: Option<PathBuf>,
        #[arg(long)]
        no_lessons: bool,
    },
    /// Forget everything imported from a source (passages and provenance; lessons stay).
    Forget { source: String },
}

#[derive(Subcommand)]
enum MemoryCmd {
    /// Current memories, newest first (or best match for --query), optionally only those with all --tag values.
    List {
        #[arg(long)]
        query: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Every version of one key, newest first.
    History {
        key: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Delete every version of one key (not offered to agents).
    Forget { key: String },
}

#[derive(Subcommand)]
enum RolesCmd {
    /// Import every agent file under --from (division folders of Markdown files with front matter) and teach each
    /// profile into `roles/<division>/<slug>`. Profiles are text only: they never grant tools.
    Import {
        /// The roster folder (e.g. third_party/agency-agents).
        #[arg(long)]
        from: PathBuf,
        /// Provenance label kept in the roster (e.g. msitarzewski/agency-agents@dca2ec4).
        #[arg(long, default_value = "")]
        upstream: String,
        /// Also write the roster JSON (nexus-roster-v1) here; the file must not exist yet (created 0600).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Pick specialists for a task; best first, with the chosen division.
    Pick {
        task: String,
        /// `search` (full-text search over every role, division by weighted vote of the top --k) or `tree`
        /// (route down the category tree).
        #[arg(long, default_value = "search")]
        mode: String,
        /// Roles that vote in `search` mode (1..=50).
        #[arg(long, default_value_t = 5)]
        k: usize,
    },
    /// Score the picker on a labelled JSONL file of {"task": ..., "division": ...} lines (top-1 division).
    Eval {
        #[arg(long)]
        tasks: PathBuf,
        #[arg(long, default_value = "search")]
        mode: String,
        #[arg(long, default_value_t = 5)]
        k: usize,
    },
}

#[derive(Subcommand)]
enum SkillsCmd {
    /// Import every SKILL.md under --from (Agent Skills shape) and teach each skill into `skills/<collection>/<name>`.
    /// Skills are text only: `allowed-tools` is never granted and resource scripts are listed, never run.
    Import {
        /// The collection folder (a clone or download).
        #[arg(long)]
        from: PathBuf,
        /// Collection slug ([a-z0-9-], at most 48), e.g. `anthropics`.
        #[arg(long, default_value = "local")]
        collection: String,
        /// Provenance label kept in the set (e.g. anthropics/skills@c82f95b).
        #[arg(long, default_value = "")]
        upstream: String,
        /// Also write the skill set JSON (nexus-skills-v1) here; the file must not exist yet (created 0600).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// NTI-48: write what was learned under --category (a learned site, documents) as an Agent Skills folder
    /// `<out>/<name>` (SKILL.md + references/), checked by the same rules as `skills import`.
    Export {
        /// The category to export, e.g. `sites/docs-example-org`.
        #[arg(long)]
        category: String,
        /// Skill name ([a-z0-9-], at most 64).
        #[arg(long)]
        name: String,
        /// One-line description (default: generated from the pages' frequent words).
        #[arg(long)]
        description: Option<String>,
        /// An existing folder; `<out>/<name>` must not exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Suggest skills for a task, best first.
    Pick {
        task: String,
        /// Most skills to suggest (1..=50).
        #[arg(long, default_value_t = 5)]
        k: usize,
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
    /// Ask a LOCAL model (OpenAI-compatible, loopback only) to rewrite verified lessons' summaries in plain words;
    /// answers that add commands, versions or paths the lesson does not have are refused (LRN-7).
    Summarize {
        /// e.g. http://127.0.0.1:11436 (NEXUS runtime), http://127.0.0.1:8080 (llama.cpp server).
        #[arg(long)]
        endpoint: String,
        /// Model name as the endpoint knows it.
        #[arg(long)]
        model: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Seconds per model call (5..600).
        #[arg(long, default_value_t = 120)]
        timeout: u64,
    },
    /// Candidate fixes of a lesson with their success/failure record, best first (LRN-5).
    Fixes { signature: String },
    /// Lessons of a tool whose error shape is close to this one (from --file), as weaker hints (LRN-10).
    Similar {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        file: String,
        #[arg(long, default_value_t = 5)]
        k: usize,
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
/// Reads at most `cap` bytes of a document (`-` = stdin); refuses a larger one (CWE-400).
fn read_bytes(file: &str, cap: usize) -> Result<Vec<u8>, CatDbError> {
    let mut buf = Vec::new();
    let lim = cap as u64 + 1;
    if file == "-" {
        std::io::stdin()
            .take(lim)
            .read_to_end(&mut buf)
            .map_err(|_| CatDbError("io"))?;
    } else {
        // SECURITY: only a regular file (no device or FIFO that never ends).
        match std::fs::metadata(file) {
            Ok(m) if m.is_file() => {}
            _ => return Err(CatDbError("io")),
        }
        std::fs::File::open(file)
            .map_err(|_| CatDbError("io"))?
            .take(lim)
            .read_to_end(&mut buf)
            .map_err(|_| CatDbError("io"))?;
    }
    if buf.len() > cap {
        return Err(CatDbError("too_large"));
    }
    Ok(buf)
}

/// Writes a new file with owner-only permissions; refuses an existing path or link (CWE-59, CWE-732).
fn write_new_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), CatDbError> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| {
        CatDbError(if e.kind() == std::io::ErrorKind::AlreadyExists {
            "exists"
        } else {
            "io"
        })
    })?;
    f.write_all(bytes).map_err(|_| CatDbError("io"))?;
    f.sync_all().map_err(|_| CatDbError("io"))
}

/// Parses `--mode` (allow-list).
fn pick_mode(mode: &str, k: usize) -> Result<nexus_catdb::roles::PickMode, CatDbError> {
    match mode {
        "search" => Ok(nexus_catdb::roles::PickMode::Search { k }),
        "tree" => Ok(nexus_catdb::roles::PickMode::Tree),
        _ => Err(CatDbError("bad_mode")),
    }
}

/// NTI-26 `skills` commands.
fn run_skills(db: &mut CatDb, c: SkillsCmd) -> Result<serde_json::Value, CatDbError> {
    use nexus_catdb::skills;
    match c {
        SkillsCmd::Export {
            category,
            name,
            description,
            out,
        } => {
            let x = nexus_catdb::skill_export::export_category_skill(
                db,
                &category,
                &name,
                description.as_deref(),
                &out,
            )?;
            // The written folder goes through the importer's checks at once, so the person sees the same verdict
            // a downloaded skill would get.
            let set = skills::import_dir(&out, "local", "")?;
            let me = set.skills.iter().find(|s| s.name == name);
            Ok(serde_json::json!({
                "export": x,
                "import_check": {
                    "ok": me.is_some() && set.errors.iter().all(|e| !e.path.starts_with(&format!("{name}/"))),
                    "errors": set.errors,
                    "flags": me.map(|s| s.flags.clone()).unwrap_or_default(),
                    "resources": me.map(|s| s.resources.len()).unwrap_or(0),
                }
            }))
        }
        SkillsCmd::Import {
            from,
            collection,
            upstream,
            out,
        } => {
            let set = skills::import_dir(&from, &collection, &upstream)?;
            let taught = skills::teach_set(db, &set)?;
            if let Some(out) = out {
                let bytes = serde_json::to_vec_pretty(&set).map_err(|_| CatDbError("encode"))?;
                write_new_private(&out, &bytes)?;
            }
            let flagged: Vec<_> = set
                .skills
                .iter()
                .filter(|s| !s.flags.is_empty())
                .map(|s| serde_json::json!({"name": s.name, "flags": s.flags}))
                .collect();
            Ok(serde_json::json!({
                "kind": set.kind,
                "collection": set.collection,
                "upstream": set.upstream,
                "files_seen": set.files_seen,
                "imported": set.skills.len(),
                "errors": set.errors,
                "taught": taught.taught,
                "unchanged": taught.unchanged,
                "teach_skipped": taught.skipped,
                "flagged": flagged,
                "with_scripts": set.skills.iter().filter(|s| s.resources.iter().any(|r| r.script)).count(),
                "resources": set.skills.iter().map(|s| s.resources.len()).sum::<usize>(),
                "tools_requested_by": set.skills.iter().filter(|s| !s.tools_requested.is_empty()).count(),
            }))
        }
        SkillsCmd::Pick { task, k } => {
            Ok(serde_json::json!({"picks": skills::pick(db, &task, k)?}))
        }
    }
}

/// NTI-12 `roles` commands.
fn run_roles(db: &mut CatDb, c: RolesCmd) -> Result<serde_json::Value, CatDbError> {
    use nexus_catdb::roles;
    match c {
        RolesCmd::Import {
            from,
            upstream,
            out,
        } => {
            let roster = roles::import_dir(&from, &upstream)?;
            let taught = roles::teach_roster(db, &roster)?;
            if let Some(out) = out {
                let bytes = serde_json::to_vec_pretty(&roster).map_err(|_| CatDbError("encode"))?;
                write_new_private(&out, &bytes)?;
            }
            let flagged: Vec<_> = roster
                .profiles
                .iter()
                .filter(|p| !p.flags.is_empty())
                .map(|p| serde_json::json!({"slug": p.slug, "flags": p.flags}))
                .collect();
            Ok(serde_json::json!({
                "kind": roster.kind,
                "upstream": roster.upstream,
                "files_seen": roster.files_seen,
                "imported": roster.profiles.len(),
                "errors": roster.errors,
                "divisions": roster.divisions.iter().map(|(k, d)| (k.clone(), d.count)).collect::<std::collections::BTreeMap<_, _>>(),
                "taught": taught.taught,
                "unchanged": taught.unchanged,
                "teach_skipped": taught.skipped,
                "flagged": flagged,
                "tools_requested_by": roster.profiles.iter().filter(|p| !p.tools_requested.is_empty()).count(),
            }))
        }
        RolesCmd::Pick { task, mode, k } => {
            let (picks, division) = roles::pick_with(db, &task, pick_mode(&mode, k)?)?;
            Ok(serde_json::json!({"division": division, "picks": picks}))
        }
        RolesCmd::Eval { tasks, mode, k } => {
            let mode = pick_mode(&mode, k)?;
            // The labelled file is the caller's own data; capped like any input (CWE-400).
            let text = read_text(&tasks.to_string_lossy())?;
            let mut n = 0usize;
            let mut correct = 0usize;
            let mut per: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
            let mut misses = Vec::new();
            // Secondary measure: the expected division appears among ANY of the suggested roles. The picker ships
            // as a suggestion list the person chooses from, so this says how often a right-division role is on
            // screen. It is reported next to (never instead of) the pre-declared top-1 gate.
            let mut in_list = 0usize;
            for (i, line) in text
                .lines()
                .enumerate()
                .filter(|(_, l)| !l.trim().is_empty())
            {
                #[derive(serde::Deserialize)]
                struct Row {
                    task: String,
                    division: String,
                }
                let r: Row = serde_json::from_str(line).map_err(|_| CatDbError("bad_tasks"))?;
                let (picks, got) = roles::pick_with(db, &r.task, mode)?;
                n += 1;
                if picks.iter().any(|p| p.division == r.division) {
                    in_list += 1;
                }
                let e = per.entry(r.division.clone()).or_default();
                e.0 += 1;
                if got == r.division {
                    correct += 1;
                    e.1 += 1;
                } else {
                    misses.push(
                        serde_json::json!({"line": i + 1, "expected": r.division, "got": got}),
                    );
                }
            }
            Ok(serde_json::json!({
                "n": n,
                "correct": correct,
                "accuracy": if n == 0 { 0.0 } else { correct as f64 / n as f64 },
                "in_suggestions": in_list,
                "in_suggestions_rate": if n == 0 { 0.0 } else { in_list as f64 / n as f64 },
                "per_division": per.into_iter().map(|(k, (t, c))| (k, serde_json::json!({"n": t, "correct": c}))).collect::<serde_json::Map<_, _>>(),
                "misses": misses,
            }))
        }
    }
}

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

/// Folder holding the database file; the lesson signing key lives next to it.
fn key_dir(db: &std::path::Path) -> PathBuf {
    match db.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Reads a file (or stdin for `-`) up to `cap` bytes; larger input is refused (CWE-400).
fn read_capped(file: &str, cap: u64) -> Result<Vec<u8>, CatDbError> {
    let mut buf = Vec::new();
    if file == "-" {
        std::io::stdin()
            .take(cap + 1)
            .read_to_end(&mut buf)
            .map_err(|_| CatDbError("io"))?;
    } else {
        std::fs::File::open(file)
            .map_err(|_| CatDbError("io"))?
            .take(cap + 1)
            .read_to_end(&mut buf)
            .map_err(|_| CatDbError("io"))?;
    }
    if buf.len() as u64 > cap {
        return Err(CatDbError("too_large"));
    }
    Ok(buf)
}

fn run(cli: Cli) -> Result<serde_json::Value, CatDbError> {
    let mut db = CatDb::open(&cli.db)?;
    let enc = |v: Result<serde_json::Value, serde_json::Error>| v.map_err(|_| CatDbError("encode"));
    match cli.cmd {
        Cmd::Stats => enc(serde_json::to_value(db.stats()?)),
        Cmd::Notebook(c) => {
            use nexus_catdb::notebook::Sources;
            let chat = |p: &NotebookPick| {
                nexus_catdb::model_summary::LoopbackChat::new(&p.endpoint, &p.model, p.timeout)
                    .map(|c| c.with_max_tokens(300))
            };
            let sources = |p: &NotebookPick| Sources {
                documents: p.docs.clone(),
                categories: p.categories.clone(),
            };
            match c {
                NotebookCmd::Ask { question, pick } => {
                    let a = db.notebook_ask(&sources(&pick), &question, &chat(&pick)?)?;
                    let md = a.to_markdown();
                    let mut v = serde_json::to_value(&a).map_err(|_| CatDbError("encode"))?;
                    v["markdown"] = md.into();
                    Ok(v)
                }
                NotebookCmd::Overview { pick, speak, voice } => {
                    let m = chat(&pick)?;
                    let a = db.notebook_overview(&sources(&pick), &m)?;
                    let mut v = serde_json::to_value(&a).map_err(|_| CatDbError("encode"))?;
                    v["markdown"] = a.to_markdown().into();
                    if let Some(out) = speak {
                        let wav = nexus_catdb::notebook::speak(&m, &voice, &a.speech_text())?;
                        // SECURITY: new file only, owner-only (CWE-59, CWE-732).
                        write_new_private(&out, &wav)?;
                        v["speech"] = serde_json::json!({"file": out.display().to_string(), "bytes": wav.len()});
                    }
                    Ok(v)
                }
                NotebookCmd::Passage { id } => {
                    let (category, source, text) = db.passage_text(id)?;
                    Ok(
                        serde_json::json!({"id": id, "category": category, "source": source, "text": text}),
                    )
                }
            }
        }
        Cmd::Categories => enc(serde_json::to_value(db.categories()?)),
        Cmd::AddCategory { path } => Ok(serde_json::json!({"category": db.add_category(&path)?})),
        Cmd::Teach {
            category,
            file,
            source,
            format,
            chunk_chars,
        } => {
            use nexus_catdb::docs;
            // NTI-71: a document format (explicit --format, or a non-text extension) goes through the converter.
            let label = match format.as_deref() {
                Some(f) if matches!(f.to_ascii_lowercase().as_str(), "md" | "markdown") => None,
                Some(f) => Some(docs::canonical_label(f).ok_or(CatDbError("unsupported_format"))?),
                None if file != "-" => docs::label_for_name(&file).filter(|l| *l != "csv"),
                None => None,
            };
            // NTI-107: a Markdown file (.md / .markdown, or --format md) is already Markdown: it is taught in heading
            // sections like a converted document (one passage per section, citing the file), with no converter.
            let is_md = match format.as_deref() {
                Some(f) => matches!(f.to_ascii_lowercase().as_str(), "md" | "markdown"),
                None => {
                    let lower = file.to_ascii_lowercase();
                    file != "-" && (lower.ends_with(".md") || lower.ends_with(".markdown"))
                }
            };
            if is_md {
                let text = read_text(&file)?;
                let name = if source == "cli" {
                    std::path::Path::new(&file)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "document.md".into())
                } else {
                    source
                };
                let taught = docs::teach_markdown(&mut db, &category, &name, &text, chunk_chars)?;
                return enc(serde_json::to_value(&taught));
            }
            let Some(label) = label else {
                let text = read_text(&file)?;
                return enc(serde_json::to_value(db.teach(&category, &text, &source)?));
            };
            let bytes = read_bytes(&file, docs::MAX_DOC_INPUT_BYTES)?;
            // SECURITY: the parser never runs in this process; nexus-docconv runs it in its isolated helper
            // (seccomp CPU-parser profile, rlimits, no network). Found only next to this program or at the
            // absolute NEXUS_DOCCONV_BIN path, never on PATH (CWE-426).
            let Some(conv) = docs::ExternalConverter::from_env() else {
                eprintln!("nexus-catdb: nexus-docconv was not found next to nexus-catdb; set NEXUS_DOCCONV_BIN to its absolute path");
                return Err(CatDbError("converter_not_found"));
            };
            let markdown = conv.convert(&bytes, label).map_err(|code| {
                // The code is sanitised by docs::safe_code ([a-z0-9:=,>_-] only; CWE-117), never document text.
                eprintln!("nexus-catdb: the document was not converted: {code}");
                CatDbError("document_not_converted")
            })?;
            let name = if source == "cli" {
                std::path::Path::new(&file)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("document.{label}"))
            } else {
                source
            };
            let taught = docs::teach_markdown(&mut db, &category, &name, &markdown, chunk_chars)?;
            let mut v = serde_json::to_value(&taught).map_err(|_| CatDbError("encode"))?;
            v["format"] = serde_json::json!(label);
            v["markdown_bytes"] = serde_json::json!(markdown.len());
            Ok(v)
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
        Cmd::Transcripts(c) => {
            use nexus_catdb::transcripts::{Source, SOURCES};
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match c {
                TranscriptsCmd::Status => enc(serde_json::to_value(db.transcripts_status()?)),
                TranscriptsCmd::Enable { source } => {
                    db.transcripts_enable(Source::parse(&source)?, true)?;
                    Ok(serde_json::json!({"enabled": source}))
                }
                TranscriptsCmd::Disable { source } => {
                    db.transcripts_enable(Source::parse(&source)?, false)?;
                    Ok(serde_json::json!({"disabled": source}))
                }
                TranscriptsCmd::Import {
                    source,
                    root,
                    no_lessons,
                } => {
                    let list: Vec<Source> = match &source {
                        Some(s) => vec![Source::parse(s)?],
                        None => SOURCES
                            .into_iter()
                            .filter(|s| db.transcripts_enabled(*s).unwrap_or(false))
                            .collect(),
                    };
                    let mut out = serde_json::Map::new();
                    for s in list {
                        let r = db.transcripts_import(s, root.as_deref(), !no_lessons, now)?;
                        out.insert(s.name().into(), enc(serde_json::to_value(r))?);
                    }
                    Ok(serde_json::Value::Object(out))
                }
                TranscriptsCmd::Forget { source } => {
                    let n = db.transcripts_forget(Source::parse(&source)?)?;
                    Ok(serde_json::json!({"source": source, "passages_forgotten": n}))
                }
            }
        }
        Cmd::Memory(c) => {
            match c {
                MemoryCmd::List { query, tags, limit } => enc(serde_json::to_value(
                    db.memory_recall(query.as_deref(), &tags, limit)?,
                )),
                MemoryCmd::History { key, limit } => {
                    enc(serde_json::to_value(db.memory_history(&key, limit)?))
                }
                // Person only (CLI): agents cannot erase memories over MCP.
                MemoryCmd::Forget { key } => {
                    let n = db.memory_forget(&key)?;
                    Ok(serde_json::json!({"forgotten": key, "versions": n}))
                }
            }
        }
        Cmd::Roles(c) => run_roles(&mut db, c),
        Cmd::Skills(c) => run_skills(&mut db, c),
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
                LessonCmd::Summarize {
                    endpoint,
                    model,
                    limit,
                    timeout,
                } => {
                    let m =
                        nexus_catdb::model_summary::LoopbackChat::new(&endpoint, &model, timeout)?;
                    enc(serde_json::to_value(db.lessons_model_summarize(
                        &m,
                        limit,
                        now_secs(),
                    )?))
                }
                LessonCmd::Fixes { signature } => {
                    enc(serde_json::to_value(db.lesson_fixes(&signature)?))
                }
                LessonCmd::Similar { tool, file, k } => {
                    let err = read_text(&file)?;
                    enc(serde_json::to_value(db.lessons_similar(&tool, &err, k)?))
                }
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
        Cmd::Feedback {
            file,
            good,
            bad,
            category,
        } => {
            if good == bad {
                return Err(CatDbError("need_good_or_bad"));
            }
            let prompt = read_text(&file)?;
            enc(serde_json::to_value(db.feedback(
                &prompt,
                good,
                category.as_deref(),
                now_secs(),
            )?))
        }
        Cmd::FeedbackUndo { id } => Ok(serde_json::json!({"undone": db.feedback_undo(id)?})),
        Cmd::LessonsKey => Ok(serde_json::json!({
            "public_key": nexus_catdb::lesson_bundle::public_key_hex(&key_dir(&cli.db))?
        })),
        Cmd::LessonsExport { tool, limit } => enc(serde_json::to_value(db.lessons_export_bundle(
            &key_dir(&cli.db),
            tool.as_deref(),
            limit,
            now_secs(),
        )?)),
        Cmd::LessonsImport { file, trust } => {
            let raw = read_capped(
                &file,
                2 * nexus_catdb::lesson_bundle::MAX_BUNDLE_BYTES as u64 + 4096,
            )?;
            // SECURITY: strict envelope (unknown fields refused) before any signature work (CWE-20).
            let b: nexus_catdb::lesson_bundle::SignedLessonBundle =
                serde_json::from_slice(&raw).map_err(|_| CatDbError("bad_bundle"))?;
            enc(serde_json::to_value(db.lessons_import_bundle(
                &b,
                &trust,
                Some(&key_dir(&cli.db)),
                now_secs(),
                &nexus_catdb::lessons::LessonLimits::default(),
            )?))
        }
        Cmd::Mcp {
            allow_write,
            similar_hints,
        } => {
            let o = nexus_catdb::mcp::McpOptions {
                allow_write,
                similar_hints,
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
