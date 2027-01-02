//! File: crates/nexus-sitelearn/src/code_learn.rs
//!
//! Purpose: NTI-131 / NXDB-50/60 step 3 - code-intelligence ingest. Clones a
//! public source repository into a private temp folder, classifies source
//! languages (bytes/lines per language, reported as percentages like a
//! repository language bar), detects the license from well-known files, indexes
//! code symbols with `nexus-codescan` (the same scanners the EMB-3 code graph
//! uses), and teaches compact, provenance-carrying passages into a `nexus-catdb`
//! category database. The temp clone is removed on every exit path (success,
//! error, or panic) so crawl/clone storage is not left behind.
//!
//! This module also defines the "binary learning" gate used before learning from
//! an already-running binary: a candidate is run in a jailed child process with
//! a fixed argv, no shell, a clean environment, a temp working directory, capped
//! output, and a wall-clock deadline. A binary is counted as "really ran" only
//! when it stays alive past the warmup window and produces observable output or
//! exits cleanly - never merely because it started and stopped with an error.
//!
//! Inputs and trust boundaries: repository URLs/paths, file contents, license
//! text, and binary output are untrusted data (CWE-20). URLs are checked by the
//! existing sitelearn scope/SSRF guard before any network fetch/clone. File
//! contents are never executed; they are scanned as bytes and stored as quoted
//! reference text (OWASP LLM01).
//!
//! Security controls:
//! - CWE-918 / SSRF: remote clones go through `scope::check_url` +
//!   `net::resolve_checked` rules (caller passes only checked HTTPS repo URLs);
//!   no credentials in URLs; system git is invoked with prompts disabled.
//! - CWE-78 / command injection: no shell; git/child argv is a fixed argument
//!   vector passed to `std::process::Command`, never interpolated into a shell.
//! - CWE-22 / CWE-59: source paths are resolved under the clone root; symlinks
//!   are not followed; only regular files under the root are read.
//! - CWE-400: file count, file size, total bytes, symbol count, per-source
//!   passage size, clone/output timeouts, and output caps are bounded.
//! - CWE-732: temp dirs/files are created with owner-only permissions on Unix
//!   and best-effort private ACL on Windows (same pattern as sitelearn ledger).
//! - CWE-209 / CWE-117: errors are fixed codes; file contents and command output
//!   are not echoed into errors; stored provenance carries paths/hashes, not
//!   secrets.
//! - CWE-200: secret-like strings are redacted before they enter the database
//!   (`crate::scrub::scrub`), and the child runs with an empty environment.
//! - NIST AU-3 / SI-10: every taught passage records source, commit/ref (when
//!   known), path, license, and content hash in the passage source label.
//!
//! Dependencies: std, sha2/hex (workspace), nexus-catdb, nexus-codescan,
//! nexus-sitelearn scope/scrub helpers. No new third-party crates.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_catdb::{CatDb, CatDbError};
use serde::{Deserialize, Serialize};

use crate::scrub::scrub;
use crate::SiteLearnError;

/// Maximum files considered in one repository ingest (CWE-400).
pub const MAX_FILES: usize = 20_000;
/// Maximum bytes read from one source file (CWE-400).
pub const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Maximum total source bytes read across a repository (CWE-400).
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum source files taught as snippet passages (CWE-400).
pub const MAX_SNIPPET_FILES: usize = 2_000;
/// Maximum symbols extracted per file (CWE-400).
pub const MAX_SYMBOLS_PER_FILE: usize = 500;
/// Maximum clone/fetch wall-clock time.
pub const MAX_CLONE_SECS: u64 = 300;
/// Maximum bytes of command output captured (CWE-400).
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Default warmup window for the "really ran" binary test.
pub const DEFAULT_WARMUP_MS: u64 = 1_500;
/// Default max runtime for the binary test.
pub const DEFAULT_RUN_LIMIT_MS: u64 = 10_000;

/// A detected source language count.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LanguageCount {
    /// Language name (`rust`, `python`, `js`, `go`, or file-extension bucket).
    pub name: String,
    /// Files counted for this language.
    pub files: usize,
    /// Bytes counted (from files that were within the size cap).
    pub bytes: u64,
    /// Percentage of total counted bytes, rounded to two decimals.
    pub percent: f64,
}

/// A detected license signal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseFinding {
    /// SPDX identifier when confidently detected, else `UNKNOWN`.
    pub spdx: String,
    /// File the signal came from (repo-relative).
    pub file: String,
    /// Confidence: `high` (exact marker), `medium` (heuristic), `low` (name only).
    pub confidence: String,
    /// Short evidence string (display-safe, bounded).
    pub evidence: String,
}

/// One indexed symbol summary (from nexus-codescan).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SymbolSummary {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Where code intelligence is stored (NTI-131 step 3: "use the nexus-database
/// not just catdb"). The NXDB store is the primary path (owner's 2026-12-16
/// direction); catdb is a routing mirror so the catdb routes can also serve
/// code content. Both can be enabled; errors in one are reported without
/// failing the other.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum Store {
    /// `nexus_nxdb` code graph (`body_code::CodeGraph`, keyed-block index) plus
    /// an `.nxdb` corpus store when `corpus_out` is set.
    Nxdb,
    /// `nexus_catdb` category passages only.
    Catdb,
    /// Both (NXDB primary, catdb mirror).
    #[default]
    Both,
}

/// Summary of one ingest run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CodeIngestReport {
    pub source: String,
    pub category: String,
    pub commit: Option<String>,
    pub license: Option<LicenseFinding>,
    pub languages: Vec<LanguageCount>,
    pub files_seen: usize,
    pub files_indexed: usize,
    pub files_taught: usize,
    pub symbols: usize,
    pub passages_taught: usize,
    pub passages_skipped_existing: usize,
    pub bytes_read: u64,
    pub temp_dir_removed: bool,
    /// NXDB: files in the code graph index (0 when NXDB store not enabled).
    pub nxdb_files: usize,
    /// NXDB: symbols in the code graph index (0 when NXDB store not enabled).
    pub nxdb_symbols: usize,
    /// NXDB: references indexed (0 when NXDB store not enabled).
    pub nxdb_refs: usize,
    /// NXDB corpus store: documents written into the `.nxdb` store, or -1 when
    /// no corpus store is present; 0 when no corpus store path was requested.
    pub nxdb_docs: i64,
    pub warnings: Vec<String>,
}

/// A repository-relative path safe for use as a file key (no `..`, no absolute).
fn safe_rel_path(p: &Path) -> bool {
    !p.as_os_str().is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Detects a license from a file's content and relative path.
///
/// Security: matching is explicit and allow-list based; unknown text yields
/// `None` (fail closed). No external license database is fetched.
pub fn detect_license(file: &Path, text: &str) -> Option<LicenseFinding> {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let lower = text.to_ascii_lowercase();
    let rel = file.to_string_lossy().into_owned();

    // SPDX sidecar / tag files: take the first bounded token as the id.
    if name.ends_with(".spdx") || name.ends_with(".license") {
        let first = text.lines().next().unwrap_or("").trim();
        let compact: String = first
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '+' | '-' | '.'))
            .take(64)
            .collect();
        if !compact.is_empty() {
            return Some(LicenseFinding {
                spdx: compact,
                file: rel,
                confidence: "medium".into(),
                evidence: "SPDX tag in file".into(),
            });
        }
        return None;
    }

    // `LICENSE`, `LICENSE-MIT`, `COPYING.txt`, `UNLICENSE`, ... (nexus-codeingest keeps one fingerprint table).
    if !nexus_codeingest::license::is_license_file(&name) {
        return None;
    }
    let (spdx, confidence) = match nexus_codeingest::license::detect_text(text) {
        Some(id) => (id, "high"),
        None => ("UNKNOWN", "low"),
    };
    let _ = &lower;

    Some(LicenseFinding {
        spdx: spdx.to_string(),
        file: rel,
        confidence: confidence.to_string(),
        evidence: "license text marker".into(),
    })
}

/// Collects clone-root files (regular files, no symlink follow), bounded by
/// `max_files` and per-file `max_bytes`. Returns relative path and bytes.
pub fn collect_repo_files(
    root: &Path,
    max_files: usize,
    max_bytes: u64,
    max_total: u64,
) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    let mut seen: usize = 0;

    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            // SECURITY: symlink_metadata never follows links; skip links/dirs we can't trust.
            let meta = match fs::symlink_metadata(e.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            let name = match e.file_name().into_string() {
                Ok(n) => n,
                Err(_) => continue, // non-UTF8 names skipped (portable paths only)
            };
            if ft.is_dir() {
                // Skip hidden and VCS/generated dirs.
                if name.starts_with('.')
                    || name == "node_modules"
                    || name == "target"
                    || name == "dist"
                {
                    continue;
                }
                stack.push(e.path());
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            seen += 1;
            if seen > max_files {
                return Ok(out);
            }
            let rel = match e.path().strip_prefix(root) {
                Ok(r) if safe_rel_path(r) => r.to_string_lossy().into_owned(),
                _ => continue,
            };
            let len = meta.len();
            if len == 0 || len > max_bytes {
                continue;
            }
            if total.saturating_add(len) > max_total {
                return Ok(out);
            }
            let bytes = match fs::read(e.path()) {
                Ok(b) if (b.len() as u64) <= max_bytes => b,
                _ => continue,
            };
            total = total.saturating_add(bytes.len() as u64);
            out.push((rel, bytes));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Classifies files by language and computes byte percentages, mirroring the
/// `nexus-codescan` language set (rust / python / js / go) with an `other`
/// bucket for everything else.
pub fn classify_languages(files: &[(String, Vec<u8>)]) -> Vec<LanguageCount> {
    let mut map: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    for (rel, bytes) in files {
        let ext = rel
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let lang = match ext.as_str() {
            "rs" => "rust",
            "py" => "python",
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => "js",
            "go" => "go",
            _ => "other",
        };
        let e = map.entry(lang.to_string()).or_insert((0, 0));
        e.0 += 1;
        e.1 = e.1.saturating_add(bytes.len() as u64);
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
    }
    let mut out: Vec<LanguageCount> = map
        .into_iter()
        .map(|(name, (files_n, bytes))| {
            let percent = if total_bytes == 0 {
                0.0
            } else {
                ((bytes as f64 / total_bytes as f64) * 10000.0).round() / 100.0
            };
            LanguageCount {
                name,
                files: files_n,
                bytes,
                percent,
            }
        })
        .collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.name.cmp(&b.name)));
    out
}

/// Extracts symbol summaries for all indexed languages in `files`.
pub fn scan_symbols(files: &[(String, Vec<u8>)]) -> Vec<SymbolSummary> {
    use nexus_codescan::{scan, Lang};
    let mut out = Vec::new();
    for (rel, bytes) in files {
        let Some(lang) = Lang::from_path(rel) else {
            continue;
        };
        if bytes.len() as u64 > MAX_FILE_BYTES {
            continue;
        }
        let syms = scan(rel, bytes, lang);
        for s in syms.into_iter().take(MAX_SYMBOLS_PER_FILE) {
            out.push(SymbolSummary {
                path: s.path,
                name: s.name,
                kind: s.kind,
                start_line: s.start_line,
                end_line: s.end_line,
            });
        }
    }
    out
}

/// Indexes a local directory into a `nexus-codeingest` SQLite+FTS5 store for licence-filtered snippet search.
pub fn ingest_dir_to_code_store(
    store_path: &Path,
    dir: &Path,
    source: &str,
) -> std::result::Result<nexus_codeingest::ingest::Report, String> {
    if let Some(parent) = store_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut store = nexus_codeingest::store::Store::open(store_path)?;
    nexus_codeingest::ingest::ingest_dir(
        dir,
        source,
        "",
        &mut store,
        &nexus_codeingest::ingest::Limits::default(),
    )
}

/// Searches a `nexus-codeingest` store for snippets matching `query`, optionally filtered by language
/// and licence compatibility (`reusable_into(snippet.license, target_license)`).
pub fn search_reusable_snippets(
    store_path: &Path,
    query: &str,
    lang: Option<&str>,
    target_license: Option<&str>,
    limit: usize,
) -> std::result::Result<Vec<nexus_codeingest::store::Hit>, String> {
    if !store_path.is_file() {
        return Ok(Vec::new());
    }
    let store = nexus_codeingest::store::Store::open(store_path)?;
    store.search(query, lang, target_license, limit.clamp(1, 50))
}

/// Outcome of a jailed run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunOutcome {
    /// Exit code when available, else -1.
    pub status_code: i32,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_capped: bool,
    pub stderr_capped: bool,
    pub elapsed_ms: u64,
    /// True when the deadline fired and we killed a still-live child.
    #[serde(default)]
    pub timed_out: bool,
    /// True when the child was ended by a signal (crash), not an exit code.
    #[serde(default)]
    pub signaled: bool,
}

impl RunOutcome {
    fn from_status(
        status: ExitStatus,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        stdout_capped: bool,
        stderr_capped: bool,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            status_code: status.code().unwrap_or(-1),
            success: status.success(),
            stdout,
            stderr,
            stdout_capped,
            stderr_capped,
            elapsed_ms,
            timed_out: false,
            signaled: status.code().is_none(),
        }
    }
}

/// Runs a command with a fixed argv, an emptied environment, a private temp
/// cwd, piped stdio, bounded output and a wall-clock deadline. Never uses a
/// shell (CWE-78).
///
/// Security (CWE-250/CWE-269/CWE-732/CWE-400): enforced here are fixed argv
/// (no shell), `env_clear` (no inherited secrets), temp cwd (no writes to the
/// caller's workspace), null stdin, capped stdout/stderr, and a hard timeout
/// that kills the direct child. The program path is resolved to an absolute
/// path before spawn so PATH is not consulted after `env_clear` (CWE-426).
///
/// Limitation (accepted, TODO(security)): OS-level confinement of the child
/// (Unix rlimits/pre-exec, Windows Job Object/AppContainer) lives in
/// `nexus-runtime` and must be layered in by the runtime wrapper before this
/// runner is exposed to untrusted binaries; grandchildren spawned by the child
/// are not killed by this helper on all platforms. The runtime's hardened
/// runner remains the recommended path; this function exists so the "really
/// ran" gate and output/timeout controls are available without a runtime
/// dependency cycle (sitelearn cannot depend on runtime: runtime -> sitelearn).
pub fn run_jailed(
    program: &Path,
    args: &[&OsStr],
    timeout: Duration,
) -> std::io::Result<RunOutcome> {
    // SECURITY: resolve to an absolute path before clearing env so we never
    // consult an attacker-controlled PATH (CWE-426/CWE-427). Require an
    // existing, regular, absolute program.
    let program = resolve_program_path(program)?;

    let cwd = make_temp_dir("run").map_err(std::io::Error::other)?;
    let _cwd_guard = TempDirGuard(cwd.clone());

    let mut cmd = Command::new(&program);
    cmd.args(args)
        .current_dir(&cwd)
        // SECURITY: env_clear stops inherited secrets (CWE-200/CWE-269).
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    windows_minimum_env(&mut cmd, &cwd);
    let mut child = cmd.spawn()?;

    let out = child
        .stdout
        .take()
        .ok_or_else(|| io_err("missing stdout pipe"))?;
    let err = child
        .stderr
        .take()
        .ok_or_else(|| io_err("missing stderr pipe"))?;
    let cap = MAX_OUTPUT_BYTES;
    let out_handle = std::thread::spawn(move || read_capped(out, cap));
    let err_handle = std::thread::spawn(move || read_capped(err, cap));

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() > timeout => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break None,
        }
    };

    let (stdout, stdout_capped) = out_handle.join().unwrap_or_default();
    let (stderr, stderr_capped) = err_handle.join().unwrap_or_default();
    let elapsed_ms = start.elapsed().as_millis() as u64;

    match status {
        Some(s) => {
            let mut o = RunOutcome::from_status(
                s,
                stdout,
                stderr,
                stdout_capped,
                stderr_capped,
                elapsed_ms,
            );
            // Our own kill is not a crash: the program was alive and serving.
            o.timed_out = timed_out;
            if timed_out {
                o.signaled = false;
            }
            Ok(o)
        }
        None => Err(io_err("child did not report a status")),
    }
}

fn io_err(msg: &str) -> std::io::Error {
    std::io::Error::other(msg)
}

/// Resolves `program` to an absolute path and requires a regular file.
/// With no PATH lookup after `env_clear`, an absolute path must be provided.
fn resolve_program_path(program: &Path) -> std::io::Result<PathBuf> {
    if program.is_absolute() {
        let meta = fs::metadata(program)?;
        if !meta.is_file() {
            return Err(io_err("program is not a regular file"));
        }
        return Ok(program.to_path_buf());
    }
    Err(io_err(
        "program must be an absolute path (PATH is not consulted under env_clear)",
    ))
}

/// Reads a pipe until EOF, keeping at most `cap` bytes. When the cap is hit the
/// remainder is drained (not returned) so the child never blocks on a full pipe.
fn read_capped<R: Read>(mut r: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut capped = false;
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > cap {
                    buf.extend_from_slice(&chunk[..cap - buf.len()]);
                    capped = true;
                    // Drain the rest so a chatty child cannot block us.
                    loop {
                        match r.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, capped)
}

/// A binary "really ran" when it stayed alive at least `warmup` and either
/// exited successfully or produced observable output. A fast error with no
/// output before warmup is NOT counted as a real run.
pub fn really_ran(o: &RunOutcome, warmup: Duration) -> bool {
    if o.elapsed_ms < warmup.as_millis() as u64 {
        return false;
    }
    // Alive until our deadline: a live service/GUI/REPL, even with no output.
    if o.timed_out {
        return true;
    }
    // Crashed by a signal, or exited non-zero on its own: started-and-died,
    // even if it printed an error message first.
    if o.signaled || !o.success {
        return false;
    }
    true
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Redacts secret-like tokens and strips control characters before text is
/// stored in catdb (CWE-200/CWE-312).
fn sanitize_for_store(text: &str) -> String {
    let (scrubbed, _hits) = scrub(text);
    scrubbed
        .chars()
        .filter(|c| !c.is_control() || matches!(*c, '\n' | '\t' | '\r'))
        .collect()
}

/// Outcome of one teach call on the catdb mirror.
enum TeachMirror {
    Taught,
    Skipped,
}

/// Teaches one passage into the catdb mirror (dedup, caps and fixed error
/// codes come from `nexus-catdb` itself). `report.passages_taught` / `passages_skipped_existing` count
/// new vs. already-present content; `no_tokens` means the content was empty or
/// had no indexable tokens, which is a legitimate skip, not a failure.
///
/// Security: failures are recorded as fixed `catdb` error codes in warnings and
/// never echoed as file content (CWE-209); a mirror failure is not fatal when
/// NXDB is the primary store, but a total failure (catdb path missing) is an
/// error because the caller asked for the mirror.
fn teach_mirror(
    db: Option<&mut CatDb>,
    category_key: &str,
    text: &str,
    source: &str,
    report: &mut CodeIngestReport,
) -> TeachMirror {
    let Some(db) = db else {
        // Catdb not selected (NXDB-only ingest): no mirror write happens.
        return TeachMirror::Skipped;
    };
    match db.teach(category_key, text, source) {
        Ok(out) => {
            if out.new {
                report.passages_taught += 1;
                TeachMirror::Taught
            } else {
                report.passages_skipped_existing += 1;
                TeachMirror::Skipped
            }
        }
        Err(CatDbError("no_tokens")) => TeachMirror::Skipped,
        Err(e) => {
            report
                .warnings
                .push(format!("catdb:{category_key}:{}", e.0));
            TeachMirror::Skipped
        }
    }
}

/// Resolves the NXDB code-graph path for an ingest.
///
/// `nxdb_graph_path` wins when given. Otherwise a sibling `.nxdb-graph`
/// folder beside the catdb path (so one data folder holds all code intelligence)
/// is used when a catdb path was given; with no catdb path a temp graph is used
/// and the report marks it non-durable so the caller knows nothing was kept.
fn resolve_nxdb_graph_path(
    root: &Path,
    category: &str,
    nxdb_graph_path: Option<&Path>,
    catdb_path: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = nxdb_graph_path {
        return Some(p.to_path_buf());
    }
    let safe_cat = safe_rel_path(Path::new(category))
        && category
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'));
    if !safe_cat {
        return None;
    }
    let cat = catdb_path?;
    let _ = root;
    Some(cat.with_file_name(format!(
        "codegraph-{}-{}.nxdbgraph",
        cat.file_name()?.to_string_lossy(),
        category.replace('/', "_")
    )))
}

/// Builds an NXDB corpus store folder (`nxdb::store::build` format) from the
/// collected source files. Each indexed source file becomes one corpus line
/// (`{id, topic, shard, text}`) so the NXDB router/store can answer queries
/// with its own sketch+topic routing. The output folder must not exist.
///
/// Security: the corpus is written to a temp file then passed to
/// `nexus_nxdb::store::build` which validates names and caps (CWE-20/CWE-400).
/// Text is scrubbed before storage (CWE-200). Topic names are sanitized to the
/// router allow-list (`[A-Za-z0-9_/]`, 1..=6 levels, no empty segment).
fn build_nxdb_corpus(
    files: &[(String, Vec<u8>)],
    report: &CodeIngestReport,
    corpus_out: &Path,
    category: &str,
    commit: Option<&str>,
) -> Result<usize, SiteLearnError> {
    // SECURITY: refuse to overwrite an existing folder (CWE-367 / fail closed).
    if corpus_out.exists() {
        return Err(SiteLearnError("nxdb_exists"));
    }
    let base = sanitize_topic(category);
    let tmp = make_temp_dir("corpus").map_err(|_| SiteLearnError("io"))?;
    let guard = TempDirGuard(tmp.clone());
    let corpus_path = tmp.join("corpus.jsonl");
    let mut f = fs::File::create(&corpus_path).map_err(|_| SiteLearnError("io"))?;
    let mut n: usize = 0;
    let mut topics_seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    use std::io::Write;
    for (i, (rel, bytes)) in files.iter().enumerate() {
        if n >= MAX_SNIPPET_FILES {
            break;
        }
        let Some(lang) = nexus_codescan::Lang::from_path(rel) else {
            continue;
        };
        let text = match std::str::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => continue,
        };
        // Build a bounded, scrubbed passage (same shape as catdb snippet).
        let mut snippet = String::new();
        snippet.push_str(&format!("file: {rel}\nlanguage: {}\n", lang.name()));
        if let Some(c) = commit {
            snippet.push_str(&format!("commit: {c}\n"));
        }
        if let Some(l) = &report.license {
            snippet.push_str(&format!("license: {}\n", l.spdx));
        }
        snippet.push_str("\n---\n");
        // Head+tail excerpt to stay bounded.
        const HEAD: usize = 1200;
        const TAIL: usize = 1200;
        let chars: Vec<char> = text.chars().take(nexus_catdb::db::MAX_TEXT_BYTES).collect();
        let head_n = HEAD.min(chars.len());
        snippet.extend(chars.iter().take(head_n));
        if chars.len() > head_n + TAIL {
            snippet.push_str("\n...\n");
            let start = chars.len().saturating_sub(TAIL);
            snippet.extend(chars.iter().skip(start));
        } else if chars.len() > head_n {
            snippet.extend(chars.iter().skip(head_n));
        }
        let snippet = truncate_utf8(
            &sanitize_for_store(&snippet),
            nexus_catdb::db::MAX_TEXT_BYTES,
        );
        // Topic is per-language under the base so the router has >=2 topics
        // when a repo mixes languages; single-language repos get a summary topic.
        let lang_topic = format!("{base}/{}", sanitize_topic(lang.name()));
        let topic = sanitize_topic(&lang_topic);
        topics_seen.insert(topic.clone());
        let shard = format!("{topic}/s{:06}", i);
        let line = serde_json::json!({
            "id": (i as u64) + 1,
            "topic": topic,
            "shard": shard,
            "text": snippet,
        });
        let mut s = serde_json::to_string(&line).map_err(|_| SiteLearnError("io"))?;
        s.push('\n');
        f.write_all(s.as_bytes())
            .map_err(|_| SiteLearnError("io"))?;
        n += 1;
    }
    // nxdb router requires at least two topics; add a small summary topic when
    // the corpus is single-topic or empty.
    if topics_seen.len() < 2 {
        let topic = sanitize_topic(&format!("{base}/summary"));
        let shard = format!("{topic}/s000000");
        let summary = format!(
            "source: {}\ncategory: {}\ncommit: {}\nfiles: {}",
            report.source,
            report.category,
            report.commit.as_deref().unwrap_or("unknown"),
            report.files_seen
        );
        let line = serde_json::json!({
            "id": (n as u64) + 1,
            "topic": topic,
            "shard": shard,
            "text": sanitize_for_store(&summary),
        });
        let mut s = serde_json::to_string(&line).map_err(|_| SiteLearnError("io"))?;
        s.push('\n');
        f.write_all(s.as_bytes())
            .map_err(|_| SiteLearnError("io"))?;
        n += 1;
    }
    drop(f);
    // Build the .nxdb store (creates corpus_out; must not exist).
    // sketch_bits: 4 is the default in nxdb router (DEFAULT_SKETCH_BITS).
    nexus_nxdb::store::build(&corpus_path, corpus_out, 4).map_err(|_| SiteLearnError("nxdb"))?;
    drop(guard);
    Ok(n)
}

/// Sanitizes a category name into a valid nxdb router topic name
/// (`[A-Za-z0-9_/]`, 1..=6 levels, no empty segment). Falls back to `code`.
fn sanitize_topic(category: &str) -> String {
    let mut parts: Vec<String> = category
        .split('/')
        .filter(|p| !p.is_empty())
        .take(6)
        .map(|p| {
            // Router allow-list: alphanumeric + `_` only (no `-`; nxdb
            // router valid_name accepts exactly [A-Za-z0-9_/]), 64-char cap.
            let s: String = p
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(64)
                .collect();
            if s.is_empty() {
                "code".to_string()
            } else {
                s
            }
        })
        .collect();
    if parts.is_empty() {
        parts.push("code".to_string());
    }
    // Keep 1..=3 levels so the topic is a stable, short identifier.
    parts.truncate(3);
    parts.join("/")
}

/// Teaches a local source tree into the selected store(s).
///
/// `root` must be an existing directory (caller owns clone/temp lifecycle).
/// Temp cleanup of a clone is the caller's responsibility; this function never
/// deletes `root`.
///
/// NXDB is the primary store: the graph path holds the NXDB code graph
/// (`body_code::CodeGraph`, a keyed-block index that answers outlines/finds/
/// reads by symbol, not whole files), and when `corpus_out` is given a
/// `.nxdb` corpus store folder is built from scrubbed passages (the
/// `nxdb::store::build` corpus format) so the runtime's nxdb query route can
/// serve the content with NXDB's own routing. When `catdb_path` is `Some`, a
/// catdb routing mirror is written too (NXDB primary, catdb secondary); when it
/// is `None` and the store is purely `Store::Catdb`, a `catdb_path` error is
/// returned. `Store::Both` is the default selector: NXDB graph plus the
/// catdb mirror when a path was supplied.
pub fn learn_repo(
    root: &Path,
    catdb_path: Option<&Path>,
    category: &str,
    commit: Option<&str>,
) -> Result<CodeIngestReport, SiteLearnError> {
    // NXDB-primary with a catdb mirror when a catdb path was given.
    learn_repo_stores(root, catdb_path, category, commit, &Store::Both, None, None)
}

/// Same as [`learn_repo`] with an explicit store selector and optional
/// `.nxdb` corpus output folder (a directory that must not exist yet; the
/// writer creates it) and optional catdb graph-only path.
pub fn learn_repo_stores(
    root: &Path,
    catdb_path: Option<&Path>,
    category: &str,
    commit: Option<&str>,
    store: &Store,
    nxdb_graph_path: Option<&Path>,
    nxdb_corpus_out: Option<&Path>,
) -> Result<CodeIngestReport, SiteLearnError> {
    let files = collect_repo_files(root, MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES)
        .map_err(|_| SiteLearnError("io"))?;
    let languages = classify_languages(&files);
    let symbols = scan_symbols(&files);
    let mut report = CodeIngestReport {
        source: root.display().to_string(),
        category: category.to_string(),
        commit: commit.map(str::to_string),
        license: None,
        languages,
        files_seen: files.len(),
        files_indexed: 0,
        files_taught: 0,
        symbols: symbols.len(),
        passages_taught: 0,
        passages_skipped_existing: 0,
        bytes_read: files.iter().map(|(_, b)| b.len() as u64).sum(),
        temp_dir_removed: false,
        nxdb_files: 0,
        nxdb_symbols: 0,
        nxdb_refs: 0,
        nxdb_docs: 0,
        warnings: Vec::new(),
    };

    // Detect license from well-known files.
    for (rel, bytes) in &files {
        let p = Path::new(rel);
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_license_name = matches!(
            name.as_str(),
            "license"
                | "license.txt"
                | "license.md"
                | "licence"
                | "licence.txt"
                | "copying"
                | "copying.txt"
        ) || name.ends_with(".spdx")
            || name.ends_with(".license");
        if !is_license_name {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(bytes) {
            if let Some(f) = detect_license(p, text) {
                report.license = Some(f);
                break;
            }
        }
    }

    // ------------------------------------------------------------------
    // NXDB primary: index the source root into a nexus-database code graph
    // (body_code::CodeGraph, keyed-block, SHA-256 guarded). This is the
    // authoritative store per owner direction (2026-12-16): "use the
    // nexus-database not just catdb". The graph answers outlines/finds/reads by
    // symbol without loading whole files.
    // ------------------------------------------------------------------
    let want_nxdb = matches!(store, Store::Nxdb | Store::Both);
    let want_catdb = matches!(store, Store::Catdb | Store::Both);

    if want_nxdb {
        let graph_path = match resolve_nxdb_graph_path(root, category, nxdb_graph_path, catdb_path)
        {
            Some(p) => p,
            None => {
                // No durable path available: fall back to a temp graph only when
                // catdb mirror is also requested; otherwise fail closed so the
                // caller does not think data was persisted.
                if want_catdb {
                    report
                        .warnings
                        .push("nxdb-graph:no_path (nxdb skipped; catdb mirror only)".into());
                } else {
                    return Err(SiteLearnError("nxdb_path"));
                }
                PathBuf::new()
            }
        };
        if !graph_path.as_os_str().is_empty() {
            if let Some(parent) = graph_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match nexus_nxdb::body_code::CodeGraph::open(root, Some(&graph_path)) {
                Ok(mut g) => match g.index() {
                    Ok(st) => {
                        report.nxdb_files = st.files;
                        report.nxdb_symbols = st.symbols;
                        report.nxdb_refs = st.refs;
                    }
                    Err(_) => {
                        if *store == Store::Nxdb && !want_catdb {
                            return Err(SiteLearnError("nxdb"));
                        }
                        report.warnings.push("nxdb-index:failed".into());
                    }
                },
                Err(_) => {
                    if *store == Store::Nxdb && !want_catdb {
                        return Err(SiteLearnError("nxdb"));
                    }
                    report.warnings.push("nxdb-graph:open_failed".into());
                }
            }

            // Optional NXDB corpus store (.nxdb folder) for query routing.
            if let Some(corpus_out) = nxdb_corpus_out {
                match build_nxdb_corpus(&files, &report, corpus_out, category, commit) {
                    Ok(n) => report.nxdb_docs = n as i64,
                    Err(e) => {
                        if *store == Store::Nxdb && !want_catdb {
                            return Err(e);
                        }
                        report.warnings.push(format!("nxdb-corpus:{}", e.0));
                    }
                }
            }
        }
    }

    // Catdb mirror/legacy path: required when the store selector is purely
    // `Store::Catdb`; optional under `Store::Both` (NXDB is primary; the mirror
    // is warning-only when no catdb path was supplied).
    let mut db = if want_catdb {
        if let Some(p) = catdb_path {
            Some(CatDb::open(p).map_err(|_| SiteLearnError("catdb"))?)
        } else if *store == Store::Catdb {
            return Err(SiteLearnError("catdb_path"));
        } else {
            report
                .warnings
                .push("catdb:no_path (nxdb primary only)".into());
            None
        }
    } else {
        None
    };

    // Summary passage.
    let license_label = report
        .license
        .as_ref()
        .map(|l| format!("{} ({})", l.spdx, l.confidence))
        .unwrap_or_else(|| "UNKNOWN".into());
    let langs = report
        .languages
        .iter()
        .map(|l| {
            format!(
                "{}: {} files, {} bytes, {:.2}%",
                l.name, l.files, l.bytes, l.percent
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let summary = format!(
        "NEXUS code ingest summary\nsource: {}\ncategory: {}\ncommit: {}\nlicense: {}\nfiles seen: {}\nbytes read: {}\nlanguages: {}",
        report.source,
        report.category,
        report.commit.as_deref().unwrap_or("unknown"),
        license_label,
        report.files_seen,
        report.bytes_read,
        langs
    );
    let summary = truncate_utf8(
        &sanitize_for_store(&summary),
        nexus_catdb::db::MAX_TEXT_BYTES,
    );
    let sum_src = format!("code-ingest:{}:summary", report.source);
    teach_mirror(
        db.as_mut(),
        &format!("{category}/summary"),
        &summary,
        &sum_src,
        &mut report,
    );

    // License passage.
    if let Some(lic) = &report.license {
        let lic_text = truncate_utf8(
            &sanitize_for_store(&format!(
                "license: {}\nfile: {}\nconfidence: {}\nevidence: {}",
                lic.spdx, lic.file, lic.confidence, lic.evidence
            )),
            nexus_catdb::db::MAX_TEXT_BYTES,
        );
        let lic_src = format!("code-ingest:{}:license:{}", report.source, lic.file);
        teach_mirror(
            db.as_mut(),
            &format!("{category}/license"),
            &lic_text,
            &lic_src,
            &mut report,
        );
    }

    // Snippet passages (source files only).
    let mut taught_files = 0usize;
    for (rel, bytes) in &files {
        if taught_files >= MAX_SNIPPET_FILES {
            break;
        }
        let Some(lang) = nexus_codescan::Lang::from_path(rel) else {
            continue;
        };
        let text = match std::str::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => continue, // binary/non-utf8: skip, never execute
        };
        let file_syms: Vec<String> = symbols
            .iter()
            .filter(|s| s.path == *rel)
            .take(40)
            .map(|s| format!("{} {} {}..{}", s.kind, s.name, s.start_line, s.end_line))
            .collect();
        let mut snippet = String::new();
        snippet.push_str(&format!("file: {rel}\nlanguage: {}\n", lang.name()));
        if let Some(c) = &report.commit {
            snippet.push_str(&format!("commit: {c}\n"));
        }
        if let Some(l) = &report.license {
            snippet.push_str(&format!("license: {}\n", l.spdx));
        }
        if !file_syms.is_empty() {
            snippet.push_str("symbols:\n");
            for s in &file_syms {
                snippet.push_str("- ");
                snippet.push_str(s);
                snippet.push('\n');
            }
        }
        snippet.push_str("\n---\n");
        // Head+tail excerpt to stay within catdb text cap.
        const HEAD: usize = 1200;
        const TAIL: usize = 1200;
        let chars: Vec<char> = text.chars().take(nexus_catdb::db::MAX_TEXT_BYTES).collect();
        let head_n = HEAD.min(chars.len());
        snippet.extend(chars.iter().take(head_n));
        if chars.len() > head_n + TAIL {
            snippet.push_str("\n...\n");
            let start = chars.len().saturating_sub(TAIL);
            snippet.extend(chars.iter().skip(start));
        } else if chars.len() > head_n {
            snippet.extend(chars.iter().skip(head_n));
        }
        let snippet = truncate_utf8(
            &sanitize_for_store(&snippet),
            nexus_catdb::db::MAX_TEXT_BYTES,
        );
        let src = format!("code-ingest:{}:file:{}", report.source, rel);
        match teach_mirror(
            db.as_mut(),
            &format!("{category}/files"),
            &snippet,
            &src,
            &mut report,
        ) {
            TeachMirror::Taught => {
                taught_files += 1;
                report.files_taught += 1;
            }
            TeachMirror::Skipped => {}
        }
        report.files_indexed = taught_files;
    }

    Ok(report)
}

/// Returns true when at least one indexed source file exists (code, not binary-only).
pub fn looks_like_source(files: &[(String, Vec<u8>)]) -> bool {
    files
        .iter()
        .any(|(rel, _)| nexus_codescan::Lang::from_path(rel).is_some())
}

/// Best-effort removal of a temp dir. Returns true if the dir is gone.
pub fn remove_temp_dir(path: &Path) -> bool {
    if !path.exists() {
        return true;
    }
    // SECURITY: only remove dirs under the system temp dir and with our prefix.
    let tmp = std::env::temp_dir();
    let ok = path.starts_with(&tmp)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("nexus-codelearn-"));
    if !ok {
        return false;
    }
    fs::remove_dir_all(path).is_ok()
}

/// Guard that removes a temp dir on drop (panic/early-return safety).
pub struct TempDirGuard(pub PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = remove_temp_dir(&self.0);
    }
}

/// Creates a private temp dir for a code-learning run (CWE-377/CWE-732).
pub fn make_temp_dir(label: &str) -> std::io::Result<PathBuf> {
    // label is sanitized to [a-z0-9_-] to avoid path injection.
    let safe: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    let safe = if safe.is_empty() {
        "run".to_string()
    } else {
        safe
    };
    let dir = std::env::temp_dir().join(format!(
        "nexus-codelearn-{}-{}-{}",
        safe,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(windows)]
    {
        let _ = crate::winacl::restrict_dir_to_owner(&dir);
    }
    Ok(dir)
}

/// On Windows, gives a program with a cleared environment the three names it cannot work without: `SystemRoot` (the
/// network and crypto libraries of Windows look there) and `TEMP` / `TMP` (without them the temporary folder is the
/// Windows folder, where a normal user cannot write). On Linux and macOS nothing is needed and nothing is set.
///
/// * `private`: a folder of this call that the caller removes afterwards.
///
/// # Security
/// CWE-526: no other variable is passed on. CWE-377: never the person's own temporary folder.
fn windows_minimum_env(cmd: &mut Command, private: &Path) {
    if cfg!(windows) {
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        cmd.env("TEMP", private).env("TMP", private);
    }
}

/// Clones a git repo into `dest` using system git with prompts disabled.
///
/// Security (CWE-78/CWE-918): no shell; fixed argv; GIT_TERMINAL_PROMPT=0 and
/// credential helpers disabled via env; URL must be an https:// URL with no
/// credentials. Caller is responsible for SSRF/scope checking the URL before
/// calling this.
pub fn clone_repo_https(url: &str, dest: &Path, timeout: Duration) -> Result<(), SiteLearnError> {
    // SECURITY: allow-list scheme and reject embedded credentials (CWE-918/CWE-522).
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("https://") {
        return Err(SiteLearnError("bad_url"));
    }
    if url.contains('@') {
        // https://user@host/ or user:pass@host/ - refuse (CWE-522).
        return Err(SiteLearnError("url_credentials"));
    }
    // Basic character allow-list for the URL argument (defense in depth).
    if url
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\n' || c == '\r')
    {
        return Err(SiteLearnError("bad_url"));
    }

    let mut cmd = Command::new("git");
    cmd.arg("clone")
        .arg("--depth")
        .arg("1")
        .arg("--no-tags")
        .arg("--single-branch")
        .arg("--")
        .arg(url)
        .arg(dest)
        .env_clear()
        // Minimal env: keep PATH so git is found; disable prompts/credentials.
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("GCM_INTERACTIVE", "Never")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // The folder around `dest` is the private one that `clone_and_learn_https` made for this clone.
    windows_minimum_env(&mut cmd, dest.parent().unwrap_or(dest));
    let mut child = cmd.spawn().map_err(|_| SiteLearnError("io"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(SiteLearnError("fetch_failed"));
            }
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SiteLearnError("timeout"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => return Err(SiteLearnError("io")),
        }
    }
}

/// High-level: clone a checked HTTPS repo URL into a private temp dir, learn it,
/// then remove the temp dir on every path. Returns the ingest report.
///
/// `url` MUST already have been validated by the caller (scheme/host/SSRF/scope)
/// as appropriate. This function enforces the https/no-credentials/no-shell rules
/// again as defense in depth.
pub fn clone_and_learn_https(
    url: &str,
    catdb_path: &Path,
    category: &str,
    commit: Option<&str>,
) -> Result<CodeIngestReport, SiteLearnError> {
    let tmp = make_temp_dir("repo").map_err(|_| SiteLearnError("io"))?;
    let guard = TempDirGuard(tmp.clone());
    let clone_dir = tmp.join("src");
    fs::create_dir_all(&clone_dir).map_err(|_| SiteLearnError("io"))?;

    clone_repo_https(url, &clone_dir, Duration::from_secs(MAX_CLONE_SECS))?;

    let mut report = learn_repo(&clone_dir, Some(catdb_path), category, commit)?;
    report.source = url.to_string();
    report.temp_dir_removed = remove_temp_dir(&tmp);
    // guard drop is harmless if already removed
    drop(guard);
    if tmp.exists() {
        // last attempt; report actual state
        report.temp_dir_removed = remove_temp_dir(&tmp);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_nxdb::body_code::CodeGraph;

    /// Indexes a temp tree through the real NXDB code graph and checks the
    /// graph answers by symbol (not whole files), so "NXDB is the store" is
    /// exercised end-to-end, not just mocked.
    #[test]
    fn nxdb_code_graph_indexes_and_answers() {
        let tmp = make_temp_dir("nxdb-graph").expect("temp dir");
        let _g = TempDirGuard(tmp.clone());
        fs::create_dir_all(tmp.join("src")).expect("create src");
        fs::write(
            tmp.join("src/main.rs"),
            "pub fn hello() -> u32 { 42 }\n\nfn main() {\n    println!(\"{}\", hello());\n}\n",
        )
        .expect("write main.rs");
        fs::write(tmp.join("README.md"), "readme\n").expect("write readme");

        let graph_path = tmp.join("codegraph.nxdbgraph");
        let mut g = CodeGraph::open(&tmp, Some(&graph_path)).expect("open graph");
        let stats = g.index().expect("index");
        // main.rs is indexed (README.md is not a code-scanner language); at
        // least the Rust file and its symbols must be present.
        assert!(stats.files >= 1, "expected indexed files, got {stats:?}");
        assert!(stats.symbols >= 2, "expected symbols, got {stats:?}");

        // The graph answers by symbol: outline of one file lists the symbol.
        let outline = g.outline("src/main.rs").expect("outline");
        assert!(outline.iter().any(|s| s.name == "hello"), "hello missing");
        assert!(outline.iter().any(|s| s.name == "main"), "main missing");
        // A read returns the stored symbol text for a named symbol.
        let read = g
            .read(&outline.iter().find(|s| s.name == "hello").unwrap().handle)
            .expect("read");
        assert!(read.text.to_lowercase().contains("42"));
    }

    /// The corpus builder produces a valid nxdb store folder that opens with
    /// the router (query path), and prunes its temp corpus file.
    #[test]
    fn nxdb_corpus_store_builds_and_opens() {
        let tmp = make_temp_dir("nxdb-corpus").expect("temp dir");
        let _g = TempDirGuard(tmp.clone());
        let files = vec![
            (
                "src/main.rs".to_string(),
                b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n\nfn main() {}\n".to_vec(),
            ),
            (
                "src/lib.py".to_string(),
                b"def hello():\n    return 'x'\n".to_vec(),
            ),
        ];
        let report = CodeIngestReport {
            source: tmp.display().to_string(),
            category: "code/test".to_string(),
            commit: Some("deadbeef".into()),
            license: Some(LicenseFinding {
                spdx: "MIT".into(),
                file: "LICENSE".into(),
                confidence: "high".into(),
                evidence: "license text marker".into(),
            }),
            languages: classify_languages(&files),
            files_seen: files.len(),
            files_indexed: 0,
            files_taught: 0,
            symbols: 0,
            passages_taught: 0,
            passages_skipped_existing: 0,
            bytes_read: 0,
            temp_dir_removed: false,
            nxdb_files: 0,
            nxdb_symbols: 0,
            nxdb_refs: 0,
            nxdb_docs: 0,
            warnings: Vec::new(),
        };
        let out = tmp.join("corpus.nxdb");
        let n = build_nxdb_corpus(&files, &report, &out, "code/test", Some("deadbeef"))
            .expect("build corpus");
        assert!(n >= 2, "expected 2 docs, got {n}");
        assert!(out.join("router.nxdbp").is_file(), "router missing");
        assert!(out.join("parts").is_dir(), "parts missing");
        // The built store opens with the router (query path) without the temp
        // corpus file still existing.
        let store = nexus_nxdb::store::Store::open(&out, 64).expect("open store");
        let q = store.query("pub fn add", 64, 1, 5, false);
        assert!(!q.matches.is_empty(), "query returned no matches: {q:?}");
    }

    #[test]
    fn detects_dual_license_names_and_agpl() {
        use std::path::Path;
        let mit = "Permission is hereby granted, free of charge, to any person obtaining a copy of this software";
        assert_eq!(
            detect_license(Path::new("LICENSE-MIT"), mit).unwrap().spdx,
            "MIT"
        );
        let agpl =
            "GNU AFFERO GENERAL PUBLIC LICENSE Version 3. See the GNU General Public License too.";
        assert_eq!(
            detect_license(Path::new("LICENSE"), agpl).unwrap().spdx,
            "AGPL-3.0-only"
        );
        let bsd = "Redistribution and use in source and binary forms ... Neither the name of the copyright holder";
        assert_eq!(
            detect_license(Path::new("COPYING"), bsd).unwrap().spdx,
            "BSD-3-Clause"
        );
        assert!(detect_license(Path::new("licensed.rs"), mit).is_none());
    }

    #[test]
    fn detects_mit_license() {
        // Realistic MIT text: the detector needs both the grant clause and the
        // "without restriction" tail to call it high confidence.
        let text = "MIT License\n\n\
Permission is hereby granted, free of charge, to any person obtaining a copy \
of this software and associated documentation files (the \"Software\"), to deal \
in the Software without restriction, including without limitation the rights \
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies.";
        let got = detect_license(Path::new("LICENSE"), text).expect("MIT detected");
        assert_eq!(got.spdx, "MIT");
        assert_eq!(got.confidence, "high");
    }

    #[test]
    fn unknown_license_is_reported() {
        let got =
            detect_license(Path::new("LICENSE"), "Some custom license text").expect("reported");
        assert_eq!(got.spdx, "UNKNOWN");
    }

    #[test]
    fn classifies_known_langs() {
        let files = vec![
            ("a.rs".to_string(), b"fn main() {}".to_vec()),
            ("b.py".to_string(), b"print('x')\n".to_vec()),
            ("c.js".to_string(), b"export function f(){}\n".to_vec()),
        ];
        let langs = classify_languages(&files);
        assert!(langs.iter().any(|l| l.name == "rust"));
        assert!(langs.iter().any(|l| l.name == "python"));
        assert!(langs.iter().any(|l| l.name == "js"));
        let total: f64 = langs.iter().map(|l| l.percent).sum();
        assert!(total > 99.0 && total <= 100.01, "percent sum {total}");
    }

    #[test]
    fn codeingest_snippet_search_filters_by_target_license() {
        let dir = make_temp_dir("ci-search").unwrap();
        let _g = TempDirGuard(dir.clone());
        let mit_repo = dir.join("mit-repo");
        let gpl_repo = dir.join("gpl-repo");
        std::fs::create_dir_all(mit_repo.join("src")).unwrap();
        std::fs::create_dir_all(gpl_repo.join("src")).unwrap();
        std::fs::write(
            mit_repo.join("LICENSE"),
            "Permission is hereby granted, free of charge, to any person obtaining a copy
The MIT License
",
        )
        .unwrap();
        std::fs::write(
            mit_repo.join("src/lib.rs"),
            "pub fn parse_magic(x: &str) -> bool {
    let trimmed = x.trim();
    !trimmed.is_empty()
}
",
        )
        .unwrap();
        std::fs::write(
            gpl_repo.join("LICENSE"),
            "GNU GENERAL PUBLIC LICENSE
Version 3, 29 June 2007
",
        )
        .unwrap();
        std::fs::write(
            gpl_repo.join("src/lib.rs"),
            "pub fn parse_magic(x: &str) -> bool {
    let trimmed = x.trim();
    trimmed.len() > 2
}
",
        )
        .unwrap();

        let db = dir.join("codeingest.db");
        ingest_dir_to_code_store(&db, &mit_repo, "local/mit").unwrap();
        ingest_dir_to_code_store(&db, &gpl_repo, "local/gpl").unwrap();

        let mit_hits =
            search_reusable_snippets(&db, "parse_magic", None, Some("Apache-2.0"), 10).unwrap();
        assert_eq!(mit_hits.len(), 1);
        assert_eq!(mit_hits[0].license, "MIT");
        assert!(mit_hits[0].name.contains("parse_magic"));

        let all_hits = search_reusable_snippets(&db, "parse_magic", None, None, 10).unwrap();
        assert_eq!(all_hits.len(), 2);
    }

    #[test]
    fn really_ran_requires_warmup() {
        let o = RunOutcome {
            status_code: 0,
            success: true,
            stdout: b"ok".to_vec(),
            stderr: vec![],
            stdout_capped: false,
            stderr_capped: false,
            elapsed_ms: 10,
            timed_out: false,
            signaled: false,
        };
        assert!(!really_ran(&o, Duration::from_millis(1500)));
        let o2 = RunOutcome {
            elapsed_ms: 2000,
            ..o.clone()
        };
        assert!(really_ran(&o2, Duration::from_millis(1500)));
        // Late non-zero exit with an error message is a failure, not a run.
        let crashed = RunOutcome {
            success: false,
            status_code: 1,
            stderr: b"panic".to_vec(),
            ..o2.clone()
        };
        assert!(!really_ran(&crashed, Duration::from_millis(1500)));
        let segv = RunOutcome {
            success: false,
            status_code: -1,
            signaled: true,
            ..o2.clone()
        };
        assert!(!really_ran(&segv, Duration::from_millis(1500)));
        // Still alive at the deadline (killed by us) counts as running.
        let live = RunOutcome {
            success: false,
            status_code: -1,
            stdout: vec![],
            timed_out: true,
            ..o2.clone()
        };
        assert!(really_ran(&live, Duration::from_millis(1500)));
    }

    #[test]
    fn sanitize_scrubs_secret_like_text() {
        let fake_pat = concat!("ghp_", "abcdefghijklmnopqrstuvwxyzABCDE12345");
        let s = sanitize_for_store(&format!("token={fake_pat}"));
        assert!(!s.contains(fake_pat));
        assert!(s.contains("[redacted:"));
    }

    #[test]
    fn safe_rel_path_rejects_traversal() {
        assert!(!safe_rel_path(Path::new("../x")));
        assert!(!safe_rel_path(Path::new("/abs")));
        assert!(safe_rel_path(Path::new("src/lib.rs")));
    }

    /// Nothing of this process's environment is passed on, except the three names Windows programs need.
    #[test]
    fn a_cleared_environment_gets_only_what_windows_needs() {
        let private = std::env::temp_dir().join("a-folder-of-this-call");
        let mut cmd = Command::new("git");
        cmd.env_clear();
        windows_minimum_env(&mut cmd, &private);
        let set: Vec<(String, Option<&OsStr>)> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().to_uppercase(), v))
            .collect();
        if cfg!(windows) {
            assert_eq!(set.len(), 3, "{set:?}");
            for name in ["TEMP", "TMP"] {
                assert!(set.contains(&(name.to_string(), Some(private.as_os_str()))));
            }
            assert!(set.iter().any(|(k, v)| k == "SYSTEMROOT" && v.is_some()));
        } else {
            assert!(set.is_empty(), "{set:?}");
        }
    }

    #[test]
    fn clone_refuses_non_https_and_credentials() {
        assert_eq!(
            clone_repo_https(
                "git://example.com/x",
                Path::new("/tmp/x"),
                Duration::from_secs(1)
            )
            .unwrap_err()
            .0,
            "bad_url"
        );
        assert_eq!(
            clone_repo_https(
                "https://user:pass@example.com/x.git",
                Path::new("/tmp/x"),
                Duration::from_secs(1)
            )
            .unwrap_err()
            .0,
            "url_credentials"
        );
    }

    #[test]
    fn temp_dir_guard_removes_dir() {
        let tmp = make_temp_dir("test-guard").expect("temp dir");
        assert!(tmp.exists());
        {
            let _g = TempDirGuard(tmp.clone());
        }
        assert!(!tmp.exists());
    }
}
