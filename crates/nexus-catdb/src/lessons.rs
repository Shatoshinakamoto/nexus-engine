//! File: crates/nexus-catdb/src/lessons.rs
//!
//! Purpose: LRN-1 (docs/roadmap/DB-SELF-LEARNING-PLAN.md). An **experience memory** inside a catdb file: failures
//! of tools, tests or queries are grouped by the *shape* of their error, a fix is recorded and verified, and then the
//! lesson is consolidated into a short summary while the stored raw errors are **deleted** (owner rule: clear the
//! errors once the lesson is learned, so error storage stays small). Consolidated lessons are also taught to the
//! category tree under `lessons/<tool>`, so routed context can bring them into a prompt.
//!
//! Lifecycle: `open` (failures seen, no fix) -> `learned` (fix recorded, not yet proven) -> `verified` (the same kind
//! of call later succeeded; samples cleared) -> `regressed` (failed again after a verified fix) ... and `unresolved` (open
//! too long: summarized, samples cleared). See the plan page for the diagram.
//!
//! Inputs and trust boundaries: tool names, error text, context and fix text come from agents, tools and test
//! output: UNTRUSTED (they may hold secrets or prompt-injection text). They are length-capped, scrubbed of
//! secrets before storage, stored as data and only ever shown as reference text; nothing here executes a fix.
//!
//! Security controls: CWE-532 / CWE-200 (secret scrubbing before storage), CWE-400 / CWE-770 (per-lesson and global
//! sample caps, lesson cap with eviction, text caps), CWE-89 (bound parameters only), CWE-20 (tool label and
//! signature allow-lists), OWASP LLM01 / LLM06 (fixes are data with confidence, never run; agent fixes start
//! unverified). Following these controls does not by itself make a system compliant; that needs assessment.
//!
//! Dependencies: rusqlite, sha2, hex, serde (workspace pins); the catdb store for teach/forget.

use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::db::CatDb;
use crate::CatDbError;

/// Longest stored error text (bytes, after scrubbing).
pub const MAX_ERROR_BYTES: usize = 2048;
/// Longest stored context text.
pub const MAX_CONTEXT_BYTES: usize = 2048;
/// Longest fix text.
pub const MAX_FIX_BYTES: usize = 4096;
/// Longest error shape kept in a lesson.
pub const MAX_SHAPE_CHARS: usize = 300;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS lesson(
  signature TEXT PRIMARY KEY,
  tool TEXT NOT NULL,
  shape TEXT NOT NULL,
  status TEXT NOT NULL,
  occurrences INTEGER NOT NULL DEFAULT 0,
  regressions INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  fix TEXT,
  fix_source TEXT,
  fixed_at INTEGER,
  verified_at INTEGER,
  confidence REAL NOT NULL DEFAULT 0,
  summary TEXT,
  example TEXT,
  passage_id INTEGER,
  consolidated_at INTEGER);
CREATE INDEX IF NOT EXISTS lesson_tool ON lesson(tool, last_seen);
CREATE TABLE IF NOT EXISTS lesson_sample(
  id INTEGER PRIMARY KEY,
  signature TEXT NOT NULL,
  error TEXT NOT NULL,
  context TEXT NOT NULL,
  at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS lesson_sample_sig ON lesson_sample(signature, id);
CREATE TABLE IF NOT EXISTS lesson_import(run_id TEXT PRIMARY KEY, verdict TEXT NOT NULL, signature TEXT);
CREATE TABLE IF NOT EXISTS lesson_alias(signature TEXT PRIMARY KEY, head TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lesson_fix(
  id INTEGER PRIMARY KEY,
  signature TEXT NOT NULL,
  fix TEXT NOT NULL,
  source TEXT NOT NULL,
  successes INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  added_at INTEGER NOT NULL,
  UNIQUE(signature, fix));
";

/// Candidate fixes kept per lesson (LRN-5); the lowest-scored is dropped beyond this (CWE-400).
pub const MAX_FIXES_PER_LESSON: i64 = 8;

/// One candidate fix with its record (LRN-5).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FixCandidate {
    pub fix: String,
    pub source: String,
    pub successes: i64,
    pub failures: i64,
    /// Posterior mean success rate `(s+1)/(s+f+2)`; the highest is the one shown.
    pub score: f64,
}

/// A lesson that looks like the asked error without being the same shape (LRN-10).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SimilarLesson {
    pub lesson: Lesson,
    /// `one_slot` (same words but one) or `jaccard` (3-word shingle overlap).
    pub how: &'static str,
    pub similarity: f64,
}

/// LRN-10 similarity between two shapes: one differing word at the same position, else shingle Jaccard.
/// Measured on labelled synthetic errors (docs/research/lrn-studies.md): one-slot precision 1.0 / recall 0.94,
/// Jaccard >= 0.5 precision 1.0 / recall 0.49; exact shapes recall 0.19.
fn shape_similarity(a: &str, b: &str) -> Option<(&'static str, f64)> {
    // LRN-PC-2 (300 real errors, 2026-12-12): 3-shingle Jaccard had precision 0.015 and is gone; one-slot matches
    // had 0.20, mostly because the differing word was a test name or file. Only a one-word difference in an
    // ordinary word counts now, and hints are off by default until the PC re-measure shows a gain.
    let (wa, wb): (Vec<&str>, Vec<&str>) = (
        a.split_whitespace().collect(),
        b.split_whitespace().collect(),
    );
    if wa.len() != wb.len() || wa.len() < 4 {
        return None;
    }
    let diffs: Vec<(&&str, &&str)> = wa.iter().zip(&wb).filter(|(x, y)| x != y).collect();
    let names = |w: &str| w.starts_with('\'') || w.starts_with("<path");
    match diffs.as_slice() {
        [(x, y)] if !names(x) && !names(y) => Some(("one_slot", 1.0 - 1.0 / wa.len() as f64)),
        _ => None,
    }
}

/// Most other shapes listed on a family head (LRN-6).
const MAX_ALSO: usize = 20;

/// Result of a family merge (LRN-6).
#[derive(Debug, Clone, Serialize, Default)]
pub struct MergeReport {
    pub families: usize,
    pub lessons_merged: usize,
}

/// A digest of recent experience (LRN-6).
#[derive(Debug, Clone, Serialize)]
pub struct LessonDigest {
    pub since: i64,
    pub lessons_active: i64,
    pub failures_in_active: i64,
    pub verified_since: i64,
    pub open: i64,
    pub top: Vec<Lesson>,
    pub regressed: Vec<Lesson>,
    pub samples_stored: i64,
    pub sample_bytes: i64,
}

/// Largest `manifest.json` read by the HistoryTest importer.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// Largest `RUN.md` read by the HistoryTest importer.
const MAX_RUNMD_BYTES: u64 = 256 * 1024;
/// Most run folders looked at in one import.
const MAX_IMPORT_RUNS: usize = 100_000;

/// Result of a HistoryTest import (LRN-4).
#[derive(Debug, Clone, Serialize, Default)]
pub struct HistoryImportReport {
    pub runs_seen: usize,
    pub failures_recorded: usize,
    pub verified_by_pass: usize,
    pub already_imported: usize,
    /// Invalid, partial or unreadable runs.
    pub skipped: usize,
}

/// `YYYY-MM-DDTHH:MM:SSZ` -> unix seconds (UTC); `None` when malformed.
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d, hh, mm, ss) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (H. Hinnant), inverse of `ymd`.
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Reads a regular file (no links) up to `cap` bytes (CWE-59, CWE-400).
fn read_capped(p: &std::path::Path, cap: u64) -> Option<String> {
    use std::io::Read;
    let md = std::fs::symlink_metadata(p).ok()?;
    if !md.file_type().is_file() || md.len() > cap {
        return None;
    }
    let mut s = String::new();
    std::fs::File::open(p)
        .ok()?
        .take(cap)
        .read_to_string(&mut s)
        .ok()?;
    Some(s)
}

/// The `## Failures and analysis` section of a RUN.md, if any.
fn failures_section(run_md: &str) -> String {
    let Some(i) = run_md.find("## Failures") else {
        return String::new();
    };
    let rest = &run_md[i..];
    let body = rest.split_once('\n').map(|x| x.1).unwrap_or("");
    let end = body.find("\n## ").unwrap_or(body.len());
    body[..end].trim().to_string()
}

/// Limits of the experience memory.
#[derive(Debug, Clone)]
pub struct LessonLimits {
    /// Newest raw samples kept per open lesson.
    pub samples_per_lesson: i64,
    /// Raw samples kept in total (oldest dropped first).
    pub max_samples: i64,
    /// Lessons kept (lowest value evicted first).
    pub max_lessons: i64,
    /// Days after which an open lesson without a fix, or a fix that was never verified, is consolidated anyway.
    pub settle_after_days: i64,
}

impl Default for LessonLimits {
    fn default() -> Self {
        Self {
            samples_per_lesson: 4,
            max_samples: 5000,
            max_lessons: 10_000,
            settle_after_days: 30,
        }
    }
}

/// One lesson as shown to agents and people.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Lesson {
    pub signature: String,
    pub tool: String,
    pub shape: String,
    /// `open`, `learned`, `verified`, `regressed`, `unresolved`.
    pub status: String,
    pub occurrences: i64,
    pub regressions: i64,
    pub successes: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub fix: Option<String>,
    pub fix_source: Option<String>,
    /// 0..1: how much the fix is trusted (verified successes raise it, regressions halve it).
    pub confidence: f64,
    /// Consolidated summary (set once samples were cleared).
    pub summary: Option<String>,
    /// Raw samples still stored for this lesson.
    pub samples: i64,
}

/// Result of recording a failure.
#[derive(Debug, Clone, Serialize)]
pub struct FailureOutcome {
    pub signature: String,
    pub status: String,
    pub occurrences: i64,
    /// The failure came back after a fix (the fix did not hold).
    pub regressed: bool,
    /// What fixed it before, if anything (reference text, never executed).
    pub known_fix: Option<String>,
    pub confidence: f64,
}

/// Result of a compaction pass.
#[derive(Debug, Clone, Serialize, Default)]
pub struct CompactReport {
    pub consolidated: usize,
    pub unresolved: usize,
    pub samples_deleted: i64,
    pub lessons_evicted: usize,
}

/// Storage figures.
#[derive(Debug, Clone, Serialize)]
pub struct LessonStats {
    pub lessons: i64,
    pub by_status: Vec<(String, i64)>,
    pub samples: i64,
    pub sample_bytes: i64,
}

fn sq(_: rusqlite::Error) -> CatDbError {
    CatDbError("store")
}

pub(crate) fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Tool labels: `[A-Za-z0-9_.:/-]{1,64}` (CWE-20), e.g. `filesystem.read_text_file`, `cargo:test`.
pub fn check_tool(tool: &str) -> Result<&str, CatDbError> {
    let t = tool.trim();
    if t.is_empty()
        || t.len() > 64
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'))
    {
        return Err(CatDbError("bad_tool"));
    }
    Ok(t)
}

fn check_signature(sig: &str) -> Result<&str, CatDbError> {
    if sig.len() != 32
        || !sig
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(CatDbError("bad_signature"));
    }
    Ok(sig)
}

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "akia",
    "aiza",
    "hf_",
    "glpat-",
    "npm_",
    "pypi-",
];
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "auth",
    "credential",
    "key",
];

fn looks_secret(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'));
    let lw = w.to_ascii_lowercase();
    if SECRET_PREFIXES
        .iter()
        .any(|p| lw.starts_with(p) && w.len() >= p.len() + 8)
    {
        return true;
    }
    // Long high-entropy-looking runs (keys, tokens, signed URLs): base64/hex-ish characters with letters AND
    // digits, and one piece between `_` / `-` / `.` separators of 20+ characters. Structured ids made of short
    // pieces (test run ids like `2026-12-07_212345Z_area_e8d6004`, dates, versions) stay readable.
    w.len() >= 20
        && w.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b'.')
        })
        && w.split(['_', '-', '.']).any(|seg| {
            seg.len() >= 20
                && seg.bytes().any(|b| b.is_ascii_digit())
                && seg.bytes().any(|b| b.is_ascii_alphabetic())
        })
}

/// Removes secrets from untrusted text before it is stored (CWE-532, CWE-200).
///
/// Redacts: PEM blocks (everything after `-----BEGIN`), the word after `Bearer` / `Basic`, values of `key=value` /
/// `key: value` pairs whose key names a secret, `user:password@` in links, known token prefixes and long
/// high-entropy strings. Best effort: an unknown token format may still pass; keep catdb files owner-only.
pub fn scrub(text: &str) -> String {
    let text = match text.find("-----BEGIN") {
        Some(i) => format!("{}<redacted pem>", &text[..i]),
        None => text.to_string(),
    };
    let mut out = String::with_capacity(text.len());
    let mut redact_next = false;
    for part in text.split_inclusive(char::is_whitespace) {
        let word = part.trim_end();
        let ws = &part[word.len()..];
        let lw = word.to_ascii_lowercase();
        let mut w = word.to_string();
        if redact_next && !word.is_empty() {
            w = "<redacted>".into();
            redact_next = false;
        } else if lw == "bearer" || lw == "basic" || lw.ends_with("bearer") {
            redact_next = true;
        } else if let Some(pos) = word.find("://") {
            // SECURITY: credentials in links (scheme://user:pass@host) are cut out (CWE-522).
            let rest = &word[pos + 3..];
            if let Some(at) = rest.find('@') {
                if !rest[..at].contains('/') {
                    w = format!("{}<redacted>@{}", &word[..pos + 3], &rest[at + 1..]);
                }
            }
            if looks_secret(rest) {
                w = format!("{}<redacted>", &word[..pos + 3]);
            }
        } else if let Some(sep) = word.find(['=', ':']) {
            let key = lw[..sep]
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
            let val = &word[sep + 1..];
            if SECRET_KEYS.iter().any(|k| key.ends_with(k)) {
                if val.is_empty() {
                    redact_next = true; // `password: hunter2` spelled with a space
                } else {
                    w = format!("{}<redacted>", &word[..=sep]);
                }
            } else if looks_secret(val) {
                w = format!("{}<redacted>", &word[..=sep]);
            }
        }
        if w == word && looks_secret(word) {
            w = "<redacted>".into();
        }
        out.push_str(&w);
        out.push_str(ws);
    }
    out
}

/// The error's *shape*: scrubbed, lower case, with values replaced by placeholders, so the same failure with other
/// paths, numbers, ids or quoted names gives the same shape.
pub fn normalize(error: &str) -> String {
    let s = scrub(error).to_lowercase();
    // Quoted values first: '…', "…", `…` -> <q>, EXCEPT a test or symbol name (LRN-PC-2, 2026-12-12: on real
    // errors every "thread <q> panicked at <path>" became one lesson, mixing 13 different failing tests). A quoted
    // value is kept verbatim when it names a symbol path (`a::b`) or follows `thread` (Rust's panicking test).
    let mut q = String::with_capacity(s.len());
    let mut open: Option<char> = None;
    let mut inner = String::new();
    for c in s.chars() {
        match open {
            Some(o) if c == o => {
                let keep = inner.len() <= 96
                    && !inner.is_empty()
                    && inner
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_:.<>-".contains(&b))
                    && (inner.contains("::") || q.trim_end().ends_with("thread"));
                if keep {
                    q.push('\'');
                    q.push_str(&inner);
                    q.push('\'');
                } else {
                    q.push_str("<q>");
                }
                inner.clear();
                open = None;
            }
            Some(_) => inner.push(c),
            None if matches!(c, '\'' | '"' | '`') => open = Some(c),
            None => q.push(c),
        }
    }
    if open.is_some() {
        q.push_str("<q>");
    }
    let mut words = Vec::new();
    for w in q.split_whitespace() {
        let core =
            w.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'));
        let token = if core.len() > 2 && core.starts_with('\'') && core.ends_with('\'') {
            // A kept test/symbol name (see above): verbatim, digits included (cap_281 is not cap_282).
            core.to_string()
        } else if core.contains('/') || core.contains('\\') {
            // Keep the file name, drop the folders (they hold user names and temp dirs) and `:line:col`
            // (lines move with every edit): `crates/x/src/executor.rs:1246:9` -> `<path:executor.rs>`.
            let base = core.rsplit(['/', '\\']).next().unwrap_or("");
            let base = base.split(':').next().unwrap_or("");
            if !base.is_empty()
                && base.len() <= 64
                && base
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                // Digit runs -> '#' here too: temp and build folders differ only by number (`build-99`).
                let mut nb = String::new();
                let mut prev = false;
                for c in base.chars() {
                    if c.is_ascii_digit() {
                        if !prev {
                            nb.push('#');
                        }
                        prev = true;
                    } else {
                        nb.push(c);
                        prev = false;
                    }
                }
                format!("<path:{nb}>")
            } else {
                "<path>".to_string()
            }
        } else if core.starts_with("0x") && core.len() > 2 {
            "<hex>".to_string()
        } else if core.len() >= 8
            && core.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            && core.bytes().any(|b| b.is_ascii_digit())
        {
            "<id>".to_string()
        } else {
            // Digit runs -> '#', so `line 12` and `line 40` match.
            let mut t = String::new();
            let mut prev_digit = false;
            for c in core.chars() {
                if c.is_ascii_digit() {
                    if !prev_digit {
                        t.push('#');
                    }
                    prev_digit = true;
                } else {
                    t.push(c);
                    prev_digit = false;
                }
            }
            t
        };
        if !token.is_empty() {
            words.push(token);
        }
    }
    let joined = words.join(" ");
    match joined.char_indices().nth(MAX_SHAPE_CHARS) {
        Some((i, _)) => joined[..i].to_string(),
        None => joined,
    }
}

/// Lesson id: SHA-256 over tool + shape, first 16 bytes as lower-case hex.
pub fn signature(tool: &str, shape: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"NEXUS-LESSON-V1\n");
    h.update(tool.as_bytes());
    h.update(b"\n");
    h.update(shape.as_bytes());
    hex::encode(&h.finalize()[..16])
}

/// Days since 1970-01-01 -> `YYYY-MM-DD` (civil calendar, H. Hinnant's algorithm).
fn ymd(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Category slug of a tool label: `lessons/<slug>` (catdb allow-list `[a-z0-9_-]{1,48}`).
fn tool_category(tool: &str) -> String {
    let mut s: String = tool
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    s.truncate(48);
    format!("lessons/{s}")
}

const LESSON_COLS: &str = "signature, tool, shape, status, occurrences, regressions, successes, first_seen, last_seen, \
     fix, fix_source, confidence, summary, (SELECT COUNT(*) FROM lesson_sample s WHERE s.signature = lesson.signature)";

/// The source label of the passage that a lesson teaches. A lesson forgets a passage only when it has this label.
fn taught_from(sig: &str) -> String {
    format!("lesson:{sig}")
}

fn row_to_lesson(r: &rusqlite::Row<'_>) -> rusqlite::Result<Lesson> {
    Ok(Lesson {
        signature: r.get(0)?,
        tool: r.get(1)?,
        shape: r.get(2)?,
        status: r.get(3)?,
        occurrences: r.get(4)?,
        regressions: r.get(5)?,
        successes: r.get(6)?,
        first_seen: r.get(7)?,
        last_seen: r.get(8)?,
        fix: r.get(9)?,
        fix_source: r.get(10)?,
        confidence: r.get(11)?,
        summary: r.get(12)?,
        samples: r.get(13)?,
    })
}

impl CatDb {
    pub(crate) fn lessons_schema(&self) -> Result<(), CatDbError> {
        self.conn().execute_batch(SCHEMA).map_err(sq)?;
        // LRN-6 migration: `also` (JSON list of merged shapes) for files made before it existed.
        let has_also: bool = self
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('lesson') WHERE name = 'also'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(sq)?
            > 0;
        if !has_also {
            self.conn()
                .execute_batch("ALTER TABLE lesson ADD COLUMN also TEXT")
                .map_err(sq)?;
        }
        Ok(())
    }

    /// The lesson a signature belongs to after family merges (itself when not merged).
    fn resolve_signature(&self, sig: &str) -> Result<String, CatDbError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT head FROM lesson_alias WHERE signature = ?1",
                params![sig],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or_else(|| sig.to_string()))
    }

    /// LRN-6: merges lessons of one tool that share the same fix into one family. The lesson seen most often
    /// becomes the head; the others' counts are added to it, their shapes listed under "also covers", their
    /// signatures kept as aliases (a later failure of that shape counts for the head), their samples moved and
    /// their rows and passages removed. Heads that were consolidated are consolidated again.
    pub fn lessons_merge_families(&mut self, now: i64) -> Result<MergeReport, CatDbError> {
        self.lessons_schema()?;
        let groups: Vec<(String, String)> = {
            let mut st = self
                .conn()
                .prepare(
                    "SELECT tool, fix FROM lesson WHERE fix IS NOT NULL AND status IN ('learned','verified') \
                     GROUP BY tool, fix HAVING COUNT(*) > 1 LIMIT 1000",
                )
                .map_err(sq)?;
            let rows = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            rows
        };
        let mut rep = MergeReport::default();
        for (tool, fix) in groups {
            let members: Vec<(String, String, Option<i64>, Option<String>)> = {
                let mut st = self
                    .conn()
                    .prepare(
                        "SELECT signature, shape, passage_id, also FROM lesson WHERE tool = ?1 AND fix = ?2 \
                         AND status IN ('learned','verified') ORDER BY occurrences DESC, first_seen ASC",
                    )
                    .map_err(sq)?;
                let rows = st
                    .query_map(params![tool, fix], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .map_err(sq)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sq)?;
                rows
            };
            let Some((head, _, _, head_also)) = members.first().cloned() else {
                continue;
            };
            let mut also: Vec<String> = head_also
                .and_then(|a| serde_json::from_str(&a).ok())
                .unwrap_or_default();
            for (sig, shape, pid, other_also) in members.iter().skip(1) {
                also.push(shape.clone());
                also.extend(
                    other_also
                        .as_deref()
                        .and_then(|a| serde_json::from_str::<Vec<String>>(a).ok())
                        .unwrap_or_default(),
                );
                let c = self.conn();
                c.execute(
                    "UPDATE lesson SET occurrences = occurrences + (SELECT occurrences FROM lesson WHERE signature = ?2), \
                     regressions = regressions + (SELECT regressions FROM lesson WHERE signature = ?2), \
                     successes = successes + (SELECT successes FROM lesson WHERE signature = ?2), \
                     first_seen = MIN(first_seen, (SELECT first_seen FROM lesson WHERE signature = ?2)), \
                     last_seen = MAX(last_seen, (SELECT last_seen FROM lesson WHERE signature = ?2)) \
                     WHERE signature = ?1",
                    params![head, sig],
                )
                .map_err(sq)?;
                c.execute(
                    "UPDATE lesson_sample SET signature = ?1 WHERE signature = ?2",
                    params![head, sig],
                )
                .map_err(sq)?;
                c.execute(
                    "UPDATE lesson_alias SET head = ?1 WHERE head = ?2",
                    params![head, sig],
                )
                .map_err(sq)?;
                // LRN-5: fold the merged lesson's fix records into the head's.
                c.execute(
                    "INSERT INTO lesson_fix(signature, fix, source, successes, failures, added_at) \
                     SELECT ?1, fix, source, successes, failures, added_at FROM lesson_fix WHERE signature = ?2 \
                     ON CONFLICT(signature, fix) DO UPDATE SET successes = successes + excluded.successes, \
                     failures = failures + excluded.failures",
                    params![head, sig],
                )
                .map_err(sq)?;
                c.execute("DELETE FROM lesson_fix WHERE signature = ?1", params![sig])
                    .map_err(sq)?;
                c.execute(
                    "INSERT OR REPLACE INTO lesson_alias(signature, head) VALUES (?1, ?2)",
                    params![sig, head],
                )
                .map_err(sq)?;
                if let Some(p) = pid {
                    // SECURITY: only the lesson's own passage, never what a noted number may mean today (CWE-639).
                    let _ = self.forget_from(*p, &taught_from(sig));
                }
                self.conn()
                    .execute("DELETE FROM lesson WHERE signature = ?1", params![sig])
                    .map_err(sq)?;
                rep.lessons_merged += 1;
            }
            also.sort();
            also.dedup();
            also.truncate(MAX_ALSO);
            let also_json = serde_json::to_string(&also).map_err(|_| CatDbError("encode"))?;
            self.conn()
                .execute(
                    "UPDATE lesson SET also = ?2 WHERE signature = ?1",
                    params![head, also_json],
                )
                .map_err(sq)?;
            let (consolidated, verified): (bool, bool) = self
                .conn()
                .query_row(
                    "SELECT consolidated_at IS NOT NULL, status = 'verified' FROM lesson WHERE signature = ?1",
                    params![head],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(sq)?;
            if consolidated && verified {
                self.lesson_consolidate(&head, now)?;
            } else if consolidated {
                // Its fix is not proven at the moment: the samples are the evidence and stay.
                self.lesson_teach_again(&head)?;
            }
            rep.families += 1;
        }
        Ok(rep)
    }

    /// LRN-6: what happened since `since`: most frequent active lessons, regressions, verifications, storage.
    pub fn lessons_digest(&self, since: i64, top: usize) -> Result<LessonDigest, CatDbError> {
        self.lessons_schema()?;
        let c = self.conn();
        let (lessons_active, failures_in_active): (i64, i64) = c
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(occurrences), 0) FROM lesson WHERE last_seen >= ?1",
                params![since],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sq)?;
        let verified_since: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM lesson WHERE verified_at >= ?1",
                params![since],
                |r| r.get(0),
            )
            .map_err(sq)?;
        let open: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM lesson WHERE status IN ('open','regressed')",
                [],
                |r| r.get(0),
            )
            .map_err(sq)?;
        let pick = |sql: &'static str| -> Result<Vec<Lesson>, CatDbError> {
            let mut st = c
                // SECURITY: LESSON_COLS is a constant and `sql` a &'static str clause; values are bound (CWE-89).
                .prepare(&format!("SELECT {LESSON_COLS} FROM lesson {sql}"))
                .map_err(sq)?;
            let rows = st
                .query_map(params![since, top.clamp(1, 100) as i64], row_to_lesson)
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq);
            rows
        };
        let top_l = pick("WHERE last_seen >= ?1 ORDER BY occurrences DESC LIMIT ?2")?;
        let regressed = pick(
            "WHERE last_seen >= ?1 AND status = 'regressed' ORDER BY last_seen DESC LIMIT ?2",
        )?;
        let st = self.lessons_stats()?;
        Ok(LessonDigest {
            since,
            lessons_active,
            failures_in_active,
            verified_since,
            open,
            top: top_l,
            regressed,
            samples_stored: st.samples,
            sample_bytes: st.sample_bytes,
        })
    }

    /// Records one failure of `tool` with `error` text and a short `context` (what was being tried).
    ///
    /// * `now`: unix seconds (passed in so tests and replays are exact).
    ///
    /// Errors: `bad_tool`, `empty_text`, `store`. Error/context longer than the caps are cut, not refused.
    ///
    /// Security: text is scrubbed before storage (CWE-532); samples are capped per lesson and in total, and a new
    /// lesson beyond `max_lessons` evicts the lowest-value one (CWE-400/CWE-770).
    pub fn lesson_record_failure(
        &mut self,
        tool: &str,
        error: &str,
        context: &str,
        now: i64,
        lim: &LessonLimits,
    ) -> Result<FailureOutcome, CatDbError> {
        self.lessons_schema()?;
        let tool = check_tool(tool)?.to_string();
        if error.trim().is_empty() {
            return Err(CatDbError("empty_text"));
        }
        let shape = normalize(&cut(error, 16 * 1024));
        // LRN-6: a shape merged into a family counts for the family head.
        let sig = self.resolve_signature(&signature(&tool, &shape))?;
        let err = cut(&scrub(error), MAX_ERROR_BYTES);
        let ctx = cut(&scrub(context), MAX_CONTEXT_BYTES);
        let prev: Option<(String, Option<String>, f64)> = self
            .conn()
            .query_row(
                "SELECT status, fix, confidence FROM lesson WHERE signature = ?1",
                params![sig],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        let mut regressed = false;
        // Whether what the lesson teaches is no longer its present state.
        let mut stale = false;
        match &prev {
            None => {
                self.lessons_evict_for_room(lim)?;
                self.conn()
                    .execute(
                        "INSERT INTO lesson(signature, tool, shape, status, occurrences, first_seen, last_seen, example) \
                         VALUES (?1, ?2, ?3, 'open', 1, ?4, ?4, ?5)",
                        params![sig, tool, shape, now, cut(&err, 300)],
                    )
                    .map_err(sq)?;
            }
            Some((status, _, _)) => {
                // A failure after a VERIFIED fix means the fix did not hold: halve trust, keep evidence again.
                // A failure while the fix is only recorded (`learned`) just counts: the caller may not have
                // applied the fix yet, so it is not proof against it.
                regressed = status == "verified";
                // LRN-5: the shown fix did not prevent this failure: one failure on its record.
                if matches!(status.as_str(), "learned" | "verified" | "regressed") {
                    stale = self.fix_outcome(&sig, Some(false), now)?;
                }
                let new_status = if regressed {
                    "regressed"
                } else if status == "unresolved" {
                    "open"
                } else {
                    status
                };
                stale |= new_status != status;
                self.conn()
                    .execute(
                        "UPDATE lesson SET occurrences = occurrences + 1, last_seen = ?2, status = ?3, \
                         regressions = regressions + ?4, confidence = confidence * ?5 WHERE signature = ?1",
                        params![sig, now, new_status, i64::from(regressed), if regressed { 0.5 } else { 1.0 }],
                    )
                    .map_err(sq)?;
            }
        }
        self.conn()
            .execute(
                "INSERT INTO lesson_sample(signature, error, context, at) VALUES (?1, ?2, ?3, ?4)",
                params![sig, err, ctx, now],
            )
            .map_err(sq)?;
        // SECURITY: keep only the newest samples per lesson and in total (CWE-400).
        self.conn()
            .execute(
                "DELETE FROM lesson_sample WHERE signature = ?1 AND id NOT IN \
                 (SELECT id FROM lesson_sample WHERE signature = ?1 ORDER BY id DESC LIMIT ?2)",
                params![sig, lim.samples_per_lesson.max(1)],
            )
            .map_err(sq)?;
        self.conn()
            .execute(
                "DELETE FROM lesson_sample WHERE id NOT IN (SELECT id FROM lesson_sample ORDER BY id DESC LIMIT ?1)",
                params![lim.max_samples.max(1)],
            )
            .map_err(sq)?;
        if stale {
            // What the lesson teaches must not go on saying "verified", or show a fix that just failed (OWASP LLM09).
            self.lesson_teach_again(&sig)?;
        }
        let l = self.lesson_get(&sig)?.ok_or(CatDbError("store"))?;
        Ok(FailureOutcome {
            signature: sig,
            status: l.status,
            occurrences: l.occurrences,
            regressed,
            known_fix: l.fix,
            confidence: l.confidence,
        })
    }

    /// Evicts the lowest-value lesson when the lesson cap is reached (value = confidence, then oldest last_seen).
    pub(crate) fn lessons_evict_for_room(
        &mut self,
        lim: &LessonLimits,
    ) -> Result<usize, CatDbError> {
        let n: i64 = self
            .conn()
            .query_row("SELECT COUNT(*) FROM lesson", [], |r| r.get(0))
            .map_err(sq)?;
        let mut evicted = 0;
        if n >= lim.max_lessons.max(1) {
            let victims: Vec<(String, Option<i64>)> = {
                let mut st = self
                    .conn()
                    .prepare(
                        "SELECT signature, passage_id FROM lesson ORDER BY confidence ASC, occurrences ASC, last_seen ASC \
                         LIMIT ?1",
                    )
                    .map_err(sq)?;
                let rows = st
                    .query_map(params![n - lim.max_lessons.max(1) + 1], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .map_err(sq)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sq)?;
                rows
            };
            for (sig, pid) in victims {
                self.lesson_delete_inner(&sig, pid)?;
                evicted += 1;
            }
        }
        Ok(evicted)
    }

    fn lesson_delete_inner(&mut self, sig: &str, pid: Option<i64>) -> Result<(), CatDbError> {
        if let Some(p) = pid {
            // The passage may already be gone; the lesson row is the source of truth.
            // SECURITY: only the lesson's own passage, never what a noted number may mean today (CWE-639).
            let _ = self.forget_from(p, &taught_from(sig));
        }
        self.conn()
            .execute(
                "DELETE FROM lesson_sample WHERE signature = ?1",
                params![sig],
            )
            .map_err(sq)?;
        self.conn()
            .execute("DELETE FROM lesson_fix WHERE signature = ?1", params![sig])
            .map_err(sq)?;
        self.conn()
            .execute("DELETE FROM lesson WHERE signature = ?1", params![sig])
            .map_err(sq)?;
        Ok(())
    }

    /// LRN-5: candidate fixes of a lesson, best first.
    pub fn lesson_fixes(&self, sig: &str) -> Result<Vec<FixCandidate>, CatDbError> {
        self.lessons_schema()?;
        let sig = check_signature(sig)?;
        let mut st = self
            .conn()
            .prepare(
                "SELECT fix, source, successes, failures FROM lesson_fix WHERE signature = ?1 \
                 ORDER BY (successes + 1.0) / (successes + failures + 2.0) DESC, added_at DESC, id DESC",
            )
            .map_err(sq)?;
        let rows = st
            .query_map(params![sig], |r| {
                let (s, f): (i64, i64) = (r.get(2)?, r.get(3)?);
                Ok(FixCandidate {
                    fix: r.get(0)?,
                    source: r.get(1)?,
                    successes: s,
                    failures: f,
                    score: (s as f64 + 1.0) / ((s + f) as f64 + 2.0),
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq);
        rows
    }

    /// Makes sure the shown fix has a candidate row (files from before LRN-5), credits it with a success or a
    /// failure, and shows the best-scored candidate. Returns whether the shown fix changed.
    fn fix_outcome(
        &mut self,
        sig: &str,
        success: Option<bool>,
        now: i64,
    ) -> Result<bool, CatDbError> {
        let cur: Option<(Option<String>, Option<String>)> = self
            .conn()
            .query_row(
                "SELECT fix, fix_source FROM lesson WHERE signature = ?1",
                params![sig],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((Some(fix), src)) = cur else {
            return Ok(false);
        };
        self.conn()
            .execute(
                "INSERT OR IGNORE INTO lesson_fix(signature, fix, source, added_at) VALUES (?1, ?2, ?3, ?4)",
                params![sig, fix, src.unwrap_or_else(|| "unknown".into()), now],
            )
            .map_err(sq)?;
        if let Some(ok) = success {
            let col = if ok { "successes" } else { "failures" };
            self.conn()
                .execute(
                    // SECURITY: `col` is one of two constant column names; values are bound (CWE-89).
                    &format!(
                        "UPDATE lesson_fix SET {col} = {col} + 1 WHERE signature = ?1 AND fix = ?2"
                    ),
                    params![sig, fix],
                )
                .map_err(sq)?;
        }
        let best = self.lesson_fixes(sig)?.into_iter().next();
        match best {
            Some(b) if b.fix != fix => {
                self.conn()
                    .execute(
                        "UPDATE lesson SET fix = ?2, fix_source = ?3, fixed_at = ?4 WHERE signature = ?1",
                        params![sig, b.fix, b.source, now],
                    )
                    .map_err(sq)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// LRN-10: lessons of the same tool whose shape is close to this error's (not the same shape), best first.
    /// Hints only: they are not merged, and agents should treat them as weaker than an exact lesson.
    pub fn lessons_similar(
        &self,
        tool: &str,
        error: &str,
        k: usize,
    ) -> Result<Vec<SimilarLesson>, CatDbError> {
        let tool = check_tool(tool)?;
        let shape = normalize(&cut(error, 16 * 1024));
        let exact = self.resolve_signature(&signature(tool, &shape))?;
        let mut out = Vec::new();
        for l in self.lessons_list(Some(tool), None, 500)? {
            if l.signature == exact {
                continue;
            }
            if let Some((how, sim)) = shape_similarity(&shape, &l.shape) {
                out.push(SimilarLesson {
                    lesson: l,
                    how,
                    similarity: sim,
                });
            }
        }
        out.sort_by(|a, b| {
            b.similarity
                .partial_cmp(&a.similarity)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out.truncate(k.clamp(1, 20));
        Ok(out)
    }

    /// Records what fixed a lesson. The lesson becomes `learned` (not yet proven); samples stay until verified, so
    /// a wrong fix still has its evidence.
    ///
    /// * `source`: who said so (`agent`, `person`, `test`), `[a-z]{1,16}`.
    ///
    /// Security: the fix is stored as reference text and never executed (OWASP LLM06). Agent fixes start at
    /// confidence 0.3; a person's at 0.6 (the owner's word counts more, still not proof).
    ///
    /// Errors: `bad_signature`, `empty_text`, `too_long` (over [`MAX_FIX_BYTES`] after secrets were replaced),
    /// `bad_label`, `not_found`, `store`.
    pub fn lesson_record_fix(
        &mut self,
        sig: &str,
        fix: &str,
        source: &str,
        now: i64,
    ) -> Result<Lesson, CatDbError> {
        self.lessons_schema()?;
        let sig = check_signature(sig)?;
        if fix.trim().is_empty() {
            return Err(CatDbError("empty_text"));
        }
        if source.is_empty() || source.len() > 16 || !source.bytes().all(|b| b.is_ascii_lowercase())
        {
            return Err(CatDbError("bad_label"));
        }
        // LRN-9: a peer's fix (from a signed bundle) counts least until it works here.
        let conf = match source {
            "person" => 0.6,
            "peer" => 0.2,
            _ => 0.3,
        };
        let before = self.lesson_get(sig)?.ok_or(CatDbError("not_found"))?;
        let fix = scrub(fix);
        // A fix that lost its end can be a wrong instruction (CWE-222). Only a peer's text is cut, with a "…" at the place:
        // a refusal here would stop the import of a bundle halfway.
        let fix = match source {
            "peer" => cut(&fix, MAX_FIX_BYTES),
            _ if fix.len() > MAX_FIX_BYTES => return Err(CatDbError("too_long")),
            _ => fix,
        };
        // LRN-5: every proposed fix is a candidate; the best-scored one is shown (measured: posterior mean beats
        // "latest fix" 0.62 vs 0.50 success rate on simulated lessons, docs/research/lrn-studies.md).
        self.fix_outcome(sig, None, now)?; // keep the current fix as a candidate
        self.conn()
            .execute(
                "INSERT OR IGNORE INTO lesson_fix(signature, fix, source, added_at) VALUES (?1, ?2, ?3, ?4)",
                params![sig, fix, source, now],
            )
            .map_err(sq)?;
        // SECURITY: bounded candidates per lesson (CWE-400): drop the lowest-scored, never the new one.
        self.conn()
            .execute(
                "DELETE FROM lesson_fix WHERE signature = ?1 AND fix != ?2 AND id IN (SELECT id FROM lesson_fix \
                 WHERE signature = ?1 ORDER BY (successes + 1.0) / (successes + failures + 2.0) ASC, added_at ASC \
                 LIMIT MAX(0, (SELECT COUNT(*) FROM lesson_fix WHERE signature = ?1) - ?3))",
                params![sig, fix, MAX_FIXES_PER_LESSON],
            )
            .map_err(sq)?;
        if before.fix.is_none() {
            self.conn()
                .execute(
                    "UPDATE lesson SET fix = ?2, fix_source = ?3, fixed_at = ?4 WHERE signature = ?1",
                    params![sig, fix, source, now],
                )
                .map_err(sq)?;
        }
        let changed = self.fix_outcome(sig, None, now)? || before.fix.is_none();
        // A lesson without a working fix (open, regressed, unresolved) or with a newly shown fix is `learned`
        // again; a verified lesson that only gained an alternative stays verified.
        let relearn =
            changed || matches!(before.status.as_str(), "open" | "regressed" | "unresolved");
        self.conn()
            .execute(
                "UPDATE lesson SET status = CASE WHEN ?2 THEN 'learned' ELSE status END, \
                 confidence = MAX(confidence, ?3) WHERE signature = ?1",
                params![sig, relearn, conf],
            )
            .map_err(sq)?;
        if relearn {
            self.lesson_teach_again(sig)?;
        }
        self.lesson_get(sig)?.ok_or(CatDbError("store"))
    }

    /// Marks a learned lesson verified (the same kind of call succeeded after the fix), then consolidates it:
    /// summary written, taught to `lessons/<tool>`, **raw samples deleted**.
    ///
    /// Errors: `not_found`, `no_fix` (nothing to verify yet).
    pub fn lesson_verify(&mut self, sig: &str, now: i64) -> Result<Lesson, CatDbError> {
        self.lessons_schema()?;
        let sig = check_signature(sig)?;
        let l = self.lesson_get(sig)?.ok_or(CatDbError("not_found"))?;
        if l.fix.is_none() {
            return Err(CatDbError("no_fix"));
        }
        self.fix_outcome(sig, Some(true), now)?; // LRN-5: credit the shown fix
                                                 // Each verified success closes half of the remaining doubt: 0.3 -> 0.65 -> 0.83 ...
        let conf = l.confidence + (1.0 - l.confidence) * 0.5;
        self.conn()
            .execute(
                "UPDATE lesson SET successes = successes + 1, verified_at = ?2, status = 'verified', confidence = ?3 \
                 WHERE signature = ?1",
                params![sig, now, conf],
            )
            .map_err(sq)?;
        self.lesson_consolidate(sig, now)?;
        self.lesson_get(sig)?.ok_or(CatDbError("store"))
    }

    /// Writes the summary, (re)teaches it to the category tree and deletes the lesson's raw samples.
    /// Returns the number of samples deleted.
    fn lesson_consolidate(&mut self, sig: &str, now: i64) -> Result<i64, CatDbError> {
        self.lesson_teach(sig)?;
        let deleted = self
            .conn()
            .execute(
                "DELETE FROM lesson_sample WHERE signature = ?1",
                params![sig],
            )
            .map_err(sq)? as i64;
        self.conn()
            .execute(
                "UPDATE lesson SET consolidated_at = ?2 WHERE signature = ?1",
                params![sig, now],
            )
            .map_err(sq)?;
        Ok(deleted)
    }

    /// Brings the passage of a lesson that was taught before up to its present state. Its samples stay. A lesson that
    /// has taught nothing yet, or whose passage a person has forgotten, is left alone.
    fn lesson_teach_again(&mut self, sig: &str) -> Result<(), CatDbError> {
        let there: Option<i64> = self
            .conn()
            .query_row(
                "SELECT p.id FROM lesson l JOIN passage p ON p.id = l.passage_id \
                 WHERE l.signature = ?1 AND p.source = ?2",
                params![sig, taught_from(sig)],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        if there.is_some() {
            self.lesson_teach(sig)?;
        }
        Ok(())
    }

    /// Writes the summary of a lesson and teaches it in place of the one before.
    fn lesson_teach(&mut self, sig: &str) -> Result<(), CatDbError> {
        let l = self.lesson_get(sig)?.ok_or(CatDbError("not_found"))?;
        let (example, pid): (Option<String>, Option<i64>) = self
            .conn()
            .query_row(
                "SELECT example, passage_id FROM lesson WHERE signature = ?1",
                params![sig],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sq)?;
        let ctx: Option<String> = self
            .conn()
            .query_row(
                "SELECT context FROM lesson_sample WHERE signature = ?1 AND context != '' ORDER BY id DESC LIMIT 1",
                params![sig],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        let mut summary = format!(
            "Lesson {} for tool {} ({}). Error shape: {}. Seen {} time(s) from {} to {}",
            &sig[..8],
            l.tool,
            l.status,
            l.shape,
            l.occurrences,
            ymd(l.first_seen),
            ymd(l.last_seen),
        );
        if l.regressions > 0 {
            summary.push_str(&format!(
                "; came back {} time(s) after a fix",
                l.regressions
            ));
        }
        summary.push('.');
        let also: Option<String> = self
            .conn()
            .query_row(
                "SELECT also FROM lesson WHERE signature = ?1",
                params![sig],
                |r| r.get(0),
            )
            .map_err(sq)?;
        if let Some(a) = also
            .and_then(|a| serde_json::from_str::<Vec<String>>(&a).ok())
            .filter(|a| !a.is_empty())
        {
            summary.push_str(&format!(" Also covers: {}.", a.join("; ")));
        }
        if let Some(e) = example {
            summary.push_str(&format!(" Example: {}.", cut(&e, 300)));
        }
        if let Some(c) = ctx {
            summary.push_str(&format!(" While: {}.", cut(&c, 200)));
        }
        match &l.fix {
            Some(f) => summary.push_str(&format!(
                " Fix ({}, confidence {:.2}, verified {} time(s)): {}",
                l.fix_source.as_deref().unwrap_or("unknown"),
                l.confidence,
                l.successes,
                f
            )),
            None => summary.push_str(" No fix is known yet."),
        }
        // A NUL in a stored context or fix would be refused after the old passage is gone.
        let summary = summary.replace('\0', " ");
        if let Some(p) = pid {
            // SECURITY: only the lesson's own passage, never what a noted number may mean today (CWE-639).
            let _ = self.forget_from(p, &taught_from(sig));
        }
        let new_pid = match self.teach(
            &tool_category(&l.tool),
            &cut(&summary, 16 * 1024),
            &taught_from(sig),
        ) {
            Ok(t) => Some(t.passage_id),
            Err(CatDbError("no_tokens")) => None,
            Err(e) => return Err(e),
        };
        self.conn()
            .execute(
                "UPDATE lesson SET summary = ?2, passage_id = ?3 WHERE signature = ?1",
                params![sig, summary, new_pid],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Settles old lessons: open ones with no failure for `settle_after_days` become `unresolved`, learned ones
    /// whose fix was never verified in that time are consolidated as they are. Both lose their raw samples.
    /// Nothing calls this by itself: `nexus-catdb lessons compact` is the only caller.
    pub fn lessons_compact(
        &mut self,
        now: i64,
        lim: &LessonLimits,
    ) -> Result<CompactReport, CatDbError> {
        self.lessons_schema()?;
        let cutoff = now - lim.settle_after_days.max(0) * 86_400;
        let mut rep = CompactReport::default();
        let stale: Vec<(String, String)> = {
            let mut st = self
                .conn()
                .prepare(
                    "SELECT signature, status FROM lesson WHERE status IN ('open','learned','regressed') \
                     AND last_seen <= ?1 AND (consolidated_at IS NULL OR consolidated_at < last_seen) \
                     ORDER BY last_seen LIMIT 1000",
                )
                .map_err(sq)?;
            let rows = st
                .query_map(params![cutoff], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            rows
        };
        for (sig, status) in stale {
            if status == "open" {
                self.conn()
                    .execute(
                        "UPDATE lesson SET status = 'unresolved' WHERE signature = ?1",
                        params![sig],
                    )
                    .map_err(sq)?;
                rep.unresolved += 1;
            } else {
                rep.consolidated += 1;
            }
            rep.samples_deleted += self.lesson_consolidate(&sig, now)?;
        }
        rep.lessons_evicted = self.lessons_evict_for_room(&LessonLimits {
            max_lessons: lim.max_lessons + 1,
            ..lim.clone()
        })?;
        Ok(rep)
    }

    /// LRN-4: learns from the HistoryTest archive in `runs_dir` (`HistoryTest/runs`), oldest run first.
    ///
    /// A `fail` run becomes a failure of tool `test:<area>` with the shape "<kind> tests in <area> failed on
    /// <machine>" (one lesson per area, kind and machine), its title, verdict reason and failure analysis as
    /// context. A later `pass` of the same area/kind/machine records the fix "passed again in run <id>"
    /// (source `test`) and verifies the lesson, which summarizes it and clears its raw samples; a fail after that
    /// is a regression. Each run is imported once (`lesson_import` table), so running it again is a no-op.
    ///
    /// Security: only regular files inside run folders are read (links refused, CWE-59), with size caps
    /// (CWE-400); text is scrubbed like any failure; the archive is never written to.
    pub fn lessons_import_history(
        &mut self,
        runs_dir: &std::path::Path,
        lim: &LessonLimits,
    ) -> Result<HistoryImportReport, CatDbError> {
        self.lessons_schema()?;
        let mut dirs: Vec<std::path::PathBuf> = std::fs::read_dir(runs_dir)
            .map_err(|_| CatDbError("io"))?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false)) // no links (CWE-59)
            .map(|e| e.path())
            .take(MAX_IMPORT_RUNS)
            .collect();
        dirs.sort(); // run ids start with the UTC time, so name order is time order
        let mut rep = HistoryImportReport::default();
        for d in dirs {
            rep.runs_seen += 1;
            let Some(m) = read_capped(&d.join("manifest.json"), MAX_MANIFEST_BYTES) else {
                rep.skipped += 1;
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&m) else {
                rep.skipped += 1;
                continue;
            };
            let r = &v["run"];
            let field = |k: &str| r[k].as_str().unwrap_or("").to_string();
            let (id, verdict) = (field("id"), field("verdict"));
            if id.is_empty() || id.len() > 200 {
                rep.skipped += 1;
                continue;
            }
            let done: bool = self
                .conn()
                .query_row(
                    "SELECT 1 FROM lesson_import WHERE run_id = ?1",
                    params![id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(sq)?
                .unwrap_or(false);
            if done {
                rep.already_imported += 1;
                continue;
            }
            let Some(at) = parse_utc(&field("date_utc")) else {
                rep.skipped += 1;
                continue;
            };
            let clean = |x: String| -> String {
                let t: String = x
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .take(40)
                    .collect();
                if t.is_empty() {
                    "unknown".into()
                } else {
                    t
                }
            };
            let (area, kind, machine) = (
                clean(field("area")),
                clean(field("kind")),
                clean(field("machine")),
            );
            let tool = format!("test:{area}");
            let shape_text = format!("{kind} tests in {area} failed on {machine}");
            let mut sig_done: Option<String> = None;
            match verdict.as_str() {
                "fail" => {
                    let run_md =
                        read_capped(&d.join("RUN.md"), MAX_RUNMD_BYTES).unwrap_or_default();
                    let ctx = format!(
                        "run {id}: {} | {} | {}",
                        field("title"),
                        field("verdict_reason"),
                        failures_section(&run_md)
                    );
                    let o = self.lesson_record_failure(&tool, &shape_text, &ctx, at, lim)?;
                    rep.failures_recorded += 1;
                    sig_done = Some(o.signature);
                }
                "pass" => {
                    let sig = signature(&tool, &normalize(&shape_text));
                    if let Some(l) = self.lesson_get(&sig)? {
                        if matches!(
                            l.status.as_str(),
                            "open" | "regressed" | "learned" | "unresolved"
                        ) {
                            let commit: String = field("commit").chars().take(12).collect();
                            self.lesson_record_fix(
                                &sig,
                                &format!(
                                    "passed again in run {id} (commit {commit}): {}",
                                    cut(&field("title"), 1000)
                                ),
                                "test",
                                at,
                            )?;
                            self.lesson_verify(&sig, at)?;
                            rep.verified_by_pass += 1;
                            sig_done = Some(sig);
                        }
                    }
                }
                _ => rep.skipped += 1,
            }
            self.conn()
                .execute(
                    "INSERT INTO lesson_import(run_id, verdict, signature) VALUES (?1, ?2, ?3)",
                    params![id, cut(&verdict, 16), sig_done],
                )
                .map_err(sq)?;
        }
        Ok(rep)
    }

    /// One lesson by signature.
    pub fn lesson_get(&self, sig: &str) -> Result<Option<Lesson>, CatDbError> {
        self.lessons_schema()?;
        let sig = check_signature(sig)?;
        self.conn()
            .query_row(
                &format!("SELECT {LESSON_COLS} FROM lesson WHERE signature = ?1"),
                params![sig],
                row_to_lesson,
            )
            .optional()
            .map_err(sq)
    }

    /// Exact lookup: the lesson for this tool + error shape, without recording anything.
    pub fn lesson_lookup(&self, tool: &str, error: &str) -> Result<Option<Lesson>, CatDbError> {
        let tool = check_tool(tool)?;
        self.lessons_schema()?;
        let sig = self.resolve_signature(&signature(tool, &normalize(&cut(error, 16 * 1024))))?;
        self.lesson_get(&sig)
    }

    /// The current lesson for a signature, following family merges (LRN-6 aliases). Used by the proxy to re-read a
    /// fix recorded after a session's first failure (LRN-PC-4 follow-up). Errors: `bad_signature`, `store`.
    pub fn lesson_lookup_signature(&self, sig: &str) -> Result<Option<Lesson>, CatDbError> {
        self.lessons_schema()?;
        let sig = check_signature(sig)?;
        let head = self.resolve_signature(sig)?;
        self.lesson_get(&head)
    }

    /// Lessons, newest first; optional `tool` and `status` filters; `limit` 1..=500.
    pub fn lessons_list(
        &self,
        tool: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Lesson>, CatDbError> {
        self.lessons_schema()?;
        let tool = tool.map(check_tool).transpose()?;
        if let Some(s) = status {
            if !matches!(
                s,
                "open" | "learned" | "verified" | "regressed" | "unresolved"
            ) {
                return Err(CatDbError("bad_status"));
            }
        }
        let mut st = self
            .conn()
            .prepare(&format!(
                "SELECT {LESSON_COLS} FROM lesson WHERE (?1 IS NULL OR tool = ?1) AND (?2 IS NULL OR status = ?2) \
                 ORDER BY last_seen DESC LIMIT ?3"
            ))
            .map_err(sq)?;
        let rows = st
            .query_map(
                params![tool, status, limit.clamp(1, 500) as i64],
                row_to_lesson,
            )
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq);
        rows
    }

    /// Deletes a lesson, its samples and its taught passage.
    pub fn lesson_delete(&mut self, sig: &str) -> Result<(), CatDbError> {
        self.lessons_schema()?;
        let sig = check_signature(sig)?.to_string();
        let pid: Option<Option<i64>> = self
            .conn()
            .query_row(
                "SELECT passage_id FROM lesson WHERE signature = ?1",
                params![sig],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        match pid {
            None => Err(CatDbError("not_found")),
            Some(p) => self.lesson_delete_inner(&sig, p),
        }
    }

    /// Counts and stored bytes.
    pub fn lessons_stats(&self) -> Result<LessonStats, CatDbError> {
        self.lessons_schema()?;
        let c = self.conn();
        let lessons = c
            .query_row("SELECT COUNT(*) FROM lesson", [], |r| r.get(0))
            .map_err(sq)?;
        let (samples, sample_bytes) = c
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(error) + LENGTH(context)), 0) FROM lesson_sample",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sq)?;
        let mut st = c
            .prepare("SELECT status, COUNT(*) FROM lesson GROUP BY status ORDER BY status")
            .map_err(sq)?;
        let by_status = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(LessonStats {
            lessons,
            by_status,
            samples,
            sample_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_groups_value_variants() {
        let a = normalize("file /tmp/a1/x.rs:12 not found (os error 2) id 9f3c2a1b7d");
        let b = normalize("File /tmp/b7/x.rs:40 not found (os error 2) id 0a1b2c3d4e");
        assert_eq!(a, b);
        assert_eq!(a, "file <path:x.rs> not found os error # id <id>");
        assert_eq!(
            normalize("unknown column 'foo' at line 3"),
            normalize("unknown column \"bar_baz\" at line 99")
        );
        assert_ne!(normalize("permission denied"), normalize("not found"));
    }

    /// LRN-PC-2 (real errors, 2026-12-12): different failing tests must not share one lesson.
    #[test]
    fn panics_of_different_tests_are_different_shapes() {
        let p = |t: &str, f: &str, l: u32| {
            normalize(&format!(
                "thread '{t}' panicked at {f}:{l}:9:\nassertion `left == right` failed\n  left: 3\n right: 4"
            ))
        };
        let a = p(
            "tests::cap_281_pins",
            "crates/nexus-proxy/tests/caps.rs",
            120,
        );
        assert_eq!(
            a,
            p(
                "tests::cap_281_pins",
                "/home/someone/w/crates/nexus-proxy/tests/caps.rs",
                133
            )
        );
        assert_ne!(
            a,
            p(
                "tests::cap_282_pins",
                "crates/nexus-proxy/tests/caps.rs",
                120
            )
        );
        assert_ne!(
            a,
            p(
                "tests::cap_281_pins",
                "crates/nexus-proxy/tests/other.rs",
                120
            )
        );
        assert!(
            a.starts_with("thread 'tests::cap_281_pins' panicked at <path:caps.rs>"),
            "{a}"
        );
        assert_eq!(
            normalize("no file /tmp/build-99"),
            normalize("no file /var/build-7")
        );
        // Top-level integration tests have no `::`; `thread` before the quote keeps them apart too.
        assert_ne!(
            normalize("thread 'alpha_test' panicked at a.rs:1:1"),
            normalize("thread 'beta_test' panicked at a.rs:1:1")
        );
        // Ordinary quoted values still group, and so do short command names.
        assert_eq!(
            normalize("linker `cc` not found"),
            normalize("linker `gcc` not found")
        );
        // A quoted value with spaces or odd characters is never kept, even after `thread`.
        assert_eq!(normalize("thread 'a b' x"), "thread <q> x");
    }

    #[test]
    fn scrub_removes_common_secrets() {
        let s = scrub(
            "auth failed: Authorization: Bearer abcDEF123456 for https://bob:hunter2@db.example.org/x \
             password=hunter2 key: sk-ABCDEF0123456789 token ghp_0123456789abcdefABCDEF0123456789 ok",
        );
        for leaked in [
            "abcDEF123456",
            "hunter2",
            "sk-ABCDEF0123456789",
            "ghp_0123456789abcdefABCDEF0123456789",
        ] {
            assert!(!s.contains(leaked), "{leaked} leaked: {s}");
        }
        assert!(s.contains("db.example.org") && s.ends_with("ok"), "{s}");
        assert_eq!(
            scrub(concat!("x -----BEGIN ", "PRIVATE KEY----- abc")),
            "x <redacted pem>"
        );
    }

    #[test]
    fn ymd_is_correct() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(1_765_238_400), "2025-12-09");
        assert_eq!(parse_utc("2025-12-09T00:00:00Z"), Some(1_765_238_400));
        assert_eq!(
            parse_utc("2026-11-23T19:06:17Z").map(ymd).as_deref(),
            Some("2026-11-23")
        );
        assert_eq!(parse_utc("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_utc("junk"), None);
    }
}
