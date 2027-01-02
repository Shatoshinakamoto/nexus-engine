//! File: crates/nexus-catdb/src/transcripts.rs
//!
//! Purpose: NTI-84 and NTI-46 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). An **opt-in, read-only importer** of
//! other coding agents' local session transcripts (Claude Code `~/.claude/projects/**/*.jsonl`, Codex
//! `~/.codex/sessions/**/rollout-*.jsonl`; the deja-vu idea, `vshulcz/deja-vu`, MIT, formats read from its fixtures)
//! into a catdb file:
//! - NTI-84: each session becomes a redacted Markdown transcript taught under `transcripts/<source>/<project>`, so
//!   routed context and `search` find earlier work ("what did the other agent decide about X?") for hand-off.
//! - NTI-46: each failed tool call becomes an experience-memory lesson (`lessons.rs`, tool label
//!   `<source>:<tool>`); when a later call of the same tool in that session succeeded, its input is recorded as a
//!   low-confidence `agent` fix candidate. Lessons keep only a SHA-256 of the session id (`lesson_source`), never
//!   the raw log.
//!
//! Inputs and trust boundaries: transcript files are UNTRUSTED (written by other programs and models; they hold
//! secrets, personal data and prompt-injection text). They are read, never written, moved or executed. Only the
//! PERSON turns a source on (CLI `transcripts enable`; nothing over MCP), and import does nothing for a source
//! that is off (default off). Nothing leaves the computer: this module opens no network connection.
//!
//! Security controls:
//! - Redaction (CWE-532, CWE-200, CWE-798): every text taught or recorded passes the `nexus pack` redactor
//!   (`nexus_redact::redact_counted`) and then the catdb scrubber (`lessons::scrub`, which also cuts credentials out
//!   of links); control characters are removed (CWE-150). Citations name `<source> session <sha12>`, never a path
//!   (paths hold user names).
//! - Opt-in per source, deny by default (NIST AC-3, privacy by default); `disable` stops future imports.
//! - Bounded reading (CWE-400 / CWE-770): files only (no links followed, CWE-59), ≤ 64 MiB per file, lines
//!   ≤ 4 MiB, ≤ 5,000 files per import, walk depth ≤ 6, transcript ≤ 1 MiB per session (oldest turns kept).
//! - Idempotent re-import: a session whose content hash is unchanged is skipped; a grown session replaces its old
//!   passages (secure delete) and only its new tool events become lessons.
//! - Parsing is serde_json per line; a bad line is skipped, never fatal (CWE-20).
//!
//! Following these controls does not by itself make a system compliant with any standard; that needs assessment.
//!
//! Dependencies: serde_json, sha2, hex, rusqlite (workspace pins); nexus-redact (shared redaction rules).

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::db::CatDb;
use crate::lessons::{scrub, LessonLimits};
use crate::CatDbError;

/// Largest transcript file read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Longest JSONL line parsed (longer lines are skipped).
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Most files read in one import.
pub const MAX_FILES: usize = 5_000;
/// Deepest folder level walked below the source root.
pub const MAX_DEPTH: usize = 6;
/// Largest Markdown transcript taught per session (bytes).
pub const MAX_TRANSCRIPT_BYTES: usize = 1024 * 1024;
/// Longest single message kept in a transcript.
const MAX_MESSAGE_CHARS: usize = 8_000;
/// Longest tool input or error excerpt kept.
const MAX_EXCERPT_CHARS: usize = 600;

/// A transcript source the importer knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    /// Claude Code (`~/.claude/projects/<project>/<session>.jsonl`).
    ClaudeCode,
    /// OpenAI Codex CLI (`$CODEX_HOME` or `~/.codex`, `sessions/YYYY/MM/DD/rollout-*.jsonl`).
    Codex,
}

/// Every known source.
pub const SOURCES: [Source; 2] = [Source::ClaudeCode, Source::Codex];

impl Source {
    /// The source's name (`claude-code`, `codex`).
    pub fn name(self) -> &'static str {
        match self {
            Source::ClaudeCode => "claude-code",
            Source::Codex => "codex",
        }
    }

    /// Parses a source name. Errors: `unknown_source`.
    pub fn parse(s: &str) -> Result<Self, CatDbError> {
        SOURCES
            .into_iter()
            .find(|x| x.name() == s)
            .ok_or(CatDbError("unknown_source"))
    }

    /// Where this source keeps its transcripts for the current user, if a home folder is known.
    pub fn default_root(self) -> Option<PathBuf> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        match self {
            Source::ClaudeCode => home.map(|h| h.join(".claude").join("projects")),
            Source::Codex => std::env::var_os("CODEX_HOME")
                .map(PathBuf::from)
                .or_else(|| home.map(|h| h.join(".codex")))
                .map(|c| c.join("sessions")),
        }
    }

    fn wants(self, name: &str) -> bool {
        match self {
            Source::ClaudeCode => name.ends_with(".jsonl"),
            Source::Codex => name.starts_with("rollout-") && name.ends_with(".jsonl"),
        }
    }

    fn meta_key(self) -> String {
        format!("transcripts.{}", self.name())
    }
}

/// One tool call seen in a session.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolEvent {
    /// The tool's name as the agent called it (`Bash`, `exec_command`, ...).
    pub tool: String,
    /// Short input excerpt (command line or compact JSON).
    pub input: String,
    /// Whether the call failed (`is_error`, or a non-zero exit code).
    pub failed: bool,
    /// Error excerpt (for failed calls).
    pub error: String,
}

/// One parsed session.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Session {
    /// The agent's session id (hashed before storage).
    pub id: String,
    /// Project label: the last folder name of the session's working directory.
    pub project: String,
    /// (`user` | `assistant`, text) in order.
    pub turns: Vec<(String, String)>,
    /// Tool calls in order, with their outcome once known.
    pub tools: Vec<ToolEvent>,
}

/// Status of one source.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SourceStatus {
    pub source: Source,
    /// The person turned it on.
    pub enabled: bool,
    /// Default folder (None when no home folder is known). Shown to the person only; never stored.
    pub root: Option<String>,
    /// Sessions imported so far.
    pub sessions: i64,
}

/// What one import did.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct ImportReport {
    pub files_seen: usize,
    pub sessions_imported: usize,
    pub sessions_unchanged: usize,
    pub sessions_skipped: usize,
    pub passages: usize,
    pub redactions: usize,
    pub lessons_failures: usize,
    pub lessons_fixes: usize,
    /// Files over the size cap, unreadable, or past the file cap.
    pub files_skipped: usize,
}

fn sq(_: rusqlite::Error) -> CatDbError {
    CatDbError("store")
}

fn sha_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// Keeps at most `n` characters, marking a cut.
fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push_str(" [...]");
        t
    }
}

/// Removes control characters except tab and newline (CWE-150).
fn strip_controls(s: &str) -> String {
    s.chars()
        .filter(|c| {
            let u = *c as u32;
            *c == '\n' || *c == '\t' || !(u < 0x20 || u == 0x7f || (0x80..=0x9f).contains(&u))
        })
        .collect()
}

/// Redacts untrusted transcript text: the `nexus pack` redactor, then the catdb scrubber (links with credentials,
/// `password: x` spelled with a space, high-entropy strings). Returns the text and the number of replacements.
pub fn redact_text(text: &str) -> (String, usize) {
    let (a, n) = nexus_redact::redact_counted(&strip_controls(text));
    let b = scrub(&a);
    let m = b
        .matches("<redacted")
        .count()
        .saturating_sub(a.matches("<redacted").count());
    (b, n + m)
}

/// Text of a message `content`: a string, or the `text` of each text-like item.
fn content_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .filter_map(|i| match i.get("type").and_then(Value::as_str) {
                Some("text" | "input_text" | "output_text") => {
                    i.get("text").and_then(Value::as_str)
                }
                None => i.as_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Short excerpt of a tool input: the command for shells, else compact JSON.
fn input_excerpt(v: &Value) -> String {
    let s = ["command", "cmd"]
        .iter()
        .find_map(|k| v.get(*k))
        .map(|c| match c {
            Value::String(s) => s.clone(),
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            other => other.to_string(),
        })
        .unwrap_or_else(|| v.to_string());
    cut(&s, MAX_EXCERPT_CHARS)
}

/// Last folder name of a working directory, as a category segment (`[a-z0-9_-]{1,48}`), else `unknown`.
pub fn project_slug(cwd: &str) -> String {
    let last = cwd
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    let mut s: String = last
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(48)
        .collect();
    if s.is_empty() {
        s = "unknown".into();
    }
    s
}

/// Parses a Claude Code transcript (one JSON object per line). Lines of other sessions in the same file become
/// their own sessions.
pub fn parse_claude(lines: &[Value]) -> Vec<Session> {
    let mut out: Vec<Session> = Vec::new();
    // tool_use id -> (session index, tool index)
    let mut ids: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::new();
    for v in lines {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        if kind != "user" && kind != "assistant" {
            continue;
        }
        let sid = v
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let si = match out.iter().position(|s| s.id == sid) {
            Some(i) => i,
            None => {
                out.push(Session {
                    id: sid.clone(),
                    ..Default::default()
                });
                out.len() - 1
            }
        };
        if out[si].project.is_empty() {
            if let Some(c) = v.get("cwd").and_then(Value::as_str) {
                out[si].project = project_slug(c);
            }
        }
        let Some(msg) = v.get("message") else {
            continue;
        };
        let role = msg
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or(kind)
            .to_string();
        let content = msg.get("content").cloned().unwrap_or(Value::Null);
        let text = content_text(&content);
        if !text.trim().is_empty() {
            out[si]
                .turns
                .push((role.clone(), cut(text.trim(), MAX_MESSAGE_CHARS)));
        }
        if let Value::Array(items) = &content {
            for i in items {
                match i.get("type").and_then(Value::as_str) {
                    Some("tool_use") => {
                        let name = i
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("tool")
                            .to_string();
                        let input = input_excerpt(i.get("input").unwrap_or(&Value::Null));
                        out[si].tools.push(ToolEvent {
                            tool: name,
                            input,
                            failed: false,
                            error: String::new(),
                        });
                        if let Some(id) = i.get("id").and_then(Value::as_str) {
                            ids.insert(id.to_string(), (si, out[si].tools.len() - 1));
                        }
                    }
                    Some("tool_result") => {
                        let failed = i.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                        let id = i.get("tool_use_id").and_then(Value::as_str).unwrap_or("");
                        if let Some(&(s, t)) = ids.get(id) {
                            if failed {
                                let e = content_text(i.get("content").unwrap_or(&Value::Null));
                                out[s].tools[t].failed = true;
                                out[s].tools[t].error = cut(e.trim(), MAX_EXCERPT_CHARS);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out.retain(|s| !s.id.is_empty());
    for s in &mut out {
        if s.project.is_empty() {
            s.project = "unknown".into();
        }
    }
    out
}

/// Exit code a Codex tool output states (`Process exited with code N`, `Exit code: N`, or JSON
/// `metadata.exit_code`), if any.
fn codex_exit(out: &str) -> Option<i64> {
    for line in out.lines().take(8) {
        for p in ["Process exited with code ", "Exit code: "] {
            if let Some(rest) = line.trim().strip_prefix(p) {
                if let Ok(n) = rest.trim().parse() {
                    return Some(n);
                }
            }
        }
    }
    serde_json::from_str::<Value>(out)
        .ok()?
        .get("metadata")?
        .get("exit_code")?
        .as_i64()
}

/// Parses a Codex rollout file (one session).
pub fn parse_codex(lines: &[Value]) -> Session {
    let mut s = Session::default();
    let mut calls: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for v in lines {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        let p = v.get("payload").cloned().unwrap_or(Value::Null);
        match kind {
            "session_meta" => {
                if let Some(id) = p
                    .get("session_id")
                    .or_else(|| p.get("id"))
                    .and_then(Value::as_str)
                {
                    s.id = id.to_string();
                }
                if let Some(c) = p.get("cwd").and_then(Value::as_str) {
                    s.project = project_slug(c);
                }
            }
            "response_item" => match p.get("type").and_then(Value::as_str).unwrap_or("message") {
                "message" => {
                    let role = p.get("role").and_then(Value::as_str).unwrap_or("");
                    if role == "user" || role == "assistant" {
                        let t = content_text(p.get("content").unwrap_or(&Value::Null));
                        if !t.trim().is_empty() {
                            s.turns
                                .push((role.to_string(), cut(t.trim(), MAX_MESSAGE_CHARS)));
                        }
                    }
                }
                "function_call" | "custom_tool_call" => {
                    let name = p
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("tool")
                        .to_string();
                    let args = p.get("arguments").or_else(|| p.get("input"));
                    let input = match args {
                        Some(Value::String(a)) => match serde_json::from_str::<Value>(a) {
                            Ok(j) => input_excerpt(&j),
                            Err(_) => cut(a, MAX_EXCERPT_CHARS),
                        },
                        Some(j) => input_excerpt(j),
                        None => String::new(),
                    };
                    s.tools.push(ToolEvent {
                        tool: name,
                        input,
                        failed: false,
                        error: String::new(),
                    });
                    if let Some(id) = p.get("call_id").and_then(Value::as_str) {
                        calls.insert(id.to_string(), s.tools.len() - 1);
                    }
                }
                "function_call_output" | "custom_tool_call_output" => {
                    let out = match p.get("output") {
                        Some(Value::String(o)) => o.clone(),
                        Some(o) => o
                            .get("output")
                            .map(content_text)
                            .unwrap_or_else(|| o.to_string()),
                        None => String::new(),
                    };
                    let id = p.get("call_id").and_then(Value::as_str).unwrap_or("");
                    if let (Some(&t), Some(code)) = (calls.get(id), codex_exit(&out)) {
                        if code != 0 {
                            // The JSON form keeps the text under "output".
                            let body = serde_json::from_str::<Value>(&out)
                                .ok()
                                .and_then(|j| {
                                    j.get("output").and_then(Value::as_str).map(str::to_string)
                                })
                                .unwrap_or(out);
                            let body = match body.find("\nOutput:\n") {
                                Some(i) => body[i + 9..].to_string(),
                                None => body,
                            };
                            s.tools[t].failed = true;
                            s.tools[t].error = cut(body.trim(), MAX_EXCERPT_CHARS);
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    if s.project.is_empty() {
        s.project = "unknown".into();
    }
    s
}

/// Reads a JSONL file within the caps. Returns the parsed lines and the raw content hash.
fn read_jsonl(path: &Path) -> Result<(Vec<Value>, String), CatDbError> {
    // SECURITY: no links, regular files only, size-capped (CWE-59, CWE-400).
    let m = std::fs::symlink_metadata(path).map_err(|_| CatDbError("io"))?;
    if !m.file_type().is_file() || m.len() > MAX_FILE_BYTES {
        return Err(CatDbError("skipped"));
    }
    let f = std::fs::File::open(path).map_err(|_| CatDbError("io"))?;
    let mut r = BufReader::new(f.take(MAX_FILE_BYTES));
    let mut hasher = Sha256::new();
    let mut out = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = r
            .read_until(b'\n', &mut buf)
            .map_err(|_| CatDbError("io"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf);
        if buf.len() > MAX_LINE_BYTES {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
            out.push(v);
        }
    }
    Ok((out, hex::encode(hasher.finalize())))
}

/// Lists candidate files below `root` (no links followed, depth and count capped), sorted for a stable order.
pub fn list_files(source: Source, root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() && depth < MAX_DEPTH {
                stack.push((p, depth + 1));
            } else if ft.is_file() && source.wants(&e.file_name().to_string_lossy()) {
                out.push(p);
            }
            // SECURITY: symlinks are neither followed nor read (CWE-59).
        }
    }
    out.sort();
    out
}

/// The document name that a session's passages are taught under (its parts are `name#part-N`). A session is replaced or
/// forgotten only by passages with this name.
///
/// * `session_sha`: SHA-256 (hex) of the session id; a shorter value from a damaged file is used as it is.
fn document_name(source: Source, session_sha: &str) -> String {
    let short = session_sha.get(..12).unwrap_or(session_sha);
    format!("{} session {short}", source.name())
}

/// Renders a session as Markdown (before redaction).
fn render(source: Source, short: &str, s: &Session) -> String {
    let mut md = format!(
        "# {} session {} (project {})\n\n",
        source.name(),
        short,
        s.project
    );
    for (role, text) in &s.turns {
        md.push_str(&format!("## {role}\n\n{text}\n\n"));
    }
    let failed: Vec<&ToolEvent> = s.tools.iter().filter(|t| t.failed).collect();
    if !s.tools.is_empty() {
        md.push_str(&format!(
            "## tools\n\n{} calls, {} failed\n\n",
            s.tools.len(),
            failed.len()
        ));
        for t in s.tools.iter().take(200) {
            let mark = if t.failed { " (failed)" } else { "" };
            md.push_str(&format!(
                "- `{}`{}: {}\n",
                t.tool,
                mark,
                t.input.replace('\n', " ")
            ));
            if t.failed && !t.error.is_empty() {
                md.push_str(&format!("  error: {}\n", t.error.replace('\n', " ")));
            }
        }
    }
    if md.len() > MAX_TRANSCRIPT_BYTES {
        let mut end = MAX_TRANSCRIPT_BYTES;
        while !md.is_char_boundary(end) {
            end -= 1;
        }
        md.truncate(end);
        md.push_str("\n\n[transcript cut at 1 MiB]\n");
    }
    md
}

impl CatDb {
    fn transcripts_schema(&self) -> Result<(), CatDbError> {
        self.conn()
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS transcript_import(
                   source TEXT NOT NULL,
                   session_sha TEXT NOT NULL,
                   content_sha TEXT NOT NULL,
                   passages TEXT NOT NULL,
                   tool_events INTEGER NOT NULL,
                   at INTEGER NOT NULL,
                   PRIMARY KEY(source, session_sha));
                 CREATE TABLE IF NOT EXISTS lesson_source(
                   signature TEXT NOT NULL,
                   session_sha TEXT NOT NULL,
                   at INTEGER NOT NULL,
                   PRIMARY KEY(signature, session_sha));",
            )
            .map_err(sq)
    }

    /// Turns one source on or off (person only). Off is the default; turning it off stops future imports but keeps
    /// what was imported (forget it with `transcripts forget`).
    pub fn transcripts_enable(&mut self, source: Source, on: bool) -> Result<(), CatDbError> {
        self.transcripts_schema()?;
        if on {
            self.conn()
                .execute(
                    "INSERT INTO meta(key, value) VALUES (?1, 'on') ON CONFLICT(key) DO UPDATE SET value='on'",
                    params![source.meta_key()],
                )
                .map_err(sq)?;
        } else {
            self.conn()
                .execute(
                    "DELETE FROM meta WHERE key = ?1",
                    params![source.meta_key()],
                )
                .map_err(sq)?;
        }
        Ok(())
    }

    /// Whether the person turned a source on.
    pub fn transcripts_enabled(&self, source: Source) -> Result<bool, CatDbError> {
        let v: Option<String> = self
            .conn()
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![source.meta_key()],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        Ok(v.as_deref() == Some("on"))
    }

    /// Status of every source.
    pub fn transcripts_status(&self) -> Result<Vec<SourceStatus>, CatDbError> {
        self.transcripts_schema()?;
        let mut out = Vec::new();
        for s in SOURCES {
            let n: i64 = self
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM transcript_import WHERE source = ?1",
                    params![s.name()],
                    |r| r.get(0),
                )
                .map_err(sq)?;
            out.push(SourceStatus {
                source: s,
                enabled: self.transcripts_enabled(s)?,
                root: s.default_root().map(|p| p.display().to_string()),
                sessions: n,
            });
        }
        Ok(out)
    }

    /// Imports one source's sessions from `root` (default: the source's usual folder). Refused with
    /// `source_off` unless the person turned the source on.
    ///
    /// * `lessons`: also record failed tool calls as lessons (NTI-46).
    ///
    /// Errors: `source_off`, `no_root`, store errors.
    pub fn transcripts_import(
        &mut self,
        source: Source,
        root: Option<&Path>,
        lessons: bool,
        now: i64,
    ) -> Result<ImportReport, CatDbError> {
        self.transcripts_schema()?;
        // SECURITY: deny by default; only the person's `enable` opens a source (privacy by default, NIST AC-3).
        if !self.transcripts_enabled(source)? {
            return Err(CatDbError("source_off"));
        }
        let root = match root {
            Some(r) => r.to_path_buf(),
            None => source.default_root().ok_or(CatDbError("no_root"))?,
        };
        let mut rep = ImportReport::default();
        let files = list_files(source, &root);
        for (i, f) in files.iter().enumerate() {
            rep.files_seen += 1;
            if i >= MAX_FILES {
                rep.files_skipped += 1;
                continue;
            }
            let Ok((lines, content_sha)) = read_jsonl(f) else {
                rep.files_skipped += 1;
                continue;
            };
            let sessions = match source {
                Source::ClaudeCode => parse_claude(&lines),
                Source::Codex => {
                    let mut s = parse_codex(&lines);
                    if s.id.is_empty() {
                        // Older rollouts carry no session_meta: the file content names the session.
                        s.id = format!("file-{}", &content_sha[..16]);
                    }
                    vec![s]
                }
            };
            for s in sessions {
                self.import_session(source, &s, &content_sha, lessons, now, &mut rep)?;
            }
        }
        Ok(rep)
    }

    fn import_session(
        &mut self,
        source: Source,
        s: &Session,
        content_sha: &str,
        lessons: bool,
        now: i64,
        rep: &mut ImportReport,
    ) -> Result<(), CatDbError> {
        // SECURITY: only a hash of the session id is stored (CWE-200).
        let session_sha = sha_hex(&format!("{}:{}", source.name(), s.id));
        let short = &session_sha[..12];
        // A file with several sessions shares one content hash; key the "unchanged" check per session.
        let ckey = sha_hex(&format!(
            "{content_sha}:{session_sha}:{}:{}",
            s.turns.len(),
            s.tools.len()
        ));
        let prev: Option<(String, String, i64)> = self
            .conn()
            .query_row(
                "SELECT content_sha, passages, tool_events FROM transcript_import WHERE source = ?1 AND session_sha = ?2",
                params![source.name(), session_sha],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sq)?;
        if let Some((c, _, _)) = &prev {
            if *c == ckey {
                rep.sessions_unchanged += 1;
                return Ok(());
            }
        }
        if s.turns.is_empty() && s.tools.is_empty() {
            rep.sessions_skipped += 1;
            return Ok(());
        }
        let name = document_name(source, &session_sha);
        // Replace the old passages of a grown session (secure delete through `forget_from`).
        let old_events = prev.as_ref().map(|p| p.2).unwrap_or(0).max(0) as usize;
        if let Some((_, ids, _)) = &prev {
            for id in serde_json::from_str::<Vec<i64>>(ids).unwrap_or_default() {
                // SECURITY: only passages of this session, never what a noted number may mean today (CWE-639).
                let _ = self.forget_from(id, &name);
            }
        }
        let (md, n) = redact_text(&render(source, short, s));
        rep.redactions += n;
        let category = format!("transcripts/{}/{}", source.name(), s.project);
        let taught = crate::docs::teach_markdown(self, &category, &name, &md, 4_000)?;
        rep.passages += taught.passage_ids.len();
        if lessons {
            self.session_lessons(source, s, old_events, &session_sha, now, rep)?;
        }
        let ids = serde_json::to_string(&taught.passage_ids).map_err(|_| CatDbError("encode"))?;
        self.conn()
            .execute(
                "INSERT INTO transcript_import(source, session_sha, content_sha, passages, tool_events, at) \
                 VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(source, session_sha) DO UPDATE SET \
                 content_sha=excluded.content_sha, passages=excluded.passages, tool_events=excluded.tool_events, at=excluded.at",
                params![source.name(), session_sha, ckey, ids, s.tools.len() as i64, now],
            )
            .map_err(sq)?;
        rep.sessions_imported += 1;
        Ok(())
    }

    /// NTI-46: failed tool calls (events from index `from` on) become lessons; a later successful call of the same
    /// tool in the session is recorded as an `agent` fix candidate (low confidence, never verified here).
    fn session_lessons(
        &mut self,
        source: Source,
        s: &Session,
        from: usize,
        session_sha: &str,
        now: i64,
        rep: &mut ImportReport,
    ) -> Result<(), CatDbError> {
        let lim = LessonLimits::default();
        for (i, t) in s.tools.iter().enumerate().skip(from) {
            if !t.failed || t.error.trim().is_empty() {
                continue;
            }
            let tool: String = format!("{}:{}", source.name(), t.tool)
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .take(64)
                .collect();
            let (err, _) = redact_text(&t.error);
            let (input, _) = redact_text(&t.input);
            let context = format!(
                "{} session {}; call: {}",
                source.name(),
                &session_sha[..12],
                cut(&input, 300)
            );
            let Ok(o) = self.lesson_record_failure(&tool, &err, &context, now, &lim) else {
                continue;
            };
            rep.lessons_failures += 1;
            self.conn()
                .execute(
                    "INSERT OR IGNORE INTO lesson_source(signature, session_sha, at) VALUES (?1, ?2, ?3)",
                    params![o.signature, session_sha, now],
                )
                .map_err(sq)?;
            // The next call of the same tool that succeeded, if it differs from the failed one.
            if let Some(ok) = s.tools[i + 1..]
                .iter()
                .find(|n| n.tool == t.tool && !n.failed)
            {
                if ok.input != t.input && !ok.input.trim().is_empty() {
                    let (fix, _) = redact_text(&ok.input);
                    let fix = format!(
                        "Later in the same session this call succeeded: {}",
                        cut(&fix, 500)
                    );
                    if self
                        .lesson_record_fix(&o.signature, &fix, "agent", now)
                        .is_ok()
                    {
                        rep.lessons_fixes += 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Session hashes a lesson was learned from (NTI-46 provenance).
    pub fn lesson_sources(&self, signature: &str) -> Result<Vec<String>, CatDbError> {
        self.transcripts_schema()?;
        let mut st = self
            .conn()
            .prepare("SELECT session_sha FROM lesson_source WHERE signature = ?1 ORDER BY at, session_sha")
            .map_err(sq)?;
        let v = st
            .query_map(params![signature], |r| r.get::<_, String>(0))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Forgets everything imported from one source (passages with secure delete, import records, lesson
    /// provenance rows; lessons themselves stay, they are summaries). Returns passages forgotten.
    pub fn transcripts_forget(&mut self, source: Source) -> Result<usize, CatDbError> {
        self.transcripts_schema()?;
        let rows: Vec<(String, String)> = {
            let mut st = self
                .conn()
                .prepare("SELECT session_sha, passages FROM transcript_import WHERE source = ?1")
                .map_err(sq)?;
            let r = st
                .query_map(params![source.name()], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            r
        };
        let mut n = 0;
        for (sha, ids) in rows {
            for id in serde_json::from_str::<Vec<i64>>(&ids).unwrap_or_default() {
                // SECURITY: only passages of this session are forgotten and counted (CWE-639).
                if self.forget_from(id, &document_name(source, &sha)).is_ok() {
                    n += 1;
                }
            }
            self.conn()
                .execute(
                    "DELETE FROM lesson_source WHERE session_sha = ?1",
                    params![sha],
                )
                .map_err(sq)?;
        }
        self.conn()
            .execute(
                "DELETE FROM transcript_import WHERE source = ?1",
                params![source.name()],
            )
            .map_err(sq)?;
        Ok(n)
    }
}
