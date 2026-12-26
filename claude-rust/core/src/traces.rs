//! File: claude-rust/core/src/traces.rs
//!
//! Purpose: SHP-16 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): a searchable index of agent sessions on this computer. It
//! answers "where did I do that", "which session edited this file" and "how much happened on a day", and writes a list
//! of receipts without any text of the sessions.
//!
//! Inputs: the sessions of `nexus` (crate::agent_cli::SessionStore); after the person switched a source on, also the
//! session files of Claude Code (`projects/*/*.jsonl`) and Codex (`sessions/**/rollout-*.jsonl`). All of it is untrusted
//! text that may hold secrets.
//! Outputs: `<data>/develop/traces/<source>-<id>.json`, one small file for each session; search results.
//!
//! Security controls:
//! - Every text goes through nexus-redact before it is written, and the home folder's path becomes `~` (CWE-312,
//!   CWE-200, CWE-532). Results of tools and content of files are left out.
//! - Files of other programs are read only after an opt-in for each program, and never changed (NIST AC-6).
//! - No links are followed; ids are checked before they become file names (CWE-59, CWE-22).
//! - Sessions, bytes read, line length and stored text are capped (CWE-400, CWE-770).
//! - Nothing leaves the computer. Everything can be deleted; a session that was deleted here does not come back.
//!
//! Dependencies: serde, serde_json, nexus_redact; crate::{agent_cli, develop (lock), fsutil, usage}; no new crates.
//! Attribution: idea after Sheprd (Apache-2.0, CREDITS.md); no code copied.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent_cli::{is_session_id, SessionStore};
use crate::develop::{exclusive_lock, LockGuard};
use crate::docs_kit::clean_max;
use crate::fsutil::{
    ensure_private_dir, lexical_normalize, open_no_follow, plain_path, read_text_capped,
    remove_file_force, write_file_atomic,
};

/// Newest sessions of each source that are kept.
pub const MAX_SESSIONS: usize = 500;
/// Text kept of one session.
const MAX_TEXT: usize = 64 * 1024;
/// One message; more is cut at a line end before it is redacted.
const MAX_PIECE: usize = 32 * 1024;
const MAX_FILES: usize = 500;
/// Bytes read of one session file, and of all of them in one run.
const MAX_SOURCE: u64 = 64 * 1024 * 1024;
const MAX_RUN: u64 = 1024 * 1024 * 1024;
const MAX_LINE: usize = 4 * 1024 * 1024;
const MAX_DOC: usize = 1024 * 1024;
const MAX_WALK: usize = 50_000;
const MAX_HITS: usize = 50;
const MAX_FORGOTTEN: usize = 5_000;

/// Whose sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Nexus,
    ClaudeCode,
    Codex,
}

impl Source {
    pub const ALL: [Source; 3] = [Source::Nexus, Source::ClaudeCode, Source::Codex];

    pub fn as_str(self) -> &'static str {
        match self {
            Source::Nexus => "nexus",
            Source::ClaudeCode => "claude-code",
            Source::Codex => "codex",
        }
    }

    pub fn parse(s: &str) -> Option<Source> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// Where the sessions are. Tests give folders of their own.
#[derive(Clone, Debug)]
pub struct Roots {
    pub nexus: PathBuf,
    pub claude: Option<PathBuf>,
    pub codex: Option<PathBuf>,
    /// The person's home folder; written as `~`.
    pub home: Option<PathBuf>,
}

impl Roots {
    /// The usual places. `data` is the NEXUS data folder.
    pub fn usual(data: &Path) -> Roots {
        let var = |k: &str| {
            std::env::var_os(k)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let home = var(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        let under = |name: &str| home.as_ref().map(|h| h.join(name));
        Roots {
            nexus: data.join("cli").join("sessions"),
            claude: var("CLAUDE_CONFIG_DIR")
                .or_else(|| under(".claude"))
                .map(|d| d.join("projects")),
            codex: var("CODEX_HOME")
                .or_else(|| under(".codex"))
                .map(|d| d.join("sessions")),
            home,
        }
    }
}

/// What the person switched on, and sessions that must not come back.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    claude_code: bool,
    codex: bool,
    forgotten: Vec<String>,
}

impl Settings {
    fn on(&self, s: Source) -> bool {
        match s {
            Source::Nexus => true,
            Source::ClaudeCode => self.claude_code,
            Source::Codex => self.codex,
        }
    }
}

/// One session in the index. Every text in it is redacted.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Trace {
    pub source: Source,
    /// `<source>-<id of the session>`; also the file name.
    pub key: String,
    pub title: String,
    /// The folder it worked in, with `~` for the home folder.
    pub folder: String,
    pub model: String,
    /// Seconds since 1970.
    pub updated: u64,
    /// Files it changed, as `folder` is written.
    pub files: Vec<String>,
    /// UTC day -> messages.
    pub days: BTreeMap<String, u32>,
    pub messages: u32,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub text: String,
    /// True when text or files were left out for their size.
    pub cut: bool,
    /// Size and time of the source file, to skip what did not change.
    stamp: String,
}

/// One line of a result.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hit {
    pub key: String,
    pub source: Source,
    pub title: String,
    pub folder: String,
    pub model: String,
    pub updated: u64,
    pub files: usize,
    /// The line that fits the search, or the file.
    pub line: String,
    /// For a file: true when the same path was changed in another folder, such as another worktree.
    pub elsewhere: bool,
}

impl Hit {
    fn of(t: &Trace, line: String, elsewhere: bool) -> Hit {
        Hit {
            key: t.key.clone(),
            source: t.source,
            title: t.title.clone(),
            folder: t.folder.clone(),
            model: t.model.clone(),
            updated: t.updated,
            files: t.files.len(),
            line,
            elsewhere,
        }
    }
}

/// True for `<source>-<id>` with an id that is safe as a file name (CWE-22).
pub fn is_key(k: &str) -> bool {
    Source::ALL.into_iter().any(|s| {
        k.strip_prefix(s.as_str())
            .and_then(|r| r.strip_prefix('-'))
            .is_some_and(is_file_id)
    })
}

fn is_file_id(id: &str) -> bool {
    (1..=120).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A session file that was found.
struct Found {
    source: Source,
    id: String,
    path: PathBuf,
    len: u64,
    updated: u64,
    stamp: String,
}

/// Collects one session. Redacts everything that goes in.
struct Builder<'a> {
    home: Option<&'a str>,
    t: Trace,
    /// The folder as the session names it.
    folder: String,
    raw_files: BTreeSet<String>,
    /// (message id, prompt tokens, answer tokens) of the answer that is being read.
    open: (String, u64, u64),
}

impl<'a> Builder<'a> {
    fn new(f: &Found, home: Option<&'a str>) -> Self {
        let t = Trace {
            source: f.source,
            key: format!("{}-{}", f.source.as_str(), f.id),
            title: String::new(),
            folder: String::new(),
            model: String::new(),
            updated: f.updated,
            files: vec![],
            days: BTreeMap::new(),
            messages: 0,
            prompt_tokens: 0,
            completion_tokens: 0,
            text: String::new(),
            cut: false,
            stamp: f.stamp.clone(),
        };
        Builder {
            home,
            t,
            folder: String::new(),
            raw_files: BTreeSet::new(),
            open: (String::new(), 0, 0),
        }
    }

    /// SECURITY: the only way for text into a trace (CWE-312, CWE-200).
    fn clean(&self, s: &str) -> String {
        // The home folder goes first: the redactor turns `/home/<name>` into a placeholder, and after that the
        // folder is no longer found, so a file of this machine would look like one from elsewhere.
        let s = match self.home {
            Some(h) if h.len() > 3 && cfg!(windows) => {
                s.replace(h, "~").replace(&h.replace('/', "\\"), "~")
            }
            Some(h) if h.len() > 3 => s.replace(h, "~"),
            _ => s.to_string(),
        };
        nexus_redact::redact_counted(&s).0
    }

    fn message(&mut self, person: bool, text: &str, day: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        self.t.messages = self.t.messages.saturating_add(1);
        if is_day(day) && (self.t.days.len() < 400 || self.t.days.contains_key(day)) {
            *self.t.days.entry(day.to_string()).or_default() += 1;
        }
        if self.t.text.len() >= MAX_TEXT {
            self.t.cut = true;
            return;
        }
        let mut piece = text;
        if piece.len() > MAX_PIECE {
            // At a line end, so that no key is cut in two and then not known as one.
            let head = head_of(piece, MAX_PIECE);
            piece = head.rfind('\n').map_or("", |i| &head[..i]);
            self.t.cut = true;
        }
        let piece = self.clean(piece);
        if person && self.t.title.is_empty() {
            let line = piece.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            self.t.title = clean_max(line, 120);
        }
        self.t
            .text
            .push_str(if person { "you: " } else { "agent: " });
        self.t.text.push_str(&piece);
        self.t.text.push('\n');
        if self.t.text.len() > MAX_TEXT {
            let keep = head_of(&self.t.text, MAX_TEXT).len();
            self.t.text.truncate(keep);
            self.t.cut = true;
        }
    }

    fn file(&mut self, path: &str) {
        if path.is_empty() || path.len() > 4096 {
            return;
        }
        if self.raw_files.len() < MAX_FILES {
            self.raw_files.insert(path.to_string());
        } else {
            self.t.cut = true;
        }
    }

    fn tokens(&mut self, id: &str, prompt: u64, completion: u64) {
        // An answer comes in several lines with the same id, each with the count so far.
        if id.is_empty() || id != self.open.0 {
            self.t.prompt_tokens = self.t.prompt_tokens.saturating_add(self.open.1);
            self.t.completion_tokens = self.t.completion_tokens.saturating_add(self.open.2);
        }
        self.open = (id.to_string(), prompt, completion);
    }

    fn end(mut self) -> Trace {
        self.tokens("", 0, 0);
        let folder = PathBuf::from(&self.folder);
        let files: BTreeSet<String> = self
            .raw_files
            .iter()
            .map(|f| self.clean(&slashes(&lexical_normalize(&folder.join(f)))))
            .collect();
        self.t.files = files.into_iter().collect();
        self.t.folder = clean_max(&self.clean(&slashes(&folder)), 1000);
        self.t.model = clean_max(&self.clean(&self.t.model), 120);
        self.t
    }

    /// One line of a Claude Code session.
    fn claude_line(&mut self, v: &Value) {
        let kind = v["type"].as_str().unwrap_or("");
        if !matches!(kind, "user" | "assistant") || v["isMeta"] == true {
            return;
        }
        if let (true, Some(d)) = (self.folder.is_empty(), v["cwd"].as_str()) {
            self.folder = d.to_string();
        }
        let day = day_of(v);
        let m = &v["message"];
        if let Some(x) = m["model"].as_str().filter(|x| !x.starts_with('<')) {
            self.t.model = x.to_string();
        }
        if let Some(u) = m.get("usage") {
            let n = |k: &str| u[k].as_u64().unwrap_or(0);
            let prompt = n("input_tokens")
                .saturating_add(n("cache_creation_input_tokens"))
                .saturating_add(n("cache_read_input_tokens"));
            self.tokens(m["id"].as_str().unwrap_or(""), prompt, n("output_tokens"));
        }
        if let Some(s) = m["content"].as_str() {
            self.message(kind == "user", s, &day);
        }
        for part in m["content"].as_array().into_iter().flatten() {
            match part["type"].as_str() {
                Some("text") => {
                    self.message(kind == "user", part["text"].as_str().unwrap_or(""), &day);
                }
                Some("tool_use")
                    if matches!(
                        part["name"].as_str(),
                        Some("Edit" | "Write" | "MultiEdit" | "NotebookEdit")
                    ) =>
                {
                    let i = &part["input"];
                    let path = i["file_path"].as_str().or(i["notebook_path"].as_str());
                    self.file(path.unwrap_or(""));
                }
                _ => {}
            }
        }
    }

    /// One line of a Codex session.
    fn codex_line(&mut self, v: &Value) {
        let (p, day) = (&v["payload"], day_of(v));
        match (v["type"].as_str(), p["type"].as_str()) {
            (Some("session_meta"), _) => {
                if let Some(d) = p["cwd"].as_str() {
                    self.folder = d.to_string();
                }
            }
            (Some("turn_context"), _) => {
                if let Some(m) = p["model"].as_str() {
                    self.t.model = m.to_string();
                }
            }
            (Some("event_msg"), Some("token_count")) => {
                // A running total, so the last one counts.
                let u = &p["info"]["total_token_usage"];
                if let (Some(i), Some(o)) =
                    (u["input_tokens"].as_u64(), u["output_tokens"].as_u64())
                {
                    self.open = ("total".into(), i, o);
                }
            }
            (Some("response_item"), Some("message")) => {
                let person = match p["role"].as_str() {
                    Some("user") => true,
                    Some("assistant") => false,
                    _ => return,
                };
                for part in p["content"].as_array().into_iter().flatten() {
                    let s = part["text"].as_str().unwrap_or("");
                    // What the program itself puts in front of the first prompt.
                    if !s.trim_start().starts_with("<environment_context>") {
                        self.message(person, s, &day);
                    }
                }
            }
            (Some("response_item"), Some("custom_tool_call" | "function_call")) => {
                let s = p["input"]
                    .as_str()
                    .or(p["arguments"].as_str())
                    .unwrap_or("");
                if !s.contains("*** Begin Patch") {
                    return;
                }
                // Arguments are JSON in a text, where a line end is written as \n.
                let s = s.replace("\\n", "\n");
                for l in s.lines() {
                    for head in [
                        "*** Add File: ",
                        "*** Update File: ",
                        "*** Delete File: ",
                        "*** Move to: ",
                    ] {
                        if let Some(path) = l.strip_prefix(head) {
                            self.file(path.trim());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// The start of `s` with at most `max` bytes, cut between characters.
fn head_of(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_day(d: &str) -> bool {
    d.len() == 10
        && d.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 4 | 7) {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

/// The UTC day of a line's `timestamp`, or "".
fn day_of(v: &Value) -> String {
    v["timestamp"]
        .as_str()
        .and_then(|t| t.get(..10))
        .filter(|d| is_day(d))
        .unwrap_or("")
        .to_string()
}

fn slashes(p: &Path) -> String {
    let s = plain_path(p).to_string_lossy();
    if cfg!(windows) {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    }
}

fn same_path(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// The index of one NEXUS data folder.
pub struct Traces {
    dir: PathBuf,
    roots: Roots,
    home: Option<String>,
}

impl Traces {
    pub fn open(data: &Path) -> Traces {
        Self::with(data, Roots::usual(data))
    }

    pub fn with(data: &Path, roots: Roots) -> Traces {
        let home = roots.home.as_deref().map(slashes);
        Traces {
            dir: data.join("develop").join("traces"),
            roots,
            home,
        }
    }

    fn lock(&self) -> Result<LockGuard, String> {
        exclusive_lock(
            &self.dir,
            "traces.lock",
            "The index of sessions is being written. Try again in a moment.",
        )
    }

    fn settings(&self) -> Result<Settings, String> {
        match read_text_capped(&self.dir.join("settings.json"), MAX_DOC) {
            Ok(None) => Ok(Settings::default()),
            // SECURITY: a damaged file does not read as "nothing was deleted" (fail closed).
            Ok(Some(s)) => serde_json::from_str(&s)
                .map_err(|_| "The settings of the session index are damaged. Delete the index with: nexus traces delete --all".into()),
            Err(_) => Err("The settings of the session index could not be read.".into()),
        }
    }

    fn save_settings(&self, s: &Settings) -> Result<(), String> {
        let b = serde_json::to_vec(s).map_err(|e| e.to_string())?;
        ensure_private_dir(&self.dir)
            .and_then(|()| write_file_atomic(&self.dir.join("settings.json"), &b))
            .map_err(|_| "The settings of the session index could not be saved.".into())
    }

    /// Which sources are on: `{nexus, claude-code, codex}`.
    pub fn sources(&self) -> Result<Value, String> {
        let s = self.settings()?;
        Ok(json!({ "nexus": true, "claude-code": s.claude_code, "codex": s.codex }))
    }

    /// Switches a source of another program on or off. Off also deletes what was kept of it.
    pub fn set_source(&self, source: Source, on: bool) -> Result<(), String> {
        let _lock = self.lock()?;
        let mut s = self.settings()?;
        match source {
            Source::Nexus => {
                return Err("The sessions of nexus are always part of the index.".into())
            }
            Source::ClaudeCode => s.claude_code = on,
            Source::Codex => s.codex = on,
        }
        self.save_settings(&s)?;
        if !on {
            self.remove(|k| {
                k.strip_prefix(source.as_str())
                    .is_some_and(|r| r.starts_with('-'))
            })?;
        }
        Ok(())
    }

    fn keys(&self) -> Vec<String> {
        let Ok(dir) = std::fs::read_dir(&self.dir) else {
            return vec![];
        };
        dir.flatten()
            .take(MAX_WALK)
            .filter_map(|e| {
                e.file_name()
                    .to_str()?
                    .strip_suffix(".json")
                    .map(str::to_string)
            })
            .filter(|k| is_key(k))
            .collect()
    }

    fn remove(&self, which: impl Fn(&str) -> bool) -> Result<usize, String> {
        let mut n = 0;
        for k in self.keys().iter().filter(|k| which(k)) {
            remove_file_force(&self.dir.join(format!("{k}.json")))
                .map_err(|_| "A session could not be deleted from the index.".to_string())?;
            n += 1;
        }
        Ok(n)
    }

    /// One session of the index.
    pub fn get(&self, key: &str) -> Result<Trace, String> {
        let none = || "There is no such session in the index.".to_string();
        if !is_key(key) {
            return Err(none());
        }
        let s = read_text_capped(&self.dir.join(format!("{key}.json")), MAX_DOC)
            .ok()
            .flatten()
            .ok_or_else(none)?;
        serde_json::from_str::<Trace>(&s)
            .ok()
            .filter(|t| t.key == key)
            .ok_or_else(none)
    }

    /// All sessions, newest first. A damaged file is left out; the next index run writes it again.
    fn all(&self) -> Vec<Trace> {
        let mut v: Vec<Trace> = self
            .keys()
            .iter()
            .filter_map(|k| self.get(k).ok())
            .collect();
        v.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.key.cmp(&b.key)));
        v
    }

    /// Session files of `source`, newest first.
    fn find(&self, source: Source) -> Vec<Found> {
        let (root, depth) = match source {
            Source::Nexus => (Some(&self.roots.nexus), 0),
            Source::ClaudeCode => (self.roots.claude.as_ref(), 1),
            Source::Codex => (self.roots.codex.as_ref(), 3),
        };
        let mut todo: Vec<(PathBuf, usize)> = root.map(|r| (r.clone(), 0)).into_iter().collect();
        let (mut out, mut seen) = (vec![], 0);
        while let Some((dir, level)) = todo.pop() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                seen += 1;
                if seen > MAX_WALK {
                    break;
                }
                // SECURITY: the type of the entry itself, so a link is neither a file nor a folder here (CWE-59).
                let Ok(kind) = e.file_type() else { continue };
                if kind.is_dir() && level < depth {
                    todo.push((e.path(), level + 1));
                }
                if !kind.is_file() || level != depth {
                    continue;
                }
                let name = e.file_name();
                let Some(name) = name.to_str() else { continue };
                let id = match source {
                    Source::Nexus => name.strip_suffix(".json").filter(|i| is_session_id(i)),
                    Source::ClaudeCode => name.strip_suffix(".jsonl"),
                    Source::Codex => name
                        .strip_suffix(".jsonl")
                        .filter(|i| i.starts_with("rollout-")),
                };
                let (Some(id), Ok(m)) = (id.filter(|i| is_file_id(i)), e.metadata()) else {
                    continue;
                };
                let at = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .unwrap_or_default();
                out.push(Found {
                    source,
                    id: id.to_string(),
                    path: e.path(),
                    len: m.len(),
                    updated: at.as_secs(),
                    stamp: format!("1:{}:{}", m.len(), at.as_nanos()),
                });
            }
        }
        out.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.id.cmp(&b.id)));
        out.truncate(MAX_SESSIONS);
        out
    }

    fn read(&self, f: &Found) -> Option<Trace> {
        let mut b = Builder::new(f, self.home.as_deref());
        if f.source == Source::Nexus {
            let (meta, state) = SessionStore::new(self.roots.nexus.clone())
                .load(&f.id)
                .ok()?;
            let day = crate::usage::utc_date(meta.updated);
            b.folder = meta.root;
            b.t.model = meta.model;
            b.t.updated = meta.updated;
            b.message(true, &meta.task, &crate::usage::utc_date(meta.created));
            for (answer, _) in &state.steps {
                b.message(false, answer, &day);
            }
            for p in &state.report.files_written {
                b.file(p);
            }
            b.open = (
                String::new(),
                state.report.prompt_tokens,
                state.report.completion_tokens,
            );
            return Some(b.end());
        }
        let mut r = BufReader::new(open_no_follow(&f.path).ok()?.take(MAX_SOURCE));
        let mut line = Vec::new();
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line).ok()? == 0 {
                break;
            }
            if line.len() > MAX_LINE {
                b.t.cut = true;
                continue;
            }
            // The last line of a session that is running may be half written.
            let Ok(v) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            if f.source == Source::Codex {
                b.codex_line(&v);
            } else {
                b.claude_line(&v);
            }
        }
        b.t.cut |= f.len > MAX_SOURCE;
        Some(b.end())
    }

    /// Reads new and changed sessions and drops those whose file is gone.
    ///
    /// Returns `{added, same, left, removed}`; `left` could not be read, or waits for the next run.
    pub fn index(&self) -> Result<Value, String> {
        let _lock = self.lock()?;
        let s = self.settings()?;
        let gone: BTreeSet<&str> = s.forgotten.iter().map(String::as_str).collect();
        let (mut added, mut same, mut left, mut bytes) = (0, 0, 0, 0u64);
        let mut keep = BTreeSet::new();
        for source in Source::ALL.into_iter().filter(|x| s.on(*x)) {
            for f in self.find(source) {
                let key = format!("{}-{}", source.as_str(), f.id);
                if gone.contains(key.as_str()) {
                    continue;
                }
                keep.insert(key.clone());
                if self.get(&key).is_ok_and(|t| t.stamp == f.stamp) {
                    same += 1;
                    continue;
                }
                bytes = bytes.saturating_add(f.len.min(MAX_SOURCE));
                let t = if bytes > MAX_RUN { None } else { self.read(&f) };
                let Some(t) = t else {
                    left += 1;
                    continue;
                };
                let b = serde_json::to_vec(&t).map_err(|e| e.to_string())?;
                if b.len() > MAX_DOC {
                    left += 1;
                    continue;
                }
                write_file_atomic(&self.dir.join(format!("{key}.json")), &b)
                    .map_err(|_| "The index of sessions could not be saved.".to_string())?;
                added += 1;
            }
        }
        let removed = self.remove(|k| !keep.contains(k))?;
        Ok(json!({ "added": added, "same": same, "left": left, "removed": removed }))
    }

    /// Sessions that have all words of `query`, newest first; all of them when it is empty.
    pub fn search(&self, query: &str) -> Vec<Hit> {
        let query: String = query.chars().take(200).collect::<String>().to_lowercase();
        let words: Vec<&str> = query.split_whitespace().take(10).collect();
        if words.is_empty() {
            return self.newest();
        }
        self.all()
            .iter()
            .filter_map(|t| {
                let hay = format!("{}\n{}\n{}", t.title, t.files.join("\n"), t.text).to_lowercase();
                if !words.iter().all(|w| hay.contains(w)) {
                    return None;
                }
                let first = words.first()?;
                let line = t
                    .text
                    .lines()
                    .chain(t.files.iter().map(String::as_str))
                    .find(|l| l.to_lowercase().contains(first))
                    .unwrap_or("");
                Some(Hit::of(t, clean_max(line, 200), false))
            })
            .take(MAX_HITS)
            .collect()
    }

    fn newest(&self) -> Vec<Hit> {
        let list = self.all();
        list.iter()
            .take(MAX_HITS)
            .map(|t| Hit::of(t, String::new(), false))
            .collect()
    }

    /// Sessions that changed the file `rel` of `folder`, or the same path in the folder they worked in.
    pub fn file(&self, folder: &Path, rel: &str) -> Result<Vec<Hit>, String> {
        let rel = crate::path_locks::lock_path(rel)?;
        if rel.is_empty() || rel == "." {
            return Err("Name a file.".into());
        }
        // The file may be gone, so the folder is resolved and not the file.
        let folder = std::fs::canonicalize(folder).map_err(|_| "That folder does not exist.")?;
        let mut want = slashes(&folder.join(&rel));
        if let Some(h) = &self.home {
            want = want.replace(h.as_str(), "~");
        }
        Ok(self
            .all()
            .iter()
            .filter_map(|t| {
                let here = t.files.iter().any(|f| same_path(f, &want));
                let there = format!("{}/{rel}", t.folder);
                (here || t.files.iter().any(|f| same_path(f, &there)))
                    .then(|| Hit::of(t, rel.clone(), !here))
            })
            .take(MAX_HITS)
            .collect())
    }

    /// `[{day, sessions, messages}]`, newest first, at most a year.
    pub fn days(&self) -> Vec<Value> {
        let mut days: BTreeMap<String, (u32, u32)> = BTreeMap::new();
        for t in self.all() {
            for (d, n) in t.days {
                let e = days.entry(d).or_default();
                e.0 += 1;
                e.1 = e.1.saturating_add(n);
            }
        }
        days.iter()
            .rev()
            .take(366)
            .map(|(d, (s, m))| json!({ "day": d, "sessions": s, "messages": m }))
            .collect()
    }

    /// Receipts of all sessions, without titles, text, folders or file names (CWE-200).
    pub fn export(&self) -> Value {
        let list: Vec<Value> = self
            .all()
            .iter()
            .map(|t| {
                json!({ "session": t.key, "model": t.model, "firstDay": t.days.keys().next(),
                    "lastDay": t.days.keys().next_back(), "messages": t.messages, "filesChanged": t.files.len(),
                    "promptTokens": t.prompt_tokens, "completionTokens": t.completion_tokens })
            })
            .collect();
        json!({ "schema": "nexus-session-receipts/1", "receipts": list })
    }

    /// Takes one session out of the index for good. Its own file stays where it is.
    pub fn delete(&self, key: &str) -> Result<(), String> {
        let _lock = self.lock()?;
        self.get(key)?;
        let mut s = self.settings()?;
        if s.forgotten.len() >= MAX_FORGOTTEN {
            s.forgotten.remove(0);
        }
        s.forgotten.push(key.to_string());
        self.save_settings(&s)?;
        self.remove(|k| k == key).map(|_| ())
    }

    /// Deletes the whole index and switches the other programs' sources off.
    pub fn delete_all(&self) -> Result<usize, String> {
        let _lock = self.lock()?;
        let n = self.remove(|_| true)?;
        remove_file_force(&self.dir.join("settings.json"))
            .map_err(|_| "The settings of the session index could not be deleted.".to_string())?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_cli::{AgentReport, AgentState, SessionMeta};

    fn secret() -> String {
        format!("ghp_{}", "a1B2".repeat(9))
    }

    /// A data folder with one session of each program below a home folder.
    fn setup(tag: &str) -> (PathBuf, Traces) {
        let root = crate::fsutil::test_dir(tag);
        let d = std::fs::canonicalize(&root).unwrap();
        let (home, code) = (d.join("home"), d.join("home").join("code"));
        std::fs::create_dir_all(&code).unwrap();
        let data = d.join("data");
        let roots = Roots {
            nexus: data.join("cli").join("sessions"),
            claude: Some(home.join(".claude").join("projects")),
            codex: Some(home.join(".codex").join("sessions")),
            home: Some(home.clone()),
        };
        let meta = SessionMeta {
            id: "0123456789abcdef".into(),
            task: format!("Fix the parser, key {}", secret()),
            root: code.to_string_lossy().into_owned(),
            mode: "ask".into(),
            endpoint: "http://127.0.0.1:1".into(),
            model: "small".into(),
            check: vec![],
            budget: String::new(),
            created: 86_400,
            updated: 2 * 86_400,
        };
        let state = AgentState {
            steps: vec![("READ: src/a.rs".into(), "SECRETRESULT".into())],
            report: AgentReport {
                files_written: vec!["src/a.rs".into()],
                prompt_tokens: 7,
                completion_tokens: 3,
                ..Default::default()
            },
            ..Default::default()
        };
        SessionStore::new(roots.nexus.clone())
            .save(&meta, &state)
            .unwrap();

        let project = home.join(".claude").join("projects").join("p");
        std::fs::create_dir_all(&project).unwrap();
        let cwd = code.to_string_lossy().into_owned();
        let edit = code.join("src").join("b.rs").to_string_lossy().into_owned();
        let usage = json!({ "input_tokens": 10, "output_tokens": 5 });
        let lines = [
            json!({ "type": "user", "cwd": cwd, "timestamp": "2026-12-25T10:00:00Z", "message": { "role": "user", "content": format!("Rename the widget {}", secret()) } }),
            json!({ "type": "assistant", "timestamp": "2026-12-26T10:00:00Z", "message": { "id": "m1", "model": "big", "usage": usage, "content": [{ "type": "text", "text": "Renaming." }] } }),
            json!({ "type": "assistant", "timestamp": "2026-12-26T10:00:01Z", "message": { "id": "m1", "model": "big", "usage": usage, "content": [{ "type": "tool_use", "name": "Edit", "input": { "file_path": edit } }] } }),
            json!({ "type": "user", "timestamp": "2026-12-26T10:00:02Z", "message": { "role": "user", "content": [{ "type": "tool_result", "content": "SECRETRESULT" }] } }),
        ];
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(
            project.join("11111111-2222.jsonl"),
            text + "{\"type\":\"user\",\"mess",
        )
        .unwrap();

        let day = home
            .join(".codex")
            .join("sessions")
            .join("2026")
            .join("12")
            .join("26");
        std::fs::create_dir_all(&day).unwrap();
        let patch = "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-x\n+y\n*** End Patch";
        let lines = [
            json!({ "type": "session_meta", "timestamp": "2026-12-26T09:00:00Z", "payload": { "cwd": cwd } }),
            json!({ "type": "response_item", "timestamp": "2026-12-26T09:00:01Z", "payload": { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "Speed up the loop" }] } }),
            json!({ "type": "response_item", "timestamp": "2026-12-26T09:00:02Z", "payload": { "type": "custom_tool_call", "name": "apply_patch", "input": patch } }),
            json!({ "type": "event_msg", "timestamp": "2026-12-26T09:00:03Z", "payload": { "type": "token_count", "info": { "total_token_usage": { "input_tokens": 40, "output_tokens": 4 } } } }),
        ];
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(day.join("rollout-2026-12-26-abc.jsonl"), text).unwrap();
        (root, Traces::with(&data, roots))
    }

    #[test]
    fn other_programs_are_read_only_after_the_opt_in_and_secrets_never_reach_the_disk() {
        let (root, t) = setup("traces-in");
        assert_eq!(t.index().unwrap()["added"], 1, "only nexus at first");
        assert!(t.search("widget").is_empty());
        t.set_source(Source::ClaudeCode, true).unwrap();
        t.set_source(Source::Codex, true).unwrap();
        assert!(t.set_source(Source::Nexus, false).is_err());
        let r = t.index().unwrap();
        assert_eq!(
            (r["added"].clone(), r["same"].clone()),
            (json!(2), json!(1)),
            "{r}"
        );
        for k in t.keys() {
            let raw = std::fs::read_to_string(t.dir.join(format!("{k}.json"))).unwrap();
            assert!(
                !raw.contains(&secret()) && !raw.contains("SECRETRESULT"),
                "{raw}"
            );
            assert!(
                !raw.contains(t.home.as_deref().unwrap()),
                "the home folder is ~: {raw}"
            );
        }
        let claude = t.get("claude-code-11111111-2222").unwrap();
        assert_eq!(
            (claude.prompt_tokens, claude.completion_tokens),
            (10, 5),
            "one answer in two lines"
        );
        assert_eq!(claude.files, ["~/code/src/b.rs"]);
        assert_eq!(
            (claude.days["2026-12-25"], claude.days["2026-12-26"]),
            (1, 1)
        );
        assert_eq!(
            t.get("codex-rollout-2026-12-26-abc").unwrap().prompt_tokens,
            40
        );
        // Off again: nothing of it stays.
        t.set_source(Source::ClaudeCode, false).unwrap();
        assert!(t.search("widget").is_empty() && t.get("claude-code-11111111-2222").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn search_file_days_and_receipts() {
        let (root, t) = setup("traces-ask");
        t.set_source(Source::Codex, true).unwrap();
        t.index().unwrap();
        assert_eq!(t.search("PARSER fix").len(), 1);
        assert!(t.search("parser nowhere").is_empty());
        assert_eq!(t.search(" ").len(), 2);
        let code = t.roots.home.clone().unwrap().join("code");
        let hits = t.file(&code, "src/a.rs").unwrap();
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits.iter().all(|h| !h.elsewhere));
        // The same path in another folder is named as such.
        assert!(t
            .file(&root, "src/a.rs")
            .unwrap()
            .iter()
            .all(|h| h.elsewhere));
        assert!(t.file(&code, "src/zz.rs").unwrap().is_empty());
        for bad in ["../x", "/etc/passwd", ""] {
            assert!(t.file(&code, bad).is_err(), "{bad}");
        }
        let first = t.days().pop().unwrap();
        assert_eq!(
            first,
            json!({ "day": "1970-01-02", "sessions": 1, "messages": 1 })
        );
        let e = t.export().to_string();
        assert!(
            e.contains("\"promptTokens\":40")
                && !e.contains("parser")
                && !e.contains("src/")
                && !e.contains("code\""),
            "{e}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deleted_sessions_stay_away_and_strange_names_are_refused() {
        let (root, t) = setup("traces-del");
        t.index().unwrap();
        let key = "nexus-0123456789abcdef";
        t.delete(key).unwrap();
        assert!(t.delete(key).is_err());
        assert_eq!(t.index().unwrap()["added"], 0, "it does not come back");
        for bad in [
            "nexus-../../x",
            "nexus-",
            "other-abc",
            "../nexus-a",
            "nexus-a/b",
            "settings",
        ] {
            assert!(
                !is_key(bad) && t.get(bad).is_err() && t.delete(bad).is_err(),
                "{bad}"
            );
        }
        t.set_source(Source::Codex, true).unwrap();
        t.index().unwrap();
        assert_eq!(t.delete_all().unwrap(), 1);
        assert_eq!(t.sources().unwrap()["codex"], false);
        // A session whose file is gone leaves the index with the next run.
        t.index().unwrap();
        std::fs::remove_file(t.roots.nexus.join("0123456789abcdef.json")).unwrap();
        assert_eq!(t.index().unwrap()["removed"], 1);
        std::fs::write(t.dir.join("settings.json"), "{broken").unwrap();
        assert!(
            t.index().is_err(),
            "a damaged list of deleted sessions stops the run"
        );
        t.delete_all().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed_and_long_text_is_cut_before_a_key() {
        let (root, t) = setup("traces-link");
        t.set_source(Source::ClaudeCode, true).unwrap();
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let line = json!({ "type": "user", "message": { "content": "from outside" } }).to_string();
        std::fs::write(outside.join("x.jsonl"), &line).unwrap();
        let projects = t.roots.claude.clone().unwrap();
        std::os::unix::fs::symlink(&outside, projects.join("linked")).unwrap();
        std::os::unix::fs::symlink(outside.join("x.jsonl"), projects.join("p").join("y.jsonl"))
            .unwrap();
        // The key begins just before the cut.
        let long = format!("{}\n{}", "z ".repeat(MAX_PIECE / 2 - 10), secret());
        let line = json!({ "type": "user", "message": { "content": long } }).to_string();
        std::fs::write(projects.join("p").join("long.jsonl"), line).unwrap();
        t.index().unwrap();
        assert!(t.search("outside").is_empty());
        let l = t.get("claude-code-long").unwrap();
        assert!(
            l.cut && !l.text.contains("ghp_"),
            "{}",
            &l.text[l.text.len() - 60..]
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
