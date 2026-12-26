//! File: claude-rust/core/src/event_log.rs
//!
//! Purpose: SHP-13 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): an append-only event file next to the Develop stores, so
//! that scripts, agents and the window are *told* about changes instead of polling the stores (owner's rule of
//! 2026-12-06). Every successful change of the board (crate::develop), the coordinator store (crate::coord) and the
//! merge queue (crate::merge_queue) appends one small line; readers remember a **cursor** `INSTANCE:SEQ` and wait for
//! something newer. Faces: `nexus-develop events list|wait`, the MCP tool `events_wait`, the desktop action
//! `eventsWait`, and the background runner (crate::coord_runner).
//!
//! Files in the Develop folder: `events.jsonl` (a header line with the random INSTANCE id, then one JSON event per
//! line), `events.lock` (an operating-system lock, released by the kernel when a process stops) and, only after a
//! failed append, `events.lost`.
//!
//! No silent gaps: a new INSTANCE is started, and every older cursor gets a `reset` answer, when the file is rotated
//! (size cap), missing, damaged, when an append failed (`events.lost`), or when a store's revision number is not the
//! one after the last revision seen here (a program without this module, or one that stopped between saving and
//! appending, changed the store).
//!
//! Inputs: change descriptions from the stores (ids and action names picked from untrusted payloads), cursors and
//! filters from a terminal or a model. Outputs: event lines, `Answer`s.
//!
//! Trust boundaries and security controls:
//! - Events hold ids, action names and times only, never titles, message text, commands or file contents (CWE-532,
//!   NIST AC-4); a reader fetches details from the store with its own rights. Every field is checked against a closed
//!   format when it is written and again when it is read (CWE-20, CWE-117).
//! - Append never fails or blocks a store change: errors are turned into the lost mark, and the lock wait is short
//!   (CWE-400, availability).
//! - Unique, increasing numbers with several writing processes: the last number is read and the line written under one
//!   operating-system lock (CWE-362, CWE-367).
//! - Bounded: file size, line length, events per answer, waiting time (CWE-400, CWE-770). Files are owner-only and
//!   links are not followed (CWE-276, CWE-59; crate::fsutil).
//!
//! Dependencies: serde / serde_json, crate::fsutil, crate::rng (CSPRNG instance ids). No new crates.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::develop::{is_id, now_ms};
use crate::fsutil::{
    ensure_private_dir, open_append_private, open_no_follow, read_bytes_capped, write_file_atomic,
};
use crate::rng::random_hex;

type R<T> = Result<T, String>;

/// The file is rotated (new INSTANCE) before it grows past this.
pub const MAX_LOG_BYTES: u64 = 1024 * 1024;
/// Most ids kept in one event.
pub const MAX_EVENT_IDS: usize = 16;
/// Most events in one answer; the rest waits behind the answer's cursor (`more`).
pub const MAX_ANSWER: usize = 500;
/// Longest wait of one call from a terminal.
pub const MAX_WAIT_SECS: u64 = 24 * 3_600;
/// Longest wait of one MCP or window call (clients give up on calls that take a minute).
pub const MAX_TOOL_WAIT_SECS: u64 = 50;
/// The stores events come from.
pub const STORES: [&str; 4] = ["board", "coord", "queue", "automation"];
/// How long an append may wait for the lock before it gives up and leaves the lost mark.
const APPEND_LOCK_WAIT: Duration = Duration::from_millis(500);
/// How often a waiting reader looks at the file's size and time (one local `stat`).
const WATCH_EVERY: Duration = Duration::from_millis(150);
/// Bytes read from the end of the file to find the last event (a line is at most about 700 bytes).
const TAIL_BYTES: u64 = 4_096;

/// One change, as a store describes it. Never put free text in here (CWE-532).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Draft {
    /// The store's action name, for example `itemMove` or `message`.
    pub action: String,
    /// The project it belongs to; empty when it belongs to none or to several.
    pub project: String,
    /// `person`, `model` (a model without a thread), `system`, or a thread id.
    pub who: String,
    pub ids: Vec<String>,
}

/// One event as readers get it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Event {
    pub seq: u64,
    /// Milliseconds since the epoch.
    pub at: f64,
    pub store: String,
    pub action: String,
    pub project: String,
    pub who: String,
    pub ids: Vec<String>,
}

/// An event line on disk: the event plus the last revision of the board and the coordinator store seen so far.
#[derive(Serialize, Deserialize)]
struct Line {
    #[serde(flatten)]
    event: Event,
    revs: Revs,
}

/// Last revision seen of (board, coordinator store); None = not seen yet.
type Revs = (Option<u64>, Option<u64>);

#[derive(Serialize, Deserialize)]
struct Header {
    v: u32,
    instance: String,
}

/// What a reader wants to hear about. Empty lists mean "all".
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub project: Option<String>,
    /// Events that touch (or were caused by) one of these threads.
    pub threads: Vec<String>,
    pub stores: Vec<String>,
    /// Action names.
    pub kinds: Vec<String>,
    /// Leave out what this thread did itself (a bound model must not be woken by its own calls).
    pub not_by: Option<String>,
}

impl Filter {
    /// True when the event passes every filter.
    pub fn matches(&self, e: &Event) -> bool {
        self.project.as_ref().is_none_or(|p| *p == e.project)
            && (self.threads.is_empty()
                || self
                    .threads
                    .iter()
                    .any(|t| *t == e.who || e.ids.contains(t)))
            && (self.stores.is_empty() || self.stores.contains(&e.store))
            && (self.kinds.is_empty() || self.kinds.contains(&e.action))
            && self.not_by.as_ref().is_none_or(|t| *t != e.who)
    }
}

/// The answer to a read or a wait.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Answer {
    /// Pass this as `after` next time.
    pub cursor: String,
    /// True when the given cursor is from an older file: events may have been missed. Read the stores once, then go
    /// on from `cursor`.
    pub reset: bool,
    /// True when more events are waiting behind `cursor`.
    pub more: bool,
    pub events: Vec<Event>,
}

/// True for an action name: 1 to 40 of letters, digits and `-`.
pub fn is_kind(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// Splits `INSTANCE:SEQ`. Security: closed format (16 hex characters, a decimal number), so a cursor from a model or
/// a script cannot carry anything else (CWE-20).
pub fn parse_cursor(s: &str) -> R<(String, u64)> {
    let bad = || {
        "The cursor must look like 0123456789abcdef:42 (copy it from an earlier answer)."
            .to_string()
    };
    let (inst, seq) = s.split_once(':').ok_or_else(bad)?;
    if !is_instance(inst)
        || seq.is_empty()
        || seq.len() > 18
        || !seq.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(bad());
    }
    Ok((inst.to_string(), seq.parse().map_err(|_| bad())?))
}

fn is_instance(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// True for the closed forms `who` may have.
fn is_who(s: &str) -> bool {
    matches!(s, "person" | "model" | "system") || is_id(s)
}

/// True when every field of an event has its closed format (used on write and on read).
fn is_clean(e: &Event) -> bool {
    STORES.contains(&e.store.as_str())
        && is_kind(&e.action)
        && (e.project.is_empty() || is_id(&e.project))
        && is_who(&e.who)
        && e.ids.len() <= MAX_EVENT_IDS
        && e.ids.iter().all(|i| is_id(i))
}

/// Picks the ids under `keys` of a JSON object (single ids, or lists of ids), without repeats.
/// Security: only values with the closed id format pass, so no text can get into an event (CWE-532).
pub(crate) fn ids_in(v: &serde_json::Value, keys: &[&str], out: &mut Vec<String>) {
    let mut add = |s: Option<&str>| {
        if let Some(s) = s.filter(|s| is_id(s)) {
            if out.len() < MAX_EVENT_IDS && !out.iter().any(|x| x == s) {
                out.push(s.to_string());
            }
        }
    };
    for k in keys {
        match v.get(*k) {
            Some(serde_json::Value::Array(a)) => a.iter().for_each(|x| add(x.as_str())),
            other => add(other.and_then(serde_json::Value::as_str)),
        }
    }
}

/// The event file of one Develop folder.
#[derive(Clone, Debug)]
pub struct EventLog {
    dir: PathBuf,
}

impl EventLog {
    /// The event file in `dir` (the Develop folder). Nothing is created until something is written or read.
    pub fn new(dir: &Path) -> Self {
        EventLog {
            dir: dir.to_path_buf(),
        }
    }

    fn file(&self) -> PathBuf {
        self.dir.join("events.jsonl")
    }

    fn lost_mark(&self) -> PathBuf {
        self.dir.join("events.lost")
    }

    /// Takes the operating-system lock, waiting at most `wait`. The kernel releases it when the holder stops, so
    /// there is no stale lock to guess about.
    fn lock(&self, wait: Duration) -> std::io::Result<File> {
        ensure_private_dir(&self.dir)?;
        let f = open_append_private(&self.dir.join("events.lock"))?;
        let start = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(fs::TryLockError::Error(e)) => return Err(e),
                Err(fs::TryLockError::WouldBlock) if start.elapsed() >= wait => {
                    return Err(std::io::Error::other("the event file is busy"))
                }
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(2)),
            }
        }
    }

    /// Appends one event per draft. `rev` is the store's new revision when it has one (`board`, `coord`).
    ///
    /// Never returns an error: the change it describes is already saved. When the append fails, `events.lost` is
    /// left behind and every reader is told to start again.
    /// Precondition: the caller holds the store's own lock, so revisions of one store arrive in order.
    pub fn append(&self, store: &str, rev: Option<u64>, drafts: &[Draft]) {
        if drafts.is_empty() {
            return;
        }
        if self.try_append(store, rev, drafts).is_err() {
            self.mark_lost();
        }
    }

    fn mark_lost(&self) {
        // Best effort: when even this file cannot be made, the revision check finds the gap at the next change.
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        let _ = o.open(self.lost_mark());
    }

    fn try_append(&self, store: &str, rev: Option<u64>, drafts: &[Draft]) -> std::io::Result<()> {
        let _lock = self.lock(APPEND_LOCK_WAIT)?;
        let which = STORES.iter().position(|s| *s == store).unwrap_or(2);
        // What the file ends with, unless something is wrong with it (then a new instance starts).
        let mut state = if self.take_lost_mark() {
            None
        } else {
            self.tail()?
        };
        if let (Some((_, revs, _)), Some(new)) = (&state, rev) {
            let seen = if which == 0 { revs.0 } else { revs.1 };
            // A revision was saved without an event: older cursors must not go on as if nothing happened.
            if seen.is_some_and(|s| s.checked_add(1) != Some(new)) {
                state = None;
            }
        }
        if state
            .as_ref()
            .is_some_and(|(_, _, len)| *len >= MAX_LOG_BYTES)
        {
            state = None;
        }
        let (mut seq, mut revs, fresh) = match state {
            Some((seq, revs, _)) => (seq, revs, false),
            None => (0, (None, None), true),
        };
        match which {
            0 => revs.0 = rev,
            1 => revs.1 = rev,
            _ => {}
        }
        let at = now_ms();
        let mut text = String::new();
        for d in drafts {
            seq += 1;
            let mut event = Event {
                seq,
                at,
                store: STORES[which].to_string(),
                action: d.action.clone(),
                project: d.project.clone(),
                who: d.who.clone(),
                ids: d
                    .ids
                    .iter()
                    .filter(|i| is_id(i))
                    .take(MAX_EVENT_IDS)
                    .cloned()
                    .collect(),
            };
            if !is_clean(&event) {
                // SECURITY: a field that does not have its closed format is dropped, the event stays (CWE-117).
                event.action = "other".into();
                event.project = String::new();
                event.who = "system".into();
            }
            text.push_str(
                &serde_json::to_string(&Line { event, revs }).map_err(std::io::Error::other)?,
            );
            text.push('\n');
        }
        if fresh {
            self.write_new(&text)?;
        } else {
            // One write call for all lines; a crash in the middle leaves a line without its end, which `tail` sees.
            open_append_private(&self.file())?.write_all(text.as_bytes())?;
        }
        Ok(())
    }

    /// Replaces the file by a new instance holding `lines`; returns the instance id.
    fn write_new(&self, lines: &str) -> std::io::Result<String> {
        let instance = random_hex(8).map_err(std::io::Error::other)?;
        let head = serde_json::to_string(&Header {
            v: 1,
            instance: instance.clone(),
        })
        .map_err(std::io::Error::other)?;
        write_file_atomic(&self.file(), format!("{head}\n{lines}").as_bytes())?;
        Ok(instance)
    }

    /// Removes the lost mark; true when there was one. The mark goes away *before* the new file is written, so a
    /// mark set by another process meanwhile stays and causes one more reset, never a missed one.
    fn take_lost_mark(&self) -> bool {
        fs::remove_file(self.lost_mark()).is_ok()
    }

    /// Last sequence number, revisions and size, read from the end of the file; None when the file is missing or
    /// damaged. Call under the lock.
    fn tail(&self) -> std::io::Result<Option<(u64, Revs, u64)>> {
        let mut f = match open_no_follow(&self.file()) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let len = f.metadata()?.len();
        let from = len.saturating_sub(TAIL_BYTES);
        f.seek(SeekFrom::Start(from))?;
        let mut buf = Vec::new();
        f.take(TAIL_BYTES).read_to_end(&mut buf)?;
        let Some(body) = buf.strip_suffix(b"\n") else {
            return Ok(None);
        };
        let start = match body.iter().rposition(|b| *b == b'\n') {
            Some(i) => i + 1,
            None if from == 0 => {
                // Only the header line.
                return Ok(parse_header(body).map(|_| (0, (None, None), len)));
            }
            None => return Ok(None),
        };
        Ok(serde_json::from_slice::<Line>(&body[start..])
            .ok()
            .filter(|l| is_clean(&l.event))
            .map(|l| (l.event.seq, l.revs, len)))
    }

    /// Reads the whole file: (instance, events). None when it is missing, damaged or marked lost.
    fn load(&self) -> R<Option<(String, Vec<Event>)>> {
        if crate::fsutil::exists(&self.lost_mark()) {
            return Ok(None);
        }
        // Appends stop at the cap, so twice the cap is never reached by our own writes.
        let Some(bytes) = read_bytes_capped(&self.file(), 2 * MAX_LOG_BYTES as usize)
            .map_err(|_| "The event file could not be read.".to_string())?
        else {
            return Ok(None);
        };
        // A last line without its end is still being written: leave it for the next read.
        let end = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let mut lines = bytes[..end]
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty());
        let Some(instance) = lines.next().and_then(parse_header) else {
            return Ok(None);
        };
        let mut events = Vec::new();
        for l in lines {
            match serde_json::from_slice::<Event>(l) {
                Ok(e) if is_clean(&e) && e.seq == events.len() as u64 + 1 => events.push(e),
                _ => return Ok(None),
            }
        }
        Ok(Some((instance, events)))
    }

    /// [`EventLog::load`], starting a new instance when there is no usable file.
    fn load_or_start(&self) -> R<(String, Vec<Event>)> {
        if let Some(x) = self.load()? {
            return Ok(x);
        }
        let err = |_| "The event file could not be started.".to_string();
        let _lock = self.lock(Duration::from_secs(5)).map_err(err)?;
        // Another process may have repaired it meanwhile.
        if let Some(x) = self.load()? {
            return Ok(x);
        }
        self.take_lost_mark();
        let instance = self.write_new("").map_err(|e| {
            self.mark_lost();
            err(e)
        })?;
        Ok((instance, Vec::new()))
    }

    /// The cursor of "now": everything after it is new.
    pub fn now(&self) -> R<String> {
        let (i, e) = self.load_or_start()?;
        Ok(format!("{i}:{}", e.len()))
    }

    /// Events after `after` (None = from the start of the file) that pass the filter, at most `limit`.
    pub fn read(&self, after: Option<&str>, f: &Filter, limit: usize) -> R<Answer> {
        let from = after.map(parse_cursor).transpose()?;
        let (instance, all) = self.load_or_start()?;
        let end = all.len() as u64;
        let start = match from {
            None => 0,
            Some((i, s)) if i == instance && s <= end => s,
            Some(_) => {
                return Ok(Answer {
                    cursor: format!("{instance}:{end}"),
                    reset: true,
                    more: false,
                    events: Vec::new(),
                })
            }
        };
        let limit = limit.clamp(1, MAX_ANSWER);
        let mut hits = all
            .into_iter()
            .skip(start as usize)
            .filter(|e| f.matches(e));
        let events: Vec<Event> = hits.by_ref().take(limit).collect();
        let more = hits.next().is_some();
        // Without more hits the cursor moves past what the filter left out, so it is not looked at again.
        let seq = if more {
            events.last().map_or(end, |e| e.seq)
        } else {
            end
        };
        Ok(Answer {
            cursor: format!("{instance}:{seq}"),
            reset: false,
            more,
            events,
        })
    }

    /// Returns as soon as something newer than `after` passes the filter (or the cursor is too old: `reset`), else
    /// after `timeout` with no events and a cursor to go on from. `after` None waits for what happens from now on.
    pub fn wait(
        &self,
        after: Option<&str>,
        f: &Filter,
        limit: usize,
        timeout: Duration,
    ) -> R<Answer> {
        let mut cursor = match after {
            Some(c) => c.to_string(),
            None => self.now()?,
        };
        let deadline = Instant::now() + timeout.min(Duration::from_secs(MAX_WAIT_SECS));
        loop {
            // Taken before the read, so a change during the read is seen by the next comparison.
            let seen = self.stamp();
            let a = self.read(Some(&cursor), f, limit)?;
            if a.reset || !a.events.is_empty() {
                return Ok(a);
            }
            cursor = a.cursor.clone();
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok(a);
                }
                std::thread::sleep(WATCH_EVERY.min(left));
                if self.stamp() != seen {
                    break;
                }
            }
        }
    }

    /// Size and time of the event file and whether the lost mark is there: one or two local `stat` calls.
    fn stamp(&self) -> (Option<(u64, Option<SystemTime>)>, bool) {
        let m = fs::symlink_metadata(self.file())
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        (m, crate::fsutil::exists(&self.lost_mark()))
    }
}

fn parse_header(line: &[u8]) -> Option<String> {
    serde_json::from_slice::<Header>(line)
        .ok()
        .filter(|h| h.v == 1 && is_instance(&h.instance))
        .map(|h| h.instance)
}

/// Text of `nexus-develop events --help` and of a usage error.
pub const USAGE: &str = "usage:\n  nexus-develop events list [--after CURSOR] [--project ID] [--thread ID] [--store board|coord|queue|automation] [--kinds a,b] [--limit N] [--json]\n  nexus-develop events wait [the same options] [--timeout SECONDS]\n\nexit codes: 0 something new (list: read), 3 nothing new before the timeout, 4 the cursor is from an older event file (read the stores once, then go on from the new cursor), 1 failed, 2 usage\n";

/// Default wait of `events wait` in seconds.
pub const DEFAULT_WAIT_SECS: u64 = 60;

/// `nexus-develop events list|wait`, as the person. Returns the process exit code (see [`USAGE`]).
/// Security: every value has a closed format or range (CWE-20, CWE-400); output holds ids and action names only.
pub fn cli(args: &[&str], dir: &Path, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let (verb, rest) = match args {
        [v @ ("list" | "wait"), rest @ ..] => (*v, rest),
        _ => {
            let _ = write!(err, "{USAGE}");
            return 2;
        }
    };
    let mut f = Filter::default();
    let (mut after, mut limit, mut timeout, mut as_json) =
        (None, MAX_ANSWER, DEFAULT_WAIT_SECS, false);
    let mut it = rest.iter();
    while let Some(name) = it.next() {
        if *name == "--json" {
            as_json = true;
            continue;
        }
        let v = it.next().copied().unwrap_or("");
        let ok = match *name {
            "--after" => parse_cursor(v).map(|_| after = Some(v)).is_ok(),
            "--project" => {
                is_id(v) && {
                    f.project = Some(v.into());
                    true
                }
            }
            "--thread" => {
                is_id(v) && {
                    f.threads.push(v.into());
                    true
                }
            }
            "--store" => {
                STORES.contains(&v) && {
                    f.stores.push(v.into());
                    true
                }
            }
            "--kinds" => {
                f.kinds = v.split(',').map(str::to_string).collect();
                f.kinds.len() <= 32 && f.kinds.iter().all(|k| is_kind(k))
            }
            "--limit" => v
                .parse()
                .ok()
                .filter(|n| (1..=MAX_ANSWER).contains(n))
                .map(|n| limit = n)
                .is_some(),
            "--timeout" if verb == "wait" => v
                .parse()
                .ok()
                .filter(|n| *n <= MAX_WAIT_SECS)
                .map(|n| timeout = n)
                .is_some(),
            _ => false,
        };
        if !ok {
            let shown: String = name
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(40)
                .collect();
            let _ = write!(
                err,
                "nexus-develop: bad or incomplete option {shown}\n{USAGE}"
            );
            return 2;
        }
    }
    let log = EventLog::new(dir);
    let got = match verb {
        "list" => log.read(after, &f, limit),
        _ => log.wait(after, &f, limit, Duration::from_secs(timeout)),
    };
    let a = match got {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(err, "nexus-develop: {e}");
            return 1;
        }
    };
    if as_json {
        let _ = writeln!(out, "{}", serde_json::to_string(&a).unwrap_or_default());
    } else {
        for e in &a.events {
            let project = if e.project.is_empty() {
                "-"
            } else {
                &e.project
            };
            let _ = writeln!(
                out,
                "{} {} {} {} {} {}",
                e.seq,
                e.store,
                e.action,
                project,
                e.who,
                e.ids.join(",")
            );
        }
        if a.reset {
            let _ = writeln!(out, "reset: the event file started again; read the stores once, then go on from the new cursor");
        }
        let _ = writeln!(
            out,
            "cursor {}{}",
            a.cursor,
            if a.more { " (more events follow)" } else { "" }
        );
    }
    match (a.reset, verb, a.events.is_empty()) {
        (true, _, _) => 4,
        (_, "wait", true) => 3,
        _ => 0,
    }
}

/// The MCP tool `events_wait` for a model bound to `thread`, whose project is `project`.
/// Arguments: `after`, `kinds`, `mine` (only events that touch this thread), `timeoutSecs` (0 to 50, default 25).
/// Security: the project filter is set here and cannot be named by the caller, so a model sees only its own
/// project's events (NIST AC-4, CWE-639); its own actions are left out, so it does not wake itself up.
pub fn tool_wait(dir: &Path, project: &str, thread: &str, args: &serde_json::Value) -> R<Answer> {
    use serde_json::Value;
    let mut f = Filter {
        project: Some(project.to_string()),
        not_by: Some(thread.to_string()),
        ..Default::default()
    };
    match args.get("mine") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => f.threads.push(thread.to_string()),
        _ => return Err("mine must be true or false.".into()),
    }
    match args.get("kinds") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a))
            if a.len() <= 32 && a.iter().all(|k| k.as_str().is_some_and(is_kind)) =>
        {
            f.kinds = a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
        }
        _ => return Err("kinds must be a list of at most 32 action names.".into()),
    }
    let (after, secs) = wait_args(args, 25)?;
    EventLog::new(dir).wait(after, &f, 50, Duration::from_secs(secs))
}

/// The checked `after` and `timeoutSecs` of a tool or window call.
pub fn wait_args(args: &serde_json::Value, default_secs: u64) -> R<(Option<&str>, u64)> {
    use serde_json::Value;
    let after = match args.get("after") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => parse_cursor(s).map(|_| Some(s.as_str()))?,
        _ => return Err("after must be a cursor from an earlier answer.".into()),
    };
    let secs = match args.get("timeoutSecs") {
        None | Some(Value::Null) => default_secs,
        Some(v) => v
            .as_u64()
            .filter(|n| *n <= MAX_TOOL_WAIT_SECS)
            .ok_or_else(|| {
                format!("timeoutSecs must be a whole number from 0 to {MAX_TOOL_WAIT_SECS}.")
            })?,
    };
    Ok((after, secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coord::{CoordStore, Who};
    use crate::develop::{Actor, DevelopStore};
    use crate::fsutil::test_dir;
    use serde_json::json;

    const PJ: &str = "pj_0000000000000001";
    const PJ2: &str = "pj_0000000000000002";
    const A: &str = "th_00000000000000aa";
    const B: &str = "th_00000000000000bb";

    fn draft(action: &str, project: &str, who: &str, ids: &[&str]) -> Draft {
        Draft {
            action: action.into(),
            project: project.into(),
            who: who.into(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn append_read_filter_and_cursor() {
        let d = test_dir("events");
        let log = EventLog::new(&d);
        let start = log.now().unwrap();
        assert!(start.ends_with(":0"));
        log.append(
            "coord",
            Some(1),
            &[draft("send", PJ, A, &[A, B]), draft("message", PJ, A, &[B])],
        );
        log.append(
            "board",
            Some(7),
            &[draft("itemAdd", PJ2, "person", &["it_0000000000000001"])],
        );
        let all = log.read(Some(&start), &Filter::default(), 100).unwrap();
        assert_eq!(
            all.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(!all.reset && !all.more && all.cursor.ends_with(":3"));
        let one = |f: Filter| {
            log.read(None, &f, 100)
                .unwrap()
                .events
                .iter()
                .map(|e| e.seq)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            one(Filter {
                project: Some(PJ.into()),
                ..Default::default()
            }),
            [1, 2]
        );
        assert_eq!(
            one(Filter {
                threads: vec![B.into()],
                ..Default::default()
            }),
            [1, 2]
        );
        assert_eq!(
            one(Filter {
                stores: vec!["board".into()],
                ..Default::default()
            }),
            [3]
        );
        assert_eq!(
            one(Filter {
                kinds: vec!["message".into(), "itemAdd".into()],
                ..Default::default()
            }),
            [2, 3]
        );
        assert_eq!(
            one(Filter {
                not_by: Some(A.into()),
                ..Default::default()
            }),
            [3]
        );
        // A page that is cut says so, and its cursor continues exactly there.
        let p = log.read(None, &Filter::default(), 2).unwrap();
        assert!(p.more && p.cursor.ends_with(":2"));
        assert_eq!(
            log.read(Some(&p.cursor), &Filter::default(), 2)
                .unwrap()
                .events[0]
                .seq,
            3
        );
        // Filtered-out events are skipped by the cursor.
        let none = log
            .read(
                Some(&start),
                &Filter {
                    kinds: vec!["nothing".into()],
                    ..Default::default()
                },
                9,
            )
            .unwrap();
        assert!(none.events.is_empty() && none.cursor.ends_with(":3"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hostile_cursors_and_fields_are_refused_or_dropped() {
        for c in [
            "",
            ":",
            "x:1",
            "0123456789abcdef",
            "0123456789abcdef:",
            "0123456789abcdef:-1",
            "0123456789ABCDEF:1",
            "0123456789abcdef:9999999999999999999",
            "0123456789abcdef:1\n",
            "../../etc:1",
            "0123456789abcdeé:1",
        ] {
            assert!(parse_cursor(c).is_err(), "{c:?}");
        }
        let d = test_dir("events-hostile");
        let log = EventLog::new(&d);
        log.append(
            "board",
            None,
            &[draft(
                "item\nAdd{\"x\"}",
                "../../x",
                "\u{1b}[31mperson",
                &["secret text", A],
            )],
        );
        let e = &log.read(None, &Filter::default(), 9).unwrap().events[0];
        assert_eq!(
            (e.action.as_str(), e.project.as_str(), e.who.as_str()),
            ("other", "", "system")
        );
        assert_eq!(e.ids, [A]);
        let raw = fs::read_to_string(d.join("events.jsonl")).unwrap();
        assert!(!raw.contains("secret") && !raw.contains("etc") && !raw.contains("person"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rotation_loss_damage_and_missing_revisions_reset_old_cursors() {
        let d = test_dir("events-reset");
        let log = EventLog::new(&d);
        let ev = [draft("send", PJ, A, &[A])];
        let reset = |c: &str| {
            let a = log.read(Some(c), &Filter::default(), 9).unwrap();
            assert!(a.reset && a.events.is_empty() && a.cursor != c, "{a:?}");
            assert!(
                !log.read(Some(&a.cursor), &Filter::default(), 9)
                    .unwrap()
                    .reset
            );
            a.cursor
        };
        log.append("coord", Some(1), &ev);
        let c = log.now().unwrap();
        // A revision that no event told about.
        log.append("coord", Some(3), &ev);
        let c = reset(&c);
        // The next one in order is no reset.
        log.append("coord", Some(4), &ev);
        assert_eq!(
            log.read(Some(&c), &Filter::default(), 9)
                .unwrap()
                .events
                .len(),
            1
        );
        // The file is gone.
        fs::remove_file(d.join("events.jsonl")).unwrap();
        let c = reset(&c);
        // A failed append left its mark.
        log.mark_lost();
        let c = reset(&c);
        assert!(!d.join("events.lost").exists());
        // Damage in the middle, a cut last line, a sequence jump.
        for bad in ["not json\n", "{\"seq\":", "{\"seq\":9,\"at\":1,\"store\":\"coord\",\"action\":\"x\",\"project\":\"\",\"who\":\"person\",\"ids\":[],\"revs\":[null,null]}\n"] {
            let c = log.now().unwrap();
            open_append_private(&d.join("events.jsonl")).unwrap().write_all(bad.as_bytes()).unwrap();
            log.append("queue", None, &ev);
            reset(&c);
        }
        // Full: the file starts again and stays under the cap.
        let c2 = log.now().unwrap();
        let mut text = fs::read_to_string(d.join("events.jsonl")).unwrap();
        text = text.lines().next().unwrap().to_string() + "\n";
        for i in 1.. {
            if text.len() as u64 >= MAX_LOG_BYTES {
                break;
            }
            text += &format!("{{\"seq\":{i},\"at\":1,\"store\":\"coord\",\"action\":\"x\",\"project\":\"\",\"who\":\"person\",\"ids\":[],\"revs\":[null,null]}}\n");
        }
        fs::write(d.join("events.jsonl"), text).unwrap();
        assert!(!log.read(Some(&c2), &Filter::default(), 9).unwrap().reset);
        log.append("coord", None, &ev);
        reset(&c2);
        assert!(fs::metadata(d.join("events.jsonl")).unwrap().len() < 1_000);
        let _ = c;
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn wait_wakes_on_a_match_and_times_out_with_a_usable_cursor() {
        let d = test_dir("events-wait");
        let log = EventLog::new(&d);
        let start = log.now().unwrap();
        let t = Instant::now();
        let a = log
            .wait(
                Some(&start),
                &Filter::default(),
                9,
                Duration::from_millis(300),
            )
            .unwrap();
        assert!(a.events.is_empty() && !a.reset && a.cursor == start);
        assert!(t.elapsed() >= Duration::from_millis(300));
        let l2 = log.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            l2.append("coord", None, &[draft("send", PJ2, B, &[B])]);
            std::thread::sleep(Duration::from_millis(300));
            l2.append("coord", None, &[draft("send", PJ, A, &[A])]);
        });
        let f = Filter {
            project: Some(PJ.into()),
            ..Default::default()
        };
        let t = Instant::now();
        let a = log
            .wait(Some(&start), &f, 9, Duration::from_secs(20))
            .unwrap();
        assert_eq!(a.events.len(), 1);
        assert_eq!(a.events[0].project, PJ);
        assert!(t.elapsed() < Duration::from_secs(10));
        h.join().unwrap();
        // Something newer is already there: no wait at all.
        let t = Instant::now();
        assert_eq!(
            log.wait(Some(&start), &f, 9, Duration::from_secs(20))
                .unwrap()
                .events
                .len(),
            1
        );
        assert!(t.elapsed() < Duration::from_secs(2));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn store_changes_append_events_without_texts() {
        let d = test_dir("events-stores");
        let (b, c, log) = (
            DevelopStore::new(d.clone()),
            CoordStore::new(d.clone()),
            EventLog::new(&d),
        );
        let start = log.now().unwrap();
        let pj = b
            .act(
                Actor::Person,
                "projectCreate",
                &json!({"name": "SECRET-NAME"}),
            )
            .unwrap()
            .0["id"]
            .as_str()
            .unwrap()
            .to_string();
        let it = b
            .act_as(
                Actor::Model,
                Some(A),
                "itemAdd",
                &json!({"projectId": pj, "title": "SECRET-TITLE"}),
            )
            .unwrap()
            .0["id"]
            .as_str()
            .unwrap()
            .to_string();
        // A hint at another project beside a real id does not move the event there.
        b.act_as(
            Actor::Model,
            Some(A),
            "itemUpdate",
            &json!({"id": it, "projectId": PJ2, "detail": "SECRET"}),
        )
        .unwrap();
        // A refused change appends nothing.
        assert!(b
            .act(Actor::Model, "projectRemove", &json!({"id": pj}))
            .is_err());
        c.act(
            &Who::Person,
            "roleSet",
            &json!({"projectId": pj, "threadId": A, "role": "coordinator"}),
        )
        .unwrap();
        c.act(
            &Who::Model { thread: B.into() },
            "roleSet",
            &json!({"projectId": pj}),
        )
        .unwrap();
        c.act(
            &Who::Model { thread: B.into() },
            "send",
            &json!({"to": "coordinator", "text": "SECRET-TEXT"}),
        )
        .unwrap();
        assert_eq!(c.take_inbox(A).unwrap().len(), 1);
        let a = log.read(Some(&start), &Filter::default(), 99).unwrap();
        assert!(!a.reset);
        let got: Vec<(&str, &str)> = a
            .events
            .iter()
            .map(|e| (e.action.as_str(), e.who.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("projectCreate", "person"),
                ("itemAdd", A),
                ("itemUpdate", A),
                ("roleSet", "person"),
                ("roleSet", B),
                ("send", B),
                ("message", B),
                ("inbox", A)
            ]
        );
        assert!(a.events.iter().all(|e| e.project == pj), "{:?}", a.events);
        // The receiver of a message is woken by it.
        let f = Filter {
            threads: vec![A.into()],
            kinds: vec!["message".into()],
            ..Default::default()
        };
        assert_eq!(log.read(Some(&start), &f, 9).unwrap().events.len(), 1);
        assert!(!fs::read_to_string(d.join("events.jsonl"))
            .unwrap()
            .contains("SECRET"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_event_file_that_cannot_be_written_never_stops_a_store_change() {
        let d = test_dir("events-broken");
        // A folder where the file belongs.
        fs::create_dir(d.join("events.jsonl")).unwrap();
        let b = DevelopStore::new(d.clone());
        b.act(Actor::Person, "projectCreate", &json!({"name": "P"}))
            .unwrap();
        assert_eq!(b.load().unwrap().projects.len(), 1);
        assert!(d.join("events.lost").exists());
        fs::remove_dir(d.join("events.jsonl")).unwrap();
        // Repaired by the next reader.
        assert!(
            EventLog::new(&d)
                .read(Some("0123456789abcdef:1"), &Filter::default(), 9)
                .unwrap()
                .reset
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cli_exit_codes_and_the_bound_tool() {
        let d = test_dir("events-cli");
        let log = EventLog::new(&d);
        let start = log.now().unwrap();
        let run = |a: &[&str]| {
            let (mut o, mut e) = (Vec::new(), Vec::new());
            let code = cli(a, &d, &mut o, &mut e);
            (
                code,
                String::from_utf8(o).unwrap(),
                String::from_utf8(e).unwrap(),
            )
        };
        assert_eq!(run(&["wait", "--after", &start, "--timeout", "0"]).0, 3);
        log.append(
            "coord",
            None,
            &[
                draft("send", PJ2, B, &[B]),
                draft("send", PJ, B, &[B]),
                draft("send", PJ, A, &[A]),
            ],
        );
        let (code, out, _) = run(&["wait", "--after", &start, "--project", PJ, "--json"]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (
                code,
                v["events"].as_array().unwrap().len(),
                v["reset"].clone()
            ),
            (0, 2, json!(false))
        );
        assert_eq!(run(&["list", "--after", "0123456789abcdef:1"]).0, 4);
        assert_eq!(run(&["wait", "--after", "0123456789abcdef:1"]).0, 4);
        for bad in [
            &["wait", "--after", "x"][..],
            &["list", "--timeout", "1"],
            &["wait", "--timeout", "-1"],
            &["wait", "--timeout", "999999"],
            &["wait", "--kinds", "a,\u{1b}"],
            &["wait", "--project"],
            &["wait", "--thread", "../x"],
            &["list", "--limit", "0"],
            &["list", "--what", "x"],
            &["drop"],
            &[],
        ] {
            assert_eq!(run(bad).0, 2, "{bad:?}");
        }
        // The bound tool: only its own project, never its own actions, and no way to name another project.
        let a = tool_wait(
            &d,
            PJ,
            A,
            &json!({"after": start, "projectId": PJ2, "timeoutSecs": 0}),
        )
        .unwrap();
        assert_eq!(
            a.events.iter().map(|e| e.who.as_str()).collect::<Vec<_>>(),
            [B]
        );
        for bad in [
            json!({"timeoutSecs": 51}),
            json!({"timeoutSecs": -1}),
            json!({"after": 5}),
            json!({"after": "x"}),
            json!({"kinds": "send"}),
            json!({"kinds": ["a b"]}),
            json!({"mine": 1}),
        ] {
            assert!(tool_wait(&d, PJ, A, &bad).is_err(), "{bad}");
        }
        fs::remove_dir_all(&d).unwrap();
    }

    /// Not a benchmark with a verdict: prints the cost of one append beside a whole store change
    /// (`cargo test event_log::tests::append_cost -- --nocapture`), and fails only when it is grossly slow.
    #[test]
    fn append_cost() {
        let d = test_dir("events-cost");
        let log = EventLog::new(&d);
        let ev = [draft("send", PJ, A, &[A, B])];
        log.append("coord", None, &ev);
        let t = Instant::now();
        for _ in 0..500 {
            log.append("coord", None, &ev);
        }
        let per = t.elapsed().as_secs_f64() * 1e6 / 500.0;
        let b = DevelopStore::new(d.clone());
        let t = Instant::now();
        for i in 0..20 {
            b.act(
                Actor::Person,
                "projectCreate",
                &json!({"name": format!("P{i}")}),
            )
            .unwrap();
        }
        let whole = t.elapsed().as_secs_f64() * 1e6 / 20.0;
        println!(
            "one event append: {per:.0} us; one whole board change with its event: {whole:.0} us"
        );
        assert!(per < 20_000.0, "an append took {per} us");
        fs::remove_dir_all(&d).unwrap();
    }
}
