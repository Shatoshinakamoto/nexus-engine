//! File: claude-rust/core/src/turn_journal.rs
//!
//! Purpose: SHP-11 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), durable turns. An append-only journal per session that says
//! what was about to be sent BEFORE it is sent, then that it was sent, then how it ended: for every model call, and for
//! every command, tool call and set of coordinator actions that can change something. When the program dies in between,
//! the open entry is HELD FOR REVIEW: `not sent`, or `dispatch uncertain` when it may have gone out. Nothing held is ever
//! sent again by itself; the person decides (`nexus sessions held | resend ID | drop ID`, or the desktop).
//! Used by `nexus` runs, `nexus schedule` (crate::agent_cli) and `nexus-develop runner` (crate::coord_runner).
//!
//! Inputs: prompts and command lines (untrusted text), the journal files (read back as untrusted).
//! Outputs: `<data dir>/cli/turns/<session or thread id>.jsonl` and `.lock`.
//! Trust boundary: NEXUS data folder (owner-only) <-> terminal and desktop.
//!
//! Security controls:
//! - Same privacy rule as saved sessions: only in the data folder, never in the project; owner-only files
//!   (crate::fsutil; CWE-276, CWE-538, NIST SC-28). A prompt is kept as SHA-256 and length only; command lines and tool
//!   arguments are redacted, cleaned of control characters and cut (CWE-532, CWE-150).
//! - Fails closed: when an entry cannot be written, the call it announces is not made (CWE-636, NIST SI-17).
//! - No double sending: an open entry is never retried by code (CWE-694); a second program cannot use the same session
//!   at once (operating-system file lock, which ends with its process, so no stale locks; CWE-362, CWE-667).
//! - Ids are checked before they become file names (CWE-22); no links followed (CWE-59). Damaged or cut lines are
//!   skipped; an entry with missing parts counts as uncertain, never as finished.
//! - Bounded: file size, entries kept, text length, files listed (CWE-400, CWE-770); old finished journals are removed.
//!
//! SHP-15: a question that the provider refused because its usage limit is reached goes back to `not sent` with the
//! limit's code (crate::usage_limit), so the person can send it again later or go on with another model.
//!
//! Limits: file changes of `nexus` are atomic and are not journalled; look at the project's git diff. The person's own
//! check (`--check`) can be repeated and is not journalled either.
//!
//! Dependencies: serde_json; crate::{fsutil, redact, rng, audit, develop, work_loop}. No new crates.
//! Attribution: the idea of holding uncertain turns for review is Sheprd's (Apache-2.0, CREDITS.md). No code copied.

use std::cell::RefCell;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use crate::usage_limit::UsageLimit;
use crate::work_loop::{Model, Sent};

/// Largest journal read back.
const MAX_FILE: usize = 2 << 20;
/// Above this size finished entries are dropped (all but the last [`KEEP_DONE`]) when the journal is opened.
const COMPACT_ABOVE: u64 = 128 * 1024;
const KEEP_DONE: usize = 100;
/// Journals without held entries are removed after this time.
const KEEP_DAYS: u64 = 30;
const MAX_JOURNALS: usize = 5_000;
/// Held entries listed at once.
pub const MAX_HELD: usize = 200;
/// Longest text of a command or tool call, in characters; most files and references per entry.
const MAX_TEXT: usize = 400;
const MAX_LIST: usize = 16;
/// How long opening waits for a reader that only looks whether the session is in use.
const LOCK_WAIT: Duration = Duration::from_millis(1_500);

/// The error text of [`TurnStore::open`] when another program uses the session.
pub const BUSY: &str = "This session is in use by another nexus program.";

/// Where a turn comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Person,
    /// A coordinator message to a background thread.
    Message,
    Schedule,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Origin::Person => "person",
            Origin::Message => "message",
            Origin::Schedule => "schedule",
        }
    }
}

/// The state of an entry. `Queued` and `Sent` are open; the rest is finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Queued,
    Sent,
    Answered,
    Failed,
    /// Reviewed by the person: not sent again.
    Dropped,
    /// Reviewed by the person: a new turn takes its place.
    Resent,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Queued => "queued",
            State::Sent => "sent",
            State::Answered => "answered",
            State::Failed => "failed",
            State::Dropped => "dropped",
            State::Resent => "resent",
        }
    }

    fn parse(s: &str) -> Option<State> {
        [
            State::Queued,
            State::Sent,
            State::Answered,
            State::Failed,
            State::Dropped,
            State::Resent,
        ]
        .into_iter()
        .find(|x| x.name() == s)
    }

    fn open(self) -> bool {
        matches!(self, State::Queued | State::Sent)
    }
}

/// What an entry says about the thing to be sent. Never the prompt itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct What {
    /// `model`, `command`, `tool` or `actions`.
    pub kind: String,
    /// SHA-256 and length in bytes of the prompt.
    pub sha256: String,
    pub bytes: u64,
    /// The command line or tool call, redacted; empty for a model call.
    pub text: String,
    /// Paths of the files attached to the prompt.
    pub files: Vec<String>,
    /// Ids of the coordinator messages a background turn answers.
    pub refs: Vec<String>,
}

/// One entry as read back.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    /// The session (16 hex) or thread (`th_...`) it belongs to.
    pub key: String,
    pub state: State,
    pub origin: String,
    pub what: What,
    /// Seconds since 1970: queued, and last change.
    pub at: u64,
    pub changed: u64,
    /// SHP-15: the provider refused the question because its usage limit is reached; the wait it named counts from
    /// `changed`.
    pub limit: Option<UsageLimit>,
}

impl Entry {
    /// True when the thing may have gone out, so sending it again could do it twice.
    pub fn uncertain(&self) -> bool {
        self.state == State::Sent
    }

    pub fn to_json(&self) -> Value {
        json!({
            "limit": self.limit.map(|l| json!({"code": l.code, "until": l.retry_after.map(|s| self.changed.saturating_add(s))})),
            "id": self.id, "session": self.key, "state": self.state.name(), "uncertain": self.uncertain(), "origin": self.origin,
            "kind": self.what.kind, "sha256": self.what.sha256, "bytes": self.what.bytes, "text": self.what.text,
            "files": self.what.files, "messages": self.what.refs, "at": self.at, "changed": self.changed,
        })
    }

    /// What was open, for the person: "the command [...]", "a question to the model".
    pub fn describe(&self) -> String {
        match self.what.kind.as_str() {
            "command" => format!("the command {}", self.what.text),
            "tool" => format!("the tool call {}", self.what.text),
            "actions" => format!("the actions of an answer ({})", self.what.text),
            _ => match self.limit {
                Some(l) => format!(
                    "a question to the model ({} bytes). {}",
                    self.what.bytes,
                    l.message()
                ),
                None => format!("a question to the model ({} bytes)", self.what.bytes),
            },
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Text that may be stored: secrets redacted, control characters out, cut.
/// SECURITY: redaction comes first, so a cut cannot leave half a key that no pattern knows (CWE-532).
fn storable(s: &str, max: usize) -> String {
    let head: String = s.chars().take(64 * 1024).collect();
    crate::rail::clean(
        &crate::redact::redact(&head).replace(['\n', '\r'], " "),
        max,
    )
}

/// True for the name of a journal: a `nexus` session id or a Develop thread id (CWE-22).
pub fn is_key(s: &str) -> bool {
    crate::agent_cli::is_session_id(s) || (s.starts_with("th_") && crate::develop::is_id(s))
}

/// True for an entry id: `tn_` and 16 hex.
pub fn is_turn_id(s: &str) -> bool {
    s.starts_with("tn_") && crate::develop::is_id(s)
}

/// All journals of a data folder.
#[derive(Clone, Debug)]
pub struct TurnStore {
    dir: PathBuf,
}

impl TurnStore {
    /// `data_dir` is the NEXUS data folder.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("cli").join("turns"),
        }
    }

    fn file(&self, key: &str, ext: &str) -> Result<PathBuf, String> {
        if !is_key(key) {
            return Err("That is not a session or thread id.".into());
        }
        Ok(self.dir.join(format!("{key}.{ext}")))
    }

    /// Takes the session's lock. The system frees it when the process ends, however it ends.
    fn lock(&self, key: &str) -> Result<File, String> {
        crate::fsutil::ensure_private_dir(&self.dir)
            .map_err(|_| "Could not make the turns folder.".to_string())?;
        // SECURITY: owner-only, no link followed (CWE-276, CWE-59).
        let f = crate::fsutil::open_append_private(&self.file(key, "lock")?)
            .map_err(|_| "Could not open the session's lock.".to_string())?;
        let t = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(TryLockError::WouldBlock) if t.elapsed() < LOCK_WAIT => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                Err(TryLockError::WouldBlock) => return Err(BUSY.into()),
                Err(TryLockError::Error(_)) => return Err("Could not lock the session.".into()),
            }
        }
    }

    /// True while a program works on the session. Looks only: a shared lock, held for an instant.
    fn in_use(&self, key: &str) -> bool {
        let Ok(p) = self.file(key, "lock") else {
            return false;
        };
        let Ok(f) = OpenOptions::new().read(true).open(p) else {
            return false;
        };
        matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock))
    }

    /// The entries of one journal, oldest first.
    fn read(&self, key: &str) -> Result<Vec<Entry>, String> {
        let text = crate::fsutil::read_text_capped(&self.file(key, "jsonl")?, MAX_FILE)
            .map_err(|_| "Could not read the session's journal.".to_string())?;
        Ok(parse(key, &text.unwrap_or_default()))
    }

    /// Opens a session's journal for a run. Held entries stay as they are: the caller asks [`Journal::held`].
    ///
    /// # Errors
    /// [`BUSY`] when another program uses the session; a fixed text when the journal cannot be read or written.
    pub fn open(&self, key: &str, origin: Origin) -> Result<Journal, String> {
        let lock = self.lock(key)?;
        let path = self.file(key, "jsonl")?;
        let size = std::fs::symlink_metadata(&path).map_or(0, |m| m.len());
        if size > MAX_FILE as u64 {
            return Err("The session's journal is too large to read. Remove the session (nexus sessions rm ID).".into());
        }
        let mut entries = self.read(key)?;
        if size > COMPACT_ABOVE {
            let mut done = entries
                .iter()
                .filter(|e| !e.state.open())
                .count()
                .saturating_sub(KEEP_DONE);
            entries.retain(|e| {
                let drop = !e.state.open() && done > 0;
                done -= usize::from(drop);
                !drop
            });
            let text: String = entries.iter().map(|e| line(e) + "\n").collect();
            crate::fsutil::write_file_atomic(&path, text.as_bytes())
                .map_err(|_| "Could not write the session's journal.".to_string())?;
        }
        let mut file = crate::fsutil::open_append_private(&path)
            .map_err(|_| "Could not open the session's journal.".to_string())?;
        // A line that was cut by a crash must not swallow the next one.
        let whole = size == 0 || std::fs::read(&path).map_or(true, |b| b.last() == Some(&b'\n'));
        if !whole {
            file.write_all(b"\n")
                .map_err(|_| "Could not write the session's journal.".to_string())?;
        }
        Ok(Journal {
            file,
            _lock: lock,
            key: key.to_string(),
            origin,
            files: Vec::new(),
            held: entries.into_iter().filter(|e| e.state.open()).collect(),
        })
    }

    fn keys(&self) -> Vec<(String, SystemTime)> {
        std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(2 * MAX_JOURNALS)
            .filter_map(|e| {
                let key = e
                    .file_name()
                    .to_string_lossy()
                    .strip_suffix(".jsonl")
                    .map(str::to_string)?;
                let t = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                is_key(&key).then_some((key, t))
            })
            .collect()
    }

    /// Everything held for review, newest first. Entries of a session that a program works on right now are not held:
    /// they are simply on their way.
    pub fn held(&self) -> Vec<Entry> {
        let mut out: Vec<Entry> = Vec::new();
        for (key, _) in self.keys() {
            let open: Vec<Entry> = self
                .read(&key)
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.state.open())
                .collect();
            if !open.is_empty() && !self.in_use(&key) {
                out.extend(open);
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.changed));
        out.truncate(MAX_HELD);
        out
    }

    /// The held entries that `id` names: one entry, or all of a session or thread.
    pub fn find(&self, id: &str) -> Result<Vec<Entry>, String> {
        if !is_key(id) && !is_turn_id(id) {
            return Err("Give an id from `nexus sessions held`.".into());
        }
        let found: Vec<Entry> = self
            .held()
            .into_iter()
            .filter(|e| e.id == id || e.key == id)
            .collect();
        if found.is_empty() {
            return Err("Nothing is held under that id.".into());
        }
        Ok(found)
    }

    /// The person looked at what `id` names (an entry, a session or a thread) and wants nothing sent again.
    pub fn drop_held(&self, id: &str) -> Result<usize, String> {
        let mut n = 0;
        for e in self.find(id)? {
            n += self
                .open(&e.key, Origin::Person)?
                .resolve(&[e.id], State::Dropped)?;
        }
        Ok(n)
    }

    /// Sends the held turn of a background thread again, as the person decided: its messages become unread, and the
    /// thread answers them in a new turn when its runner or its chat is running.
    pub fn resend_to_thread(
        &self,
        coord: &crate::coord::CoordStore,
        thread: &str,
    ) -> Result<usize, String> {
        let mut j = self.open(thread, Origin::Person)?;
        let refs: Vec<String> = j.held().iter().flat_map(|e| e.what.refs.clone()).collect();
        let ids: Vec<String> = j.held().iter().map(|e| e.id.clone()).collect();
        if ids.is_empty() {
            return Err("Nothing is held for that thread.".into());
        }
        // SECURITY: closed first. If the program dies between the two steps, nothing is sent twice (CWE-694).
        j.resolve(&ids, State::Resent)?;
        coord.redeliver(thread, &refs)
    }

    /// Removes the journal of a deleted session.
    pub fn remove(&self, key: &str) -> Result<(), String> {
        let _lock = self.lock(key)?;
        crate::fsutil::remove_file_force(&self.file(key, "jsonl")?)
            .map_err(|_| "Could not remove the session's journal.".to_string())?;
        // On Windows the open lock file stays until the next clean-up.
        let _ = std::fs::remove_file(self.file(key, "lock")?);
        Ok(())
    }

    /// Removes journals that nobody touched for [`KEEP_DAYS`] days and that hold nothing (data minimisation).
    pub fn prune(&self) {
        for (key, changed) in self.keys() {
            let old = changed
                .elapsed()
                .is_ok_and(|a| a > Duration::from_secs(KEEP_DAYS * 86_400));
            if old
                && !self.in_use(&key)
                && self
                    .read(&key)
                    .is_ok_and(|e| e.iter().all(|x| !x.state.open()))
            {
                let _ = self.remove(&key);
            }
        }
    }
}

/// The first line of an entry (also used to write a compacted journal, where it carries the last state).
fn line(e: &Entry) -> String {
    json!({"lim": e.limit.map(|l| l.code), "ret": e.limit.and_then(|l| l.retry_after), "t": e.id, "s": e.state.name(), "at": e.at, "ch": e.changed, "o": e.origin, "k": e.what.kind, "sha": e.what.sha256,
        "len": e.what.bytes, "text": e.what.text, "files": e.what.files, "refs": e.what.refs})
    .to_string()
}

/// Folds the lines of a journal into entries. Lines that are not whole JSON are skipped; a state change without its
/// first line makes an entry of its own, so that nothing open gets lost.
fn parse(key: &str, text: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    let mut at: std::collections::HashMap<String, usize> = Default::default();
    for l in text.lines().take(100_000) {
        let Ok(v) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        let s = |k: &str, max: usize| v[k].as_str().map(|x| crate::rail::clean(x, max));
        let list = |k: &str| -> Option<Vec<String>> {
            Some(
                v[k].as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .take(MAX_LIST)
                    .map(|x| crate::rail::clean(x, MAX_TEXT))
                    .collect(),
            )
        };
        let (Some(id), Some(state)) = (
            s("t", 19).filter(|i| is_turn_id(i)),
            s("s", 16).and_then(|x| State::parse(&x)),
        ) else {
            continue;
        };
        let time = v["at"].as_u64().unwrap_or(0);
        let i = *at.entry(id.clone()).or_insert_with(|| {
            out.push(Entry {
                id,
                key: key.to_string(),
                state,
                origin: String::new(),
                what: What::default(),
                at: time,
                changed: time,
                limit: None,
            });
            out.len() - 1
        });
        let e = &mut out[i];
        e.state = state;
        // SECURITY: a code outside the closed list is dropped, so the file cannot put text in front of the person.
        e.limit = v["lim"]
            .as_str()
            .and_then(crate::usage_limit::known)
            .filter(|_| state == State::Queued)
            .map(|code| UsageLimit {
                code,
                retry_after: v["ret"].as_u64(),
            });
        e.changed = v["ch"].as_u64().unwrap_or(time);
        if let Some(x) = s("o", 16) {
            e.origin = x;
        }
        if let Some(x) = s("k", 16) {
            e.what.kind = x;
        }
        if let Some(x) = s("sha", 64) {
            e.what.sha256 = x;
        }
        if let Some(x) = v["len"].as_u64() {
            e.what.bytes = x;
        }
        if let Some(x) = s("text", MAX_TEXT) {
            e.what.text = x;
        }
        if let Some(x) = list("files") {
            e.what.files = x;
        }
        if let Some(x) = list("refs") {
            e.what.refs = x;
        }
    }
    out
}

/// The open journal of one session. Its lock keeps other programs out until it is dropped.
pub struct Journal {
    file: File,
    _lock: File,
    key: String,
    origin: Origin,
    files: Vec<String>,
    held: Vec<Entry>,
}

impl Journal {
    /// What an earlier program left open in this session.
    pub fn held(&self) -> &[Entry] {
        &self.held
    }

    /// Appends one line and waits until it is on the disk: after a power cut the journal must not know less than the
    /// other side.
    fn append(&mut self, v: &Value) -> Result<(), String> {
        let mut s = v.to_string();
        s.push('\n');
        self.file
            .write_all(s.as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|_| "Could not write the session's journal, so nothing was sent.".to_string())
    }

    /// Records what is about to be sent and returns the entry's id.
    pub fn begin(&mut self, what: What) -> Result<String, String> {
        let id = format!(
            "tn_{}",
            crate::rng::random_hex(8)
                .map_err(|_| "No random numbers from the system.".to_string())?
        );
        let what = What {
            text: storable(&what.text, MAX_TEXT),
            files: what
                .files
                .iter()
                .take(MAX_LIST)
                .map(|f| storable(f, MAX_TEXT))
                .collect(),
            refs: what.refs.into_iter().take(MAX_LIST).collect(),
            ..what
        };
        let at = now();
        let e = Entry {
            id: id.clone(),
            key: self.key.clone(),
            state: State::Queued,
            origin: self.origin.name().into(),
            what,
            at,
            changed: at,
            limit: None,
        };
        self.append(&serde_json::from_str(&line(&e)).unwrap_or(Value::Null))?;
        Ok(id)
    }

    /// Records a change of state.
    pub fn mark(&mut self, id: &str, to: State) -> Result<(), String> {
        self.append(&json!({"t": id, "s": to.name(), "at": now()}))
    }

    /// SHP-15: the provider refused the question unanswered: it is `not sent` again, and held for the person.
    pub fn mark_limited(&mut self, id: &str, l: UsageLimit) -> Result<(), String> {
        self.append(&json!({"t": id, "s": State::Queued.name(), "at": now(), "lim": l.code, "ret": l.retry_after}))
    }

    /// Like [`Journal::mark`] with `Sent`, for a turn whose prompt was not known when it was queued.
    pub fn mark_sent_with(
        &mut self,
        id: &str,
        prompt: &[&str],
        refs: &[String],
    ) -> Result<(), String> {
        let (sha, len) = hash(prompt);
        let refs: Vec<&String> = refs.iter().take(MAX_LIST).collect();
        self.append(&json!({"t": id, "s": State::Sent.name(), "at": now(), "sha": sha, "len": len, "refs": refs}))
    }

    /// Records the person's decision on held entries; returns how many it was.
    pub fn resolve(&mut self, ids: &[String], to: State) -> Result<usize, String> {
        let hit: Vec<String> = self
            .held
            .iter()
            .filter(|e| ids.contains(&e.id))
            .map(|e| e.id.clone())
            .collect();
        for id in &hit {
            self.mark(id, to)?;
        }
        self.held.retain(|e| !hit.contains(&e.id));
        Ok(hit.len())
    }
}

/// SHA-256 and length of a prompt; the parts are kept apart by a zero byte.
fn hash(parts: &[&str]) -> (String, u64) {
    let all = parts.join("\0");
    (
        crate::audit::sha256_hex_bytes(all.as_bytes()),
        parts.iter().map(|p| p.len() as u64).sum(),
    )
}

// ---- one run: the journal that model calls, commands and tool calls of this thread report to ----

thread_local! {
    /// A `nexus` run works on one thread from start to end, and one session runs on it at a time.
    static ACTIVE: RefCell<Option<Rc<RefCell<Journal>>>> = const { RefCell::new(None) };
}

/// Runs `f` with `journal` recording its [`step`]s. Without a journal (`--no-save`) steps run unrecorded.
pub fn with<T>(journal: Option<Journal>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Rc<RefCell<Journal>>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ACTIVE.with(|a| *a.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(ACTIVE.with(|a| a.replace(journal.map(|j| Rc::new(RefCell::new(j))))));
    f()
}

fn active() -> Option<Rc<RefCell<Journal>>> {
    ACTIVE.with(|a| a.borrow().clone())
}

/// Names the files attached to the prompts of this run.
pub fn attachments(paths: &[String]) {
    if let Some(j) = active() {
        j.borrow_mut().files = paths.to_vec();
    }
}

/// Runs `f`, the one call that sends or changes something, between its journal entries.
///
/// SECURITY: "sent" is on the disk before `f` starts, so a crash can only make us more careful than needed, never less.
/// When it cannot be written, `f` does not run (fail closed). A panic in `f` leaves the entry open.
pub fn step<T>(kind: &str, text: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    record(
        What {
            kind: kind.into(),
            text: text.into(),
            ..Default::default()
        },
        || (f(), None),
    )
}

/// `f` also says whether a provider's usage limit refused the call; that entry is held as `not sent`.
fn record<T>(
    mut what: What,
    f: impl FnOnce() -> (Result<T, String>, Option<UsageLimit>),
) -> Result<T, String> {
    let Some(j) = active() else { return f().0 };
    let id = {
        let mut j = j.borrow_mut();
        if what.kind == "model" {
            what.files.clone_from(&j.files);
        }
        let id = j.begin(what)?;
        j.mark(&id, State::Sent)?;
        id
    };
    let (r, limit) = f();
    // If this line cannot be written, the entry stays open and is reviewed: the careful side.
    let _ = match (&r, limit) {
        (Ok(_), _) => j.borrow_mut().mark(&id, State::Answered),
        (Err(_), Some(l)) => j.borrow_mut().mark_limited(&id, l),
        (Err(_), None) => j.borrow_mut().mark(&id, State::Failed),
    };
    r
}

/// A model whose calls are recorded in the journal of the current run.
pub struct Recorded<'a>(pub &'a mut dyn Model);

impl Recorded<'_> {
    fn what(parts: &[&str]) -> What {
        let (sha256, bytes) = hash(parts);
        What {
            kind: "model".into(),
            sha256,
            bytes,
            ..Default::default()
        }
    }

    /// One recorded question, with the limit the model reports about it.
    fn ask(
        &mut self,
        what: What,
        send: impl FnOnce(&mut dyn Model) -> Result<String, String>,
    ) -> Result<String, String> {
        record(what, || {
            let r = send(&mut *self.0);
            let limit = r.is_err().then(|| self.0.limit()).flatten();
            (r, limit)
        })
    }
}

impl Model for Recorded<'_> {
    fn chat(&mut self, system: &str, user: &str) -> Result<String, String> {
        self.ask(Self::what(&[system, user]), |m| m.chat(system, user))
    }
    fn chat_slot(&mut self, slot: &str, system: &str, user: &str) -> Result<String, String> {
        self.ask(Self::what(&[system, user]), |m| {
            m.chat_slot(slot, system, user)
        })
    }
    fn chat_sample(
        &mut self,
        slot: &str,
        system: &str,
        user: &str,
        temperature: f32,
        seed: u64,
    ) -> Result<String, String> {
        self.ask(Self::what(&[system, user]), |m| {
            m.chat_sample(slot, system, user, temperature, seed)
        })
    }
    fn chat_turns(
        &mut self,
        slot: &str,
        system: &str,
        turns: &[(String, String)],
    ) -> Result<String, String> {
        let mut parts = vec![system];
        parts.extend(turns.iter().flat_map(|(r, t)| [r.as_str(), t.as_str()]));
        self.ask(Self::what(&parts), |m| m.chat_turns(slot, system, turns))
    }
    fn usage(&self) -> (u64, u64) {
        self.0.usage()
    }
    fn take_notes(&mut self) -> Vec<String> {
        self.0.take_notes()
    }
    // SHP-14: a budget speaks through these four. Without them a used-up budget looked like a broken model.
    fn last_send(&self) -> Sent {
        self.0.last_send()
    }
    fn limit_call(&mut self, max: Option<Duration>) {
        self.0.limit_call(max);
    }
    fn ready(&mut self) -> Result<(), String> {
        self.0.ready()
    }
    fn stopped(&self) -> Option<String> {
        self.0.stopped()
    }
    fn limit(&self) -> Option<UsageLimit> {
        self.0.limit()
    }
}

/// The step a continued session gets for what was held, so that the model checks before it repeats something. It is
/// NEXUS's own note, not the person's words.
pub fn note_for_model(held: &[Entry]) -> (String, String) {
    let mut s = String::from("NEXUS note: the program stopped in the middle of this step, and the person chose to go on.");
    for e in held
        .iter()
        .filter(|e| e.what.kind != "model")
        .take(MAX_LIST)
    {
        s.push_str(&format!(
            "\n- {} {}",
            e.describe(),
            if e.uncertain() {
                "may have run, in whole or in part. Check its effect before you run it again."
            } else {
                "did not run."
            }
        ));
    }
    ("(this step was interrupted)".into(), s)
}

#[cfg(test)]
#[path = "turn_journal_tests.rs"]
mod tests;
