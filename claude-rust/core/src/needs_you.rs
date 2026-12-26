//! File: claude-rust/core/src/needs_you.rs
//!
//! Purpose: SHP-19 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), one list of what needs the person: first what waits for an
//! answer, then what runs, then what is done, over all projects of this computer. A busy chat can be snoozed until it asks
//! a question. Shown by `nexus-develop needs-you` and by Develop › Agents & swarm in the desktop (crate::terminal_bridge).
//!
//! Inputs: the coordinator store, the board, held turns, automations and test rails (all read only; their texts may come
//! from models), and the person's snoozes. Outputs: [`Row`]s, `<data dir>/develop/needs-you.json`.
//! Trust boundary: NEXUS data folder <-> terminal and desktop.
//!
//! Security controls:
//! - Only a view: an answer goes through the action of the store that asked, with that store's own checks
//!   ([`answer`]; NIST AC-3). Nothing is approved here, and a snooze changes nothing but this list.
//! - Texts are cleaned of control characters, redacted and cut before they are shown (CWE-150, CWE-532).
//! - A notification says how many things wait, never what they say ([`notice`]; CWE-200, NIST AC-11): a screen may be
//!   seen by others.
//! - The snooze file is owner-only, bounded, and written under a lock and whole (CWE-276, CWE-362, CWE-770). A damaged
//!   file hides nothing: every row shows (fails towards showing).
//! - A source that cannot be read is named in the answer, so an empty list never hides a problem (CWE-390).
//!
//! Other machines: [`Source`] is the only way rows come in, and each row names its machine. This build has one source, this
//! computer; nothing is read over a network.
//!
//! Dependencies: serde, serde_json; crate stores. No new crates.
//! Attribution: the idea (waiting first, answer from the row, snooze until a question) is Sheprd's (Apache-2.0,
//! CREDITS.md). No code copied.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::coord::{Coord, CoordStore, Who};
use crate::develop::{self, Board, DevelopStore};

/// Rows shown at most; waiting rows come first, so they are the last to be left out.
pub const MAX_ROWS: usize = 300;
const MAX_TEXT: usize = 300;
/// How long finished things stay in the list.
const DONE_MS: u64 = 3 * 86_400_000;
const MAX_SNOOZES: usize = 500;
/// A snooze "until it asks" ends by itself after this time, so nothing is forgotten for good.
const SNOOZE_MAX_MS: u64 = 30 * 86_400_000;
const FILE: &str = "needs-you.json";
const LOCK: &str = "needs-you.lock";

/// The order of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Waiting,
    Running,
    Done,
}

/// One line of the list.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    /// `<kind>:<id>`; names the row in every command.
    pub key: String,
    /// The computer it comes from; "" = this one.
    pub machine: String,
    pub state: State,
    /// decision | question | blocker | rule | memory | held | automation | thread | tests
    pub kind: String,
    pub project_id: String,
    pub thread_id: String,
    pub title: String,
    pub detail: String,
    /// Milliseconds since 1970.
    pub at: u64,
    /// The choices of a decision; empty for other rows.
    pub options: Vec<String>,
    pub recommended: Option<usize>,
    /// True when somebody asks the person something: this ends a snooze.
    pub asks: bool,
}

/// Where rows come from. Another computer would be another implementation; its rows are untrusted text like these.
pub trait Source {
    /// Adds the rows, and the names of parts that could not be read.
    fn rows(&self, now: u64, out: &mut Vec<Row>, unread: &mut Vec<String>);
}

/// This computer.
pub struct Local<'a>(pub &'a Path);

fn text(s: &str) -> String {
    let head: String = s.chars().take(8 * 1024).collect();
    crate::rail::clean(
        &crate::redact::redact(&head).replace(['\n', '\r', '\t'], " "),
        MAX_TEXT - 1,
    )
}

fn row(state: State, kind: &str, id: &str, title: &str, detail: &str, at: u64) -> Row {
    Row {
        key: format!("{kind}:{id}"),
        machine: String::new(),
        state,
        kind: kind.into(),
        project_id: String::new(),
        thread_id: String::new(),
        title: text(title),
        detail: text(detail),
        at,
        options: Vec::new(),
        recommended: None,
        asks: false,
    }
}

impl Row {
    fn of(mut self, project: &str, thread: &str) -> Self {
        self.project_id = project.into();
        self.thread_id = thread.into();
        self
    }
    fn asking(mut self) -> Self {
        self.asks = true;
        self
    }
    /// What a snooze hides: the thread, or this row when it has none.
    fn subject(&self) -> &str {
        if self.thread_id.is_empty() {
            &self.key
        } else {
            &self.thread_id
        }
    }
}

/// The rows of the coordinator: open decisions, questions and blockers without an answer, suggestions, thread states.
fn coord_rows(c: &Coord, titles: &HashMap<String, String>, now: u64, out: &mut Vec<Row>) {
    let name = |thread: &str| -> String {
        let r = c.roles.iter().find(|r| r.thread_id == thread);
        titles
            .get(thread)
            .cloned()
            .or_else(|| r.map(|r| r.title.clone()).filter(|t| !t.is_empty()))
            .unwrap_or_else(|| thread.to_string())
    };
    let first = out.len();
    for d in c.decisions.iter().filter(|d| d.status == "open") {
        // A step that cannot be undone says so where it is answered.
        let detail = if d.reversible {
            d.reason.clone()
        } else {
            format!("Cannot be undone. {}", d.reason)
        };
        let mut r = row(
            State::Waiting,
            "decision",
            &d.id,
            &d.question,
            &detail,
            d.at as u64,
        )
        .of(&d.project_id, &d.thread_id)
        .asking();
        r.options = d.options.iter().map(|o| text(&o.label)).collect();
        r.recommended = Some(d.recommended).filter(|n| *n < d.options.len());
        out.push(r);
    }
    // The last question of each thread counts until the person wrote to that thread again.
    let mut seen: HashSet<&str> = HashSet::new();
    for m in c.messages.iter().rev() {
        if m.from == "person" {
            seen.insert(&m.to);
        } else if m.to == "person"
            && matches!(m.kind.as_str(), "question" | "blocker")
            && seen.insert(&m.from)
        {
            out.push(
                row(
                    State::Waiting,
                    &m.kind,
                    &m.id,
                    &name(&m.from),
                    &m.text,
                    m.at as u64,
                )
                .of(&m.project_id, &m.from)
                .asking(),
            );
        }
    }
    for r in c.rules.iter().filter(|r| r.status == "suggested") {
        out.push(
            row(
                State::Waiting,
                "rule",
                &r.id,
                "A thread suggests a rule",
                &r.text,
                r.said_at as u64,
            )
            .of(&r.project_id, ""),
        );
    }
    for m in &c.proposed_memory {
        // The text is long and comes from an agent outside; it is read where it is accepted.
        out.push(
            row(
                State::Waiting,
                "memory",
                &format!("{}/{}", m.project_id, m.name),
                "An agent wants to write a note",
                &m.name,
                m.updated_at as u64,
            )
            .of(&m.project_id, ""),
        );
    }
    let asked: HashSet<String> = out[first..].iter().map(|r| r.thread_id.clone()).collect();
    for r in c.roles.iter().filter(|r| !asked.contains(&r.thread_id)) {
        let at = r.updated_at as u64;
        let state = match r.status.as_str() {
            "blocked" | "review" => State::Waiting,
            "done" if now.saturating_sub(at) > DONE_MS => continue,
            "done" => State::Done,
            _ => State::Running,
        };
        let step = r
            .progress
            .iter()
            .find(|p| p.state == "doing")
            .map(|p| p.text.as_str())
            .unwrap_or("");
        let detail = if r.waiting_on.is_empty() {
            step.to_string()
        } else {
            format!("waits for {}", r.waiting_on)
        };
        out.push(
            row(
                state,
                "thread",
                &r.thread_id,
                &name(&r.thread_id),
                &detail,
                at,
            )
            .of(&r.project_id, &r.thread_id),
        );
    }
}

fn automation_rows(all: &[crate::automations::Automation], now: u64, out: &mut Vec<Row>) {
    for a in all {
        let project = a.definition.project.as_str();
        if let Some(q) = &a.question {
            let why = match q.kind.as_str() {
                "missed" => "A planned run was missed. Run it now?",
                "approval" => "It was due, but this version is not approved.",
                "nudge" => "A program asks for a run.",
                _ => "The last run broke off. Look at its log.",
            };
            // `key` is in seconds. A nudge's own words come from outside; `automation show` has them.
            out.push(
                row(
                    State::Waiting,
                    "automation",
                    &a.id,
                    &a.definition.name,
                    why,
                    q.key.saturating_mul(1_000),
                )
                .of(project, "")
                .asking(),
            );
            continue;
        }
        let Some(r) = a.runs.last() else { continue };
        let (state, at) = if r.result == "running" {
            (State::Running, r.at)
        } else {
            (State::Done, r.ended)
        };
        let at = at.saturating_mul(1_000);
        if state == State::Running || now.saturating_sub(at) <= DONE_MS {
            out.push(
                row(
                    state,
                    "automation",
                    &a.id,
                    &a.definition.name,
                    &r.result,
                    at,
                )
                .of(project, ""),
            );
        }
    }
}

impl Source for Local<'_> {
    fn rows(&self, now: u64, out: &mut Vec<Row>, unread: &mut Vec<String>) {
        let data = self.0;
        let dir = data.join("develop");
        let board: Option<Board> = match DevelopStore::new(dir.clone()).load() {
            Ok(b) => Some(b),
            Err(_) => {
                unread.push("board".into());
                None
            }
        };
        let titles: HashMap<String, String> = board
            .iter()
            .flat_map(|b| &b.threads)
            .map(|t| (t.id.clone(), t.title.clone()))
            .collect();
        match CoordStore::new(dir).load() {
            Ok(c) => coord_rows(&c, &titles, now, out),
            Err(_) => unread.push("coordinator".into()),
        }
        // Threads of the board that wait and that the coordinator does not know.
        let known: HashSet<String> = out.iter().map(|r| r.thread_id.clone()).collect();
        for t in board
            .iter()
            .flat_map(|b| &b.threads)
            .filter(|t| t.status == "waiting" && !known.contains(&t.id))
        {
            out.push(
                row(
                    State::Waiting,
                    "thread",
                    &t.id,
                    &t.title,
                    "",
                    t.updated_at as u64,
                )
                .of(&t.project_id, &t.id),
            );
        }
        // One row for each session or thread with held turns.
        let sessions = crate::agent_cli::SessionStore::new(data.join("cli").join("sessions"));
        let mut shown = HashSet::new();
        for e in crate::turn_journal::TurnStore::new(data).held() {
            if !shown.insert(e.key.clone()) {
                continue;
            }
            let run = crate::agent_cli::is_session_id(&e.key);
            let title = if run {
                sessions.load(&e.key).map(|(m, _)| m.task).ok()
            } else {
                titles.get(&e.key).cloned()
            };
            let mut r = row(
                State::Waiting,
                "held",
                &e.key,
                &title.unwrap_or_else(|| e.key.clone()),
                &e.describe(),
                e.changed.saturating_mul(1_000),
            )
            .asking();
            if !run {
                r.thread_id = e.key;
            }
            out.push(r);
        }
        match crate::automations::Automations::new(data).list(None) {
            Ok(all) => automation_rows(&all, now, out),
            Err(_) => unread.push("automations".into()),
        }
        for v in crate::rail::RailStore::new(data)
            .list()
            .iter()
            .filter(|v| v["state"] == "running")
        {
            let (id, at) = (
                v["id"].as_str().unwrap_or(""),
                v["startedAt"].as_u64().unwrap_or(0),
            );
            out.push(row(
                State::Running,
                "tests",
                id,
                "Tests",
                v["command"].as_str().unwrap_or(""),
                at,
            ));
        }
    }
}

// ---- snoozes ----

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct Snooze {
    subject: String,
    since: u64,
    /// 0 = until it asks something.
    until: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Snoozes {
    #[serde(default)]
    snoozes: Vec<Snooze>,
}

fn file(data: &Path) -> PathBuf {
    data.join("develop").join(FILE)
}

fn load(data: &Path) -> Snoozes {
    // A file that cannot be read hides nothing.
    let t = crate::fsutil::read_text_capped(&file(data), 256 * 1024)
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut s: Snoozes = serde_json::from_str(&t).unwrap_or_default();
    s.snoozes.truncate(MAX_SNOOZES);
    s
}

impl Snooze {
    fn over(&self, now: u64) -> bool {
        // `since` in the future (a changed clock, an edited file) ends it too.
        self.since > now
            || now - self.since > SNOOZE_MAX_MS
            || (self.until != 0 && now >= self.until)
    }
    /// A question that came after the snooze shows at once.
    fn hides(&self, r: &Row, now: u64) -> bool {
        self.subject == r.subject() && !self.over(now) && !(r.asks && r.at > self.since)
    }
}

/// True for a row key as the commands take it (CWE-20).
pub fn is_key(s: &str) -> bool {
    (3..=200).contains(&s.len())
        && s.split_once(':')
            .is_some_and(|(k, id)| !id.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase()))
        && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The whole list as the window and `--json` show it. `all` also shows snoozed rows, marked.
pub fn list(data: &Path, project: Option<&str>, all: bool) -> Value {
    list_from(
        &[&Local(data)],
        &load(data),
        develop::now_ms() as u64,
        project,
        all,
    )
}

fn list_from(
    sources: &[&dyn Source],
    s: &Snoozes,
    now: u64,
    project: Option<&str>,
    all: bool,
) -> Value {
    let (mut rows, mut unread) = (Vec::new(), Vec::new());
    for src in sources {
        src.rows(now, &mut rows, &mut unread);
    }
    rows.retain(|r| project.is_none_or(|p| r.project_id == p || r.project_id.is_empty()));
    // Waiting, running, done; inside each the newest first.
    rows.sort_by_key(|r| (r.state, std::cmp::Reverse(r.at)));
    let mut snoozed = 0;
    let (mut out, mut waiting) = (Vec::new(), 0usize);
    for r in &rows {
        let hidden = s.snoozes.iter().any(|z| z.hides(r, now));
        snoozed += usize::from(hidden);
        if hidden && !all {
            continue;
        }
        waiting += usize::from(!hidden && r.state == State::Waiting);
        if out.len() < MAX_ROWS {
            let mut v = serde_json::to_value(r).unwrap_or_default();
            v["snoozed"] = json!(hidden);
            out.push(v);
        }
    }
    json!({ "rows": out, "waiting": waiting, "snoozed": snoozed, "unread": unread, "notice": notice(waiting) })
}

/// What a notification may say: a number, nothing about whom or what.
pub fn notice(waiting: usize) -> String {
    match waiting {
        0 => String::new(),
        1 => "One thing needs you.".into(),
        n => format!("{n} things need you."),
    }
}

fn change(data: &Path, f: impl FnOnce(&mut Snoozes, u64)) -> Result<(), String> {
    let dir = data.join("develop");
    let _lock = develop::exclusive_lock(&dir, LOCK, "The list is busy. Try again in a moment.")?;
    let now = develop::now_ms() as u64;
    let mut s = load(data);
    s.snoozes.retain(|z| !z.over(now));
    f(&mut s, now);
    if s.snoozes.len() > MAX_SNOOZES {
        return Err("Too many snoozed rows. Wake some first.".into());
    }
    let t = serde_json::to_vec(&s).map_err(|_| "The list could not be saved.".to_string())?;
    crate::fsutil::write_file_atomic(&file(data), &t)
        .map_err(|_| "The list could not be saved.".to_string())
}

fn find(data: &Path, key: &str) -> Result<Row, String> {
    if !is_key(key) {
        return Err("Give the key of a row (see `nexus-develop needs-you`).".into());
    }
    let (mut rows, mut unread) = (Vec::new(), Vec::new());
    Local(data).rows(develop::now_ms() as u64, &mut rows, &mut unread);
    rows.into_iter()
        .find(|r| r.key == key)
        .ok_or_else(|| "That row is gone.".into())
}

/// Hides the row, or its whole thread, until it asks something new, or for `secs` seconds.
pub fn snooze(data: &Path, key: &str, secs: Option<u64>) -> Result<(), String> {
    if secs.is_some_and(|s| s == 0 || s.saturating_mul(1_000) > SNOOZE_MAX_MS) {
        return Err("A snooze lasts at most 30 days.".into());
    }
    let subject = find(data, key)?.subject().to_string();
    change(data, |s, now| {
        s.snoozes.retain(|z| z.subject != subject);
        s.snoozes.push(Snooze {
            subject,
            since: now,
            until: secs.map_or(0, |n| now + n * 1_000),
        });
    })
}

/// Shows a snoozed row again.
pub fn wake(data: &Path, key: &str) -> Result<(), String> {
    let subject = find(data, key)?.subject().to_string();
    change(data, |s, _| s.snoozes.retain(|z| z.subject != subject))
}

/// The person's answer to a decision (`1` is its first option) or a question, through the coordinator's own actions.
///
/// SECURITY: the row is looked up again, so an answer never reaches something that the person did not see under this key;
/// the coordinator checks the rest (closed decision, unknown thread; NIST AC-3). Rows of other kinds are answered where
/// their own dialog is.
pub fn answer(data: &Path, key: &str, reply: &str) -> Result<String, String> {
    let r = find(data, key)?;
    let id = r.key.split_once(':').map_or("", |x| x.1).to_string();
    let store = CoordStore::new(data.join("develop"));
    match r.kind.as_str() {
        "decision" => {
            let n = reply.trim().parse::<usize>().ok().filter(|n| (1..=r.options.len()).contains(n));
            let n = n.ok_or_else(|| format!("Give the number of an option, 1 to {}.", r.options.len()))?;
            store.act(&Who::Person, "decisionAnswer", &json!({ "id": id, "chosen": n - 1 }))?;
            Ok(format!("answered: {}", r.options[n - 1]))
        }
        "question" | "blocker" => {
            store.act(&Who::Person, "personSay", &json!({ "projectId": r.project_id, "to": r.thread_id, "text": reply }))?;
            Ok("sent to the thread".into())
        }
        "held" => Err(format!("Decide with: nexus sessions resend {id}   or: nexus sessions drop {id}")),
        "automation" => Err(format!("Decide with: nexus-develop automation run {id}   or: nexus-develop automation dismiss {id}")),
        _ => Err("Open it in the desktop, under Develop › Coordinator.".into()),
    }
}

/// Help of `nexus-develop needs-you`.
pub const USAGE: &str = "usage:\n  nexus-develop needs-you [--project ID] [--all] [--json]   what waits for you, then what runs, then what is done\n  nexus-develop needs-you answer KEY (NUMBER | TEXT)       answer a decision (its option) or a question\n  nexus-develop needs-you snooze KEY [--for 30m|2h|1d]     hide it until it asks something new, or for a time\n  nexus-develop needs-you wake KEY                         show it again\n\nexit codes: 0 done (list: nothing waits), 3 list: something waits, 1 failed, 2 usage\n";

/// Runs the command; returns the exit code.
pub fn cli(
    args: &[&str],
    data: &Path,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> u8 {
    // SECURITY: the answers count as the person's words, so a program that an agent started may only look (NIST AC-6).
    if matches!(args.first(), Some(&("answer" | "snooze" | "wake")))
        && crate::automations::agent_refusal().is_some()
    {
        let _ = writeln!(
            err,
            "nexus-develop: An agent cannot do this; the person answers."
        );
        return 1;
    }
    let done = match args {
        ["answer", key, reply @ ..] if !reply.is_empty() => answer(data, key, &reply.join(" ")),
        ["snooze", key] => {
            snooze(data, key, None).map(|()| "snoozed until it asks something".to_string())
        }
        ["snooze", key, "--for", t] => crate::schedule::parse_every(t)
            .map_err(|_| "--for takes 5m to 30d, such as 30m, 2h or 1d.".to_string())
            .and_then(|s| snooze(data, key, Some(s)))
            .map(|()| "snoozed".to_string()),
        ["wake", key] => wake(data, key).map(|()| "awake".to_string()),
        _ => {
            let (mut project, mut all, mut as_json, mut i) = (None, false, false, 0);
            while i < args.len() {
                match args[i] {
                    "--all" => all = true,
                    "--json" => as_json = true,
                    "--project" if args.get(i + 1).is_some_and(|p| develop::is_id(p)) => {
                        i += 1;
                        project = Some(args[i]);
                    }
                    _ => {
                        let _ = write!(err, "{USAGE}");
                        return 2;
                    }
                }
                i += 1;
            }
            let v = list(data, project, all);
            let _ = if as_json {
                writeln!(out, "{v}")
            } else {
                print(&v, out)
            };
            return if v["waiting"].as_u64().unwrap_or(0) > 0 {
                3
            } else {
                0
            };
        }
    };
    match done {
        Ok(s) => {
            let _ = writeln!(out, "{s}");
            0
        }
        Err(e) => {
            let _ = writeln!(err, "nexus-develop: {e}");
            1
        }
    }
}

fn print(v: &Value, out: &mut dyn std::io::Write) -> std::io::Result<()> {
    let s = |r: &Value, k: &str| r[k].as_str().unwrap_or("").to_string();
    let mut last = String::new();
    for r in v["rows"].as_array().into_iter().flatten() {
        let state = s(r, "state");
        if state != last {
            writeln!(
                out,
                "{}",
                match state.as_str() {
                    "waiting" => "WAITS FOR YOU",
                    "running" => "RUNNING",
                    _ => "DONE",
                }
            )?;
            last = state;
        }
        let z = if r["snoozed"] == true {
            " (snoozed)"
        } else {
            ""
        };
        writeln!(
            out,
            "  {}{z}\n      {}  {}",
            s(r, "key"),
            s(r, "title"),
            s(r, "detail")
        )?;
        for (i, o) in r["options"].as_array().into_iter().flatten().enumerate() {
            let best = if r["recommended"].as_u64() == Some(i as u64) {
                " (recommended)"
            } else {
                ""
            };
            writeln!(out, "      {}. {}{best}", i + 1, o.as_str().unwrap_or(""))?;
        }
    }
    if last.is_empty() {
        writeln!(out, "nothing waits, runs or was finished lately")?;
    }
    if v["snoozed"].as_u64().unwrap_or(0) > 0 {
        writeln!(out, "{} snoozed (--all shows them)", v["snoozed"])?;
    }
    for u in v["unread"].as_array().into_iter().flatten() {
        writeln!(out, "could not read: {}", u.as_str().unwrap_or(""))?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "needs_you_tests.rs"]
mod tests;
