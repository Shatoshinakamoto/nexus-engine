//! File: claude-rust/core/src/path_locks.rs
//!
//! Purpose: SHP-1, engine half (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): path locks for agents. Several agents can write
//! the same file of one checkout (`nexus` runs, work-loop workers, Develop threads over MCP, saves in the window) and
//! one change is then silently lost (CWE-362, CWE-367). Here an agent claims a path before it writes; a claim that
//! overlaps another holder's lease is refused with who holds it and until when.
//! Used by: agent_cli (through `RunGuard`), work_loop, guards_cli (`nexus-develop locks`, the MCP tool `path_locks`),
//! bridge (`workspace.apply`) and guards_bridge (the Path locks card).
//!
//! THESE ARE ADVISORY LOCKS BETWEEN COOPERATING AGENTS, NOT A SECURITY BOUNDARY. A program that does not ask (an editor,
//! a build, a command an agent runs) can still write. What confines writes stays where it was: path checks, approvals,
//! the sandbox.
//!
//! Rules:
//! - A path overlaps itself and any path that is a whole-component prefix of it (`src/foo` and `src/foo/bar.rs`, not
//!   `src/foobar`). The empty path is the whole folder. Names compare without case on Windows and macOS.
//! - A claim names one or more paths and gets all of them or none. A lease ends after its idle time (15 minutes unless
//!   asked otherwise); claiming again renews it.
//! - A claim may wait. Waiters are served first come, first served, and nobody may claim past an earlier waiter whose
//!   paths overlap (the starvation barrier). A wait that would close a circle of waits is refused at once and the
//!   circle is named; the check is exact, because every waiter needs all of its blockers to finish.
//! - Leases carry a turn, so a run gives back everything it took with one call ([`TurnLocks`] does it on drop).
//! - Only the person can take a lease away from its holder.
//!
//! Inputs and trust boundaries: paths, notes and holder ids may come from a model, so all are untrusted. The folder comes
//! from the person or from the person's Develop project.
//! Outputs: one table per folder, `<data>/develop/path-locks/<SHA-256 of the real folder path>.json`, and an audit file
//! beside it.
//!
//! Security controls:
//! - Paths are relative and normal ([`lock_path`]; CWE-22). They are only compared, never opened here.
//! - Holder ids are allow-listed ([`is_agent_id`]); an agent acts only as itself and can never be `person` (CWE-639,
//!   NIST AC-3, AC-6). The caller binds the id; it is never read from model text.
//! - Load, change and save happen under `develop::exclusive_lock`, written atomically (CWE-362). A damaged or oversized
//!   table is refused and never reset by itself (NIST SI-7).
//! - Counts, sizes and times are capped (CWE-400, CWE-770).
//! - Each grant, wait, refusal, expiry, release and forced unlock is an [`Event`] and an audit line with ids and paths,
//!   never file contents (NIST AU-2, CWE-532). A claim that cannot be recorded is refused; a release is not.
//!
//! Dependencies: crate::develop (lock file, text rules), crate::fsutil (atomic writes), serde; no new crates.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::develop::{exclusive_lock, is_id, now_ms, text};
use crate::fsutil::{ensure_private_dir, open_append_private, read_text_capped, write_file_atomic};
use crate::rng::random_hex;

type R<T> = Result<T, String>;

const VERSION: u32 = 1;
/// Largest table file.
const MAX_BYTES: usize = 1024 * 1024;
/// Largest audit file before it is moved to `.1` (one older file is kept).
const MAX_AUDIT_BYTES: u64 = 1024 * 1024;
/// Most leases in one folder, and of one holder.
pub const MAX_LEASES: usize = 512;
pub const MAX_LEASES_PER_HOLDER: usize = 128;
/// Most waiting claims in one folder.
pub const MAX_WAITERS: usize = 64;
/// Longest path (the window's own limit for a file it saves).
const MAX_PATH_BYTES: usize = 4096;
/// Most paths in one claim.
pub const MAX_PATHS: usize = 32;
/// Idle time of a lease: default and allowed range, in minutes.
pub const DEFAULT_MINUTES: u64 = 15;
pub const MAX_MINUTES: u64 = 60;
/// How long a waiting claim stays in the queue when nobody asks for it again.
const WAITER_MS: f64 = 60.0 * 60_000.0;
const MINUTE_MS: f64 = 60_000.0;
/// The person's holder id.
pub const PERSON: &str = "person";
/// Names compare without case where the usual file systems do.
pub(crate) const FOLD_CASE: bool = cfg!(any(windows, target_os = "macos"));

/// Who acts. The caller decides this from how it was reached, never from what a model wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    /// The person: the terminal, or a save the person makes in the window.
    Person,
    /// A Develop thread or work-loop worker (`th_...`) or one `nexus` run (`run_...`).
    Agent(String),
}

/// True for the ids an agent may hold leases under: `th_` or `run_` and 16 lower-case hex digits.
pub fn is_agent_id(s: &str) -> bool {
    let hex16 = |h: &str| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    (s.starts_with("th_") && is_id(s)) || s.strip_prefix("run_").is_some_and(hex16)
}

impl Who {
    /// The holder id this actor uses. SECURITY: `Agent("person")` or any made-up id is refused (CWE-639).
    fn holder(&self) -> R<&str> {
        match self {
            Who::Person => Ok(PERSON),
            Who::Agent(id) if is_agent_id(id) => Ok(id),
            Who::Agent(_) => {
                Err("A lock holder is a thread id (th_...) or a run id (run_...).".into())
            }
        }
    }
}

/// One path held by one holder.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    pub id: String,
    /// Relative path with `/`; empty = the whole folder.
    pub path: String,
    pub holder: String,
    /// Leases of one turn are released together.
    #[serde(default)]
    pub turn: String,
    #[serde(default)]
    pub note: String,
    pub since: f64,
    pub until: f64,
    pub idle_ms: f64,
    /// False while the holder has not yet been told that its waiting claim was granted.
    #[serde(default)]
    pub told: bool,
}

/// One claim that waits.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Waiter {
    pub holder: String,
    #[serde(default)]
    pub turn: String,
    #[serde(default)]
    pub note: String,
    pub paths: Vec<String>,
    pub since: f64,
    pub until: f64,
    pub idle_ms: f64,
}

/// The lock table of one folder. `waiters` is in arrival order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Table {
    pub version: u32,
    pub rev: u64,
    pub leases: Vec<Lease>,
    pub waiters: Vec<Waiter>,
}

impl Default for Table {
    fn default() -> Self {
        Table {
            version: VERSION,
            rev: 0,
            leases: Vec::new(),
            waiters: Vec::new(),
        }
    }
}

/// What a caller asks for.
#[derive(Clone, Debug, Default)]
pub struct ClaimReq {
    pub paths: Vec<String>,
    pub turn: String,
    pub note: String,
    /// Idle minutes; 0 = the default.
    pub minutes: u64,
    /// Join the queue when the paths are not free.
    pub wait: bool,
}

/// The answer to a claim.
#[derive(Clone, Debug, PartialEq)]
pub enum Claim {
    /// All paths are held until this time (ms since the epoch).
    Granted { until: f64 },
    /// Nothing was taken. `why` is one plain sentence for a model or a person.
    Refused { why: String },
    /// In the queue; `why` says who is in front.
    Waiting { position: usize, why: String },
}

/// One thing that happened, also written to the audit file.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    /// grant | renew | wait | refuse | deadlock | expire | leave | release | unlock | reset
    pub kind: &'static str,
    pub holder: String,
    pub paths: Vec<String>,
    /// Who caused it when that is not the holder (the person's unlock).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub by: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

fn event(kind: &'static str, holder: &str, paths: Vec<String>) -> Event {
    Event {
        kind,
        holder: holder.to_string(),
        paths,
        by: String::new(),
        detail: String::new(),
    }
}

/// Which leases the person takes away.
#[derive(Clone, Debug, PartialEq)]
pub enum Unlock {
    Lease(String),
    Holder(String),
    All,
}

/// Checks a claimed path and returns its normal form (`/` between parts); "" and "." mean the whole folder.
///
/// Security: CWE-22 (relative, no `..`, not under `.git`). On Windows `a.rs.`, `a.rs ` and `a.rs::$DATA` all open
/// `a.rs`, so such names are refused there instead of getting a lock of their own (CWE-41).
pub fn lock_path(p: &str) -> R<String> {
    let t = p.trim();
    let bad = |why: &str| {
        let shown: String = t.chars().filter(|c| !c.is_control()).take(80).collect();
        Err(format!("{shown}: {why}"))
    };
    if t.len() > MAX_PATH_BYTES
        || t.starts_with('/')
        || t.contains('\\')
        || t.chars().any(char::is_control)
    {
        return bad("not a safe relative path inside the project");
    }
    let mut parts = Vec::new();
    for part in t.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." || part.eq_ignore_ascii_case(".git") {
            return bad("not a safe relative path inside the project");
        }
        if cfg!(windows) && (part.contains(':') || part.ends_with(['.', ' '])) {
            return bad("Windows reads this name as another file");
        }
        parts.push(part);
    }
    Ok(parts.join("/"))
}

fn key(path: &str, fold: bool) -> String {
    if fold {
        path.to_lowercase()
    } else {
        path.to_string()
    }
}

/// True when one of the two paths is the other or a whole-component prefix of it.
pub(crate) fn overlaps(a: &str, b: &str, fold: bool) -> bool {
    let (a, b) = (key(a, fold), key(b, fold));
    covers_key(&a, &b) || covers_key(&b, &a)
}

/// True when `outer` is `inner` or a folder above it (keys already folded).
fn covers_key(outer: &str, inner: &str) -> bool {
    outer.is_empty()
        || outer == inner
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn covers(outer: &str, inner: &str, fold: bool) -> bool {
    covers_key(&key(outer, fold), &key(inner, fold))
}

fn shown(path: &str) -> &str {
    if path.is_empty() {
        "the whole folder"
    } else {
        path
    }
}

/// UTC clock time for messages; the window shows local time.
fn clock(ms: f64) -> String {
    let day = ((ms / 1_000.0) as i64).rem_euclid(86_400);
    format!("{:02}:{:02} UTC", day / 3_600, (day % 3_600) / 60)
}

/// A holder in words: what kind of agent, its id and its note.
fn holder_words(holder: &str, note: &str) -> String {
    let kind = if holder == PERSON {
        return "the person".into();
    } else if holder.starts_with("run_") {
        "nexus run"
    } else {
        "thread"
    };
    if note.is_empty() {
        format!("{kind} {holder}")
    } else {
        format!("{kind} {holder} ({note})")
    }
}

/// What stands in the way of `holder` taking `paths`, counting only the first `before` waiters.
struct Blocks {
    holders: BTreeSet<String>,
    /// The first reason, as a sentence.
    why: String,
}

fn blocks(t: &Table, holder: &str, paths: &[String], before: usize, fold: bool) -> Option<Blocks> {
    let mut holders = BTreeSet::new();
    let mut why = String::new();
    for p in paths {
        for l in t
            .leases
            .iter()
            .filter(|l| l.holder != holder && overlaps(&l.path, p, fold))
        {
            holders.insert(l.holder.clone());
            if why.is_empty() {
                why = format!(
                    "{} is held by {} until {}",
                    shown(&l.path),
                    holder_words(&l.holder, &l.note),
                    clock(l.until)
                );
            }
        }
        // What the holder already has is no new claim, so the barrier does not apply to it (renewing never blocks).
        if t.leases
            .iter()
            .any(|l| l.holder == holder && covers(&l.path, p, fold))
        {
            continue;
        }
        for w in t.waiters.iter().take(before) {
            if w.holder != holder && w.paths.iter().any(|q| overlaps(q, p, fold)) {
                holders.insert(w.holder.clone());
                if why.is_empty() {
                    why = format!(
                        "{} is next for {}, which was asked for earlier",
                        shown(p),
                        holder_words(&w.holder, &w.note)
                    );
                }
            }
        }
    }
    (!holders.is_empty()).then_some(Blocks { holders, why })
}

/// The circle of waits that runs through `start`, if there is one: `[start, b, c]` means start waits for b, b for c and
/// c for start. Exact: a waiter goes on only when ALL its blockers are gone, so each circle is a real deadlock.
fn cycle_through(t: &Table, start: &str, fold: bool) -> Option<Vec<String>> {
    let mut edges: HashMap<&str, BTreeSet<String>> = HashMap::new();
    for (i, w) in t.waiters.iter().enumerate() {
        if let Some(b) = blocks(t, &w.holder, &w.paths, i, fold) {
            edges.entry(&w.holder).or_default().extend(b.holders);
        }
    }
    // Depth-first with an explicit stack; the graph has at most MAX_WAITERS nodes with edges (CWE-674, CWE-400).
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<Vec<String>> = vec![vec![start.to_string()]];
    while let Some(way) = stack.pop() {
        let Some(next) = way.last().and_then(|h| edges.get(h.as_str())) else {
            continue;
        };
        for h in next {
            if h == start {
                return Some(way);
            }
            if seen.insert(h.clone()) {
                let mut longer = way.clone();
                longer.push(h.clone());
                stack.push(longer);
            }
        }
    }
    None
}

fn new_lease(path: &str, w: &Waiter, now: f64, told: bool) -> R<Lease> {
    Ok(Lease {
        // SECURITY: ids from the OS CSPRNG (CWE-330).
        id: format!("lk_{}", random_hex(8).map_err(str::to_string)?),
        path: path.to_string(),
        holder: w.holder.clone(),
        turn: w.turn.clone(),
        note: w.note.clone(),
        since: now,
        until: now + w.idle_ms,
        idle_ms: w.idle_ms,
        told,
    })
}

/// Gives `w` its paths: a path the same turn already covers is renewed, the others become new leases.
fn take(t: &mut Table, w: &Waiter, now: f64, told: bool, fold: bool) -> R<bool> {
    let mut fresh = Vec::new();
    for p in &w.paths {
        let mut own = false;
        for l in t.leases.iter_mut() {
            if l.holder == w.holder && l.turn == w.turn && covers(&l.path, p, fold) {
                l.idle_ms = w.idle_ms;
                l.until = now + w.idle_ms;
                own = true;
            }
        }
        if !own {
            fresh.push(new_lease(p, w, now, told)?);
        }
    }
    let of_holder = t.leases.iter().filter(|l| l.holder == w.holder).count();
    if t.leases.len() + fresh.len() > MAX_LEASES || of_holder + fresh.len() > MAX_LEASES_PER_HOLDER
    {
        return Err("Too many paths are locked. Release some first.".into());
    }
    let new = !fresh.is_empty();
    t.leases.extend(fresh);
    Ok(new)
}

/// Ends expired leases and waits, then serves the queue in order. Called before every change.
pub fn sweep(t: &mut Table, now: f64, fold: bool) -> Vec<Event> {
    let mut ev = Vec::new();
    // A clock that was set back must not turn a lease into an endless one.
    for l in t.leases.iter_mut() {
        l.until = l.until.min(now + l.idle_ms);
    }
    for w in t.waiters.iter_mut() {
        w.until = w.until.min(now + WAITER_MS);
    }
    t.leases.retain(|l| {
        let live = l.until > now;
        if !live {
            ev.push(event("expire", &l.holder, vec![l.path.clone()]));
        }
        live
    });
    t.waiters.retain(|w| {
        let live = w.until > now;
        if !live {
            let mut e = event("expire", &w.holder, w.paths.clone());
            e.detail = "waiting claim".into();
            ev.push(e);
        }
        live
    });
    let mut i = 0;
    while i < t.waiters.len() {
        let w = t.waiters[i].clone();
        if blocks(t, &w.holder, &w.paths, i, fold).is_none()
            && take(t, &w, now, false, fold).is_ok()
        {
            t.waiters.remove(i);
            let mut e = event("grant", &w.holder, w.paths);
            e.detail = "from the queue".into();
            ev.push(e);
        } else {
            i += 1;
        }
    }
    ev
}

/// One claim on a table (the caller holds the lock). See the rules at the top of this file.
pub fn claim_in(
    t: &mut Table,
    who: &Who,
    req: &ClaimReq,
    now: f64,
    fold: bool,
) -> R<(Claim, Vec<Event>)> {
    let holder = who.holder()?.to_string();
    if req.paths.is_empty() || req.paths.len() > MAX_PATHS {
        return Err(format!("Name 1 to {MAX_PATHS} paths."));
    }
    if req.minutes > MAX_MINUTES {
        return Err(format!("A lock lasts 1 to {MAX_MINUTES} minutes."));
    }
    let mut paths: Vec<String> = Vec::new();
    for p in &req.paths {
        let p = lock_path(p)?;
        if !paths.iter().any(|q| key(q, fold) == key(&p, fold)) {
            paths.push(p);
        }
    }
    let note = text(Some(&json!(req.note)), "note", 120, false, false)?;
    let turn = text(Some(&json!(req.turn)), "turn", 64, false, false)?;
    let minutes = if req.minutes == 0 {
        DEFAULT_MINUTES
    } else {
        req.minutes
    };
    let mut ev = sweep(t, now, fold);
    let ask = Waiter {
        holder: holder.clone(),
        turn,
        note,
        paths: paths.clone(),
        since: now,
        until: now + WAITER_MS,
        idle_ms: minutes as f64 * MINUTE_MS,
    };
    let mine = t
        .waiters
        .iter()
        .position(|w| w.holder == ask.holder && w.turn == ask.turn);
    // A claim that already waits is judged from its own place in the queue.
    let same = mine.filter(|&i| {
        let a: BTreeSet<String> = t.waiters[i].paths.iter().map(|p| key(p, fold)).collect();
        a == paths.iter().map(|p| key(p, fold)).collect()
    });
    let place = same.unwrap_or(t.waiters.len());
    let Some(b) = blocks(t, &holder, &paths, place, fold) else {
        let new = take(t, &ask, now, true, fold)?;
        ev.push(event(if new { "grant" } else { "renew" }, &holder, paths));
        return Ok((
            Claim::Granted {
                until: now + ask.idle_ms,
            },
            ev,
        ));
    };
    if !req.wait {
        let mut e = event("refuse", &holder, paths);
        e.detail = b.why.clone();
        ev.push(e);
        return Ok((Claim::Refused { why: b.why }, ev));
    }
    if let Some(i) = same {
        t.waiters[i].until = ask.until;
        return Ok((
            Claim::Waiting {
                position: i + 1,
                why: b.why,
            },
            ev,
        ));
    }
    // One waiting claim per holder and turn: a different one replaces it and goes to the end.
    let mut next = t.clone();
    if let Some(i) = mine {
        next.waiters.remove(i);
    }
    if next.waiters.len() >= MAX_WAITERS {
        return Err("Too many agents are waiting in this folder.".into());
    }
    next.waiters.push(ask);
    if let Some(circle) = cycle_through(&next, &holder, fold) {
        let mut names = circle.clone();
        names.push(holder.clone());
        let why = format!(
            "waiting would never end ({}); release what you hold first or do something else",
            names.join(" waits for ")
        );
        let mut e = event("deadlock", &holder, paths);
        e.detail = names.join(" > ");
        ev.push(e);
        return Ok((Claim::Refused { why }, ev));
    }
    *t = next;
    ev.push(event("wait", &holder, paths));
    Ok((
        Claim::Waiting {
            position: t.waiters.len(),
            why: b.why,
        },
        ev,
    ))
}

/// Gives back what `who` holds: the named paths (exactly as claimed), or with no path everything, also its waits;
/// `turn` limits it to that turn. The queue is served afterwards.
pub fn release_in(
    t: &mut Table,
    who: &Who,
    turn: Option<&str>,
    paths: &[String],
    now: f64,
    fold: bool,
) -> R<Vec<Event>> {
    let holder = who.holder()?.to_string();
    if paths.len() > MAX_PATHS {
        return Err(format!("Name at most {MAX_PATHS} paths."));
    }
    let keys: Vec<String> = paths
        .iter()
        .map(|p| lock_path(p).map(|p| key(&p, fold)))
        .collect::<R<_>>()?;
    let of_turn = |x: &str| turn.is_none_or(|t| t == x);
    let mut gone = Vec::new();
    // SECURITY: only the caller's own leases can match (NIST AC-3).
    t.leases.retain(|l| {
        let hit = l.holder == holder
            && of_turn(&l.turn)
            && (keys.is_empty() || keys.contains(&key(&l.path, fold)));
        if hit {
            gone.push(l.path.clone());
        }
        !hit
    });
    let mut ev = Vec::new();
    if keys.is_empty() {
        t.waiters.retain(|w| {
            let hit = w.holder == holder && of_turn(&w.turn);
            if hit {
                ev.push(event("leave", &holder, w.paths.clone()));
            }
            !hit
        });
    }
    if !gone.is_empty() {
        ev.push(event("release", &holder, gone));
    }
    ev.extend(sweep(t, now, fold));
    Ok(ev)
}

/// The person takes leases away. Refused for everyone else.
pub fn unlock_in(t: &mut Table, who: &Who, what: &Unlock, now: f64, fold: bool) -> R<Vec<Event>> {
    // SECURITY: only the person can break another holder's lock (NIST AC-6).
    if *who != Who::Person {
        return Err("Only the person can unlock another holder's path.".into());
    }
    let mut ev = Vec::new();
    let hit = |id: &str, holder: &str| match what {
        Unlock::Lease(x) => x == id,
        Unlock::Holder(h) => h == holder,
        Unlock::All => true,
    };
    t.leases.retain(|l| {
        let gone = hit(&l.id, &l.holder);
        if gone {
            let mut e = event("unlock", &l.holder, vec![l.path.clone()]);
            e.by = PERSON.into();
            ev.push(e);
        }
        !gone
    });
    if !matches!(what, Unlock::Lease(_)) {
        t.waiters.retain(|w| {
            let gone = hit("", &w.holder);
            if gone {
                let mut e = event("leave", &w.holder, w.paths.clone());
                e.by = PERSON.into();
                ev.push(e);
            }
            !gone
        });
    }
    if ev.is_empty() {
        return Err("Nothing is locked under that name.".into());
    }
    ev.extend(sweep(t, now, fold));
    Ok(ev)
}

/// Checks a table read from disk; a file edited by hand must not bypass the rules (CWE-20, CWE-502).
fn validate(t: &Table) -> R<()> {
    let bad = || Err("The lock table is damaged.".to_string());
    if t.version != VERSION {
        return Err("The lock table was written by another version of NEXUS.".into());
    }
    if t.leases.len() > MAX_LEASES || t.waiters.len() > MAX_WAITERS {
        return bad();
    }
    let holder = |h: &str| h == PERSON || is_agent_id(h);
    let path = |p: &str| p.is_empty() || lock_path(p).as_deref() == Ok(p);
    let words = |s: &str| s.chars().count() <= 120 && !s.chars().any(char::is_control);
    let idle = |ms: f64| (1.0..=MAX_MINUTES as f64 * MINUTE_MS).contains(&ms);
    let ok_lease = |l: &Lease| {
        l.id.starts_with("lk_")
            && is_id(&l.id)
            && holder(&l.holder)
            && path(&l.path)
            && words(&l.note)
            && words(&l.turn)
            && idle(l.idle_ms)
            && l.until.is_finite()
            && l.since.is_finite()
    };
    let ok_waiter = |w: &Waiter| {
        holder(&w.holder)
            && (1..=MAX_PATHS).contains(&w.paths.len())
            && w.paths.iter().all(|p| path(p))
            && words(&w.note)
            && words(&w.turn)
            && idle(w.idle_ms)
            && w.until.is_finite()
            && w.since.is_finite()
    };
    if t.leases.iter().all(ok_lease) && t.waiters.iter().all(ok_waiter) {
        Ok(())
    } else {
        bad()
    }
}

/// Appends audit lines (one JSON object each) to `file`, moving a full file to `.1` first. The caller holds the store's
/// lock. Shared with crate::task_budget.
///
/// Security: owner-only file, no link followed (fsutil); serde writes the JSON, so a name cannot forge a line
/// (CWE-117); no contents, only ids, paths and counts (CWE-532, NIST AU-2, AU-3).
pub(crate) fn audit_append<T: Serialize>(file: &Path, now: f64, lines: &[T]) -> R<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let failed = |_| "The audit file could not be written, so nothing was changed.".to_string();
    if std::fs::symlink_metadata(file).is_ok_and(|m| m.len() > MAX_AUDIT_BYTES) {
        let mut old = file.as_os_str().to_owned();
        old.push(".1");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(file, &old).map_err(failed)?;
    }
    let mut out = String::new();
    for l in lines {
        out.push_str(&json!({ "at": now, "event": l }).to_string());
        out.push('\n');
    }
    open_append_private(file)
        .and_then(|mut f| f.write_all(out.as_bytes()))
        .map_err(failed)
}

/// The lock table of one folder on disk.
#[derive(Clone, Debug)]
pub struct PathLocks {
    dir: PathBuf,
    stem: String,
    /// The Develop data folder and the real project folder, for the plans of crate::overlap.
    develop_dir: PathBuf,
    folder: PathBuf,
}

impl PathLocks {
    /// The table of `folder` (an existing folder) under the Develop data folder `develop_dir`.
    ///
    /// Security: the file name is the SHA-256 of the real folder path, so no path text (often a user name) shows in
    /// it (CWE-200), and a link and its target share one table.
    pub fn open(develop_dir: &Path, folder: &Path) -> R<PathLocks> {
        let real = folder
            .canonicalize()
            .ok()
            .filter(|p| p.is_dir())
            .ok_or("The project folder does not exist.")?;
        let name = key(&real.to_string_lossy(), FOLD_CASE);
        Ok(PathLocks {
            dir: develop_dir.join("path-locks"),
            stem: crate::audit::sha256_hex_bytes(name.as_bytes()),
            develop_dir: develop_dir.to_path_buf(),
            folder: real,
        })
    }

    fn file(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.stem))
    }

    /// The audit file of this folder.
    pub fn audit_file(&self) -> PathBuf {
        self.dir.join(format!("{}.audit.jsonl", self.stem))
    }

    /// Reads the table (empty when there is none). A damaged file is an error, never an empty table.
    pub fn load(&self) -> R<Table> {
        let help = "Look at it, then run `nexus-develop locks reset --folder DIR`.";
        let Some(t) = read_text_capped(&self.file(), MAX_BYTES)
            .map_err(|_| format!("The lock table could not be read. {help}"))?
        else {
            return Ok(Table::default());
        };
        let t: Table =
            serde_json::from_str(&t).map_err(|_| format!("The lock table is damaged. {help}"))?;
        validate(&t).map_err(|e| format!("{e} {help}"))?;
        Ok(t)
    }

    /// Runs `change` on the freshly read table under the lock file, records its events and saves.
    /// `must_record`: refuse the change when the audit file cannot be written.
    fn update<T>(
        &self,
        must_record: bool,
        change: impl FnOnce(&mut Table, f64) -> R<(T, Vec<Event>)>,
    ) -> R<(T, Vec<Event>)> {
        // The parent (<data>/develop) is made owner-only as well.
        if let Some(p) = self.dir.parent() {
            ensure_private_dir(p).map_err(|_| "The lock folder could not be made.".to_string())?;
        }
        let _lock = exclusive_lock(
            &self.dir,
            &format!("{}.lock", self.stem),
            "The lock table is busy. Try again in a moment.",
        )?;
        let before = self.load()?;
        let mut t = before.clone();
        let now = now_ms();
        let (out, ev) = change(&mut t, now)?;
        let noted = audit_append(&self.audit_file(), now, &ev);
        if must_record {
            noted?;
        }
        if t != before {
            t.rev += 1;
            let bytes = serde_json::to_vec_pretty(&t)
                .map_err(|_| "The lock table could not be saved.".to_string())?;
            if bytes.len() > MAX_BYTES {
                return Err("The lock table is full. Release some paths first.".into());
            }
            write_file_atomic(&self.file(), &bytes)
                .map_err(|_| "The lock table could not be saved.".to_string())?;
        }
        Ok((out, ev))
    }

    /// Claims paths: all or none.
    pub fn claim(&self, who: &Who, req: &ClaimReq) -> R<(Claim, Vec<Event>)> {
        self.update(true, |t, now| claim_in(t, who, req, now, FOLD_CASE))
    }

    /// Releases the caller's own leases (see [`release_in`]).
    pub fn release(&self, who: &Who, turn: Option<&str>, paths: &[String]) -> R<Vec<Event>> {
        self.update(false, |t, now| {
            Ok(((), release_in(t, who, turn, paths, now, FOLD_CASE)?))
        })
        .map(|(_, ev)| ev)
    }

    /// Takes one turn's waiting claim out of the queue. If the queue granted it in this instant (not told yet), that
    /// grant is given back too.
    pub fn leave(&self, who: &Who, turn: &str) -> R<()> {
        let holder = who.holder()?.to_string();
        self.update(false, |t, now| {
            let mut ev = Vec::new();
            t.waiters.retain(|w| {
                let hit = w.holder == holder && w.turn == turn;
                if hit {
                    ev.push(event("leave", &holder, w.paths.clone()));
                }
                !hit
            });
            t.leases
                .retain(|l| l.told || l.holder != holder || l.turn != turn);
            ev.extend(sweep(t, now, FOLD_CASE));
            Ok(((), ev))
        })
        .map(|_| ())
    }

    /// Renews every lease of one turn. A lease that already ended is not brought back.
    pub fn renew(&self, who: &Who, turn: &str) -> R<usize> {
        let holder = who.holder()?.to_string();
        self.update(false, |t, now| {
            let ev = sweep(t, now, FOLD_CASE);
            let mut n = 0;
            for l in t
                .leases
                .iter_mut()
                .filter(|l| l.holder == holder && l.turn == turn)
            {
                l.until = now + l.idle_ms;
                n += 1;
            }
            Ok((n, ev))
        })
        .map(|(n, _)| n)
    }

    /// The person's forced unlock (see [`unlock_in`]).
    pub fn unlock(&self, who: &Who, what: &Unlock) -> R<Vec<Event>> {
        self.update(true, |t, now| {
            Ok(((), unlock_in(t, who, what, now, FOLD_CASE)?))
        })
        .map(|(_, ev)| ev)
    }

    /// Paths that a waiting claim of this agent has got since it was last told. Reads only, when there is nothing new.
    pub fn take_news(&self, who: &Who) -> R<Vec<String>> {
        let holder = who.holder()?.to_string();
        let mut t = self.load()?;
        sweep(&mut t, now_ms(), FOLD_CASE);
        if !t.leases.iter().any(|l| l.holder == holder && !l.told) {
            return Ok(Vec::new());
        }
        self.update(false, |t, now| {
            let ev = sweep(t, now, FOLD_CASE);
            let mut out = Vec::new();
            for l in t
                .leases
                .iter_mut()
                .filter(|l| l.holder == holder && !l.told)
            {
                l.told = true;
                out.push(format!("{} until {}", shown(&l.path), clock(l.until)));
            }
            Ok((out, ev))
        })
        .map(|(n, _)| n)
    }

    /// The person moves a damaged table aside (kept as `<name>.damaged.json`) so that locks work again.
    pub fn reset(&self) -> R<bool> {
        let _lock = exclusive_lock(
            &self.dir,
            &format!("{}.lock", self.stem),
            "The lock table is busy. Try again in a moment.",
        )?;
        if !crate::fsutil::exists(&self.file()) {
            return Ok(false);
        }
        let mut e = event("reset", PERSON, Vec::new());
        e.by = PERSON.into();
        audit_append(&self.audit_file(), now_ms(), &[e])?;
        let aside = self.dir.join(format!("{}.damaged.json", self.stem));
        let _ = std::fs::remove_file(&aside);
        std::fs::rename(self.file(), aside)
            .map_err(|_| "The lock table could not be moved.".to_string())?;
        Ok(true)
    }

    /// Holders and waiters as they are now, for the window, a model or a terminal. Does not write.
    pub fn view(&self) -> R<Value> {
        let mut t = self.load()?;
        sweep(&mut t, now_ms(), FOLD_CASE);
        let mut waiters = Vec::new();
        for (i, w) in t.waiters.iter().enumerate() {
            let b = blocks(&t, &w.holder, &w.paths, i, FOLD_CASE);
            waiters.push(json!({
                "holder": w.holder, "note": w.note, "paths": w.paths, "since": w.since,
                "position": i + 1, "why": b.map(|b| b.why).unwrap_or_default(),
            }));
        }
        let leases: Vec<Value> = t
            .leases
            .iter()
            .map(|l| {
                json!({ "id": l.id, "path": l.path, "holder": l.holder, "note": l.note,
                        "since": l.since, "until": l.until })
            })
            .collect();
        Ok(json!({ "rev": t.rev, "leases": leases, "waiters": waiters }))
    }
}

/// The locks of one run: claims under one holder and one turn, and gives everything back when it is dropped, also when
/// the run ends with an error. A killed process cannot do that; its leases then end after the idle time, or the person
/// unlocks them.
#[derive(Debug)]
pub struct TurnLocks {
    locks: PathLocks,
    who: Who,
    turn: String,
    note: String,
    used: bool,
    renewed: std::time::Instant,
    /// Paths this run has announced already (SHP-4).
    announced: Vec<String>,
}

impl TurnLocks {
    /// Locks for `who` with a fresh turn. `note` is a few words that others see (never task text).
    pub fn new(locks: PathLocks, who: Who, note: &str) -> R<TurnLocks> {
        who.holder()?;
        Ok(TurnLocks {
            locks,
            who,
            turn: random_hex(8).map_err(str::to_string)?,
            note: note.chars().take(120).collect(),
            used: false,
            renewed: std::time::Instant::now(),
            announced: Vec::new(),
        })
    }

    /// Locks for a new `nexus` run (a fresh `run_` id).
    pub fn for_run(locks: PathLocks, note: &str) -> R<TurnLocks> {
        let id = format!("run_{}", random_hex(8).map_err(str::to_string)?);
        TurnLocks::new(locks, Who::Agent(id), note)
    }

    /// Claims (or renews) all of `paths` without waiting. Err is a plain sentence: who holds what, and until when.
    pub fn claim(&mut self, paths: &[String]) -> R<()> {
        let req = ClaimReq {
            paths: paths.to_vec(),
            turn: self.turn.clone(),
            note: self.note.clone(),
            ..Default::default()
        };
        // Set first: a claim that was saved but not reported must still be given back.
        self.used = true;
        match self.locks.claim(&self.who, &req)?.0 {
            Claim::Granted { .. } => {
                self.announce(paths);
                Ok(())
            }
            Claim::Refused { why } | Claim::Waiting { why, .. } => Err(why),
        }
    }

    /// SHP-4: agents in other worktrees of the repository can see what this run changes. A hint, so a folder without
    /// git or a failure is no error.
    fn announce(&mut self, paths: &[String]) {
        let new: Vec<String> = paths
            .iter()
            .filter(|p| !self.announced.contains(p))
            .cloned()
            .collect();
        if new.is_empty() {
            return;
        }
        let holder = match &self.who {
            Who::Agent(id) if id.starts_with("th_") => id.as_str(),
            Who::Agent(_) => crate::overlap::RUNS,
            Who::Person => crate::overlap::PERSON,
        };
        let _ = crate::overlap::Overlaps::open(&self.locks.develop_dir, &self.locks.folder)
            .and_then(|o| o.announce(holder, &new, None));
        self.announced.extend(new);
    }

    /// Keeps the leases alive while the run works on something else; writes at most every two minutes.
    pub fn keep_alive(&mut self) {
        if self.used && self.renewed.elapsed().as_secs() >= 120 {
            self.renewed = std::time::Instant::now();
            // A failure only means that the leases may end earlier; the next write claims again anyway.
            let _ = self.locks.renew(&self.who, &self.turn);
        }
    }
}

impl Drop for TurnLocks {
    fn drop(&mut self) {
        if self.used {
            let _ = self.locks.release(&self.who, Some(&self.turn), &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;

    const A: &str = "th_00000000000000aa";
    const B: &str = "th_00000000000000bb";
    const C: &str = "run_00000000000000cc";
    const T0: f64 = 1_800_000_000_000.0;

    fn agent(id: &str) -> Who {
        Who::Agent(id.into())
    }
    fn req(paths: &[&str], wait: bool) -> ClaimReq {
        ClaimReq {
            paths: paths.iter().map(|p| p.to_string()).collect(),
            wait,
            ..Default::default()
        }
    }
    fn go(t: &mut Table, who: &str, paths: &[&str], wait: bool, now: f64) -> Claim {
        claim_in(t, &agent(who), &req(paths, wait), now, false)
            .unwrap()
            .0
    }
    fn granted(c: &Claim) -> bool {
        matches!(c, Claim::Granted { .. })
    }

    #[test]
    fn overlap_is_by_whole_components() {
        for (a, b, yes) in [
            ("src/foo", "src/foo", true),
            ("src/foo", "src/foo/bar.rs", true),
            ("src/foo/bar.rs", "src", true),
            ("src/foo", "src/foobar", false),
            ("src/foo", "src/fo", false),
            ("", "anything/at/all", true),
            ("a", "b", false),
        ] {
            assert_eq!(overlaps(a, b, false), yes, "{a} {b}");
            assert_eq!(overlaps(b, a, false), yes, "{b} {a}");
        }
        // Names that differ only in case are one file on Windows and macOS.
        assert!(overlaps("SRC/Foo.rs", "src/foo.RS", true));
        assert!(!overlaps("SRC/Foo.rs", "src/foo.rs", false));
    }

    #[test]
    fn hostile_paths_holders_and_sizes_are_refused() {
        let mut t = Table::default();
        let long = "x/".repeat(3000);
        for p in [
            "../x",
            "/etc/passwd",
            "a/../../b",
            "a\\b",
            ".git/config",
            "a\nb",
            long.as_str(),
        ] {
            assert!(
                claim_in(&mut t, &agent(A), &req(&[p], false), T0, false).is_err(),
                "{p}"
            );
        }
        assert_eq!(lock_path(" . ").unwrap(), "");
        assert_eq!(lock_path("./a//b/").unwrap(), "a/b");
        for id in [
            "person",
            "",
            "th_1",
            "th_00000000000000AA",
            "run_00000000000000cc\n",
            "pj_00000000000000aa",
            "run_../../etc",
        ] {
            assert!(
                claim_in(&mut t, &agent(id), &req(&["a"], false), T0, false).is_err(),
                "{id:?}"
            );
        }
        assert!(claim_in(&mut t, &agent(A), &req(&[], false), T0, false).is_err());
        let many: Vec<String> = (0..=MAX_PATHS).map(|i| format!("f{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(claim_in(&mut t, &agent(A), &req(&many, false), T0, false).is_err());
        let mut r = req(&["a"], false);
        r.minutes = MAX_MINUTES + 1;
        assert!(claim_in(&mut t, &agent(A), &r, T0, false).is_err());
        let mut r = req(&["a"], false);
        r.note = "x\u{1b}[31m".into();
        assert!(claim_in(&mut t, &agent(A), &r, T0, false).is_err());
        assert!(t.leases.is_empty(), "nothing was taken by a refused claim");
        // One holder cannot fill the table.
        let mut n = 0;
        while let Ok((c, _)) = claim_in(
            &mut t,
            &agent(A),
            &req(&[&format!("d/{n}")], false),
            T0,
            false,
        ) {
            assert!(granted(&c));
            n += 1;
        }
        assert_eq!(n, MAX_LEASES_PER_HOLDER);
    }

    #[test]
    fn a_claim_takes_all_or_nothing_and_says_who_holds_it() {
        let mut t = Table::default();
        assert!(granted(&go(&mut t, A, &["src/a.rs"], false, T0)));
        match go(&mut t, B, &["src/b.rs", "src"], false, T0) {
            Claim::Refused { why } => {
                assert!(
                    why.contains(A) && why.contains("src/a.rs") && why.contains("UTC"),
                    "{why}"
                )
            }
            c => panic!("{c:?}"),
        }
        assert_eq!(t.leases.len(), 1, "src/b.rs was not taken alone");
        // Neighbours are free, the same holder never blocks itself.
        assert!(granted(&go(&mut t, B, &["src/b.rs"], false, T0)));
        assert!(granted(&go(
            &mut t,
            A,
            &["src/a.rs", "src/c.rs"],
            false,
            T0
        )));
    }

    #[test]
    fn leases_end_when_idle_and_claiming_again_renews() {
        let mut t = Table::default();
        go(&mut t, A, &["a"], false, T0);
        let later = T0 + 14.0 * MINUTE_MS;
        assert!(granted(&go(&mut t, A, &["a"], false, later)));
        assert_eq!(t.leases.len(), 1, "renewed, not doubled");
        // 15 minutes after the first claim it is still held, 15 minutes after the renewal it is free.
        assert!(!granted(&go(
            &mut t,
            B,
            &["a"],
            false,
            T0 + 16.0 * MINUTE_MS
        )));
        let (c, ev) = claim_in(
            &mut t,
            &agent(B),
            &req(&["a"], false),
            later + 15.0 * MINUTE_MS,
            false,
        )
        .unwrap();
        assert!(granted(&c));
        assert_eq!(
            ev.iter()
                .map(|e| (e.kind, e.holder.as_str()))
                .collect::<Vec<_>>(),
            [("expire", A), ("grant", B)]
        );
        // A clock set back by a day does not make the lease last a day longer.
        sweep(&mut t, T0 - 86_400_000.0, false);
        assert!(t.leases[0].until <= T0 - 86_400_000.0 + 15.0 * MINUTE_MS);
    }

    #[test]
    fn a_big_waiting_claim_is_not_starved_by_small_ones() {
        let mut t = Table::default();
        go(&mut t, A, &["src/a"], false, T0);
        assert!(matches!(
            go(&mut t, B, &["src"], true, T0),
            Claim::Waiting { position: 1, .. }
        ));
        // src/z is free, but B asked for all of src first.
        assert!(
            matches!(go(&mut t, C, &["src/z"], false, T0), Claim::Refused { why } if why.contains(B))
        );
        // A keeps what it has; paths outside src are not held up.
        assert!(granted(&go(&mut t, A, &["src/a"], false, T0)));
        assert!(granted(&go(&mut t, C, &["docs"], false, T0)));
        assert!(matches!(
            go(&mut t, C, &["src/z"], true, T0),
            Claim::Waiting { position: 2, .. }
        ));
        // Asking again keeps the place.
        assert!(matches!(
            go(&mut t, B, &["src"], true, T0),
            Claim::Waiting { position: 1, .. }
        ));
        let ev = release_in(&mut t, &agent(A), None, &[], T0, false).unwrap();
        assert!(ev.iter().any(|e| e.kind == "grant" && e.holder == B));
        assert!(!ev.iter().any(|e| e.holder == C), "C is behind B");
        assert!(t
            .leases
            .iter()
            .any(|l| l.holder == B && l.path == "src" && !l.told));
        release_in(&mut t, &agent(B), None, &[], T0, false).unwrap();
        assert!(t.leases.iter().any(|l| l.holder == C && l.path == "src/z"));
        assert!(t.waiters.is_empty());
    }

    #[test]
    fn a_wait_that_closes_a_circle_is_refused_and_named() {
        let mut t = Table::default();
        go(&mut t, A, &["a"], false, T0);
        go(&mut t, B, &["b"], false, T0);
        go(&mut t, C, &["c"], false, T0);
        assert!(matches!(
            go(&mut t, A, &["b"], true, T0),
            Claim::Waiting { .. }
        ));
        assert!(matches!(
            go(&mut t, B, &["c"], true, T0),
            Claim::Waiting { .. }
        ));
        let before = t.clone();
        let (c, ev) = claim_in(&mut t, &agent(C), &req(&["a"], true), T0, false).unwrap();
        assert!(
            matches!(&c, Claim::Refused { why } if why.contains(&format!("{C} waits for {A} waits for {B} waits for {C}"))),
            "{c:?}"
        );
        assert_eq!(ev.last().unwrap().kind, "deadlock");
        assert_eq!(t, before, "the refused wait left nothing behind");
        // Not a circle: waiting for something nobody in the chain needs.
        assert!(granted(&go(&mut t, C, &["d"], true, T0)));
        // The barrier counts too: B waits for all of x because A holds x/1; A then waits for x/2 behind B.
        let mut t = Table::default();
        go(&mut t, A, &["x/1"], false, T0);
        go(&mut t, B, &["x"], true, T0);
        assert!(
            matches!(go(&mut t, A, &["x/2"], true, T0), Claim::Refused { why } if why.contains("never end"))
        );
    }

    #[test]
    fn turns_are_released_together_and_only_the_person_unlocks() {
        let mut t = Table::default();
        for (p, turn) in [("a", "one"), ("b", "one"), ("c", "two")] {
            let mut r = req(&[p], false);
            r.turn = turn.into();
            claim_in(&mut t, &agent(A), &r, T0, false).unwrap();
        }
        // Another agent's release touches nothing.
        assert!(
            release_in(&mut t, &agent(B), None, &["a".into()], T0, false)
                .unwrap()
                .is_empty()
        );
        release_in(&mut t, &agent(A), Some("one"), &[], T0, false).unwrap();
        assert_eq!(
            t.leases.iter().map(|l| l.path.as_str()).collect::<Vec<_>>(),
            ["c"]
        );
        let id = t.leases[0].id.clone();
        assert!(unlock_in(&mut t, &agent(B), &Unlock::Lease(id.clone()), T0, false).is_err());
        assert!(unlock_in(&mut t, &agent(A), &Unlock::All, T0, false).is_err());
        assert!(unlock_in(
            &mut t,
            &Who::Person,
            &Unlock::Lease("lk_no".into()),
            T0,
            false
        )
        .is_err());
        let ev = unlock_in(&mut t, &Who::Person, &Unlock::Lease(id), T0, false).unwrap();
        assert_eq!((ev[0].kind, ev[0].by.as_str()), ("unlock", PERSON));
        assert!(t.leases.is_empty());
    }

    #[test]
    fn the_store_keeps_one_table_per_folder_records_events_and_refuses_damage() {
        let d = test_dir("path-locks");
        let (data, proj) = (d.join("develop"), d.join("My Project"));
        std::fs::create_dir_all(&proj).unwrap();
        let l = PathLocks::open(&data, &proj).unwrap();
        l.claim(&agent(A), &req(&["src/a.rs"], false)).unwrap();
        let (c, _) = l.claim(&agent(B), &req(&["src"], false)).unwrap();
        assert!(!granted(&c));
        // The same folder by another spelling is the same table; another folder is not.
        let again = PathLocks::open(&data, &proj.join("../My Project")).unwrap();
        assert_eq!(again.load().unwrap().leases.len(), 1);
        assert!(PathLocks::open(&data, &d)
            .unwrap()
            .load()
            .unwrap()
            .leases
            .is_empty());
        assert!(PathLocks::open(&data, &d.join("missing")).is_err());
        for e in std::fs::read_dir(data.join("path-locks")).unwrap() {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!n.to_lowercase().contains("project"), "{n}");
        }
        l.release(&agent(A), None, &[]).unwrap();
        l.unlock(&Who::Person, &Unlock::All).unwrap_err();
        let log = std::fs::read_to_string(l.audit_file()).unwrap();
        let kinds: Vec<String> = log
            .lines()
            .map(|x| {
                let v: Value = serde_json::from_str(x).unwrap();
                v["event"]["kind"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(kinds, ["grant", "refuse", "release"]);
        // Damage and forged records are refused and left on disk, until the person resets.
        let forged = json!({"version": 1, "rev": 1, "leases": [{"id": "lk_0000000000000001", "path": "../../x",
            "holder": A, "since": 0.0, "until": 1e15, "idleMs": 1.0}]});
        for bad in [
            "{\"version\":1",
            "[]",
            "{\"version\":9,\"rev\":1}",
            &forged.to_string(),
        ] {
            std::fs::write(l.file(), bad).unwrap();
            assert!(l.claim(&agent(A), &req(&["z"], false)).is_err(), "{bad}");
            assert_eq!(std::fs::read_to_string(l.file()).unwrap(), bad);
        }
        assert!(l.reset().unwrap());
        assert!(granted(&l.claim(&agent(A), &req(&["z"], false)).unwrap().0));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_claim_that_cannot_be_recorded_is_refused() {
        let d = test_dir("path-locks-audit");
        let l = PathLocks::open(&d.join("develop"), &d).unwrap();
        l.claim(&agent(A), &req(&["a"], false)).unwrap();
        let elsewhere = d.join("elsewhere");
        std::fs::remove_file(l.audit_file()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, l.audit_file()).unwrap();
        assert!(l.claim(&agent(A), &req(&["b"], false)).is_err());
        assert!(!elsewhere.exists(), "a planted link is not written through");
        assert_eq!(l.load().unwrap().leases.len(), 1);
        // Giving a path back still works.
        l.release(&agent(A), None, &[]).unwrap();
        assert!(l.load().unwrap().leases.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_run_gives_everything_back_when_it_is_dropped() {
        let d = test_dir("path-locks-drop");
        let l = PathLocks::open(&d.join("develop"), &d).unwrap();
        {
            let mut one = TurnLocks::for_run(l.clone(), "nexus").unwrap();
            let mut two = TurnLocks::for_run(l.clone(), "nexus").unwrap();
            one.claim(&["a".into(), "b".into()]).unwrap();
            assert!(two
                .claim(&["b".into()])
                .unwrap_err()
                .contains("nexus run run_"));
            assert_eq!(l.view().unwrap()["leases"].as_array().unwrap().len(), 2);
        }
        assert!(l.load().unwrap().leases.is_empty());
        assert!(TurnLocks::new(l, agent("person"), "x").is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_waiting_agent_is_told_once() {
        let d = test_dir("path-locks-news");
        let l = PathLocks::open(&d.join("develop"), &d).unwrap();
        l.claim(&agent(A), &req(&["a"], false)).unwrap();
        l.claim(&agent(B), &req(&["a"], true)).unwrap();
        assert!(l.take_news(&agent(B)).unwrap().is_empty());
        l.release(&agent(A), None, &[]).unwrap();
        assert!(l.take_news(&agent(B)).unwrap()[0].starts_with("a until "));
        assert!(l.take_news(&agent(B)).unwrap().is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
