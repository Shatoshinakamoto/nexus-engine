//! File: claude-rust/core/src/guards_cli.rs
//!
//! Purpose: the terminal and MCP face of the agent guard rails (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md, SHP-1):
//! `nexus-develop locks show|claim|release|unlock|reset` for the person, and the MCP tool `path_locks` for a model that
//! is bound to one thread with `--thread=ID`. SHP-14: `nexus-develop budget create|show|pause|resume|extend|close` for the
//! person, and the choice of the budget that `nexus`, `work` and `runner` spend from.
//!
//! Inputs: arguments the person typed; tool arguments a model wrote (untrusted).
//! Outputs: text or JSON; exit codes 0 done, 1 refused, 2 usage.
//!
//! Security controls:
//! - The terminal acts as the person. The tool acts only as the bound thread, whose id comes from the program's own
//!   arguments, never from the call (CWE-639, NIST AC-3, AC-6); it has no unlock.
//! - The tool works only in the folders of the thread's own Develop project (CWE-22).
//! - A program that was started by a budgeted run cannot make, extend or resume a budget (CWE-770, NIST AC-6).
//! - Unknown options are refused (CWE-20); numbers are range-checked; text that others wrote is cleaned before it
//!   reaches the terminal (CWE-150).
//!
//! Dependencies: crate::path_locks, crate::task_budget, crate::develop, crate::coord; no new crates.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::agent_cli::terminal_safe;
use crate::path_locks::{Claim, ClaimReq, PathLocks, Unlock, Who, DEFAULT_MINUTES, MAX_MINUTES};
use crate::task_budget::{self, Budgets, Limits, Purse};

/// Longest `--wait`, in seconds.
const MAX_WAIT_SECS: u64 = 3600;

/// Help text of `nexus-develop locks`.
pub const LOCKS_USAGE: &str = "nexus-develop locks: which agent is changing which path (SHP-1)\n\
    \n\
    usage:\n\
    \x20 nexus-develop locks show    [--folder DIR] [--json]\n\
    \x20 nexus-develop locks claim   [--folder DIR] [--minutes 1..60] [--wait SECONDS] PATH...   lock paths for yourself\n\
    \x20 nexus-develop locks release [--folder DIR] [PATH...]        give your own locks back (no path: all of them)\n\
    \x20 nexus-develop locks unlock  [--folder DIR] LOCK | --holder ID | --all   take locks away from agents\n\
    \x20 nexus-develop locks reset   [--folder DIR]                  move a damaged lock table aside\n\
    \n\
    --folder defaults to the current folder. PATH is relative to it; . is the whole folder.\n\
    The locks are an agreement between agents, not protection: a program that does not ask can still write.\n";

/// Splits arguments into `--name value` options, flags and the rest. Err names what is not known.
pub(crate) struct Args {
    values: Vec<(String, String)>,
    flags: Vec<String>,
    pub(crate) rest: Vec<String>,
}

impl Args {
    pub(crate) fn parse(more: &[&str], valued: &[&str], flags: &[&str]) -> Result<Args, String> {
        let mut a = Args {
            values: vec![],
            flags: vec![],
            rest: vec![],
        };
        let mut i = 0;
        while i < more.len() {
            let x = more[i];
            if valued.contains(&x) {
                let v = more.get(i + 1).ok_or(format!("{x} needs a value"))?;
                a.values.push((x.into(), v.to_string()));
                i += 1;
            } else if flags.contains(&x) {
                a.flags.push(x.into());
            } else if x.starts_with("--") {
                return Err(format!(
                    "unknown option {}",
                    terminal_safe(&x.chars().take(60).collect::<String>())
                ));
            } else {
                a.rest.push(x.into());
            }
            i += 1;
        }
        Ok(a)
    }
    pub(crate) fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// Every value of an option that may be given more than once.
    pub(crate) fn all(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect()
    }
    pub(crate) fn number(&self, name: &str, default: u64, lo: u64, hi: u64) -> Result<u64, String> {
        match self.value(name).map(str::parse::<u64>) {
            None => Ok(default),
            Some(Ok(n)) if (lo..=hi).contains(&n) => Ok(n),
            Some(_) => Err(format!("{name} takes {lo}..{hi}")),
        }
    }
    pub(crate) fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

/// An error with its exit code: 2 for a wrong command line, 1 for a refusal.
pub(crate) enum Stop {
    Usage(String),
    Refused(String),
}

pub(crate) fn usage_err(e: String) -> Stop {
    Stop::Usage(e)
}

/// `nexus-develop locks ...` as the person. `develop_dir` is `<data>/develop`.
pub fn locks_run(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match locks(more, develop_dir, out) {
        Ok(()) => 0,
        Err(Stop::Usage(e)) => {
            let _ = writeln!(err, "nexus-develop locks: {e}\n\n{LOCKS_USAGE}");
            2
        }
        Err(Stop::Refused(e)) => {
            let _ = writeln!(err, "nexus-develop locks: {}", terminal_safe(&e));
            1
        }
    }
}

fn locks(more: &[&str], develop_dir: &Path, out: &mut dyn Write) -> Result<(), Stop> {
    let Some((sub, more)) = more.split_first() else {
        return Err(Stop::Usage("say what to do".into()));
    };
    let (valued, flags): (&[&str], &[&str]) = match *sub {
        "show" => (&["--folder"], &["--json"]),
        "claim" => (&["--folder", "--minutes", "--wait"], &[]),
        "release" | "reset" => (&["--folder"], &[]),
        "unlock" => (&["--folder", "--holder"], &["--all"]),
        _ => return Err(Stop::Usage("unknown command".into())),
    };
    let mut a = Args::parse(more, valued, flags).map_err(usage_err)?;
    if cfg!(windows) {
        // A person types `src\a.rs` there; `lock_path` checks the result.
        a.rest.iter_mut().for_each(|p| *p = p.replace('\\', "/"));
    }
    let folder = a
        .value("--folder")
        .map_or(PathBuf::from("."), PathBuf::from);
    let table = PathLocks::open(develop_dir, &folder).map_err(Stop::Refused)?;
    let mut say = |s: String| {
        let _ = writeln!(out, "{}", terminal_safe(&s));
    };
    match *sub {
        "show" => {
            let v = table.view().map_err(Stop::Refused)?;
            if a.has("--json") {
                say(serde_json::to_string_pretty(&v).unwrap_or_default());
            } else {
                say(render(&v));
            }
        }
        "claim" => {
            let minutes = a
                .number("--minutes", DEFAULT_MINUTES, 1, MAX_MINUTES)
                .map_err(usage_err)?;
            let wait = a.number("--wait", 0, 1, MAX_WAIT_SECS).map_err(usage_err)?;
            let req = ClaimReq {
                paths: a.rest.clone(),
                minutes,
                wait: wait > 0,
                ..Default::default()
            };
            let end = Instant::now() + Duration::from_secs(wait);
            loop {
                match table.claim(&Who::Person, &req).map_err(Stop::Refused)?.0 {
                    Claim::Granted { .. } => {
                        say(format!(
                            "locked for you for {minutes} minutes: {}",
                            a.rest.join(", ")
                        ));
                        return Ok(());
                    }
                    Claim::Refused { why } => return Err(Stop::Refused(why)),
                    Claim::Waiting { why, .. } if Instant::now() >= end => {
                        // Out of the queue; what the person locked before stays.
                        table.leave(&Who::Person, "").map_err(Stop::Refused)?;
                        return Err(Stop::Refused(format!("gave up waiting: {why}")));
                    }
                    Claim::Waiting { .. } => std::thread::sleep(Duration::from_millis(500)),
                }
            }
        }
        "release" => {
            let ev = table
                .release(&Who::Person, None, &a.rest)
                .map_err(Stop::Refused)?;
            let n: usize = ev
                .iter()
                .filter(|e| e.kind == "release")
                .map(|e| e.paths.len())
                .sum();
            say(format!("{n} lock(s) given back"));
        }
        "unlock" => {
            let what = match (a.rest.as_slice(), a.value("--holder"), a.has("--all")) {
                ([id], None, false) => Unlock::Lease(id.clone()),
                ([], Some(h), false) => Unlock::Holder(h.to_string()),
                ([], None, true) => Unlock::All,
                _ => {
                    return Err(Stop::Usage(
                        "name one lock (lk_...), --holder ID or --all".into(),
                    ))
                }
            };
            let ev = table.unlock(&Who::Person, &what).map_err(Stop::Refused)?;
            for e in ev.iter().filter(|e| e.kind == "unlock") {
                say(format!("unlocked {} (was {})", names(&e.paths), e.holder));
            }
        }
        _ => {
            let moved = table.reset().map_err(Stop::Refused)?;
            say(if moved {
                "the lock table was moved aside; there are no locks now".into()
            } else {
                "there was no lock table".into()
            });
        }
    }
    Ok(())
}

fn names(paths: &[String]) -> String {
    paths
        .iter()
        .map(|p| if p.is_empty() { "the whole folder" } else { p })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The table as text.
fn render(v: &Value) -> String {
    let s = |x: &Value, k: &str| x[k].as_str().unwrap_or("").to_string();
    let now = crate::develop::now_ms();
    let mut lines = Vec::new();
    for l in v["leases"].as_array().into_iter().flatten() {
        let left = ((l["until"].as_f64().unwrap_or(now) - now) / 60_000.0)
            .ceil()
            .max(0.0);
        let note = s(l, "note");
        lines.push(format!(
            "{}  {}  {}{}  {left} min left",
            s(l, "id"),
            names(&[s(l, "path")]),
            s(l, "holder"),
            if note.is_empty() {
                note
            } else {
                format!(" ({note})")
            }
        ));
    }
    for w in v["waiters"].as_array().into_iter().flatten() {
        let paths: Vec<String> = w["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        lines.push(format!(
            "waiting {}  {}  {}: {}",
            w["position"],
            names(&paths),
            s(w, "holder"),
            s(w, "why")
        ));
    }
    if lines.is_empty() {
        "No path is locked in this folder.".into()
    } else {
        lines.join("\n")
    }
}

/// The MCP tool a bound model sees.
pub fn locks_tool() -> Value {
    json!({
        "name": "path_locks",
        "description": "Say which files of your project folder you are changing, so that agents do not overwrite each other. op=list; op=claim {paths, minutes?, wait?} before you write (all paths or none; a folder covers what is in it); op=release {paths?} when you are done (no paths: all of yours). If a path is held, work on something else, or claim with wait=true: you are told with a later tool result, never poll. Claims end after 15 idle minutes; claim again to renew.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["list", "claim", "release"] },
                "paths": { "type": "array", "items": { "type": "string" }, "maxItems": crate::path_locks::MAX_PATHS },
                "minutes": { "type": "integer", "minimum": 1, "maximum": MAX_MINUTES },
                "wait": { "type": "boolean" },
                "folder": { "type": "string", "description": "default: the worktree you own, else the project's first folder; `list` says which one it is" }
            },
            "required": ["op"],
            "additionalProperties": false
        }
    })
}

/// The folder a thread's call is about: its `folder`, or the first of `folders`.
///
/// Security: only a folder of the thread's own project (CWE-22, NIST AC-3).
pub(crate) fn thread_folder<'a>(folders: &'a [String], args: &Value) -> Result<&'a String, String> {
    match (args.get("folder"), folders) {
        (_, []) => Err("Your thread's project has no folder yet; ask the person to add one.".into()),
        (None | Some(Value::Null), [one, ..]) => Ok(one),
        (Some(f), all) => all
            .iter()
            .find(|x| Some(x.as_str()) == f.as_str())
            .ok_or_else(|| "That folder does not belong to your project.".into()),
    }
}

/// One `path_locks` call as `thread`. `folders` are the folders of the thread's own project.
///
/// Security: `thread` is the id the program was started with; nothing in `args` can change who acts (CWE-639).
pub fn locks_call(
    develop_dir: &Path,
    folders: &[String],
    thread: &str,
    args: &Value,
) -> Result<Value, String> {
    let who = Who::Agent(thread.to_string());
    let folder = thread_folder(folders, args)?;
    let table = PathLocks::open(develop_dir, Path::new(folder))?;
    let paths: Vec<String> = match args.get("paths") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a))
            if a.len() <= crate::path_locks::MAX_PATHS && a.iter().all(Value::is_string) =>
        {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        }
        Some(_) => {
            return Err(format!(
                "paths is a list of at most {} texts.",
                crate::path_locks::MAX_PATHS
            ))
        }
    };
    match args.get("op").and_then(Value::as_str) {
        Some("list") => table.view().map(|mut v| {
            v["folder"] = json!(folder);
            v
        }),
        Some("claim") => {
            let minutes = match args.get("minutes") {
                None | Some(Value::Null) => 0,
                Some(v) => v
                    .as_u64()
                    .filter(|m| (1..=MAX_MINUTES).contains(m))
                    .ok_or(format!("minutes is 1 to {MAX_MINUTES}."))?,
            };
            let planned = paths.clone();
            let req = ClaimReq {
                paths,
                minutes,
                wait: args.get("wait").and_then(Value::as_bool).unwrap_or(false),
                ..Default::default()
            };
            Ok(match table.claim(&who, &req)?.0 {
                Claim::Granted { until } => {
                    let mut v = json!({ "ok": true, "state": "held", "until": until });
                    // SHP-4: threads in other worktrees see it, and this one hears who plans the same there. A hint, so
                    // a folder without git is no error.
                    let hits = crate::overlap::Overlaps::open(develop_dir, Path::new(folder))
                        .and_then(|o| o.announce(thread, &planned, None))
                        .unwrap_or_default();
                    if !hits.is_empty() {
                        v["overlaps"] = json!(crate::trees_cli::hits_for_model(&hits));
                    }
                    v
                }
                Claim::Refused { why } => json!({ "ok": false, "state": "refused", "why": why }),
                Claim::Waiting { position, why } => {
                    json!({ "ok": true, "state": "waiting", "position": position, "why": why })
                }
            })
        }
        Some("release") => {
            table.release(&who, None, &paths)?;
            Ok(json!({ "ok": true, "state": "released" }))
        }
        _ => Err("op is list, claim or release.".into()),
    }
}

/// What the queue has granted to `thread` since it was last told (added to its next tool result); None = nothing new.
pub fn locks_news(develop_dir: &Path, folders: &[String], thread: &str) -> Option<String> {
    let who = Who::Agent(thread.to_string());
    let mut got = Vec::new();
    for f in folders {
        if let Ok(t) = PathLocks::open(develop_dir, Path::new(f)) {
            got.extend(t.take_news(&who).unwrap_or_default());
        }
    }
    (!got.is_empty()).then(|| {
        format!(
            "[path locks] It is your turn; you now hold: {}",
            got.join("; ")
        )
    })
}

/// The folders of the project a thread belongs to (its coordinator role, else its Develop thread). A worktree that
/// the thread owns comes first (SHP-3), so it is the folder meant when a call names none.
pub fn folders_of_thread(
    store: &crate::develop::DevelopStore,
    cstore: &crate::coord::CoordStore,
    thread: &str,
) -> Vec<String> {
    let Ok(b) = store.load() else {
        return Vec::new();
    };
    let role = cstore.load().ok().and_then(|c| {
        c.roles
            .iter()
            .find(|r| r.thread_id == thread)
            .map(|r| r.project_id.clone())
    });
    let project = role.or_else(|| {
        b.threads
            .iter()
            .find(|t| t.id == thread)
            .map(|t| t.project_id.clone())
    });
    let folders = b
        .projects
        .iter()
        .find(|p| Some(&p.id) == project.as_ref())
        .map(|p| p.workspaces.clone())
        .unwrap_or_default();
    let mut all = crate::agent_worktrees::folders_of(store.dir(), &folders, thread);
    all.extend(folders);
    all
}

/// Help text of `nexus-develop budget`.
pub const BUDGET_USAGE: &str = "nexus-develop budget: a limit for what agents may spend (SHP-14)\n\
    \n\
    usage:\n\
    \x20 nexus-develop budget create [--turns N] [--tokens N] [--seconds N] [--project ID] [--label TEXT]\n\
    \x20 nexus-develop budget show   [ID] [--project ID] [--json]\n\
    \x20 nexus-develop budget extend ID [--turns N] [--tokens N] [--seconds N]   add to its limits\n\
    \x20 nexus-develop budget pause | resume | close ID\n\
    \n\
    A turn is one model call; seconds are model time. Spend from it with: nexus --budget ID, nexus-develop work\n\
    --budget ID, nexus-develop runner --budget ID. Everything these start spends from the same budget.\n";

/// `nexus-develop budget ...` as the person. `develop_dir` is `<data>/develop`.
pub fn budget_run(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match budget(more, develop_dir, out, task_budget::is_child()) {
        Ok(()) => 0,
        Err(Stop::Usage(e)) => {
            let _ = writeln!(err, "nexus-develop budget: {e}\n\n{BUDGET_USAGE}");
            2
        }
        Err(Stop::Refused(e)) => {
            let _ = writeln!(err, "nexus-develop budget: {}", terminal_safe(&e));
            1
        }
    }
}

fn budget(more: &[&str], develop_dir: &Path, out: &mut dyn Write, child: bool) -> Result<(), Stop> {
    let Some((sub, more)) = more.split_first() else {
        return Err(Stop::Usage("say what to do".into()));
    };
    const LIMITS: [&str; 3] = ["--turns", "--tokens", "--seconds"];
    let (valued, flags): (&[&str], &[&str]) = match *sub {
        "create" => (
            &["--turns", "--tokens", "--seconds", "--project", "--label"],
            &[],
        ),
        "extend" => (&LIMITS, &[]),
        "show" => (&["--project"], &["--json"]),
        "pause" | "resume" | "close" => (&[], &[]),
        _ => return Err(Stop::Usage("unknown command".into())),
    };
    let a = Args::parse(more, valued, flags).map_err(usage_err)?;
    // SECURITY: a budget is the person's; a command that a budgeted agent runs cannot give the agent more.
    if child && *sub != "show" {
        return Err(Stop::Refused(
            "this was started by a run that has a budget, and only the person changes budgets"
                .into(),
        ));
    }
    let book = Budgets::open(develop_dir);
    let id = || match a.rest.as_slice() {
        [id] => Ok(id.as_str()),
        _ => Err(Stop::Usage("name one budget (bg_...)".into())),
    };
    let done = match *sub {
        "show" => {
            let mut v = book.view(a.value("--project")).map_err(Stop::Refused)?;
            if !a.rest.is_empty() {
                let id = id()?;
                v.retain(|b| b["id"] == id);
                if v.is_empty() {
                    return Err(Stop::Refused("there is no such budget".into()));
                }
            }
            let text = if a.has("--json") {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            } else if v.is_empty() {
                "There are no budgets.".into()
            } else {
                v.iter().map(budget_line).collect::<Vec<_>>().join("\n")
            };
            let _ = writeln!(out, "{}", terminal_safe(&text));
            return Ok(());
        }
        "create" => {
            if !a.rest.is_empty() {
                return Err(Stop::Usage("unexpected argument".into()));
            }
            let l = limits(LIMITS.map(|k| a.value(k)), LIMITS).map_err(usage_err)?;
            book.create(
                a.value("--label").unwrap_or("budget"),
                a.value("--project"),
                l,
            )
        }
        "extend" => {
            let l = limits(LIMITS.map(|k| a.value(k)), LIMITS).map_err(usage_err)?;
            book.extend(id()?, l)
        }
        "pause" => book.pause(id()?),
        "resume" => book.resume(id()?),
        _ => book.close(id()?),
    };
    let b = done.map_err(Stop::Refused)?;
    let now = book.view(None).map_err(Stop::Refused)?;
    for v in now.iter().filter(|v| v["id"] == b.id.as_str()) {
        let _ = writeln!(out, "{}", terminal_safe(&budget_line(v)));
    }
    Ok(())
}

/// Whole numbers for turns, tokens and seconds; the ledger checks the ranges.
fn limits(v: [Option<&str>; 3], names: [&str; 3]) -> Result<Limits, String> {
    let num = |i: usize| {
        v[i].map(|s| {
            s.parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or(format!("{} takes a whole number from 1", names[i]))
        })
        .transpose()
    };
    let l = Limits {
        turns: num(0)?,
        tokens: num(1)?,
        seconds: num(2)?,
    };
    if l == Limits::default() {
        return Err(format!("give at least one of {}", names.join(", ")));
    }
    Ok(l)
}

/// One budget of [`Budgets::view`] as a line of text.
fn budget_line(b: &Value) -> String {
    let part = |k: &str, note: &str| {
        let used = b["used"][k].as_u64().unwrap_or(0);
        match b["limits"][k].as_u64() {
            Some(l) => format!("{used} of {l} {k}{note}"),
            None => format!("{used} {k}{note}"),
        }
    };
    let est = b["used"]["estimated"].as_u64().unwrap_or(0);
    let note = if est > 0 {
        format!(" ({est} estimated)")
    } else {
        String::new()
    };
    let flying = b["inFlight"].as_u64().unwrap_or(0);
    format!(
        "{}  {}  {}, {}, {}{}  {}",
        b["id"].as_str().unwrap_or(""),
        b["state"].as_str().unwrap_or(""),
        part("turns", ""),
        part("tokens", &note),
        part("seconds", ""),
        if flying > 0 {
            format!(", {flying} in flight")
        } else {
            String::new()
        },
        b["label"].as_str().unwrap_or("")
    )
}

/// The budget of a `nexus` run: `--budget ID`, a new one from `--budget-turns/-tokens/-seconds` (`fresh`), the one of
/// the session that goes on, or the one of the run that started this one. None = no budget.
///
/// Security: see [`task_budget::for_run`]; fails when the ledger cannot be used (fail closed, CWE-636). The id goes into
/// this process's environment, so that everything it starts spends from the same ledger.
pub fn budget_for_nexus(
    named: Option<&str>,
    fresh: [Option<&str>; 3],
    session: &str,
    develop_dir: Option<&Path>,
    project: Option<&str>,
    root: &Path,
) -> Result<Option<Purse>, String> {
    let new = fresh.iter().any(Option::is_some);
    if new && named.is_some() {
        return Err("give --budget ID or limits for a new budget, not both".into());
    }
    // The session's budget counts when nothing else says which one.
    let kept = (!new && named.is_none() && !session.is_empty() && !task_budget::is_child())
        .then_some(session);
    let id = task_budget::for_run(named.or(kept), new)?;
    if id.is_none() && !new {
        return Ok(None);
    }
    let dir = develop_dir
        .ok_or("cannot tell where the NEXUS data folder is, so there is no budget; pass --nexus-data-dir=PATH")?;
    let book = Budgets::open(dir);
    let id = match id {
        Some(id) => id,
        None => {
            let l = limits(
                fresh,
                ["--budget-turns", "--budget-tokens", "--budget-seconds"],
            )?;
            let folder: String = root
                .file_name()
                .map(|n| {
                    n.to_string_lossy()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(60)
                        .collect()
                })
                .unwrap_or_default();
            // The window shows a budget with its project: the one that was named, else the one of this folder.
            let of_folder = crate::develop::DevelopStore::new(dir.to_path_buf())
                .load()
                .ok()
                .and_then(|b| {
                    b.projects
                        .into_iter()
                        .find(|p| {
                            p.workspaces
                                .iter()
                                .any(|w| Path::new(w).canonicalize().is_ok_and(|w| w == root))
                        })
                        .map(|p| p.id)
                });
            book.create(
                format!("nexus in {folder}").trim(),
                project.or(of_folder.as_deref()),
                l,
            )?
            .id
        }
    };
    use_budget(book, id).map(Some)
}

/// Checks that budget `id` gives calls now and hands it on to child processes.
fn use_budget(book: Budgets, id: String) -> Result<Purse, String> {
    if let Some(why) = book.stop_reason(&id)? {
        return Err(why);
    }
    std::env::set_var(task_budget::BUDGET_ENV, &id);
    Ok((book, id))
}

/// The budget of `nexus-develop work` and `runner`: `--budget ID` or the inherited one.
pub fn budget_for_develop(
    named: Option<&str>,
    develop_dir: &Path,
) -> Result<Option<Purse>, String> {
    match task_budget::for_run(named, false)? {
        None => Ok(None),
        Some(id) => use_budget(Budgets::open(develop_dir), id).map(Some),
    }
}

/// Commands of `nexus` that call a model or a paid service in a way no budget can count. Inside a budgeted run they are
/// refused (CWE-770). `args` are the arguments of `nexus`.
pub fn refused_in_a_budget(args: &[String]) -> Option<String> {
    if !task_budget::is_child() {
        return None;
    }
    uncounted(args).then(|| {
        "this was started by a run that has a budget, and this command cannot spend from it".into()
    })
}

fn uncounted(args: &[String]) -> bool {
    let a: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--nexus-data-dir="))
        .collect();
    match a.first() {
        Some(&"draft-ui" | &"a2a") => true,
        // A schedule runs later, outside this budget.
        Some(&"schedule") => !matches!(a.get(1), None | Some(&"list" | &"log" | &"-h" | &"--help")),
        Some(&"explain") => a.contains(&"--summarize"),
        Some(x) => crate::agent_media::MediaKind::parse(x).is_some(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = "lk_0123456789abcdef";

    fn run(
        f: fn(&[&str], &Path, &mut dyn Write, &mut dyn Write) -> u8,
        d: &Path,
        a: &[&str],
    ) -> (u8, String) {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let c = f(a, d, &mut o, &mut e);
        o.extend(e);
        (c, String::from_utf8(o).unwrap())
    }

    #[test]
    fn wrong_command_lines_are_usage_errors() {
        let d = crate::fsutil::test_dir("guards-cli");
        for bad in [
            &[][..],
            &["steal"],
            &["show", "--force"],
            &["claim", "--minutes"],
            &["claim", "--minutes", "0", "x"],
            &["unlock"],
            &["unlock", LOCK, "--all"],
        ] {
            assert_eq!(run(locks_run, &d, bad).0, 2, "{bad:?}");
        }
        for bad in [
            &[][..],
            &["steal"],
            &["create"],
            &["create", "--turns", "0"],
            &["create", "--turns", "-1"],
            &["create", "--turns", "1", "x"],
            &["extend", "bg_0123456789abcdef"],
            &["pause"],
            &["pause", "a", "b"],
            &["pause", "--all"],
        ] {
            assert_eq!(run(budget_run, &d, bad).0, 2, "{bad:?}");
        }
        for bad in [
            &["create", "--turns", "999999999"][..],
            &["pause", "../x"],
            &["show", "bg_0123456789abcdef"],
            &["create", "--turns", "1", "--project", "x"],
        ] {
            assert_eq!(run(budget_run, &d, bad).0, 1, "{bad:?}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn only_the_person_changes_a_budget() {
        let d = crate::fsutil::test_dir("guards-child");
        let (c, line) = run(
            budget_run,
            &d,
            &["create", "--turns", "3", "--label", "a \u{1b}[31mname"],
        );
        assert_ne!(c, 0, "control characters in a name are refused: {line}");
        let (c, line) = run(
            budget_run,
            &d,
            &["create", "--turns", "3", "--label", "week 1"],
        );
        assert!(
            c == 0 && line.contains("0 of 3 turns, 0 tokens, 0 seconds  week 1"),
            "{line}"
        );
        let id = line.split(' ').next().unwrap().to_string();
        let mut o = Vec::new();
        for sub in ["create", "extend", "resume", "pause", "close"] {
            let r = if sub == "create" {
                budget(&["create", "--turns", "9"], &d, &mut o, true)
            } else {
                budget(&[sub, &id], &d, &mut o, true)
            };
            assert!(matches!(r, Err(Stop::Refused(_))), "{sub}");
        }
        assert!(budget(&["show"], &d, &mut o, true).is_ok());
        assert!(run(budget_run, &d, &["extend", &id, "--turns", "2"])
            .1
            .contains("0 of 5 turns"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn commands_that_no_budget_counts_are_named() {
        let v = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
        for yes in [
            "draft-ui x",
            "a2a send",
            "image cat",
            "schedule add x",
            "schedule run-due",
            "--nexus-data-dir=/x schedule loop",
            "explain --summarize",
        ] {
            assert!(uncounted(&v(yes)), "{yes}");
        }
        for no in [
            "schedule list",
            "explain HEAD",
            "usage",
            "fix the bug",
            "sessions compact x",
        ] {
            assert!(!uncounted(&v(no)), "{no}");
        }
    }
}
