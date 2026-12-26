//! File: claude-rust/core/src/guards_cli.rs
//!
//! Purpose: the terminal and MCP face of the agent guard rails (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md, SHP-1):
//! `nexus-develop locks show|claim|release|unlock|reset` for the person, and the MCP tool `path_locks` for a model that
//! is bound to one thread with `--thread=ID`.
//!
//! Inputs: arguments the person typed; tool arguments a model wrote (untrusted).
//! Outputs: text or JSON; exit codes 0 done, 1 refused, 2 usage.
//!
//! Security controls:
//! - The terminal acts as the person. The tool acts only as the bound thread, whose id comes from the program's own
//!   arguments, never from the call (CWE-639, NIST AC-3, AC-6); it has no unlock.
//! - The tool works only in the folders of the thread's own Develop project (CWE-22).
//! - Unknown options are refused (CWE-20); numbers are range-checked; text that others wrote is cleaned before it
//!   reaches the terminal (CWE-150).
//!
//! Dependencies: crate::path_locks, crate::develop, crate::coord; no new crates.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::agent_cli::terminal_safe;
use crate::path_locks::{Claim, ClaimReq, PathLocks, Unlock, Who, DEFAULT_MINUTES, MAX_MINUTES};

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
struct Args {
    values: Vec<(String, String)>,
    flags: Vec<String>,
    rest: Vec<String>,
}

impl Args {
    fn parse(more: &[&str], valued: &[&str], flags: &[&str]) -> Result<Args, String> {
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
    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn number(&self, name: &str, default: u64, lo: u64, hi: u64) -> Result<u64, String> {
        match self.value(name).map(str::parse::<u64>) {
            None => Ok(default),
            Some(Ok(n)) if (lo..=hi).contains(&n) => Ok(n),
            Some(_) => Err(format!("{name} takes {lo}..{hi}")),
        }
    }
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

/// An error with its exit code: 2 for a wrong command line, 1 for a refusal.
enum Stop {
    Usage(String),
    Refused(String),
}

fn usage_err(e: String) -> Stop {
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
    let a = Args::parse(more, valued, flags).map_err(usage_err)?;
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
                "folder": { "type": "string", "description": "only when the project has several folders: one of them" }
            },
            "required": ["op"],
            "additionalProperties": false
        }
    })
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
    let folder = match (args.get("folder"), folders) {
        (_, []) => {
            return Err(
                "Your thread's project has no folder yet; ask the person to add one.".into(),
            )
        }
        (None | Some(Value::Null), [one, ..]) => one,
        // SECURITY: only a folder of the thread's own project (CWE-22, NIST AC-3).
        (Some(f), all) => all
            .iter()
            .find(|x| Some(x.as_str()) == f.as_str())
            .ok_or("That folder does not belong to your project.")?,
    };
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
        Some("list") => table.view(),
        Some("claim") => {
            let minutes = match args.get("minutes") {
                None | Some(Value::Null) => 0,
                Some(v) => v
                    .as_u64()
                    .filter(|m| (1..=MAX_MINUTES).contains(m))
                    .ok_or(format!("minutes is 1 to {MAX_MINUTES}."))?,
            };
            let req = ClaimReq {
                paths,
                minutes,
                wait: args.get("wait").and_then(Value::as_bool).unwrap_or(false),
                ..Default::default()
            };
            Ok(match table.claim(&who, &req)?.0 {
                Claim::Granted { until } => json!({ "ok": true, "state": "held", "until": until }),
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

/// The folders of the project a thread belongs to (its coordinator role, else its Develop thread).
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
    b.projects
        .iter()
        .find(|p| Some(&p.id) == project.as_ref())
        .map(|p| p.workspaces.clone())
        .unwrap_or_default()
}
