//! File: claude-rust/core/src/trees_cli.rs
//!
//! Purpose: the terminal face of the features that work on whole checkouts (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md):
//! `nexus checkpoint list|take|show|diff|restore|auto` (SHP-2, crate::checkpoints).
//!
//! Inputs: arguments and answers the person typed; file names, labels and patches from git (untrusted text).
//! Outputs: text or JSON; exit codes 0 done, 1 refused or failed, 2 usage.
//!
//! Security controls:
//! - Unknown options are refused (CWE-20); text that others wrote is cleaned before it reaches the terminal (CWE-150).
//! - What replaces or deletes files needs a typed word in a terminal, or `--yes` in a script (NIST CP-10, CWE-862). An
//!   agent cannot give that word: its commands run without a terminal, and each asks the person first.
//!
//! Dependencies: crate::{checkpoints, guards_cli (argument parser), agent_cli}; no new crates.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::agent_cli::terminal_safe;
use crate::checkpoints::{Checkpoint, Checkpoints, Names};
use crate::guards_cli::{usage_err, Args, Stop};

/// Help text of `nexus checkpoint`.
pub const CHECKPOINT_USAGE: &str = "nexus checkpoint: save and bring back the files of a git checkout (SHP-2)\n\
    \n\
    usage:\n\
    \x20 nexus checkpoint list    [--all] [--json]          newest first; --all: every branch\n\
    \x20 nexus checkpoint take    [LABEL] [--include FILE]  save the files as they are now\n\
    \x20 nexus checkpoint show    ID [--json]               one checkpoint and the files it changed\n\
    \x20 nexus checkpoint diff    ID [ID]                   changes to a second checkpoint, or to the files now\n\
    \x20 nexus checkpoint restore ID [--yes]                put the files back; the state before is saved first\n\
    \x20 nexus checkpoint auto    [on | off]                save before and after each agent turn (default: off)\n\
    \n\
    --folder DIR works on another checkout. New files whose names look like secrets are left out and named; take one in\n\
    with --include FILE. Ignored files are never saved or changed. The newest 50 of each branch are kept.\n";

/// Runs one command of this file and prints its error. `name` is what the person typed, for messages.
fn finish(name: &str, usage: &str, r: Result<(), Stop>, err: &mut dyn Write) -> u8 {
    match r {
        Ok(()) => 0,
        Err(Stop::Usage(e)) => {
            let _ = writeln!(err, "nexus {name}: {e}\n\n{usage}");
            2
        }
        Err(Stop::Refused(e)) => {
            let _ = writeln!(err, "nexus {name}: {}", terminal_safe(&e));
            1
        }
    }
}

fn say(out: &mut dyn Write, s: &str) {
    let _ = writeln!(out, "{}", terminal_safe(s));
}

fn wants_help(more: &[&str]) -> bool {
    more.iter().any(|a| matches!(*a, "-h" | "--help"))
}

/// Asks for a typed word unless `--yes` was given. Without a terminal there is nobody to ask, so the answer is no.
///
/// Security: deny by default (CWE-862).
fn confirm(yes: bool, word: &str, err: &mut dyn Write) -> Result<(), Stop> {
    if yes {
        return Ok(());
    }
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(Stop::Refused(
            "this needs your answer in a terminal, or --yes in a script; nothing was changed".into(),
        ));
    }
    let _ = write!(err, "Type \"{word}\" to go on: ");
    let _ = err.flush();
    let mut line = String::new();
    let _ = std::io::Read::take(stdin.lock(), 200).read_line(&mut line);
    if line.trim() == word {
        Ok(())
    } else {
        Err(Stop::Refused("nothing was changed".into()))
    }
}

/// `YYYY-MM-DD HH:MM UTC`.
fn when(ms: f64) -> String {
    let day = ((ms / 1000.0) as i64).rem_euclid(86_400);
    format!(
        "{} {:02}:{:02} UTC",
        crate::docs_kit::date_of(ms),
        day / 3600,
        day % 3600 / 60
    )
}

fn names(what: &str, n: &Names) -> Option<String> {
    (n.count > 0).then(|| {
        let more = n.count - n.names.len();
        let tail = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        format!("{what}: {}{tail}", n.names.join(", "))
    })
}

fn checkpoint_line(c: &Checkpoint) -> String {
    format!(
        "{}  {}  {}  {}{}",
        c.id,
        when(c.created_ms),
        c.branch,
        if c.label.is_empty() { "(no label)" } else { &c.label },
        if c.by == "ide" { "  (from the IDE)" } else { "" }
    )
}

/// `nexus checkpoint ...` as the person. `develop_dir` is `<data>/develop`.
pub fn checkpoint_run(more: &[&str], develop_dir: &Path, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    if wants_help(more) {
        let _ = write!(out, "{CHECKPOINT_USAGE}");
        return 0;
    }
    let r = checkpoint(more, develop_dir, out, err);
    finish("checkpoint", CHECKPOINT_USAGE, r, err)
}

fn checkpoint(more: &[&str], develop_dir: &Path, out: &mut dyn Write, err: &mut dyn Write) -> Result<(), Stop> {
    let Some((sub, more)) = more.split_first() else {
        return Err(Stop::Usage("say what to do".into()));
    };
    let (valued, flags, max): (&[&str], &[&str], usize) = match *sub {
        "list" => (&["--folder"], &["--all", "--json"], 0),
        "take" => (&["--folder", "--include"], &[], 1),
        "show" => (&["--folder"], &["--json"], 1),
        "diff" => (&["--folder"], &[], 2),
        "restore" => (&["--folder"], &["--yes"], 1),
        "auto" => (&["--folder"], &[], 1),
        _ => return Err(Stop::Usage("unknown command".into())),
    };
    let a = Args::parse(more, valued, flags).map_err(usage_err)?;
    if a.rest.len() > max {
        return Err(Stop::Usage("too many words; put a label in quotes".into()));
    }
    let folder = a.value("--folder").map_or(PathBuf::from("."), PathBuf::from);
    let folder = std::fs::canonicalize(&folder)
        .map_err(|_| Stop::Refused("that folder does not exist".into()))?;
    let cp = Checkpoints::open(develop_dir, &folder).map_err(Stop::Refused)?;
    let id = || {
        a.rest
            .first()
            .ok_or_else(|| Stop::Usage("name a checkpoint (see: nexus checkpoint list)".into()))
    };
    let pretty = |v: serde_json::Value| serde_json::to_string_pretty(&v).unwrap_or_default();
    match *sub {
        "list" => {
            let branch = cp.branch().map_err(Stop::Refused)?;
            let l = cp
                .list((!a.has("--all")).then_some(branch.as_str()))
                .map_err(Stop::Refused)?;
            if a.has("--json") {
                say(out, &pretty(json!({ "root": cp.root(), "branch": branch, "auto": cp.auto(), "checkpoints": l })));
            } else if l.is_empty() {
                say(out, &format!("No checkpoints of {branch} yet. Take one: nexus checkpoint take"));
            } else {
                for c in &l {
                    say(out, &checkpoint_line(c));
                }
            }
        }
        "take" => {
            let label = a.rest.first().map_or("", String::as_str);
            let c = cp.create(label, &a.all("--include")).map_err(Stop::Refused)?;
            say(out, &checkpoint_line(&c));
            for l in [names("left out, the name looks like a secret", &c.skipped), names("included", &c.included)]
                .into_iter()
                .flatten()
            {
                say(out, &l);
            }
        }
        "show" => {
            let c = cp.get(id()?).map_err(Stop::Refused)?;
            let files = cp.changed(&c).map_err(Stop::Refused)?;
            if a.has("--json") {
                let list: Vec<_> = files.iter().map(|(k, p)| json!({ "change": k.to_string(), "path": p })).collect();
                say(out, &pretty(json!({ "checkpoint": c, "files": list })));
            } else {
                say(out, &checkpoint_line(&c));
                say(out, &format!("on commit {}", c.head));
                for l in [names("left out", &c.skipped), names("included", &c.included)].into_iter().flatten() {
                    say(out, &l);
                }
                for (k, p) in &files {
                    say(out, &format!("  {k} {p}"));
                }
            }
        }
        "diff" => {
            let (text, cut) = cp
                .diff(id()?, a.rest.get(1).map(String::as_str))
                .map_err(Stop::Refused)?;
            let _ = write!(out, "{}", terminal_safe(&text));
            if cut {
                let _ = writeln!(err, "(cut; the changes are larger than 2 MiB)");
            }
        }
        "restore" => {
            let c = cp.get(id()?).map_err(Stop::Refused)?;
            let _ = writeln!(
                err,
                "{}\nThe files in {} go back to this state, and the branch goes back to commit {}. The state now is saved first.",
                terminal_safe(&checkpoint_line(&c)),
                terminal_safe(&cp.root().to_string_lossy()),
                &c.head[..12]
            );
            confirm(a.has("--yes"), "restore", err)?;
            let r = cp.restore(&c.id).map_err(Stop::Refused)?;
            say(out, &format!("{} file(s) written, {} removed", r.written, r.removed));
            if let Some(l) = names("left as they are now", &r.left) {
                say(out, &l);
            }
            say(out, &format!("the state before: nexus checkpoint restore {}", r.saved));
        }
        _ => match a.rest.first().map(String::as_str) {
            None => say(out, if cp.auto() { "on" } else { "off" }),
            Some(x @ ("on" | "off")) => {
                cp.set_auto(x == "on").map_err(Stop::Refused)?;
                say(out, &format!("checkpoints around agent turns are {x} for this repository"));
            }
            Some(_) => return Err(Stop::Usage("auto takes on or off".into())),
        },
    }
    Ok(())
}
