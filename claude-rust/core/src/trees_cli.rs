//! File: claude-rust/core/src/trees_cli.rs
//!
//! Purpose: the terminal face of the features that work on whole checkouts (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md):
//! `nexus checkpoint list|take|show|diff|restore|auto` (SHP-2, crate::checkpoints) and
//! `nexus worktree new|list|finish|remove` (SHP-3, crate::agent_worktrees), `nexus-develop overlap
//! announce|withdraw|report|staged|clear` and the MCP tool `overlap` (SHP-4, crate::overlap), and
//! `nexus sessions prompts|rewind|fork` (SHP-9, crate::rewind_fork).
//!
//! Inputs: arguments and answers the person typed; file names, labels and patches from git (untrusted text).
//! Outputs: text or JSON; exit codes 0 done, 1 refused or failed, 2 usage.
//!
//! Security controls:
//! - Unknown options are refused (CWE-20); text that others wrote is cleaned before it reaches the terminal (CWE-150).
//! - What replaces or deletes files needs a typed word in a terminal, or `--yes` in a script (NIST CP-10, CWE-862). A
//!   program that an agent run started is refused, also with `--yes` (NIST AC-6).
//! - The MCP tool acts as the thread the program was started with, in the folders of that thread's project only
//!   (CWE-639), and cannot drop the plans of others (NIST AC-6).
//!
//! Dependencies: crate::{checkpoints, agent_worktrees, overlap, rewind_fork, guards_cli (argument parser), agent_cli}; no new crates.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::agent_cli::terminal_safe;
use crate::agent_worktrees::{AgentWorktrees, Report, State, Worktree};
use crate::checkpoints::{Checkpoint, Checkpoints, Names};
use crate::guards_cli::{thread_folder, usage_err, Args, Stop};
use crate::overlap::{Hit, Overlaps, MAX_PLANS, PERSON};
use crate::rewind_fork::{Runs, CONFIRM_WORDS, MAX_EXCERPT};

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

/// Help text of `nexus worktree`.
pub const WORKTREE_USAGE: &str = "nexus worktree: a checkout of its own for an agent (SHP-3)\n\
    \n\
    usage:\n\
    \x20 nexus worktree new NAME [--branch B] [--from REV] [--thread ID]   branch agent/NAME at the current commit\n\
    \x20 nexus worktree list   [--json]\n\
    \x20 nexus worktree finish ID [--json]                 what removing it would delete, and how to merge; changes nothing\n\
    \x20 nexus worktree remove ID [--delete-branch]        shows the report, then asks for the word remove\n\
    \x20                          [--yes --token TOKEN]    for scripts: TOKEN is from finish --json\n\
    \n\
    Let an agent work there: nexus --worktree ID --endpoint URL --model NAME \"TASK\". With --thread the Develop thread\n\
    owns it: its path locks and merge queue offers use that folder. --folder DIR names another repository. The branch\n\
    stays unless you pass --delete-branch.\n";

/// Help text of `nexus-develop overlap`.
pub const OVERLAP_USAGE: &str = "nexus-develop overlap: who plans to change what in this repository (SHP-4)\n\
    \n\
    usage:\n\
    \x20 nexus-develop overlap announce PATH.. [--symbol NAME]   say what you plan to change\n\
    \x20 nexus-develop overlap withdraw [PATH..]                 end your plans here (no path: all)\n\
    \x20 nexus-develop overlap report   [--json]                 all plans, and where two of them meet\n\
    \x20 nexus-develop overlap staged   [--json]                 staged files that others plan to change; before a commit\n\
    \x20 nexus-develop overlap clear KEY                         drop an announcer that is gone (KEY from report)\n\
    \n\
    All worktrees of a repository share the plans; they end after 4 hours. nexus runs and threads with path locks announce\n\
    what they change by themselves. This is a hint: it never stops a write or a commit, and the exit code of report and\n\
    staged is 0 also when plans meet. --folder DIR names another checkout.\n";

/// Help text of `nexus sessions prompts|rewind|fork`.
pub const SESSIONS_USAGE: &str = "nexus sessions: go back in a stopped session, or fork it (SHP-9)\n\
    \n\
    usage:\n\
    \x20 nexus sessions prompts ID [--json]              the prompts you can go back to, newest first\n\
    \x20 nexus sessions rewind  ID [--before N]          put the session back to just before a prompt (default: the newest)\n\
    \x20                        [--files [--yes]]        the files too: asks for the words rewind files\n\
    \x20 nexus sessions rewind  ID --undo                take the last rewind back (the session, not the files)\n\
    \x20 nexus sessions fork    ID [--before N]          print a draft excerpt; read it and change it as you like\n\
    \x20 nexus sessions fork    ID --agent NAME --excerpt FILE   new worktree and session with that text (FILE - is stdin)\n\
    \n\
    Files can go back when a checkpoint was taken at that prompt (nexus checkpoint auto on). The files as they are now are\n\
    saved first. A fork runs nothing until you give it a prompt.\n";

/// Turns the end of a command into its exit code and prints its error. `name` is what the person typed.
pub(crate) fn finish(name: &str, usage: &str, r: Result<(), Stop>, err: &mut dyn Write) -> u8 {
    match r {
        Ok(()) => 0,
        Err(Stop::Usage(e)) => {
            let _ = writeln!(err, "{name}: {e}\n\n{usage}");
            2
        }
        Err(Stop::Refused(e)) => {
            let _ = writeln!(err, "{name}: {}", terminal_safe(&e));
            1
        }
    }
}

/// `--folder DIR`, or the current folder, as a real path.
pub(crate) fn folder_arg(a: &Args) -> Result<PathBuf, Stop> {
    std::fs::canonicalize(a.value("--folder").unwrap_or("."))
        .map_err(|_| Stop::Refused("that folder does not exist".into()))
}

pub(crate) fn say(out: &mut dyn Write, s: &str) {
    let _ = writeln!(out, "{}", terminal_safe(s));
}

pub(crate) fn wants_help(more: &[&str]) -> bool {
    more.iter().any(|a| matches!(*a, "-h" | "--help"))
}

/// Refuses a command that an agent run started (NIST AC-6).
pub(crate) fn person_only() -> Result<(), Stop> {
    if std::env::var_os(crate::rail::AGENT_ENV).is_some() {
        return Err(Stop::Refused(
            "only the person can do that, not an agent's command; nothing was changed".into(),
        ));
    }
    Ok(())
}

/// Asks for a typed word unless `--yes` was given. Without a terminal there is nobody to ask, so the answer is no.
///
/// Security: deny by default (CWE-862). A command that an agent run started gets no, whatever it passes: the yes is
/// the person's (NIST AC-6).
pub(crate) fn confirm(yes: bool, word: &str, err: &mut dyn Write) -> Result<(), Stop> {
    person_only()?;
    if yes {
        return Ok(());
    }
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(Stop::Refused(
            "this needs your answer in a terminal, or --yes in a script; nothing was changed"
                .into(),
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
        if c.label.is_empty() {
            "(no label)"
        } else {
            &c.label
        },
        if c.by == "ide" {
            "  (from the IDE)"
        } else {
            ""
        }
    )
}

/// `nexus checkpoint ...` as the person. `develop_dir` is `<data>/develop`.
pub fn checkpoint_run(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    if wants_help(more) {
        let _ = write!(out, "{CHECKPOINT_USAGE}");
        return 0;
    }
    let r = checkpoint(more, develop_dir, out, err);
    finish("nexus checkpoint", CHECKPOINT_USAGE, r, err)
}

fn checkpoint(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), Stop> {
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
    let cp = Checkpoints::open(develop_dir, &folder_arg(&a)?).map_err(Stop::Refused)?;
    let id = || {
        a.rest
            .first()
            .ok_or_else(|| Stop::Usage("name a checkpoint (see: nexus checkpoint list)".into()))
    };
    let pretty = |v: Value| serde_json::to_string_pretty(&v).unwrap_or_default();
    match *sub {
        "list" => {
            let branch = cp.branch().map_err(Stop::Refused)?;
            let l = cp
                .list((!a.has("--all")).then_some(branch.as_str()))
                .map_err(Stop::Refused)?;
            if a.has("--json") {
                say(
                    out,
                    &pretty(
                        json!({ "root": cp.root(), "branch": branch, "auto": cp.auto(), "checkpoints": l }),
                    ),
                );
            } else if l.is_empty() {
                say(
                    out,
                    &format!("No checkpoints of {branch} yet. Take one: nexus checkpoint take"),
                );
            } else {
                for c in &l {
                    say(out, &checkpoint_line(c));
                }
            }
        }
        "take" => {
            let label = a.rest.first().map_or("", String::as_str);
            let c = cp
                .create(label, &a.all("--include"))
                .map_err(Stop::Refused)?;
            say(out, &checkpoint_line(&c));
            for l in [
                names("left out, the name looks like a secret", &c.skipped),
                names("included", &c.included),
            ]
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
                let list: Vec<_> = files
                    .iter()
                    .map(|(k, p)| json!({ "change": k.to_string(), "path": p }))
                    .collect();
                say(out, &pretty(json!({ "checkpoint": c, "files": list })));
            } else {
                say(out, &checkpoint_line(&c));
                say(out, &format!("on commit {}", c.head));
                for l in [
                    names("left out", &c.skipped),
                    names("included", &c.included),
                ]
                .into_iter()
                .flatten()
                {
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
            say(
                out,
                &format!("{} file(s) written, {} removed", r.written, r.removed),
            );
            if let Some(l) = names("left as they are now", &r.left) {
                say(out, &l);
            }
            say(
                out,
                &format!("the state before: nexus checkpoint restore {}", r.saved),
            );
        }
        _ => match a.rest.first().map(String::as_str) {
            None => say(out, if cp.auto() { "on" } else { "off" }),
            Some(x @ ("on" | "off")) => {
                cp.set_auto(x == "on").map_err(Stop::Refused)?;
                say(
                    out,
                    &format!("checkpoints around agent turns are {x} for this repository"),
                );
            }
            Some(_) => return Err(Stop::Usage("auto takes on or off".into())),
        },
    }
    Ok(())
}

fn worktree_line(w: &Worktree) -> String {
    let state = match w.state {
        State::Ready => "",
        State::Missing => "  (the folder is gone)",
        State::Damaged => "  (the folder is something else now)",
        State::Leftover => "  (partly removed; remove deletes the rest)",
    };
    let owner = if w.thread.is_empty() {
        String::new()
    } else {
        format!("  owned by {}", w.thread)
    };
    format!(
        "{}  {}  {}{owner}{state}",
        w.id,
        w.branch,
        w.folder.display()
    )
}

/// The report as lines for a person.
fn report_lines(r: &Report) -> Vec<String> {
    let mut v = vec![worktree_line(&r.worktree)];
    v.extend(names("in no commit, would be deleted", &r.uncommitted));
    v.extend(names("ignored by git, would be deleted", &r.ignored));
    v.extend(names("commits on no branch, would be lost", &r.detached));
    v.extend(names(
        &format!(
            "commits only on {}, kept with the branch",
            r.worktree.branch
        ),
        &r.only_here,
    ));
    if r.is_clean() {
        v.push("Nothing would be lost with the folder.".into());
    }
    v
}

/// `nexus worktree ...` as the person. `develop_dir` is `<data>/develop`.
pub fn worktree_run(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    if wants_help(more) {
        let _ = write!(out, "{WORKTREE_USAGE}");
        return 0;
    }
    let r = worktree(more, develop_dir, out, err);
    finish("nexus worktree", WORKTREE_USAGE, r, err)
}

fn worktree(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), Stop> {
    let Some((sub, more)) = more.split_first() else {
        return Err(Stop::Usage("say what to do".into()));
    };
    let (valued, flags, words): (&[&str], &[&str], usize) = match *sub {
        "new" => (&["--folder", "--branch", "--from", "--thread"], &[], 1),
        "list" => (&["--folder"], &["--json"], 0),
        "finish" => (&["--folder"], &["--json"], 1),
        "remove" => (&["--folder", "--token"], &["--yes", "--delete-branch"], 1),
        _ => return Err(Stop::Usage("unknown command".into())),
    };
    let a = Args::parse(more, valued, flags).map_err(usage_err)?;
    if a.rest.len() != words {
        return Err(Stop::Usage(format!("{sub} takes {words} name(s)")));
    }
    let wt = AgentWorktrees::open(develop_dir, &folder_arg(&a)?).map_err(Stop::Refused)?;
    let pretty = |v: Value| serde_json::to_string_pretty(&v).unwrap_or_default();
    let id = a.rest.first().map_or("", String::as_str);
    match *sub {
        "new" => {
            let w = wt
                .create(
                    id,
                    a.value("--branch"),
                    a.value("--from"),
                    a.value("--thread"),
                )
                .map_err(Stop::Refused)?;
            say(out, &worktree_line(&w));
            say(
                out,
                &format!(
                    "let an agent work there: nexus --worktree {} ... \"TASK\"",
                    w.id
                ),
            );
        }
        "list" => {
            let l = wt.list();
            if a.has("--json") {
                say(out, &pretty(json!({ "worktrees": l })));
            } else if l.is_empty() {
                say(
                    out,
                    "No agent worktrees of this repository. Make one: nexus worktree new NAME",
                );
            }
            if !a.has("--json") {
                for w in &l {
                    say(out, &worktree_line(w));
                }
            }
        }
        "finish" => {
            let r = wt.report(id).map_err(Stop::Refused)?;
            if a.has("--json") {
                say(out, &pretty(json!(r)));
                return Ok(());
            }
            for l in report_lines(&r) {
                say(out, &l);
            }
            if r.only_here.count > 0 {
                say(
                    out,
                    &format!(
                        "to merge it, in your checkout: git merge {}",
                        r.worktree.branch
                    ),
                );
            }
            say(
                out,
                &format!(
                    "to remove the folder: nexus worktree remove {}",
                    r.worktree.id
                ),
            );
        }
        _ => {
            let r = wt.report(id).map_err(Stop::Refused)?;
            for l in report_lines(&r) {
                let _ = writeln!(err, "{}", terminal_safe(&l));
            }
            let drop = a.has("--delete-branch");
            if drop && r.only_here.count > 0 {
                let _ = writeln!(
                    err,
                    "The branch goes too, so its {} commit(s) would be lost.",
                    r.only_here.count
                );
            }
            // SECURITY: a script says yes to a report it has read, not to whatever is there now (CWE-367).
            if a.has("--yes") && a.value("--token") != Some(r.token.as_str()) {
                return Err(Stop::Refused(
                    "--yes needs --token with the token of the present report (nexus worktree finish ID --json)".into(),
                ));
            }
            confirm(a.has("--yes"), "remove", err)?;
            let gone = wt.remove(id, &r.token, drop).map_err(Stop::Refused)?;
            say(
                out,
                &match (drop, gone) {
                    (_, true) => format!("removed, with the branch {}", r.worktree.branch),
                    (false, _) => {
                        format!("removed; the branch {} is still there", r.worktree.branch)
                    }
                    _ => format!("removed; git kept the branch {}", r.worktree.branch),
                },
            );
        }
    }
    Ok(())
}

/// Runs of `nexus` in words, everybody else by id.
fn who(holder: &str) -> &str {
    match holder {
        crate::overlap::RUNS => "a nexus run",
        h => h,
    }
}

fn hit_line(h: &Hit) -> String {
    let first = if h.holder.is_empty() {
        format!("{} is staged", at_path(&h.path))
    } else {
        format!("{} ({})", at_path(&h.path), who(&h.holder))
    };
    let same = if h.symbol.is_empty() {
        String::new()
    } else {
        format!(", symbol {}", h.symbol)
    };
    format!(
        "{first}: {} plans {}{same} in {}",
        who(&h.other),
        at_path(&h.other_path),
        h.other_tree
    )
}

fn at_path(p: &str) -> &str {
    if p.is_empty() {
        "the whole checkout"
    } else {
        p
    }
}

/// `nexus sessions prompts|rewind|fork ...` as the person. `data_dir` is the NEXUS data folder.
pub fn sessions_run(
    sub: &str,
    more: &[&str],
    data_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let r = sessions(sub, more, &Runs::new(data_dir), out, err);
    finish("nexus sessions", SESSIONS_USAGE, r, err)
}

fn sessions(
    sub: &str,
    more: &[&str],
    runs: &Runs,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), Stop> {
    let (valued, flags): (&[&str], &[&str]) = match sub {
        "prompts" => (&[], &["--json"]),
        "rewind" => (&["--before"], &["--files", "--yes", "--undo"]),
        _ => (&["--before", "--agent", "--excerpt"], &[]),
    };
    let a = Args::parse(more, valued, flags).map_err(usage_err)?;
    let [id] = a.rest.as_slice() else {
        return Err(Stop::Usage("name one session (see: nexus sessions)".into()));
    };
    let before = match a.value("--before") {
        None => None,
        Some(n) => Some(
            n.parse::<u64>()
                .map_err(|_| Stop::Usage("--before takes the number of a prompt".into()))?,
        ),
    };
    match sub {
        "prompts" => {
            let l = runs.prompts(id).map_err(Stop::Refused)?;
            if a.has("--json") {
                let v = json!({ "prompts": l, "undo": runs.can_undo(id) });
                say(out, &serde_json::to_string_pretty(&v).unwrap_or_default());
                return Ok(());
            }
            if l.is_empty() {
                say(out, "no prompts to go back to");
            }
            for p in &l {
                let text = match crate::docs_kit::clean_max(&p.text, 80) {
                    t if t.is_empty() => "(went on without a new prompt)".into(),
                    t => t,
                };
                let files = if p.checkpoint.is_empty() {
                    ""
                } else {
                    "  files too"
                };
                say(
                    out,
                    &format!("{:>4}  {}{files}  {text}", p.n, when(p.at as f64 * 1000.0)),
                );
            }
        }
        "rewind" if a.has("--undo") => {
            person_only()?;
            if before.is_some() || a.has("--files") {
                return Err(Stop::Usage("--undo goes alone".into()));
            }
            runs.undo(id).map_err(Stop::Refused)?;
            say(
                out,
                "the session is as it was before the rewind; files were not changed",
            );
        }
        "rewind" => {
            person_only()?;
            let files = a.has("--files");
            if files {
                let _ = writeln!(
                    err,
                    "The files of the whole checkout go back to that prompt, your own later changes too. The state now is saved first."
                );
                confirm(a.has("--yes"), CONFIRM_WORDS, err)?;
            }
            let r = runs.rewind(id, before, files).map_err(Stop::Refused)?;
            say(
                out,
                &format!("the session is back to just before prompt {}", r.n),
            );
            if let Some(f) = &r.restored {
                say(
                    out,
                    &format!("{} file(s) written, {} removed", f.written, f.removed),
                );
                if let Some(l) = names("left as they are now", &f.left) {
                    say(out, &l);
                }
                say(
                    out,
                    &format!("the files before: nexus checkpoint restore {}", f.saved),
                );
            }
            say(
                out,
                &format!("take it back: nexus sessions rewind {id} --undo"),
            );
            say(
                out,
                &format!(
                    "go on: nexus --resume {id} \"NEW PROMPT\"\nthe prompt was:\n{}",
                    r.prompt
                ),
            );
        }
        _ => match (a.value("--agent"), a.value("--excerpt")) {
            (None, None) => say(out, &runs.draft(id, before).map_err(Stop::Refused)?),
            (Some(agent), Some(from)) => {
                person_only()?;
                if before.is_some() {
                    return Err(Stop::Usage("--before is for the draft".into()));
                }
                let text = read_excerpt(from).map_err(Stop::Refused)?;
                let f = runs.fork(id, agent, &text).map_err(Stop::Refused)?;
                say(out, &worktree_line(&f.worktree));
                say(
                    out,
                    &format!(
                        "nothing runs yet; go on there: nexus --resume {} \"PROMPT\"",
                        f.session
                    ),
                );
            }
            _ => {
                return Err(Stop::Usage(
                    "a fork takes --agent and --excerpt together".into(),
                ))
            }
        },
    }
    Ok(())
}

/// The excerpt from a file, or from standard input for `-`; never more than one byte over the cap (CWE-400).
fn read_excerpt(from: &str) -> Result<String, String> {
    use std::io::Read;
    let max = MAX_EXCERPT as u64 + 1;
    let mut b = Vec::new();
    let read = if from == "-" {
        std::io::stdin().lock().take(max).read_to_end(&mut b)
    } else {
        std::fs::File::open(from).and_then(|f| f.take(max).read_to_end(&mut b))
    };
    read.map_err(|_| "the excerpt could not be read".to_string())?;
    if b.len() > MAX_EXCERPT {
        return Err(format!(
            "the excerpt is longer than {} KiB",
            MAX_EXCERPT / 1024
        ));
    }
    String::from_utf8(b).map_err(|_| "the excerpt is not UTF-8 text".into())
}

/// `nexus-develop overlap ...` as the person. `develop_dir` is `<data>/develop`.
pub fn overlap_run(
    more: &[&str],
    develop_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    if wants_help(more) {
        let _ = write!(out, "{OVERLAP_USAGE}");
        return 0;
    }
    let r = overlap(more, develop_dir, out);
    finish("nexus-develop overlap", OVERLAP_USAGE, r, err)
}

fn overlap(more: &[&str], develop_dir: &Path, out: &mut dyn Write) -> Result<(), Stop> {
    let Some((sub, more)) = more.split_first() else {
        return Err(Stop::Usage("say what to do".into()));
    };
    let (valued, flags, words): (&[&str], &[&str], std::ops::RangeInclusive<usize>) = match *sub {
        "announce" => (&["--folder", "--symbol"], &[], 1..=MAX_PLANS),
        "withdraw" => (&["--folder"], &[], 0..=MAX_PLANS),
        "report" | "staged" => (&["--folder"], &["--json"], 0..=0),
        "clear" => (&["--folder"], &[], 1..=1),
        _ => return Err(Stop::Usage("unknown command".into())),
    };
    let a = Args::parse(more, valued, flags).map_err(usage_err)?;
    if !words.contains(&a.rest.len()) {
        return Err(Stop::Usage("wrong number of names".into()));
    }
    let o = Overlaps::open(develop_dir, &folder_arg(&a)?).map_err(Stop::Refused)?;
    let print = |out: &mut dyn Write, hits: &[Hit], none: &str| {
        for h in hits {
            say(out, &hit_line(h));
        }
        if hits.is_empty() {
            say(out, none);
        }
    };
    let pretty = |v: Value| serde_json::to_string_pretty(&v).unwrap_or_default();
    match *sub {
        "announce" => {
            let hits = o
                .announce(PERSON, &a.rest, a.value("--symbol"))
                .map_err(Stop::Refused)?;
            print(out, &hits, "announced; nobody else plans the same");
        }
        "withdraw" => {
            o.withdraw(PERSON, &a.rest).map_err(Stop::Refused)?;
            say(out, "withdrawn");
        }
        "clear" => {
            o.clear(&a.rest[0]).map_err(Stop::Refused)?;
            say(out, "dropped");
        }
        "staged" => {
            let hits = o.staged().map_err(Stop::Refused)?;
            if a.has("--json") {
                say(out, &pretty(json!({ "hits": hits })));
            } else {
                print(
                    out,
                    &hits,
                    "nobody in another checkout plans to change the staged files",
                );
            }
        }
        _ => {
            let r = o.report().map_err(Stop::Refused)?;
            if a.has("--json") {
                say(out, &pretty(json!(r)));
                return Ok(());
            }
            for x in &r.announcers {
                say(out, &format!("{}  {}  {}", x.key, who(&x.holder), x.tree));
                for p in &x.plans {
                    let s = if p.symbol.is_empty() {
                        String::new()
                    } else {
                        format!("  {}", p.symbol)
                    };
                    say(out, &format!("    {}{s}", at_path(&p.path)));
                }
            }
            say(out, "");
            // From the store every pair comes twice; for a person once is enough.
            let once: Vec<Hit> = r
                .hits
                .into_iter()
                .filter(|h| (&h.holder, &h.tree) < (&h.other, &h.other_tree))
                .collect();
            print(out, &once, "no plans meet");
        }
    }
    Ok(())
}

/// The definition of the MCP tool `overlap` for `tools/list`.
pub fn overlap_tool() -> Value {
    json!({
        "name": "overlap",
        "description": "See early that an agent in another worktree plans to change the same code. A hint, never permission; use path_locks inside one folder. op=announce {paths, symbol?} when you know what you will change (the answer names others who plan the same); op=report; op=staged compares your staged files before you commit; op=withdraw {paths?} when you will not change it after all. Plans end after 4 hours.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": ["announce", "report", "staged", "withdraw"] },
                "paths": { "type": "array", "items": { "type": "string" }, "maxItems": MAX_PLANS },
                "symbol": { "type": "string", "description": "one function or type name" },
                "folder": { "type": "string", "description": "default: the worktree you own, else the project's first folder" }
            },
            "required": ["op"],
            "additionalProperties": false
        }
    })
}

/// True for the calls of the tool that change nothing (allowed with `--read-only`).
pub fn overlap_reads(args: &Value) -> bool {
    args["op"] == "report" || args["op"] == "staged"
}

/// Overlaps for a model. Checkouts are named by their last folder only, so that the answer does not show the person's
/// folders (CWE-200).
pub(crate) fn hits_for_model(hits: &[Hit]) -> Vec<Value> {
    hits.iter()
        .map(|h| {
            json!({ "path": h.path, "other": h.other, "otherCheckout": short(&h.other_tree),
                "otherPath": h.other_path, "symbol": h.symbol })
        })
        .collect()
}

fn short(folder: &str) -> String {
    Path::new(folder)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// One `overlap` call as `thread`; `folders` are those of the thread's own project.
///
/// Security: `thread` is the id the program was started with; nothing in `args` can change who acts (CWE-639).
pub fn overlap_call(
    develop_dir: &Path,
    folders: &[String],
    thread: &str,
    args: &Value,
) -> Result<Value, String> {
    let o = Overlaps::open(develop_dir, Path::new(thread_folder(folders, args)?))?;
    let paths: Vec<String> = match args.get("paths") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) if a.len() <= MAX_PLANS && a.iter().all(Value::is_string) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(_) => return Err(format!("paths is a list of at most {MAX_PLANS} texts.")),
    };
    let symbol = match args.get("symbol") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err("symbol must be text.".into()),
    };
    match args.get("op").and_then(Value::as_str) {
        Some("announce") => Ok(
            json!({ "ok": true, "overlaps": hits_for_model(&o.announce(thread, &paths, symbol)?) }),
        ),
        Some("withdraw") => o.withdraw(thread, &paths).map(|()| json!({ "ok": true })),
        Some("staged") => Ok(json!({ "ok": true, "overlaps": hits_for_model(&o.staged()?) })),
        Some("report") => {
            let r = o.report()?;
            let all: Vec<Value> = r
                .announcers
                .iter()
                .map(
                    |a| json!({ "holder": a.holder, "checkout": short(&a.tree), "plans": a.plans }),
                )
                .collect();
            let mine: Vec<Hit> = r.hits.into_iter().filter(|h| h.holder == thread).collect();
            Ok(
                json!({ "ok": true, "announcers": all, "overlaps": hits_for_model(&mine), "more": r.more }),
            )
        }
        _ => Err("op must be announce, report, staged or withdraw.".into()),
    }
}
