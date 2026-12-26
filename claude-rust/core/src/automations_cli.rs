//! File: claude-rust/core/src/automations_cli.rs
//!
//! Purpose: `nexus-develop automation ...` (SHP-20): the terminal side of crate::automations.
//! Inputs: command-line words, a definition file, one typed answer. Outputs: text or JSON, exit codes.
//!
//! Security controls:
//! - Only `list`, `show`, `log`, `example` and `nudge` work inside a run of an agent; the rest is the person's
//!   (NIST AC-6, CWE-862).
//! - `approve` needs a terminal: it shows every step and the hash and waits for a typed yes, so a script or a pipe
//!   cannot approve (CWE-451, NIST AC-3).
//! - Closed list of words and options (CWE-20); text from files and models has no control characters (CWE-150).
//!
//! Dependencies: crate::{automations, develop}.

use std::io::{BufRead, Read, Write};
use std::path::Path;

use serde_json::json;

use crate::automations::{self as au, http_model, Automation, Automations, Run, Trigger};
use crate::develop::DevelopStore;

pub const USAGE: &str = "usage:
  nexus-develop automation list [--project ID] [--json]
  nexus-develop automation show ID [--json]      what it does, step by step, and its hash
  nexus-develop automation log ID [--json]       the last 50 runs
  nexus-develop automation example               a definition to start from
  nexus-develop automation add FILE | update ID FILE      (- reads it from standard input)
  nexus-develop automation approve ID            shows it and asks for a typed yes; needs a terminal
  nexus-develop automation run ID [--json]       start an approved one now and wait for its end
  nexus-develop automation run-due               start what the plan says; call it from cron or Task Scheduler
  nexus-develop automation pause ID | resume ID | rm ID | dismiss ID
  nexus-develop automation nudge ID [TEXT]       leave a question for the person; starts nothing

environment: NEXUS_API_KEY  the key of the agent steps' endpoint, if it needs one (never stored)
exit codes: 0 done, 1 refused or failed, 2 usage, 3 the run ended but did not pass
";

const EXAMPLE: &str = r#"{
  "version": 1,
  "name": "Nightly check",
  "project": "pj_0123456789abcdef",
  "folder": "/home/me/project",
  "steps": [
    { "pull": {} },
    { "check": "ck_0123456789abcdef" },
    { "agent": {
        "prompt": "Read the newest changes and list risks, one line each.",
        "endpoint": "http://127.0.0.1:8080",
        "model": "local-model",
        "mode": "plan",
        "maxSteps": 20
    } }
  ],
  "caps": { "tokens": 200000, "seconds": 1800 },
  "every": "1d"
}
"#;

/// None = wrong usage, Some = refused with a reason.
type Fail = Option<String>;

/// Runs the command. `tty` says whether a person types into `input`. Returns the exit code.
pub fn cli(
    args: &[&str],
    data: &Path,
    input: &mut dyn BufRead,
    tty: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match command(args, data, input, tty, out) {
        Ok(code) => code,
        Err(None) => {
            let _ = write!(err, "{USAGE}");
            2
        }
        Err(Some(e)) => {
            let _ = writeln!(err, "nexus-develop: {e}");
            1
        }
    }
}

fn command(
    args: &[&str],
    data: &Path,
    input: &mut dyn BufRead,
    tty: bool,
    out: &mut dyn Write,
) -> Result<u8, Fail> {
    let as_json = args.contains(&"--json");
    let words: Vec<&str> = args.iter().copied().filter(|a| *a != "--json").collect();
    let store = Automations::new(data);
    let board = DevelopStore::new(data.join("develop")).load().ok();
    let verb = words.first().copied().ok_or(None)?;
    // SECURITY: deny by default for an agent; only these look or ask (NIST AC-6).
    if !matches!(verb, "list" | "show" | "log" | "example" | "nudge") {
        if let Some(why) = au::agent_refusal() {
            return Err(Some(why.into()));
        }
    }
    let print = |out: &mut dyn Write, all: &[Automation]| {
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&au::view(all, board.as_ref())).unwrap_or_default()
        );
    };
    match words.as_slice() {
        ["list"] | ["list", "--project", _] => {
            let all = store.list(words.get(2).copied())?;
            if as_json {
                print(out, &all);
            } else {
                for a in &all {
                    let _ = writeln!(
                        out,
                        "{}  {}  {}  {}",
                        a.id,
                        state(a),
                        plan(a),
                        a.definition.name
                    );
                }
            }
        }
        ["show", id] => {
            let a = store.get(id)?;
            if as_json {
                print(out, std::slice::from_ref(&a));
            } else {
                show(out, &a, board.as_ref());
            }
        }
        ["log", id] => {
            let a = store.get(id)?;
            if as_json {
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({ "runs": a.runs })).unwrap_or_default()
                );
            } else {
                for r in &a.runs {
                    run_text(out, r);
                }
            }
        }
        ["example"] => {
            let _ = write!(out, "{EXAMPLE}");
        }
        ["add", file] | ["update", _, file] => {
            let text = read(file, input)?;
            let id = (words[0] == "update").then(|| words[1]);
            let a = store.save(id, &text)?;
            let _ = writeln!(out, "{}", a.id);
            if !a.is_approved() {
                let _ = writeln!(
                    out,
                    "Not approved yet. Next: nexus-develop automation approve {}",
                    a.id
                );
            }
        }
        ["approve", id] => {
            let a = store.get(id)?;
            show(out, &a, board.as_ref());
            if !tty {
                return Err(Some("Approving needs a terminal, or the desktop (Develop, Agents & swarm, Automations).".into()));
            }
            let _ = write!(out, "\nApprove exactly this? Type yes: ");
            let _ = out.flush();
            let mut line = String::new();
            let _ = input.take(100).read_line(&mut line);
            if line.trim() != "yes" {
                return Err(Some("Not approved.".into()));
            }
            store.approve(id, &a.definition.sha256())?;
            let _ = writeln!(out, "Approved.");
        }
        ["run", id] => {
            let r = store.run(id, Trigger::Person, &mut http_model)?;
            if as_json {
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&r).unwrap_or_default()
                );
            } else {
                run_text(out, &r);
            }
            return Ok(if r.result == "passed" { 0 } else { 3 });
        }
        ["run-due"] => {
            let ran = store.run_due(&mut http_model)?;
            for (id, r) in &ran {
                let _ = writeln!(out, "{id}  {}", r.result);
            }
            return Ok(if ran.iter().all(|(_, r)| r.result == "passed") {
                0
            } else {
                3
            });
        }
        ["pause", id] => {
            store.pause(id, true)?;
        }
        ["resume", id] => {
            store.pause(id, false)?;
        }
        ["rm", id] => store.remove(id)?,
        ["dismiss", id] => store.dismiss(id)?,
        ["nudge", id] => store.nudge(id, "")?,
        ["nudge", id, text] => store.nudge(id, text)?,
        _ => return Err(None),
    }
    Ok(0)
}

fn read(file: &str, input: &mut dyn BufRead) -> Result<String, Fail> {
    let cap = au::MAX_TEXT + 1;
    let text = if file == "-" {
        let mut s = String::new();
        input
            .take(cap as u64)
            .read_to_string(&mut s)
            .map(|_| Some(s))
            .map_err(|_| Some("The definition could not be read.".to_string()))?
    } else {
        crate::fsutil::read_text_capped(Path::new(file), cap)
            .map_err(|_| Some("The file could not be read; 64 KiB at most.".to_string()))?
    };
    text.ok_or_else(|| Some("There is no such file.".into()))
}

fn state(a: &Automation) -> &'static str {
    match a.runs.last() {
        Some(r) if r.result == "running" => "running",
        _ if !a.is_approved() => "not approved",
        _ if a.paused => "paused",
        _ if a.question.is_some() => "asks you",
        _ => "ready",
    }
}

fn plan(a: &Automation) -> String {
    a.definition
        .every
        .as_ref()
        .map_or("by hand".into(), |e| format!("every {e}"))
}

fn show(out: &mut dyn Write, a: &Automation, board: Option<&crate::develop::Board>) {
    let _ = writeln!(out, "{}  {}  ({})", a.id, a.definition.name, state(a));
    for l in a.definition.describe(board) {
        let _ = writeln!(out, "  {l}");
    }
    if let Some(q) = &a.question {
        let _ = writeln!(out, "  Question: {}", question(&q.kind, &q.note));
    }
    let _ = writeln!(out, "  SHA-256: {}", a.definition.sha256());
}

fn question(kind: &str, note: &str) -> String {
    let text = match kind {
        "missed" => "A planned run was missed. Run it now?",
        "approval" => "A planned run was due, but this text is not approved.",
        _ => "Somebody asks for a run.",
    };
    if note.is_empty() {
        text.into()
    } else {
        format!("{text} {note}")
    }
}

fn run_text(out: &mut dyn Write, r: &Run) {
    let _ = writeln!(
        out,
        "{}  {}  started by the {}  {} s  {} tokens",
        r.id,
        r.result,
        r.trigger,
        r.ended.saturating_sub(r.at),
        r.tokens
    );
    for s in &r.steps {
        let _ = writeln!(
            out,
            "  {} {}: {}",
            if s.ok { "ok  " } else { "stop" },
            s.kind,
            s.note
        );
    }
    if let Some(s) = &r.session {
        let _ = writeln!(out, "  session {s} (nexus sessions show {s})");
    }
    for l in r.log.lines() {
        let _ = writeln!(out, "    | {l}");
    }
}
