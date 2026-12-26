//! File: claude-rust/core/src/mind_cli.rs
//!
//! Purpose: the terminal face of what NEXUS remembers about work (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md):
//! `nexus memory ...` for the notes of a repository (SHP-5, crate::repo_notes).
//!
//! Inputs: arguments, files and standard input of the person; notes that a model proposed (untrusted text).
//! Outputs: text or JSON; exit codes 0 done, 1 refused or failed, 2 usage.
//!
//! Security controls:
//! - Unknown options are refused (CWE-20). Text is cleaned before it reaches the terminal (CWE-150).
//! - A program that an agent run started may read and propose. Saving, deleting, accepting and switching are the
//!   person's (NIST AC-6, OWASP LLM06); crate::rail::AGENT_ENV marks such a program. This stops honest agents, not a
//!   hostile program with the person's rights.
//! - Input is read up to a cap (CWE-400).
//!
//! Dependencies: crate::{repo_notes, trees_cli and guards_cli (shared helpers)}; no new crates.

use std::io::{Read, Write};
use std::path::Path;

use serde_json::json;

use crate::agent_cli::terminal_safe;
use crate::guards_cli::{usage_err, Args, Stop};
use crate::repo_notes::{Notes, Settings, MAX_LIMIT, MAX_NOTE_BYTES};
use crate::trees_cli::{confirm, finish, folder_arg, person_only, say, wants_help};

/// Help text of `nexus memory`.
pub const MEMORY_USAGE: &str = "nexus memory: notes about this repository, shared by all its worktrees (SHP-5)\n\
    \n\
    usage:\n\
    \x20 nexus memory list      [--json]             the notes, and whether agents get them\n\
    \x20 nexus memory show      NAME [--json]        one note\n\
    \x20 nexus memory save      NAME [FILE | -] [--replace]   a new note from a file or standard input\n\
    \x20 nexus memory delete    NAME [--yes]         asks for the word delete\n\
    \x20 nexus memory search    WORDS [--json]       notes with these words\n\
    \x20 nexus memory use       on | off [--index-chars N] [--recall-chars N]   notes in agent prompts (default: off)\n\
    \x20 nexus memory preview   MESSAGE [--json]     what a prompt with this message would get\n\
    \x20 nexus memory proposals [--json]             notes that agents proposed\n\
    \x20 nexus memory accept    ID                   make a proposal a note\n\
    \x20 nexus memory reject    ID                   drop a proposal\n\
    \x20 nexus memory propose   NAME [FILE | -]      put a note on the list, for agents\n\
    \n\
    NAME is MEMORY.md, which goes into every prompt first, or a lower-case name such as build-steps.md, which goes in when\n\
    it fits the message. Both have a limit of their own (0..20000 characters). --folder DIR names another checkout. Notes\n\
    are Markdown files; `list` prints their folder. A note with a password or key in it is refused.\n";

/// Longest input that is read; one byte more than a note may have, so that a too long one is refused, not cut.
const MAX_READ: u64 = MAX_NOTE_BYTES as u64 + 1;

fn json_line(out: &mut dyn Write, v: &impl serde::Serialize) {
    // JSON escapes control characters, so it is safe for a terminal.
    let _ = writeln!(out, "{}", serde_json::to_string(v).unwrap_or_default());
}

/// The text of `FILE`, or of standard input for `-` or nothing. Capped (CWE-400).
fn input(file: Option<&String>) -> Result<String, Stop> {
    let mut b = Vec::new();
    let r = match file.map(String::as_str) {
        None | Some("-") => std::io::stdin().lock().take(MAX_READ).read_to_end(&mut b),
        Some(f) => std::fs::File::open(f).and_then(|f| f.take(MAX_READ).read_to_end(&mut b)),
    };
    r.map_err(|_| Stop::Refused("that file could not be read".into()))?;
    String::from_utf8(b).map_err(|_| Stop::Refused("that is not UTF-8 text".into()))
}

/// `nexus memory ...`. `data_dir` is the NEXUS data folder.
pub fn memory_run(more: &[&str], data_dir: &Path, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    if wants_help(more) {
        let _ = out.write_all(MEMORY_USAGE.as_bytes());
        return 0;
    }
    let r = memory(more, data_dir, out, err);
    finish("nexus memory", MEMORY_USAGE, r, err)
}

fn memory(
    more: &[&str],
    data_dir: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), Stop> {
    let Some((sub, more)) = more.split_first() else {
        return Err(usage_err("say what to do".into()));
    };
    let a = Args::parse(
        more,
        &["--folder", "--index-chars", "--recall-chars"],
        &["--json", "--yes", "--replace"],
    )
    .map_err(usage_err)?;
    let most = match *sub {
        "list" | "proposals" => 0,
        "save" | "propose" => 2,
        "search" | "preview" => usize::MAX,
        _ => 1,
    };
    if a.rest.len() > most {
        return Err(usage_err(format!("too many words after {sub}")));
    }
    let one = || {
        a.rest
            .first()
            .cloned()
            .ok_or_else(|| usage_err(format!("{sub} needs a name, an id or words")))
    };
    let as_json = a.has("--json");
    // SECURITY: refused before anything is opened (NIST AC-6).
    if matches!(*sub, "save" | "delete" | "use" | "accept" | "reject") {
        person_only()?;
    }
    let n = Notes::open(data_dir, &folder_arg(&a)?).map_err(Stop::Refused)?;
    let refused = Stop::Refused;
    match *sub {
        "list" => {
            let (list, s) = (n.list().map_err(refused)?, n.settings());
            let waiting = n.proposals().len();
            if as_json {
                json_line(
                    out,
                    &json!({ "folder": n.folder(), "notes": list, "settings": s, "proposals": waiting }),
                );
                return Ok(());
            }
            for i in &list {
                say(
                    out,
                    &format!("{}  {}  ({} bytes)", i.name, i.title, i.bytes),
                );
            }
            if list.is_empty() {
                say(out, "No notes yet.");
            }
            say(out, &format!("Folder: {}", n.folder().display()));
            say(out, &used(&s));
            if waiting > 0 {
                say(
                    out,
                    &format!("{waiting} proposed note(s) wait for you: nexus memory proposals"),
                );
            }
        }
        "show" => {
            let note = n.read(&one()?).map_err(refused)?;
            if as_json {
                json_line(out, &note);
            } else {
                say(out, &note.text);
            }
        }
        "save" => {
            let name = one()?;
            let base = match n.read(&name) {
                Ok(_) if !a.has("--replace") => {
                    return Err(Stop::Refused(format!(
                        "{name} exists. Pass --replace to write over it"
                    )))
                }
                Ok(old) => old.version,
                // No such note yet, or not a readable one; save says which.
                Err(_) => String::new(),
            };
            let saved = n
                .save(&name, &input(a.rest.get(1))?, &base)
                .map_err(refused)?;
            say(
                out,
                &format!("Saved {} ({} bytes).", saved.name, saved.bytes),
            );
        }
        "delete" => {
            let note = n.read(&one()?).map_err(refused)?;
            confirm(a.has("--yes"), "delete", err)?;
            n.delete(&note.name, &note.version).map_err(refused)?;
            say(out, &format!("Deleted {}.", note.name));
        }
        "search" => {
            one()?;
            let hits = n.search(&a.rest.join(" ")).map_err(refused)?;
            if as_json {
                json_line(out, &hits);
                return Ok(());
            }
            for h in &hits {
                say(out, &format!("{}: {}", h.name, h.line));
            }
            if hits.is_empty() {
                say(out, "No note has these words.");
            }
        }
        "use" => {
            let on = match one()?.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(usage_err("use takes on or off".into())),
            };
            let old = n.settings();
            let limit = |name: &str, was: usize| {
                a.number(name, was as u64, 0, MAX_LIMIT as u64)
                    .map(|v| v as usize)
                    .map_err(usage_err)
            };
            let (index, recall) = (
                limit("--index-chars", old.index_chars)?,
                limit("--recall-chars", old.recall_chars)?,
            );
            say(out, &used(&n.set(on, index, recall).map_err(refused)?));
        }
        "preview" => {
            one()?;
            let s = n.settings();
            let p = n
                .preview(&a.rest.join(" "), s.index_chars, s.recall_chars)
                .map_err(refused)?;
            if as_json {
                json_line(out, &json!({ "on": s.on, "prompt": p }));
                return Ok(());
            }
            say(
                out,
                if p.text.is_empty() {
                    "No note fits."
                } else {
                    &p.text
                },
            );
            say(out, &used(&s));
        }
        "proposals" => {
            let list = n.proposals();
            if as_json {
                json_line(out, &list);
                return Ok(());
            }
            for p in &list {
                let what = if p.base.is_empty() {
                    "new note"
                } else {
                    "replaces the note"
                };
                say(
                    out,
                    &format!("{}  {} ({what}, from {})\n{}\n", p.id, p.name, p.by, p.text),
                );
            }
            if list.is_empty() {
                say(out, "No proposed notes.");
            } else {
                say(out, "nexus memory accept ID, or nexus memory reject ID");
            }
        }
        "accept" => {
            let saved = n.accept(&one()?).map_err(refused)?;
            say(out, &format!("Saved {}.", saved.name));
        }
        "reject" => {
            n.reject(&one()?).map_err(refused)?;
            say(out, "Declined.");
        }
        "propose" => {
            let p = n
                .propose(&one()?, &input(a.rest.get(1))?, "nexus")
                .map_err(refused)?;
            say(out, &format!("{} waits for the person ({}).", p.name, p.id));
        }
        _ => return Err(usage_err(format!("unknown command {}", terminal_safe(sub)))),
    }
    Ok(())
}

/// One line about the switch.
fn used(s: &Settings) -> String {
    if s.on {
        format!(
            "Agents get these notes: up to {} characters of MEMORY.md and {} of notes that fit the message.",
            s.index_chars, s.recall_chars
        )
    } else {
        "Agents do not get these notes. Switch it on with: nexus memory use on".into()
    }
}
