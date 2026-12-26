//! File: claude-rust/core/src/mind_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of what NEXUS remembers about work (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md). `develop.act`
//! actions, each with `workspaceId` (an attached folder):
//! - SHP-5 (crate::repo_notes): `notesList`, `notesRead {name}`, `notesSave {name, text, base?}`,
//!   `notesDelete {name, base}`, `notesSearch {query}`, `notesSettings {on, indexChars?, recallChars?}`,
//!   `notesPreview {message}`, `notesForTurn {message}` (the block for a message that is about to be sent, or ""),
//!   `notesPropose {answer, threadId?}` (the NOTE blocks of an answer), `notesAccept {id}`, `notesReject {id}`.
//!
//! Security controls:
//! - A model gets one action, `notesPropose`, and that only fills a list that waits for the person (NIST AC-6,
//!   CWE-862, OWASP LLM06).
//! - The window names a folder that the person attached, by its id, never a path (CWE-22, CWE-639).
//! - A save or delete names the version that the person saw, so it never writes over a newer text (CWE-367).
//! - Changes go to the hash-chained activity log with the note's name only (NIST AU-2, CWE-532).
//!
//! Dependencies: crate::{repo_notes, develop}.

use super::*;
use crate::develop::Actor;
use crate::repo_notes::{is_note_name, notes_in_answer, Notes, AGENT_HINT, MAX_LIMIT};

/// Longest answer that is searched for NOTE blocks.
const MAX_ANSWER: usize = 1024 * 1024;

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

/// A text field; "" when it is missing or not text.
fn text(p: &Value, name: &str) -> String {
    field(p, name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// A character limit; `was` when it is missing.
fn limit(p: &Value, name: &str, was: usize) -> Result<usize, String> {
    match field(p, name) {
        None | Some(Value::Null) => Ok(was),
        Some(v) => v
            .as_u64()
            .map(|n| n as usize)
            .filter(|n| *n <= MAX_LIMIT)
            .ok_or_else(|| format!("A limit is 0 to {MAX_LIMIT} characters.")),
    }
}

impl Bridge {
    /// Routes the actions (module header).
    pub(super) async fn develop_mind(
        &self,
        action: &str,
        actor: Actor,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: deny a model before anything is read (NIST AC-6).
        if actor == Actor::Model && action != "notesPropose" {
            return Ok(bad("Only the person can do that."));
        }
        let folder = match self.workspace_of(&json!({ "id": text(p, "workspaceId") })) {
            Ok(w) => w.root,
            Err(v) => return Ok(v),
        };
        let data = self
            .deps
            .develop_dir
            .parent()
            .unwrap_or(&self.deps.develop_dir)
            .to_path_buf();
        let (what, p2) = (action.to_string(), p.clone());
        let r = blocking(move || Ok(notes(&what, &data, &folder, &p2))).await?;
        let r = r.map_or_else(bad, |v| json!({ "ok": true, "value": v }));
        if matches!(
            action,
            "notesSave" | "notesDelete" | "notesSettings" | "notesAccept" | "notesReject"
        ) {
            let name = text(p, "name");
            let target = match action {
                // SECURITY: only a well-formed name or id reaches the log (CWE-117).
                _ if is_note_name(&name) => name,
                "notesSettings" => String::from(if r["value"]["on"] == true {
                    "on"
                } else {
                    "off"
                }),
                _ => text(p, "id")
                    .chars()
                    .filter(char::is_ascii_hexdigit)
                    .take(32)
                    .collect(),
            };
            self.audit(NewAuditEntry {
                action: format!("develop.{action}"),
                target,
                decision: if r["ok"] == true { "allowed" } else { "failed" }.into(),
                detail: String::new(),
                digest: NO_DIGEST.into(),
            })
            .await;
        }
        Ok(r)
    }
}

/// The work of one action, off the window's thread.
fn notes(
    action: &str,
    data: &std::path::Path,
    folder: &std::path::Path,
    p: &Value,
) -> Result<Value, String> {
    let n = match Notes::open(data, folder) {
        Ok(n) => n,
        // A folder without git has no notes; a message that is sent from it is no error.
        Err(_) if matches!(action, "notesForTurn" | "notesPropose") => {
            return Ok(json!({ "text": "", "proposed": 0, "left": [] }))
        }
        Err(e) => return Err(e),
    };
    let (name, base, message) = (text(p, "name"), text(p, "base"), text(p, "message"));
    Ok(match action {
        "notesList" => {
            json!({ "folder": n.folder(), "notes": n.list()?, "settings": n.settings(), "proposals": n.proposals() })
        }
        "notesRead" => json!(n.read(&name)?),
        "notesSave" => json!(n.save(&name, &text(p, "text"), &base)?),
        "notesDelete" => {
            n.delete(&name, &base)?;
            json!({})
        }
        "notesSearch" => json!({ "hits": n.search(&text(p, "query"))? }),
        "notesSettings" => {
            let on = field(p, "on")
                .and_then(Value::as_bool)
                .ok_or("on must be true or false.")?;
            let s = n.settings();
            let (index, recall) = (
                limit(p, "indexChars", s.index_chars)?,
                limit(p, "recallChars", s.recall_chars)?,
            );
            json!(n.set(on, index, recall)?)
        }
        "notesPreview" => {
            let s = n.settings();
            json!(n.preview(&message, s.index_chars, s.recall_chars)?)
        }
        "notesForTurn" => match n.for_prompt(&message)? {
            Some(b) => {
                json!({ "text": format!("{}\n{}", b.text, AGENT_HINT.trim()).trim(), "indexChars": b.index_chars,
                    "recallChars": b.recall_chars, "recalled": b.recalled })
            }
            None => json!({ "text": "" }),
        },
        "notesPropose" => {
            let answer = text(p, "answer");
            if answer.len() > MAX_ANSWER {
                return Err("That answer is too long.".into());
            }
            let (by, mut done, mut left) = (text(p, "threadId"), 0, vec![]);
            // While the person has notes off, an answer that shows a NOTE block is just text.
            if n.settings().on {
                for (name, body) in notes_in_answer(&answer) {
                    match n.propose(&name, &body, &by) {
                        Ok(_) => done += 1,
                        Err(e) => left.push(e),
                    }
                }
            }
            json!({ "proposed": done, "left": left })
        }
        "notesAccept" => json!(n.accept(&text(p, "id"))?),
        "notesReject" => {
            n.reject(&text(p, "id"))?;
            json!({})
        }
        _ => return Err("Unknown action.".into()),
    })
}
