//! File: claude-rust/core/src/mind_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of what NEXUS remembers about work (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md). `develop.act`
//! actions, each with `workspaceId` (an attached folder):
//! - SHP-5 (crate::repo_notes): `notesList`, `notesRead {name}`, `notesSave {name, text, base?}`,
//!   `notesDelete {name, base}`, `notesSearch {query}`, `notesSettings {on, indexChars?, recallChars?}`,
//!   `notesPreview {message}`, `notesForTurn {message}` (the block for a message that is about to be sent, or ""),
//!   `notesPropose {answer, threadId?}` (the NOTE blocks of an answer), `notesAccept {id}`, `notesReject {id}`.
//! - SHP-6 (crate::review_notes), each also with `threadId`: `reviewList`, `reviewAdd {path, line?, side?, quote?, text}`,
//!   `reviewEdit {n, text}`, `reviewRemove {n}`, `reviewSend {state: idle | busy | asking, all?, heldOnly?}` (value:
//!   `{how: send | hold | copy, prompt}`), `reviewWithdraw`, `reviewClear {all?}`.
//! - SHP-16 (crate::traces), without a folder unless it is named: `tracesList {query?}`, `tracesFile {workspaceId, path}`,
//!   `tracesShow {id}`, `tracesDays`, `tracesExport`, `tracesIndex`, `tracesSource {source, on}` (on asks in the native
//!   dialog), `tracesDelete {id? | all}`.
//! - SHP-25 (crate::dream): `dreamGet {projectId}`, `dreamSet {projectId, daily?, minute?, endpoint?, model?, budget?}`,
//!   `dreamRun {projectId, hours?}`, `dreamDue`.
//!
//! Security controls:
//! - A review never goes to a chat that waits for the person: the store looks itself, whatever the window says (NIST AC-3).
//! - A model gets one action, `notesPropose`, and that only fills a list that waits for the person (NIST AC-6,
//!   CWE-862, OWASP LLM06).
//! - The window names a folder that the person attached, by its id, never a path (CWE-22, CWE-639).
//! - A save or delete names the version that the person saw, so it never writes over a newer text (CWE-367).
//! - Changes go to the hash-chained activity log with the note's name only (NIST AU-2, CWE-532).
//!
//! Dependencies: crate::{repo_notes, review_notes, traces, dream, develop}.

use super::*;
use crate::develop::Actor;
use crate::dream::{Dreams, Plan};
use crate::repo_notes::{is_note_name, notes_in_answer, Notes, AGENT_HINT, MAX_LIMIT};
use crate::review_notes::{waits_for_person, Agent, Reviews, Side, Status};
use crate::traces::{is_key, Source, Traces};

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
        if action.starts_with("dream") {
            let (what, p2, dir) = (action.to_string(), p.clone(), self.deps.develop_dir.clone());
            let r = blocking(move || Ok(dream(&what, &Dreams::new(&dir), &p2))).await?;
            return Ok(r.map_or_else(bad, |v| json!({ "ok": true, "value": v })));
        }
        if action.starts_with("traces") {
            return self.traces_act(action, p).await;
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
        let dev = self.deps.develop_dir.clone();
        let r = blocking(move || {
            Ok(if what.starts_with("review") {
                review(&what, &dev, &folder, &p2)
            } else {
                notes(&what, &data, &folder, &p2)
            })
        })
        .await?;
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

    /// The index of sessions (SHP-16).
    ///
    /// SECURITY: reading the files of another program begins with a yes in the native dialog, so that a script in the
    /// window cannot switch it on (NIST AC-3, CWE-862). A file is asked for by the id of an attached folder.
    async fn traces_act(&self, action: &str, p: &Value) -> Result<Value, BridgeError> {
        let folder = if action == "tracesFile" {
            match self.workspace_of(&json!({ "id": text(p, "workspaceId") })) {
                Ok(w) => w.root,
                Err(v) => return Ok(v),
            }
        } else {
            PathBuf::new()
        };
        let on = field(p, "on").and_then(Value::as_bool);
        let mut target = String::new();
        if action == "tracesSource" {
            let (Some(source), Some(on)) = (Source::parse(&text(p, "source")), on) else {
                return Ok(bad(
                    "source is claude-code or codex, and on is true or false.",
                ));
            };
            target = format!("{} {}", source.as_str(), if on { "on" } else { "off" });
            if on {
                let req = ApprovalRequest {
                    action: "develop.tracesSource".into(),
                    target: source.as_str().into(),
                    title: "Read the sessions of another program?".into(),
                    detail: vec![
                        format!("Program: {}", source.as_str()),
                        "NEXUS reads its session files on this computer and keeps a searchable copy of the messages, with known keys and passwords masked.".into(),
                        "Nothing is sent anywhere. Switching it off deletes the copy.".into(),
                    ],
                    body: json!({ "source": source.as_str() }),
                    allow_label: Some("Read them".into()),
                };
                let answer = self.deps.approvals.request(&req).await?;
                if answer.decision != Decision::Allowed {
                    let no = declined(answer.decision, "Nothing was read.");
                    self.traces_audit(action, target, &no).await;
                    return Ok(no);
                }
            }
        }
        if action == "tracesDelete" {
            // SECURITY: only a well-formed key reaches the log (CWE-117).
            let id = text(p, "id");
            target = if is_key(&id) { id } else { "all".into() };
        }
        let data = self
            .deps
            .develop_dir
            .parent()
            .unwrap_or(&self.deps.develop_dir)
            .to_path_buf();
        let (what, p2) = (action.to_string(), p.clone());
        let r = blocking(move || Ok(traces(&what, &Traces::open(&data), &folder, &p2))).await?;
        let r = r.map_or_else(bad, |v| json!({ "ok": true, "value": v }));
        if matches!(action, "tracesSource" | "tracesDelete") {
            self.traces_audit(action, target, &r).await;
        }
        Ok(r)
    }

    /// Writes what happened to the activity log, without titles or text (NIST AU-2, CWE-532).
    async fn traces_audit(&self, action: &str, target: String, r: &Value) {
        let decision = match (r["ok"] == true, r["declined"] == true) {
            (true, _) => "allowed",
            (_, true) => "declined",
            _ => "failed",
        };
        self.audit(NewAuditEntry {
            action: format!("develop.{action}"),
            target,
            decision: decision.into(),
            detail: String::new(),
            digest: NO_DIGEST.into(),
        })
        .await;
    }
}

/// The work of one action of the consolidation (SHP-25). crate::dream checks every value.
fn dream(action: &str, d: &Dreams, p: &Value) -> Result<Value, String> {
    let project = text(p, "projectId");
    let number = |name: &str, was: u64| match field(p, name) {
        None | Some(Value::Null) => Ok(was),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("{name} must be a number.")),
    };
    Ok(match action {
        "dreamGet" => json!(d.get(&project)?),
        "dreamSet" => {
            let was = d.get(&project)?;
            let minute = u16::try_from(number("minute", was.minute.into())?)
                .map_err(|_| "The time is a minute of the day, 0 to 1439.")?;
            let string = |name: &str, was: &str| match field(p, name) {
                Some(Value::String(s)) => s.trim().to_string(),
                _ => was.to_string(),
            };
            let new = Plan {
                daily: field(p, "daily")
                    .and_then(Value::as_bool)
                    .unwrap_or(was.daily),
                minute,
                endpoint: string("endpoint", &was.endpoint),
                model: string("model", &was.model),
                budget: string("budget", &was.budget),
                last_at: was.last_at,
            };
            json!(d.set(&project, new)?)
        }
        "dreamRun" => d.run(&project, number("hours", 24)?)?,
        "dreamDue" => {
            let ran = d.run_due()?;
            let why: Vec<&String> = ran.iter().filter_map(|(_, r)| r.as_ref().err()).collect();
            json!({ "ran": ran.len(), "failed": why })
        }
        _ => return Err("Unknown action.".into()),
    })
}

/// The work of one action on the index of sessions.
fn traces(action: &str, t: &Traces, folder: &std::path::Path, p: &Value) -> Result<Value, String> {
    let id = text(p, "id");
    Ok(match action {
        "tracesList" => {
            json!({ "sources": t.sources()?, "hits": t.search(&text(p, "query")) })
        }
        "tracesFile" => json!({ "hits": t.file(folder, &text(p, "path"))? }),
        "tracesShow" => json!(t.get(&id)?),
        "tracesDays" => json!({ "days": t.days() }),
        "tracesExport" => {
            json!({ "text": serde_json::to_string_pretty(&t.export()).map_err(|e| e.to_string())? })
        }
        "tracesIndex" => t.index()?,
        "tracesSource" => {
            let source = Source::parse(&text(p, "source")).ok_or("Unknown source.")?;
            t.set_source(source, field(p, "on") == Some(&Value::Bool(true)))?;
            t.sources()?
        }
        "tracesDelete" if field(p, "all") == Some(&Value::Bool(true)) => {
            json!({ "deleted": t.delete_all()? })
        }
        "tracesDelete" => {
            t.delete(&id)?;
            json!({ "deleted": 1 })
        }
        _ => return Err("Unknown action.".into()),
    })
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

/// The work of one review action (SHP-6).
fn review(
    action: &str,
    dev: &std::path::Path,
    folder: &std::path::Path,
    p: &Value,
) -> Result<Value, String> {
    let thread = text(p, "threadId");
    let r = Reviews::open(dev, folder, &thread)?;
    let flag = |name: &str| field(p, name).and_then(Value::as_bool) == Some(true);
    let number = |name: &str| match field(p, name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("{name} must be a number.")),
    };
    let n = || number("n")?.ok_or_else(|| String::from("n must be a number."));
    let mut out = json!({});
    match action {
        "reviewList" => {}
        "reviewAdd" => {
            let side = match text(p, "side").as_str() {
                "" | "new" => Side::New,
                "old" => Side::Old,
                _ => return Err("side must be new or old.".into()),
            };
            let (path, quote, note) = (text(p, "path"), text(p, "quote"), text(p, "text"));
            r.add(&path, number("line")?, side, &quote, &note)?;
        }
        "reviewEdit" => r.edit(n()?, &text(p, "text"))?,
        "reviewRemove" => r.remove(n()?)?,
        "reviewSend" => {
            let said = match text(p, "state").as_str() {
                "idle" => Agent::Idle,
                "busy" => Agent::Busy,
                "asking" => Agent::Asking,
                _ => return Err("state must be idle, busy or asking.".into()),
            };
            // SECURITY: the window can only make it stricter (NIST AC-3).
            let agent = if waits_for_person(dev, &thread) {
                Agent::Asking
            } else {
                said
            };
            let (how, prompt) = r.send(agent, flag("all"), flag("heldOnly"))?;
            out = json!({ "how": how, "prompt": prompt });
        }
        "reviewWithdraw" => r.withdraw()?,
        "reviewClear" => r.clear(flag("all"))?,
        _ => return Err("Unknown action.".into()),
    }
    let now = r.load()?;
    out["fresh"] = json!(now
        .notes
        .iter()
        .filter(|x| x.status != Status::Sent)
        .count());
    out["notes"] = json!(now.notes);
    out["held"] = json!(now.held);
    Ok(out)
}
