//! File: claude-rust/core/src/terminal_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: what the desktop shows of the terminal program `nexus` (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), reached
//! through `develop.act`:
//! - SHP-8 `railGet {id?}`: the last test rails and one of them with its tests, for the "Test rail" side panel.
//! - SHP-11 `turnsHeld`, `turnsDrop {id}`, `turnsResend {id}`: the turns that were on their way when a program died, and
//!   the person's two answers to them.
//!
//! Inputs: window payloads (untrusted) and the state files in the NEXUS data folder (written by `nexus`, read again as
//! untrusted: size-capped and shape-checked by crate::rail). Outputs: `{ok, value}` envelopes.
//!
//! Security controls:
//! - Person only; a model that acts through the window is refused (NIST AC-3, AC-6): test output is not for it unless
//!   the person hands it over.
//! - Fixed folder, ids checked before they become a file name (CWE-22); fixed error texts (CWE-209).
//! - Going on with a `nexus` session calls a model and may change files, so it asks in the native dialog first, with the
//!   default Cancel (CWE-862, NIST AC-3), and is written to the activity log (NIST AU-2). The program is started without
//!   a shell and without a terminal, so every question of that run is answered no and no command runs. Its key comes
//!   from this app's environment, never from the window (CWE-214).
//! - At most [`MAX_ROWS`] tests per answer (CWE-400).
//! - There is no way to start a rail from here: a test command is started in the person's own terminal.
//!
//! Dependencies: crate::{rail, turn_journal, agent_cli (saved sessions), coord, approvals}.

use super::*;
use crate::agent_cli::{is_session_id, SessionStore};
use crate::coord::CoordStore;
use crate::describe::ApprovalRequest;
use crate::develop::{self, Actor, DevelopStore};
use crate::rail::RailStore;
use crate::turn_journal::TurnStore;

/// Tests per answer; what is not "passed" goes first.
const MAX_ROWS: usize = 500;

/// A refusal the window shows as it is.
fn bad_request(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

impl Bridge {
    /// The side actions of the terminal program (person only).
    pub(super) async fn develop_terminal(
        &self,
        action: &str,
        actor: Actor,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: deny by default for a model, whatever the action (NIST AC-6).
        if actor == Actor::Model {
            return Ok(bad_request("Only the person can do that."));
        }
        let data = self
            .deps
            .develop_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let id = match field(p, "id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.len() <= 64 => Some(s.clone()),
            Some(_) => return Ok(bad_request("Not an id.")),
        };
        if action == "turnsResend" {
            return self.turns_resend(data, id.unwrap_or_default()).await;
        }
        let action = action.to_string();
        let r = blocking(move || {
            Ok(match action.as_str() {
                "railGet" => rail_get(&RailStore::new(&data), id.as_deref()),
                "turnsHeld" => Ok(turns_held(&data)),
                "turnsDrop" => TurnStore::new(&data)
                    .drop_held(id.as_deref().unwrap_or(""))
                    .map(|n| json!({ "dropped": n })),
                _ => Err("Unknown action.".to_string()),
            })
        })
        .await?;
        Ok(match r {
            Ok(v) => json!({ "ok": true, "value": v }),
            Err(e) => bad_request(e),
        })
    }
}

impl Bridge {
    /// `turnsResend {id}`: the person's yes to send a held turn again. A background thread gets its messages back; a
    /// `nexus` session goes on in a new `nexus sessions resend` process after the native dialog.
    async fn turns_resend(
        &self,
        data: std::path::PathBuf,
        id: String,
    ) -> Result<Value, BridgeError> {
        let d = data.clone();
        let found = blocking(move || {
            let turns = TurnStore::new(&d);
            Ok(turns.find(&id).and_then(|held| {
                let key = held[0].key.clone();
                if is_session_id(&key) {
                    let (m, _) = SessionStore::new(d.join("cli").join("sessions")).load(&key)?;
                    return Ok((key, held, Some(m)));
                }
                turns.resend_to_thread(&CoordStore::new(d.join("develop")), &key)?;
                Ok((key, held, None))
            }))
        })
        .await?;
        let (key, held, meta) = match found {
            Ok(x) => x,
            Err(e) => return Ok(bad_request(e)),
        };
        let Some(m) = meta else {
            return Ok(json!({ "ok": true, "value": { "resent": held.len(), "thread": key } }));
        };
        let Some(bin) = super::fast_bridge::find_program("nexus", self.bundled_bin()) else {
            return Ok(bad_request(format!(
                "The nexus program was not found. In a terminal: nexus sessions resend {key}"
            )));
        };
        let line = |s: &str| crate::describe::quote(s, crate::describe::FULL);
        let mut detail = vec![
            format!(
                "Task: {}",
                line(&develop::tail_text(m.task.as_bytes(), 1_000))
            ),
            format!("Folder: {}", line(&m.root)),
            format!("Model: {} at {}", line(&m.model), line(&m.endpoint)),
            format!("Mode: {}", line(&m.mode)),
        ];
        for e in &held {
            let how = if e.uncertain() {
                "May have gone out already"
            } else {
                "Not sent"
            };
            detail.push(format!("{how}: {}", line(&e.describe())));
        }
        if m.mode == "auto-edit" {
            detail.push("It changes files in the folder without asking.".into());
        }
        if !m.check.is_empty() {
            detail.push(format!("Its check runs: {}", line(&m.check.join(" "))));
        }
        detail.push("It runs without a terminal: every question is answered no, and no command of the model runs.".into());
        let req = ApprovalRequest {
            action: "develop.turnsResend".into(),
            target: key.clone(),
            title: "Send this turn again and go on with the run?".into(),
            detail,
            body: json!({ "session": key, "turns": held.iter().map(|e| e.id.clone()).collect::<Vec<_>>() }),
            allow_label: Some("Send again".into()),
        };
        // SECURITY: deny by default; only the person's click in the native dialog goes on (CWE-862, NIST AC-3).
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was sent."));
        }
        // SECURITY: fixed program and argument list, no shell (CWE-78). The program checks the journal again under its
        // lock, so a turn that was decided meanwhile is not sent (CWE-367).
        let mut cmd = tokio::process::Command::new(bin);
        // No console window beside the desktop.
        #[cfg(windows)]
        cmd.creation_flags(crate::spawn::background_service_creation_flags());
        let child = cmd
            .args(["sessions", "resend", &key])
            .arg(format!("--nexus-data-dir={}", data.display()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match child {
            Ok(mut c) => {
                // Only so that the system can forget the finished process; its result is in the session.
                tokio::spawn(async move { c.wait().await });
                Ok(json!({ "ok": true, "value": { "resent": held.len(), "session": key } }))
            }
            Err(_) => Ok(bad_request(
                "The nexus program did not start. Nothing was sent.",
            )),
        }
    }
}

/// Everything held, each with a title the person knows: the session's task or the thread's name.
fn turns_held(data: &std::path::Path) -> Value {
    let held = TurnStore::new(data).held();
    let sessions = SessionStore::new(data.join("cli").join("sessions"));
    let board = held
        .iter()
        .any(|e| !is_session_id(&e.key))
        .then(|| DevelopStore::new(data.join("develop")).load().ok())
        .flatten();
    let rows: Vec<Value> = held
        .iter()
        .map(|e| {
            let title = if is_session_id(&e.key) {
                sessions
                    .load(&e.key)
                    .map(|(m, _)| m.task)
                    .unwrap_or_default()
            } else {
                let t = board
                    .as_ref()
                    .and_then(|b| b.threads.iter().find(|t| t.id == e.key));
                t.map(|t| t.title.clone()).unwrap_or_default()
            };
            let mut v = e.to_json();
            v["title"] = json!(crate::rail::clean(&title.replace('\n', " "), 120));
            v["what"] = json!(e.describe());
            v
        })
        .collect();
    json!({ "held": rows })
}

/// The run list, and the run `id` (default: the newest) with its most telling tests.
fn rail_get(store: &RailStore, id: Option<&str>) -> Result<Value, String> {
    let runs = store.list();
    let run = match id.map(str::to_string).or_else(|| {
        runs.first()
            .and_then(|v| v["id"].as_str().map(str::to_string))
    }) {
        None => Value::Null,
        Some(id) => {
            let mut v = store.load(&id)?;
            if let Some(tests) = v["tests"].as_array_mut().filter(|t| t.len() > MAX_ROWS) {
                tests.sort_by_key(|t| t["state"] == "passed"); // stable: the order inside each half stays
                let cut: u64 = tests
                    .drain(MAX_ROWS..)
                    .map(|t| t["count"].as_u64().unwrap_or(1))
                    .sum();
                v["testsLeftOut"] =
                    json!(v["testsLeftOut"].as_u64().unwrap_or(0).saturating_add(cut));
            }
            v
        }
    };
    Ok(json!({ "runs": runs, "run": run }))
}
