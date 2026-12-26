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
            Some(Value::String(s)) if s.len() <= 200 => Some(s.clone()),
            Some(_) => return Ok(bad_request("Not an id.")),
        };
        if action == "turnsResend" {
            return self.turns_resend(data, id.unwrap_or_default(), None).await;
        }
        if action == "turnsSwitch" {
            let to = match SwitchTo::parse(p) {
                Ok(t) => t,
                Err(e) => return Ok(bad_request(e)),
            };
            return self
                .turns_resend(data, id.unwrap_or_default(), Some(to))
                .await;
        }
        let action = action.to_string();
        let all = field(p, "all").and_then(Value::as_bool).unwrap_or(false);
        let secs = field(p, "secs").and_then(Value::as_u64);
        let r = blocking(move || {
            Ok(match action.as_str() {
                "railGet" => rail_get(&RailStore::new(&data), id.as_deref()),
                "turnsHeld" => Ok(turns_held(&data)),
                // SHP-19: the list over all projects; its answers are the stores' own actions.
                "needsYou" => Ok(crate::needs_you::list(&data, None, all)),
                "needsYouSnooze" => {
                    crate::needs_you::snooze(&data, id.as_deref().unwrap_or(""), secs)
                        .map(|()| json!({ "snoozed": id }))
                }
                "needsYouWake" => crate::needs_you::wake(&data, id.as_deref().unwrap_or(""))
                    .map(|()| json!({ "awake": id })),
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

/// SHP-15: where a run goes on after its provider's usage limit.
#[derive(Clone, Debug, PartialEq)]
struct SwitchTo {
    endpoint: String,
    model: String,
    /// Name of the environment variable with the key of the new endpoint; empty = no key.
    key_env: String,
}

impl SwitchTo {
    /// Checks `{endpoint, model, keyEnv}` (untrusted, from the window).
    ///
    /// SECURITY: sizes and characters here, the address rule (https, or http on this computer; CWE-319) with the same
    /// function the program uses, before the person is asked.
    fn parse(p: &Value) -> Result<Self, String> {
        let text = |k: &str, max: usize| -> Result<String, String> {
            match field(p, k) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(s)) if s.len() <= max && !s.chars().any(char::is_control) => {
                    Ok(s.trim().to_string())
                }
                Some(_) => Err(format!("{k} is not usable.")),
            }
        };
        let to = Self {
            endpoint: text("endpoint", 500)?,
            model: text("model", 200)?,
            key_env: text("keyEnv", 64)?,
        };
        if to.endpoint.is_empty() || to.model.is_empty() {
            return Err("Name the endpoint and the model to go on with.".into());
        }
        if to.endpoint.contains('@') {
            // SECURITY: no name or password inside the address: it would be shown, saved and logged (CWE-522).
            return Err("The endpoint must not contain a name or password.".into());
        }
        if !to.key_env.is_empty() && !crate::usage_limit::is_env_name(&to.key_env) {
            return Err("The key is named by an environment variable (A-Z, 0-9 and _).".into());
        }
        Ok(to)
    }
}

impl Bridge {
    /// `turnsResend {id}`: the person's yes to send a held turn again. A background thread gets its messages back; a
    /// `nexus` session goes on in a new `nexus sessions resend` process after the native dialog.
    ///
    /// `turnsSwitch {id, endpoint, model, keyEnv}` (SHP-15) is the same with `to`: `nexus sessions switch`, only for a
    /// session whose held turns were all refused by the provider's usage limit.
    async fn turns_resend(
        &self,
        data: std::path::PathBuf,
        id: String,
        to: Option<SwitchTo>,
    ) -> Result<Value, BridgeError> {
        let d = data.clone();
        let check = to.clone();
        let found = blocking(move || {
            let turns = TurnStore::new(&d);
            Ok(turns.find(&id).and_then(|held| {
                let key = held[0].key.clone();
                if let Some(to) = &check {
                    if !is_session_id(&key) {
                        return Err("A background thread goes on when its runner is started with the other model.".into());
                    }
                    if turns.find(&key)?.iter().any(|e| e.limit.is_none()) {
                        return Err("This session does not wait for a usage limit.".into());
                    }
                    crate::work_loop::HttpModel::new(&to.endpoint, &to.model, None, 64)?;
                }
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
                "The nexus program was not found. In a terminal: nexus sessions {} {key}",
                if to.is_some() { "switch" } else { "resend" }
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
        if let Some(to) = &to {
            detail.insert(
                3,
                format!(
                    "Goes on with: {} at {}",
                    line(&to.model),
                    line(&to.endpoint)
                ),
            );
            detail.insert(4, "The new address gets the whole saved context: the task, the steps and what files and commands said.".into());
            detail.insert(
                5,
                if to.key_env.is_empty() {
                    "The key of the old address is not sent there.".into()
                } else {
                    format!(
                        "Its key comes from the environment variable {}.",
                        line(&to.key_env)
                    )
                },
            );
        }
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
            action: if to.is_some() {
                "develop.turnsSwitch"
            } else {
                "develop.turnsResend"
            }
            .into(),
            target: key.clone(),
            title: if to.is_some() {
                "Go on with another model and share the context with it?"
            } else {
                "Send this turn again and go on with the run?"
            }
            .into(),
            detail,
            body: json!({ "session": key, "turns": held.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
                "endpoint": to.as_ref().map(|t| &t.endpoint), "model": to.as_ref().map(|t| &t.model) }),
            allow_label: Some(
                if to.is_some() {
                    "Switch and share"
                } else {
                    "Send again"
                }
                .into(),
            ),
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
            .args(switch_line(&key, to.as_ref()))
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

/// The arguments of the `nexus` program that goes on with a held session.
fn switch_line(key: &str, to: Option<&SwitchTo>) -> Vec<String> {
    let verb = if to.is_some() { "switch" } else { "resend" };
    let mut a = vec!["sessions".to_string(), verb.into(), key.into()];
    if let Some(t) = to {
        a.extend([
            "--endpoint".into(),
            t.endpoint.clone(),
            "--model".into(),
            t.model.clone(),
        ]);
        if !t.key_env.is_empty() {
            a.extend(["--key-env".into(), t.key_env.clone()]);
        }
    }
    a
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_a_limited_run_goes_on_is_checked() {
        let ok = SwitchTo::parse(
            &json!({"endpoint": " https://two.example ", "model": "m", "keyEnv": "TWO_KEY"}),
        )
        .unwrap();
        assert_eq!(
            switch_line("0123456789abcdef", Some(&ok)),
            [
                "sessions",
                "switch",
                "0123456789abcdef",
                "--endpoint",
                "https://two.example",
                "--model",
                "m",
                "--key-env",
                "TWO_KEY"
            ]
        );
        assert_eq!(
            switch_line("0123456789abcdef", None),
            ["sessions", "resend", "0123456789abcdef"]
        );
        for bad in [
            json!({}),
            json!({"endpoint": "https://two.example"}),
            json!({"endpoint": "", "model": "m"}),
            json!({"endpoint": 1, "model": "m"}),
            json!({"endpoint": "https://user:pw@two.example", "model": "m"}),
            json!({"endpoint": "https://two.example", "model": "a\nb"}),
            json!({"endpoint": "x".repeat(501), "model": "m"}),
            json!({"endpoint": "https://two.example", "model": "m", "keyEnv": "sk-a real key"}),
        ] {
            assert!(SwitchTo::parse(&bad).is_err(), "{bad}");
        }
    }
}
