//! File: claude-rust/core/src/automations_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of SHP-20 (crate::automations), through `develop.act`, all for the person only:
//! `automationList {projectId}`, `automationSave {id?, text}`, `automationApprove {id, sha256}`, `automationRun {id}`,
//! `automationPause {id, paused}`, `automationRemove {id}`, `automationDismiss {id}`.
//! Inputs: window payloads (untrusted). Outputs: `{ok, value}` envelopes.
//!
//! Security controls:
//! - A model never gets here, not even inside a Bypass window (NIST AC-6, CWE-862).
//! - Approve always asks in the native dialog, which lists every step, every prompt, the limits and the hash; the
//!   answer counts only for that hash (CWE-451, CWE-367).
//! - Run starts `nexus-develop automation run ID` with a fixed argument list and no shell (CWE-78); that program checks
//!   the approval again. The key of the endpoint comes from this app's environment, never from the window (CWE-214).
//! - Ids are checked before they are an argument or a file name (CWE-22, CWE-88); fixed error texts (CWE-209).
//!
//! Dependencies: crate::automations, crate::develop, crate::describe (dialog).

use super::*;
use crate::automations::{is_automation_id, view, Automations, MAX_TEXT};
use crate::describe::ApprovalRequest;
use crate::develop::{is_id, Actor, DevelopStore};

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

impl Bridge {
    /// Routes the seven actions (module header).
    pub(super) async fn develop_automation(
        &self,
        action: &str,
        actor: Actor,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: deny a model before anything is read (NIST AC-6).
        if actor == Actor::Model {
            return Ok(bad("Only the person can do that."));
        }
        let data = self
            .deps
            .develop_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let id = match field(p, "id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if is_automation_id(s) => Some(s.clone()),
            Some(_) => return Ok(bad("Unknown automation.")),
        };
        match (action, id) {
            ("automationList", _) => {
                let Some(project) = field(p, "projectId")
                    .and_then(Value::as_str)
                    .filter(|s| is_id(s))
                    .map(str::to_string)
                else {
                    return Ok(bad("Unknown project."));
                };
                self.automation_store(data, move |s, board| {
                    Ok(view(&s.list(Some(&project))?, board))
                })
                .await
            }
            ("automationSave", id) => {
                let Some(text) = field(p, "text")
                    .and_then(Value::as_str)
                    .filter(|t| t.len() <= MAX_TEXT)
                    .map(str::to_string)
                else {
                    return Ok(bad("An automation has at most 64 KiB of text."));
                };
                self.automation_store(data, move |s, board| {
                    Ok(view(&[s.save(id.as_deref(), &text)?], board))
                })
                .await
            }
            ("automationApprove", Some(id)) => {
                let sha = field(p, "sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.automation_approve(data, id, sha).await
            }
            ("automationRun", Some(id)) => self.automation_run(data, id).await,
            ("automationPause", Some(id)) => {
                let on = field(p, "paused").and_then(Value::as_bool).unwrap_or(true);
                self.automation_store(data, move |s, board| Ok(view(&[s.pause(&id, on)?], board)))
                    .await
            }
            ("automationRemove", Some(id)) => {
                self.automation_store(data, move |s, _| {
                    s.remove(&id).map(|()| json!({ "removed": id }))
                })
                .await
            }
            ("automationDismiss", Some(id)) => {
                self.automation_store(data, move |s, _| {
                    s.dismiss(&id).map(|()| json!({ "dismissed": id }))
                })
                .await
            }
            _ => Ok(bad("Name an automation.")),
        }
    }

    /// Runs `f` with the store and the board (for the names of checks) off the async threads.
    async fn automation_store(
        &self,
        data: std::path::PathBuf,
        f: impl FnOnce(&Automations, Option<&crate::develop::Board>) -> Result<Value, String>
            + Send
            + 'static,
    ) -> Result<Value, BridgeError> {
        let r = blocking(move || {
            let board = DevelopStore::new(data.join("develop")).load().ok();
            Ok(f(&Automations::new(&data), board.as_ref()))
        })
        .await?;
        Ok(match r {
            Ok(v) => json!({ "ok": true, "value": v }),
            Err(e) => bad(e),
        })
    }

    /// The person's yes in the native dialog to exactly the revision that the window showed.
    async fn automation_approve(
        &self,
        data: std::path::PathBuf,
        id: String,
        sha: String,
    ) -> Result<Value, BridgeError> {
        let (d, i) = (data.clone(), id.clone());
        let found = blocking(move || {
            let board = DevelopStore::new(d.join("develop")).load().ok();
            Ok(Automations::new(&d)
                .get(&i)
                .map(|a| (a.definition.describe(board.as_ref()), a)))
        })
        .await?;
        let (mut detail, a) = match found {
            Ok(x) => x,
            Err(e) => return Ok(bad(e)),
        };
        if a.definition.sha256() != sha {
            return Ok(bad("The automation changed meanwhile. Look at it again."));
        }
        detail.push(format!("SHA-256: {sha}"));
        detail.push("Any change of its text takes this approval away.".into());
        let req = ApprovalRequest {
            action: "develop.automationApprove".into(),
            target: id.clone(),
            title: format!(
                "Allow the automation {} to run?",
                crate::describe::quote(&a.definition.name, 80)
            ),
            detail,
            body: json!({ "id": id, "sha256": sha }),
            allow_label: Some("Approve".into()),
        };
        // SECURITY: deny by default; only the person's click counts (CWE-862, NIST AC-3).
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(
                answer.decision,
                "The automation was not approved.",
            ));
        }
        // The store compares the hash again under its lock (CWE-367).
        self.automation_store(data, move |s, board| {
            Ok(view(&[s.approve(&id, &sha)?], board))
        })
        .await
    }

    /// Starts an approved automation in a program of its own, so it goes on when the window closes.
    async fn automation_run(
        &self,
        data: std::path::PathBuf,
        id: String,
    ) -> Result<Value, BridgeError> {
        let (d, i) = (data.clone(), id.clone());
        let a = match blocking(move || Ok(Automations::new(&d).get(&i))).await? {
            Ok(a) => a,
            Err(e) => return Ok(bad(e)),
        };
        // Said here so the person reads it; the program that starts checks it again.
        if !a.is_approved() {
            return Ok(bad(
                "Approve this automation first; its text is new or was changed.",
            ));
        }
        if a.runs.last().is_some_and(|r| r.result == "running") {
            return Ok(bad("This automation is running."));
        }
        let Some(bin) = super::fast_bridge::find_program("nexus-develop", self.bundled_bin())
        else {
            return Ok(bad(format!("The nexus-develop program was not found. In a terminal: nexus-develop automation run {id}")));
        };
        let mut cmd = tokio::process::Command::new(bin);
        // No console window beside the desktop.
        #[cfg(windows)]
        cmd.creation_flags(crate::spawn::background_service_creation_flags());
        let child = cmd
            .arg(format!("--nexus-data-dir={}", data.display()))
            .args(["automation", "run", &id])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match child {
            Ok(mut c) => {
                // Only so that the system can forget the finished process; its result is in the record.
                tokio::spawn(async move { c.wait().await });
                Ok(json!({ "ok": true, "value": { "started": id } }))
            }
            Err(_) => Ok(bad("The nexus-develop program did not start.")),
        }
    }
}
