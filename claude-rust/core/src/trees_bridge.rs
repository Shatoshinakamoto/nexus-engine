//! File: claude-rust/core/src/trees_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of the features that work on whole checkouts (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md).
//! `develop.act` actions, all for the person only:
//! - SHP-2: `checkpointList {workspaceId}`, `checkpointTake {workspaceId, label?, include?}`,
//!   `checkpointDiff {workspaceId, id, to?}`, `checkpointRestore {workspaceId, id}`,
//!   `checkpointAuto {workspaceId, on}` (crate::checkpoints).
//!
//! Security controls:
//! - A model never gets here, not even inside a Bypass window (NIST AC-6, CWE-862).
//! - The window names a folder that the person attached, by its id, never a path (CWE-22, CWE-639).
//! - A restore asks in a native dialog that names folder, branch and checkpoint, and so does taking a file in whose
//!   name looks like a secret (CWE-451).
//! - Take, restore and the switch go to the hash-chained activity log, with ids and counts only (NIST AU-2, CWE-532).
//!
//! Dependencies: crate::{checkpoints, describe, develop}.

use super::*;
use crate::checkpoints::{is_checkpoint_id, Checkpoints};
use crate::describe::{quote, ApprovalRequest};
use crate::develop::Actor;

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn done(v: impl serde::Serialize) -> Value {
    json!({ "ok": true, "value": v })
}

/// A short text field; "" when it is missing or not text.
fn text(p: &Value, name: &str) -> String {
    field(p, name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// A list of short texts; Err when it is something else or too long.
fn texts(p: &Value, name: &str, most: usize) -> Result<Vec<String>, Value> {
    match field(p, name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) if a.len() <= most => a
            .iter()
            .map(|v| v.as_str().filter(|s| s.len() <= 4096).map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad(format!("{name} must be a list of names."))),
        Some(_) => Err(bad(format!("{name} must be a list of names."))),
    }
}

impl Bridge {
    /// Routes the actions (module header).
    pub(super) async fn develop_trees(
        &self,
        action: &str,
        actor: Actor,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: deny a model before anything is read (NIST AC-6).
        if actor == Actor::Model {
            return Ok(bad("Only the person can do that."));
        }
        let folder = match self.tree_folder(p) {
            Ok(f) => f,
            Err(v) => return Ok(v),
        };
        match action {
            "checkpointList" => {
                self.trees_run(move |dev| {
                    let cp = Checkpoints::open(&dev, &folder)?;
                    let branch = cp.branch()?;
                    let list = cp.list(Some(&branch))?;
                    // Not worth failing the list for: a repository without a commit has nothing to leave out.
                    let secrets = cp.likely_secrets().unwrap_or_default();
                    Ok(json!({ "root": cp.root(), "branch": branch, "auto": cp.auto(), "checkpoints": list,
                        "secrets": secrets.into_iter().take(50).collect::<Vec<_>>() }))
                })
                .await
            }
            "checkpointTake" => self.checkpoint_take(folder, p).await,
            "checkpointDiff" => {
                let (id, to) = (text(p, "id"), text(p, "to"));
                self.trees_run(move |dev| {
                    let to = (!to.is_empty()).then_some(to.as_str());
                    let (text, cut) = Checkpoints::open(&dev, &folder)?.diff(&id, to)?;
                    Ok(json!({ "text": text, "cut": cut }))
                })
                .await
            }
            "checkpointRestore" => self.checkpoint_restore(folder, p).await,
            "checkpointAuto" => {
                let Some(on) = field(p, "on").and_then(Value::as_bool) else {
                    return Ok(bad("on must be true or false."));
                };
                let r = self
                    .trees_run(move |dev| {
                        Checkpoints::open(&dev, &folder)?.set_auto(on)?;
                        Ok(json!({ "auto": on }))
                    })
                    .await?;
                self.trees_audit("checkpointAuto", if on { "on" } else { "off" }, &r)
                    .await;
                Ok(r)
            }
            _ => Ok(bad("Unknown action.")),
        }
    }

    /// The folder an action works in: the attached folder `workspaceId`.
    /// Security: only ids the app made and still holds resolve (CWE-639).
    fn tree_folder(&self, p: &Value) -> Result<std::path::PathBuf, Value> {
        Ok(self
            .workspace_of(&json!({ "id": text(p, "workspaceId") }))?
            .root)
    }

    /// Runs git work off the window's thread and turns its error text into an answer.
    async fn trees_run<F>(&self, f: F) -> Result<Value, BridgeError>
    where
        F: FnOnce(std::path::PathBuf) -> Result<Value, String> + Send + 'static,
    {
        let dir = self.deps.develop_dir.clone();
        Ok(blocking(move || Ok(f(dir))).await?.map_or_else(bad, done))
    }

    async fn trees_audit(&self, action: &str, target: &str, r: &Value) {
        let said = match (r["ok"].as_bool(), r["declined"].as_bool()) {
            (Some(true), _) => "allowed",
            (_, Some(true)) => "declined",
            _ => "failed",
        };
        self.audit(NewAuditEntry {
            action: format!("develop.{action}"),
            target: utf16_prefix(target, 200),
            decision: said.into(),
            detail: String::new(),
            digest: NO_DIGEST.into(),
        })
        .await;
    }

    async fn checkpoint_take(
        &self,
        folder: std::path::PathBuf,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        let include = match texts(p, "include", 50) {
            Ok(v) => v,
            Err(v) => return Ok(v),
        };
        if !include.is_empty() {
            let mut detail = vec![
                "Their names look like secrets. A copy of each goes into this repository's .git folder.".into(),
            ];
            detail.extend(include.iter().map(|n| quote(n, 200)));
            let req = ApprovalRequest {
                action: "develop.checkpointTake".into(),
                target: "include".into(),
                title: format!("Save {} file(s) that look like secrets?", include.len()),
                detail,
                body: json!({ "include": include }),
                allow_label: Some("Save them".into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "No checkpoint was made."));
            }
        }
        let label = text(p, "label");
        let r = self
            .trees_run(move |dev| {
                let c = Checkpoints::open(&dev, &folder)?.create(&label, &include)?;
                Ok(json!(c))
            })
            .await?;
        self.trees_audit("checkpointTake", r["value"]["id"].as_str().unwrap_or(""), &r)
            .await;
        Ok(r)
    }

    async fn checkpoint_restore(
        &self,
        folder: std::path::PathBuf,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        let id = text(p, "id");
        if !is_checkpoint_id(&id) {
            return Ok(bad("That is not a checkpoint."));
        }
        let (f2, id2) = (folder.clone(), id.clone());
        let found = self
            .trees_run(move |dev| Ok(json!(Checkpoints::open(&dev, &f2)?.get(&id2)?)))
            .await?;
        if found["ok"] != true {
            return Ok(found);
        }
        let c = &found["value"];
        let show = |k: &str| quote(c[k].as_str().unwrap_or(""), 200);
        let req = ApprovalRequest {
            action: "develop.checkpointRestore".into(),
            target: id.clone(),
            title: "Put the files back to this checkpoint?".into(),
            detail: vec![
                format!("Folder: {}", quote(&folder.to_string_lossy(), 200)),
                format!("Checkpoint: {} on branch {}", show("label"), show("branch")),
                format!("The branch goes back to commit {}.", show("head")),
                "The files as they are now are saved in a new checkpoint first. Ignored files stay."
                    .into(),
            ],
            body: json!({ "id": id, "commit": c["commit"] }),
            allow_label: Some("Restore".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        let r = if answer.decision == Decision::Allowed {
            let id = id.clone();
            self.trees_run(move |dev| Ok(json!(Checkpoints::open(&dev, &folder)?.restore(&id)?)))
                .await?
        } else {
            declined(answer.decision, "Nothing was restored.")
        };
        self.trees_audit("checkpointRestore", &id, &r).await;
        Ok(r)
    }
}
