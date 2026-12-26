//! File: claude-rust/core/src/trees_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of the features that work on whole checkouts (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md).
//! `develop.act` actions, all for the person only:
//! - SHP-2: `checkpointList {workspaceId}`, `checkpointTake {workspaceId, label?, include?}`,
//!   `checkpointDiff {workspaceId, id, to?}`, `checkpointRestore {workspaceId, id}`,
//!   `checkpointAuto {workspaceId, on}` (crate::checkpoints).
//! - SHP-3: `worktreeList {workspaceId}`, `worktreeNew {workspaceId, name, branch?, threadId?}`,
//!   `worktreeReport {workspaceId, id}`, `worktreeRemove {workspaceId, id, token, deleteBranch?}`
//!   (crate::agent_worktrees).
//! - SHP-4: `overlapReport {workspaceId}` (plans, where they meet, and the staged check), `overlapAnnounce {workspaceId,
//!   path, symbol?}`, `overlapWithdraw {workspaceId}`, `overlapClear {workspaceId, key}` (crate::overlap).
//!
//! - SHP-9 (crate::rewind_fork). For a Develop chat, whose messages live in the window: `rewindTurn {workspaceId}` (the
//!   checkpoint of a message that is about to be sent, when automatic ones are on), `rewindFiles {workspaceId, id, words}`
//!   and `rewindExcerpt {workspaceId, text}` (checks an edited excerpt). For saved `nexus` sessions of the folder:
//!   `rewindRuns {workspaceId}`, `rewindRun {workspaceId, id, before, words?}` (with words: the files too), `rewindUndo
//!   {workspaceId, id}`, `rewindDraft {workspaceId, id, before?}`, `rewindFork {workspaceId, id, name, excerpt}`.
//!
//! The window attaches a worktree's folder with `workspace.attach`, which asks.
//!
//! Security controls:
//! - A model never gets here, not even inside a Bypass window (NIST AC-6, CWE-862).
//! - The window names a folder that the person attached, by its id, never a path (CWE-22, CWE-639).
//! - A rewind of files needs the typed words, compared here and not only in the window, and then the dialog of a restore
//!   (CWE-862). A session is reached only through the attached folder it worked in (CWE-639).
//! - A restore asks in a native dialog that names folder, branch and checkpoint, and so does taking a file in whose
//!   name looks like a secret (CWE-451). Removing a worktree asks with the report as the shell reads it, and only when
//!   the window showed the same report (its token; CWE-367).
//! - Every change but the plans, which are hints, goes to the hash-chained activity log, with ids and counts only
//!   (NIST AU-2, CWE-532).
//!
//! Dependencies: crate::{checkpoints, agent_worktrees, overlap, rewind_fork, describe, develop}.

use super::*;
use crate::agent_worktrees::AgentWorktrees;
use crate::checkpoints::{is_checkpoint_id, Checkpoints, TURN_START};
use crate::describe::{quote, ApprovalRequest};
use crate::develop::Actor;
use crate::overlap::{Overlaps, PERSON};
use crate::rewind_fork::{clean_excerpt, Runs, CONFIRM_WORDS};

/// Sessions of one folder that the window lists.
const MAX_RUNS: usize = 20;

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
            "worktreeList" => {
                self.trees_run(move |dev| {
                    let w = AgentWorktrees::open(&dev, &folder)?;
                    Ok(json!({ "worktrees": w.list() }))
                })
                .await
            }
            "worktreeNew" => self.worktree_new(folder, p).await,
            "worktreeReport" => {
                let id = text(p, "id");
                self.trees_run(move |dev| {
                    Ok(json!(AgentWorktrees::open(&dev, &folder)?.report(&id)?))
                })
                .await
            }
            "worktreeRemove" => self.worktree_remove(folder, p).await,
            "overlapReport" => {
                self.trees_run(move |dev| {
                    let o = Overlaps::open(&dev, &folder)?;
                    let mut v = json!(o.report()?);
                    v["staged"] = json!(o.staged()?);
                    v["tree"] = json!(o.tree());
                    Ok(v)
                })
                .await
            }
            // Hints that anybody may change; nothing depends on them, so there is no question and no log line.
            "overlapAnnounce" | "overlapWithdraw" | "overlapClear" => {
                let (path, symbol, key) = (text(p, "path"), text(p, "symbol"), text(p, "key"));
                let action = action.to_string();
                self.trees_run(move |dev| {
                    let o = Overlaps::open(&dev, &folder)?;
                    match action.as_str() {
                        "overlapAnnounce" if path.trim().is_empty() => {
                            return Err("Name a file or folder; . is the whole checkout.".into())
                        }
                        "overlapAnnounce" => {
                            let symbol = (!symbol.is_empty()).then_some(symbol.as_str());
                            o.announce(PERSON, &[path], symbol)?;
                        }
                        "overlapWithdraw" => o.withdraw(PERSON, &[])?,
                        _ => o.clear(&key)?,
                    }
                    Ok(json!({}))
                })
                .await
            }
            _ => self.develop_rewind(action, folder, p).await,
        }
    }

    /// The `rewind...` actions (SHP-9).
    async fn develop_rewind(
        &self,
        action: &str,
        folder: std::path::PathBuf,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        let id = text(p, "id");
        let before = field(p, "before").and_then(Value::as_u64);
        // The sessions are beside the board's folder; one of another folder is refused (CWE-639).
        let runs = Runs::new(
            self.deps
                .develop_dir
                .parent()
                .unwrap_or(&self.deps.develop_dir),
        );
        let said_words = text(p, "words") == CONFIRM_WORDS;
        const NO_WORDS: &str = "Type the words \"rewind files\" first. Nothing was changed.";
        match action {
            "rewindTurn" => {
                self.trees_run(move |dev| {
                    // A folder without git, or with automatic checkpoints off, has none; that is no error.
                    let id = match Checkpoints::open(&dev, &folder) {
                        Ok(c) if c.auto() => c.create_or_same(TURN_START)?.id,
                        _ => String::new(),
                    };
                    Ok(json!({ "checkpoint": id }))
                })
                .await
            }
            "rewindFiles" if !said_words => Ok(bad(NO_WORDS)),
            "rewindFiles" => self.checkpoint_restore(folder, p).await,
            "rewindExcerpt" => {
                let t = text(p, "text");
                self.trees_run(move |_| Ok(json!({ "text": clean_excerpt(&t)? })))
                    .await
            }
            "rewindRuns" => {
                self.trees_run(move |_| {
                    let l = runs.of_folder(&folder).into_iter().take(MAX_RUNS);
                    let l: Vec<Value> = l
                        .map(|(m, done)| {
                            json!({ "id": m.id, "task": crate::docs_kit::clean_max(&m.task, 120), "finished": done,
                                "updated": m.updated, "undo": runs.can_undo(&m.id),
                                "prompts": runs.prompts(&m.id).unwrap_or_default() })
                        })
                        .collect();
                    Ok(json!({ "runs": l }))
                })
                .await
            }
            "rewindDraft" => {
                self.trees_run(move |_| {
                    runs.must_be_in(&id, &folder)?;
                    Ok(json!({ "text": runs.draft(&id, before)? }))
                })
                .await
            }
            "rewindRun" => {
                let Some(before) = before else {
                    return Ok(bad("Name the prompt to go back to."));
                };
                let files = field(p, "words").is_some_and(|w| !w.is_null());
                if files && !said_words {
                    return Ok(bad(NO_WORDS));
                }
                if files {
                    let (id, folder2) = (id.clone(), folder.clone());
                    let data = Runs::new(self.deps.develop_dir.parent().unwrap_or(&self.deps.develop_dir));
                    let found = self
                        .trees_run(move |_| {
                            data.must_be_in(&id, &folder2)?;
                            let p = data.prompts(&id)?.into_iter().find(|p| p.n == before);
                            Ok(json!(p.map(|p| p.checkpoint).unwrap_or_default()))
                        })
                        .await?;
                    if found["ok"] != true {
                        return Ok(found);
                    }
                    let checkpoint = found["value"].as_str().unwrap_or("").to_string();
                    if let Some(no) = self.ask_restore(&folder, &checkpoint).await? {
                        return Ok(no);
                    }
                }
                let target = id.clone();
                let r = self
                    .trees_run(move |_| {
                        runs.must_be_in(&id, &folder)?;
                        Ok(json!(runs.rewind(&id, Some(before), files)?))
                    })
                    .await?;
                self.trees_audit("rewindRun", &target, &r).await;
                Ok(r)
            }
            "rewindUndo" => {
                let target = id.clone();
                let r = self
                    .trees_run(move |_| {
                        runs.must_be_in(&id, &folder)?;
                        runs.undo(&id)?;
                        Ok(json!({}))
                    })
                    .await?;
                self.trees_audit("rewindUndo", &target, &r).await;
                Ok(r)
            }
            "rewindFork" => {
                let (name, excerpt) = (text(p, "name"), text(p, "excerpt"));
                let r = self
                    .trees_run(move |_| {
                        runs.must_be_in(&id, &folder)?;
                        Ok(json!(runs.fork(&id, &name, &excerpt)?))
                    })
                    .await?;
                self.trees_audit("rewindFork", r["value"]["session"].as_str().unwrap_or(""), &r)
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
        self.trees_audit(
            "checkpointTake",
            r["value"]["id"].as_str().unwrap_or(""),
            &r,
        )
        .await;
        Ok(r)
    }

    async fn checkpoint_restore(
        &self,
        folder: std::path::PathBuf,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        let id = text(p, "id");
        if let Some(no) = self.ask_restore(&folder, &id).await? {
            return Ok(no);
        }
        let target = id.clone();
        let r = self
            .trees_run(move |dev| Ok(json!(Checkpoints::open(&dev, &folder)?.restore(&id)?)))
            .await?;
        self.trees_audit("checkpointRestore", &target, &r).await;
        Ok(r)
    }

    /// Asks in the native dialog whether checkpoint `id` may go back into `folder`. None = yes; else the answer for the
    /// window.
    async fn ask_restore(
        &self,
        folder: &std::path::Path,
        id: &str,
    ) -> Result<Option<Value>, BridgeError> {
        if !is_checkpoint_id(id) {
            return Ok(Some(bad("That is not a checkpoint.")));
        }
        let (f2, id2) = (folder.to_path_buf(), id.to_string());
        let found = self
            .trees_run(move |dev| Ok(json!(Checkpoints::open(&dev, &f2)?.get(&id2)?)))
            .await?;
        if found["ok"] != true {
            return Ok(Some(found));
        }
        let c = &found["value"];
        let show = |k: &str| quote(c[k].as_str().unwrap_or(""), 200);
        let req = ApprovalRequest {
            action: "develop.checkpointRestore".into(),
            target: id.to_string(),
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
        if answer.decision == Decision::Allowed {
            return Ok(None);
        }
        let no = declined(answer.decision, "Nothing was restored.");
        self.trees_audit("checkpointRestore", id, &no).await;
        Ok(Some(no))
    }

    async fn worktree_new(
        &self,
        folder: std::path::PathBuf,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        let (name, branch, thread) = (text(p, "name"), text(p, "branch"), text(p, "threadId"));
        let store = self.develop_store();
        let r = self
            .trees_run(move |dev| {
                if !thread.is_empty() && !store.load()?.threads.iter().any(|t| t.id == thread) {
                    return Err("There is no such thread.".into());
                }
                let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
                let w = AgentWorktrees::open(&dev, &folder)?.create(
                    &name,
                    some(&branch).as_deref(),
                    None,
                    some(&thread).as_deref(),
                )?;
                Ok(json!(w))
            })
            .await?;
        self.trees_audit("worktreeNew", r["value"]["id"].as_str().unwrap_or(""), &r)
            .await;
        Ok(r)
    }

    async fn worktree_remove(
        &self,
        folder: std::path::PathBuf,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        let (id, token) = (text(p, "id"), text(p, "token"));
        let drop_branch = field(p, "deleteBranch")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (f2, id2) = (folder.clone(), id.clone());
        let found = self
            .trees_run(move |dev| Ok(json!(AgentWorktrees::open(&dev, &f2)?.report(&id2)?)))
            .await?;
        if found["ok"] != true {
            return Ok(found);
        }
        let rep = &found["value"];
        // SECURITY: the person decides on what the window showed; anything newer starts again (CWE-367).
        if rep["token"] != token.as_str() {
            return Ok(bad(
                "Something changed there since you looked. Read the new report first.",
            ));
        }
        let at = rep["worktree"]["folder"].as_str().unwrap_or("").to_string();
        let branch = rep["worktree"]["branch"].as_str().unwrap_or("").to_string();
        let mut detail = vec![format!("Folder: {}", quote(&at, 300))];
        for (key, what) in [
            ("uncommitted", "in no commit"),
            ("ignored", "ignored by git"),
            ("detached", "commits on no branch"),
        ] {
            let n = rep[key]["count"].as_u64().unwrap_or(0);
            if n > 0 {
                let first = rep[key]["names"].as_array().into_iter().flatten().take(5);
                let first: Vec<&str> = first.filter_map(Value::as_str).collect();
                detail.push(format!(
                    "Will be deleted, {what}: {n} ({})",
                    quote(&first.join(", "), 200)
                ));
            }
        }
        let commits = rep["onlyHere"]["count"].as_u64().unwrap_or(0);
        detail.push(if drop_branch {
            format!(
                "The branch {} is deleted too, with {commits} commit(s) that are on no other branch.",
                quote(&branch, 200)
            )
        } else {
            format!("The branch {} and its commits stay.", quote(&branch, 200))
        });
        let req = ApprovalRequest {
            action: "develop.worktreeRemove".into(),
            target: id.clone(),
            title: "Remove this worktree?".into(),
            detail,
            body: json!({ "id": id, "token": token, "deleteBranch": drop_branch }),
            allow_label: Some("Remove".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        let r = if answer.decision == Decision::Allowed {
            let id = id.clone();
            self.trees_run(move |dev| {
                let gone = AgentWorktrees::open(&dev, &folder)?.remove(&id, &token, drop_branch)?;
                Ok(json!({ "branchDeleted": gone, "branch": branch }))
            })
            .await?
        } else {
            declined(answer.decision, "Nothing was removed.")
        };
        if r["ok"] == true {
            // The folder is gone, so it is no longer an attached one.
            let gone =
                |w: &Workspace| crate::git_run::plain_path(&w.root) == std::path::Path::new(&at);
            for w in self.workspaces.list().iter().filter(|w| gone(w)) {
                self.workspaces.remove(&w.id);
            }
        }
        self.trees_audit("worktreeRemove", &id, &r).await;
        Ok(r)
    }
}
