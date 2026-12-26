//! File: claude-rust/core/src/guards_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers of the guard rails in the Develop tab's Coordinator view
//! (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md, SHP-1): `guards.get {projectId}` lists the path locks in the project's
//! folders, `guards.act {action, payload}` is the person's `unlock`. Also the lock around `workspace.apply`.
//! Inputs: window payloads (untrusted). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - The window is the person; models never reach this handler (they use `nexus-develop mcp --thread=ID`). An unlock
//!   takes a path away from a running agent, so it also needs a yes in a native dialog, which a script in the window
//!   cannot give (CWE-862, CWE-1021, NIST AC-3).
//! - A folder is accepted only when it is one of the project's own folders (CWE-22, CWE-639).
//! - Rules, limits and audit lines are in crate::path_locks (NIST AU-2); fixed error texts (CWE-209).
//!
//! Dependencies: crate::path_locks, crate::develop (the project's folders), crate::describe (dialog).

use super::*;
use crate::describe::{quote, ApprovalRequest};
use crate::develop::DevelopStore;
use crate::path_locks::{PathLocks, TurnLocks, Unlock, Who};

/// Most folders of one project that are looked at.
const MAX_FOLDERS: usize = 16;

fn refuse(error: impl Into<String>) -> Result<Value, BridgeError> {
    Ok(json!({ "ok": false, "error": error.into(), "code": "E_BAD_REQUEST" }))
}

impl Bridge {
    /// Locks the file of one `workspace.apply` for the person. The inner Err is a sentence for the window.
    pub(super) async fn lock_for_save(
        &self,
        root: &std::path::Path,
        rel: &str,
    ) -> Result<Result<TurnLocks, String>, BridgeError> {
        let (dir, root) = (self.deps.develop_dir.clone(), root.to_path_buf());
        let rel = rel.replace('\\', "/");
        blocking(move || {
            Ok(PathLocks::open(&dir, &root)
                .and_then(|l| TurnLocks::new(l, Who::Person, "a save in the window"))
                .and_then(|mut l| {
                    l.claim(&[rel]).map_err(|e| {
                        format!("Not saved: {e}. Wait, or unlock it in Develop, Coordinator.")
                    })?;
                    Ok(l)
                }))
        })
        .await
    }

    /// `guards.get {projectId}`. A folder whose table cannot be read is listed with the reason.
    pub(super) async fn guards_get(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(project) = project_of(p) else {
            return refuse("Unknown project.");
        };
        let dir = self.deps.develop_dir.clone();
        let r = blocking(move || {
            Ok(folders_of(&dir, &project).map(|folders| {
                let locks: Vec<Value> = folders
                    .iter()
                    .map(|f| {
                        match PathLocks::open(&dir, std::path::Path::new(f)).and_then(|l| l.view())
                        {
                            Ok(mut v) => {
                                v["folder"] = json!(f);
                                v
                            }
                            Err(e) => {
                                json!({ "folder": f, "error": e, "leases": [], "waiters": [] })
                            }
                        }
                    })
                    .collect();
                json!({ "ok": true, "locks": locks })
            }))
        })
        .await?;
        r.or_else(refuse)
    }

    /// `guards.act {action, payload}` as the person. `unlock {projectId, folder, lease}`.
    pub(super) async fn guards_act(&self, p: &Value) -> Result<Value, BridgeError> {
        let empty = json!({});
        let q = field(p, "payload")
            .filter(|v| v.is_object())
            .unwrap_or(&empty);
        match field(p, "action").and_then(Value::as_str) {
            Some("unlock") => self.guards_unlock(q).await,
            _ => refuse("Unknown action."),
        }
    }

    async fn guards_unlock(&self, q: &Value) -> Result<Value, BridgeError> {
        let word = |k: &str| field(q, k).and_then(Value::as_str).map(str::to_string);
        let (Some(project), Some(folder), Some(lease)) =
            (project_of(q), word("folder"), word("lease"))
        else {
            return refuse("Name a project, a folder and a lock.");
        };
        let (dir, f2, l2) = (self.deps.develop_dir.clone(), folder.clone(), lease.clone());
        // The dialog shows what the table says now, not what the window sent.
        let found = blocking(move || {
            Ok(folders_of(&dir, &project).and_then(|all| {
                // SECURITY: only the project's own folders (CWE-639).
                if !all.contains(&f2) {
                    return Err("That folder does not belong to this project.".to_string());
                }
                let locks = PathLocks::open(&dir, std::path::Path::new(&f2))?;
                let lease = locks.load()?.leases.into_iter().find(|l| l.id == l2);
                Ok((locks, lease.ok_or("That lock is already gone.")?))
            }))
        })
        .await?;
        let (locks, held) = match found {
            Ok(x) => x,
            Err(e) => return refuse(e),
        };
        let path = if held.path.is_empty() {
            "the whole folder"
        } else {
            &held.path
        };
        let mut detail = vec![
            format!("Path: {}", quote(path, 300)),
            format!("Folder: {}", quote(&folder, 300)),
            format!("Held by: {}", held.holder),
        ];
        if !held.note.is_empty() {
            detail.push(format!("Note: {}", quote(&held.note, 120)));
        }
        detail.push(
            "Another agent can then change it while this one may still be working on it.".into(),
        );
        let req = ApprovalRequest {
            action: "locks.unlock".into(),
            target: utf16_prefix(&format!("{folder}/{}", held.path), 200),
            title: "Unlock this path?".into(),
            detail,
            body: json!({ "folder": folder, "lease": lease, "holder": held.holder, "path": held.path }),
            allow_label: Some("Unlock".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The path stays locked."));
        }
        let r = blocking(move || Ok(locks.unlock(&Who::Person, &Unlock::Lease(lease)))).await?;
        match r {
            Ok(_) => Ok(json!({ "ok": true })),
            Err(e) => refuse(e),
        }
    }
}

/// The checked `projectId` of a payload.
fn project_of(p: &Value) -> Option<String> {
    field(p, "projectId")
        .and_then(Value::as_str)
        .filter(|s| crate::develop::is_id(s))
        .map(str::to_string)
}

/// The project's folders from the board.
fn folders_of(develop_dir: &std::path::Path, project: &str) -> Result<Vec<String>, String> {
    let b = DevelopStore::new(develop_dir.to_path_buf()).load()?;
    let p = b
        .projects
        .iter()
        .find(|x| x.id == project)
        .ok_or("Unknown project.")?;
    Ok(p.workspaces.iter().take(MAX_FOLDERS).cloned().collect())
}
