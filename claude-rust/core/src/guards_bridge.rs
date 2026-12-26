//! File: claude-rust/core/src/guards_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers of the guard rails in the Develop tab's Coordinator view
//! (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md, SHP-1, SHP-14): `guards.get {projectId}` lists the path locks in the
//! project's folders and the project's budgets, `guards.act {action, payload}` is the person's `unlock`, `budgetPause`,
//! `budgetResume` and `budgetExtend`. Also the lock around `workspace.apply`.
//! Inputs: window payloads (untrusted). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - The window is the person; models never reach this handler (they use `nexus-develop mcp --thread=ID`). An unlock
//!   takes a path away from a running agent, so it also needs a yes in a native dialog, which a script in the window
//!   cannot give (CWE-862, CWE-1021, NIST AC-3).
//! - Resume and extend let agents spend more, so they ask in the native dialog too; pause does not (CWE-862).
//! - A folder is accepted only when it is one of the project's own folders (CWE-22, CWE-639).
//! - Rules, limits and audit lines are in crate::path_locks and crate::task_budget (NIST AU-2); fixed error texts (CWE-209).
//!
//! Dependencies: crate::path_locks, crate::task_budget, crate::develop (the project's folders), crate::describe (dialog).

use super::*;
use crate::describe::{quote, ApprovalRequest};
use crate::develop::DevelopStore;
use crate::path_locks::{PathLocks, TurnLocks, Unlock, Who};
use crate::task_budget::{Budgets, Limits};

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
                // A ledger that cannot be read is said in words; the locks are still shown.
                match Budgets::open(&dir).view(Some(&project)) {
                    Ok(b) => json!({ "ok": true, "locks": locks, "budgets": b }),
                    Err(e) => {
                        json!({ "ok": true, "locks": locks, "budgets": [], "budgetsError": e })
                    }
                }
            }))
        })
        .await?;
        r.or_else(refuse)
    }

    /// `guards.act {action, payload}` as the person: `unlock {projectId, folder, lease}`, `budgetPause {id}`,
    /// `budgetResume {id}`, `budgetExtend {id, more: {turns?, tokens?, seconds?}}`.
    pub(super) async fn guards_act(&self, p: &Value) -> Result<Value, BridgeError> {
        let empty = json!({});
        let q = field(p, "payload")
            .filter(|v| v.is_object())
            .unwrap_or(&empty);
        match field(p, "action").and_then(Value::as_str) {
            Some("unlock") => self.guards_unlock(q).await,
            Some("budgetPause") => self.guards_budget(q, Change::Pause).await,
            Some("budgetResume") => self.guards_budget(q, Change::Resume).await,
            Some("budgetExtend") => {
                match field(q, "more").map(|m| serde_json::from_value::<Limits>(m.clone())) {
                    Some(Ok(more)) => self.guards_budget(q, Change::Extend(more)).await,
                    _ => refuse("Say how many turns, tokens or seconds to add."),
                }
            }
            _ => refuse("Unknown action."),
        }
    }

    /// One change to a budget. Every change is made by the ledger, which checks it again.
    async fn guards_budget(&self, q: &Value, change: Change) -> Result<Value, BridgeError> {
        let Some(id) = field(q, "id").and_then(Value::as_str).map(str::to_string) else {
            return refuse("Name a budget.");
        };
        let (book, i2) = (Budgets::open(&self.deps.develop_dir), id.clone());
        let b2 = book.clone();
        let b = match blocking(move || Ok(b2.get(&i2))).await? {
            Ok(b) => b,
            Err(e) => return refuse(e),
        };
        let what = match change {
            Change::Pause => None,
            Change::Resume => Some((
                "Let agents go on spending?",
                "Resume",
                "Agents that use this budget can call models again.".to_string(),
            )),
            Change::Extend(m) => {
                let part = |n: Option<u64>, w: &str| n.map(|n| format!("{n} {w}"));
                let add = [
                    part(m.turns, "turns"),
                    part(m.tokens, "tokens"),
                    part(m.seconds, "seconds"),
                ];
                Some((
                    "Give agents more to spend?",
                    "Extend",
                    format!(
                        "Adds: {}",
                        add.into_iter().flatten().collect::<Vec<_>>().join(", ")
                    ),
                ))
            }
        };
        if let Some((title, label, line)) = what {
            let of = |used: u64, l: Option<u64>, w: &str| l.map(|l| format!("{used} of {l} {w}"));
            let used = [
                of(b.used.turns, b.limits.turns, "turns"),
                of(b.used.tokens, b.limits.tokens, "tokens"),
                of(b.used.ms / 1000, b.limits.seconds, "seconds"),
            ];
            let req = ApprovalRequest {
                action: "budget.more".into(),
                target: id.clone(),
                title: title.into(),
                detail: vec![
                    format!("Budget: {}", quote(&b.label, 200)),
                    format!(
                        "Used: {}",
                        used.into_iter().flatten().collect::<Vec<_>>().join(", ")
                    ),
                    line,
                ],
                body: json!({ "id": id, "change": label }),
                allow_label: Some(label.into()),
            };
            let answer = self.deps.approvals.request(&req).await?;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "The budget stays as it is."));
            }
        }
        let r = blocking(move || {
            Ok(match change {
                Change::Pause => book.pause(&id),
                Change::Resume => book.resume(&id),
                Change::Extend(m) => book.extend(&id, m),
            })
        })
        .await?;
        match r {
            Ok(_) => Ok(json!({ "ok": true })),
            Err(e) => refuse(e),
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

/// What the person changes about a budget.
#[derive(Clone, Copy)]
enum Change {
    Pause,
    Resume,
    Extend(Limits),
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
