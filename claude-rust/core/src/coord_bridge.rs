//! File: claude-rust/core/src/coord_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers of the Coordinator panel in the Develop tab (plan CWF-9,
//! docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md): `coord.get {projectId?}` returns the coordinator store (roles,
//! messages, resource queues, standing rules, decisions, memory notes, settings) and `coord.act {action, payload}`
//! applies one allow-listed coordinator action **as the person**.
//! Inputs: window payloads (untrusted). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - The window is the person (it is the person's own app window, already origin-checked by the bridge); models
//!   never reach this handler: they use `nexus-develop mcp --thread=ID`, bound to one thread (NIST AC-3, AC-6).
//!   There is no `as` switch here, so nothing in the window can act as a model thread and speak in its name.
//! - All validation, caps and trust rules live in crate::coord (CWE-20, CWE-400, OWASP LLM01).
//! - Fixed error texts from crate::coord; no file contents echoed (CWE-209).
//! - `coord.export` (CWF-9 export button) writes only into `<first workspace>/docs/project-memory/`, after a native
//!   dialog that names the folder, the file count and the privacy; the workspace and the target must be real
//!   directories (no links, CWE-59), and crate::coord::write_export allows only its own generated file names
//!   (CWE-22). Public exports leave out personal notes the same way the CLI does.
//!
//! Dependencies: crate::coord, crate::develop (project workspaces and instructions), crate::describe (dialog).

use super::*;
use crate::coord::{self, CoordStore, Who};
use crate::describe::ApprovalRequest;
use crate::develop::DevelopStore;

impl Bridge {
    fn coord_store(&self) -> CoordStore {
        CoordStore::new(self.deps.develop_dir.clone())
    }

    /// `coord.get {projectId?}`.
    pub(super) async fn coord_get(&self, p: &Value) -> Result<Value, BridgeError> {
        let project = match field(p, "projectId") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if crate::develop::is_id(s) => Some(s.clone()),
            Some(_) => return Ok(json!({ "ok": false, "error": "Unknown project.", "code": "E_BAD_REQUEST" })),
        };
        let store = self.coord_store();
        let r = blocking(move || Ok(store.load())).await?;
        Ok(match r {
            Ok(c) => json!({ "ok": true, "coord": coord::view(&c, project.as_deref()) }),
            Err(e) => json!({ "ok": false, "error": e, "code": "E_BAD_REQUEST" }),
        })
    }

    /// `coord.act {action, payload}` as the person.
    pub(super) async fn coord_act(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(action) = field(p, "action").and_then(Value::as_str).map(str::to_string) else {
            return Ok(json!({ "ok": false, "error": "Name a coordinator action.", "code": "E_BAD_REQUEST" }));
        };
        let payload = field(p, "payload").cloned().unwrap_or(Value::Object(Default::default()));
        if !payload.is_object() {
            return Ok(json!({ "ok": false, "error": "The action's payload must be an object.", "code": "E_BAD_REQUEST" }));
        }
        let store = self.coord_store();
        // SECURITY: the window always acts as the person; crate::coord enforces every limit (NIST AC-6).
        let r = blocking(move || Ok(store.act(&Who::Person, &action, &payload))).await?;
        Ok(match r {
            Ok((value, rev)) => json!({ "ok": true, "value": value, "rev": rev }),
            Err(e) => json!({ "ok": false, "error": e, "code": "E_BAD_REQUEST" }),
        })
    }

    /// `coord.export {projectId, privacy: "private"|"public"}`: the window's export button (CWF-9). Writes the
    /// shared project-memory layout into `<first workspace>/docs/project-memory/` after the person allows it in a
    /// native dialog. Returns `{ok, folder, files}`.
    ///
    /// Security: the folder comes from the person's own Develop project, never from the payload; the dialog shows it
    /// before anything is written (NIST AC-3, CWE-1021); links refused at the workspace and the target (CWE-59).
    pub(super) async fn coord_export(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(project) = field(p, "projectId")
            .and_then(Value::as_str)
            .filter(|s| crate::develop::is_id(s))
            .map(str::to_string)
        else {
            return Ok(json!({ "ok": false, "error": "Unknown project.", "code": "E_BAD_REQUEST" }));
        };
        let privacy = match field(p, "privacy").and_then(Value::as_str).unwrap_or("private") {
            "private" => "private",
            "public" => "public",
            _ => return Ok(json!({ "ok": false, "error": "Privacy must be private or public.", "code": "E_BAD_REQUEST" })),
        };
        let (cstore, dstore) = (self.coord_store(), DevelopStore::new(self.deps.develop_dir.clone()));
        let pj = project.clone();
        // Build the files first so the dialog can say how many will be written.
        let built = blocking(move || {
            Ok((|| -> Result<(String, String, Vec<(String, String)>), String> {
            let c = cstore.load()?;
            let b = dstore.load()?;
            let Some(proj) = b.projects.iter().find(|x| x.id == pj) else {
                return Err("Unknown project.".to_string());
            };
            let Some(ws) = proj.workspaces.first().cloned() else {
                return Err("Attach a folder to this project first: the export goes to its docs/project-memory.".to_string());
            };
            let files = coord::export_files(&c, &pj, &proj.name, &proj.instructions, privacy);
            Ok((ws, proj.name.clone(), files))
            })())
        })
        .await?;
        let (ws, name, files) = match built {
            Ok(v) => v,
            Err(e) => return Ok(json!({ "ok": false, "error": e, "code": "E_BAD_REQUEST" })),
        };
        let ws_path = std::path::PathBuf::from(&ws);
        // SECURITY: the workspace must be an absolute, real directory (not a link) before anything is asked.
        match std::fs::symlink_metadata(&ws_path) {
            Ok(m) if ws_path.is_absolute() && m.is_dir() => {}
            _ => return Ok(json!({ "ok": false, "error": "The project's first folder is missing or is a link.", "code": "E_BAD_REQUEST" })),
        }
        let dest = ws_path.join("docs").join("project-memory");
        let req = ApprovalRequest {
            action: "coord.export".into(),
            target: utf16_prefix(&name, 200),
            title: "Export this project's memory?".into(),
            detail: vec![
                format!("Project: {}", crate::describe::quote(&name, 80)),
                format!("Folder: {}", crate::describe::quote(&dest.to_string_lossy(), 300)),
                format!("Files: {} (existing files of the same names are replaced)", files.len() + 1),
                format!("Privacy: {privacy}"),
            ],
            body: json!({ "projectId": project, "folder": dest.to_string_lossy(), "privacy": privacy }),
            allow_label: Some("Export".into()),
        };
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was exported."));
        }
        let now = crate::develop::now_ms();
        let r = blocking(move || {
            // SECURITY: create docs/ and docs/project-memory/ one level at a time and refuse any link on the way.
            let mut dir = ws_path.clone();
            for part in ["docs", "project-memory"] {
                dir.push(part);
                match std::fs::symlink_metadata(&dir) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => return Ok(Err(format!("{part} exists and is not a folder."))),
                    Err(_) => {
                        if std::fs::create_dir(&dir).is_err() {
                            return Ok(Err("The export folder could not be created.".to_string()));
                        }
                    }
                }
            }
            Ok(coord::write_export(&dir, &files, privacy, now).map(|w| (dir, w)))
        })
        .await?;
        Ok(match r {
            Ok((dir, written)) => json!({ "ok": true, "folder": dir.to_string_lossy(), "files": written }),
            Err(e) => json!({ "ok": false, "error": e, "code": "E_BAD_REQUEST" }),
        })
    }
}
