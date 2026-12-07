//! File: claude-rust/core/src/docs_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the bridge handlers of the Docs panel in the Develop tab (plan DOC-10,
//! docs/roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md):
//!   `docs.get {id, projectId?}`  read-only: summary, layout findings, roadmap goals and task ids, run digest and the
//!                                 project's documenter settings, for an attached folder (`id` = workspace id).
//!   `docs.act {id, projectId, action, payload}`  as the person: `settingsSet`, `scaffold`, `index`,
//!                                 `changesPreview`, `changesWrite`, `memoryVerify`.
//! Inputs: window payloads (untrusted shape) and the attached folder's files (untrusted content, crate::docs_kit).
//! Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - Only folders the person attached through the native dialog (`workspace.attach`) are read; a raw path from the
//!   window is never used (CWE-862, NIST AC-3).
//! - The window is the person; models never reach this handler. Anything that writes needs the project's
//!   documenter switched on (opt-in, off by default) and only adds files or marked regions (crate::docs_kit).
//! - Fixed error texts; document text is cleaned by crate::docs_kit before it is returned (CWE-117, CWE-209).
//! - Lists are capped before they cross the bridge (CWE-400).
//!
//! Dependencies: crate::docs_kit, crate::workspace.

use super::*;
use crate::docs_kit::{self, DocsSettings, DocsStore, Project};

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

/// Caps a JSON array in place.
fn cap(v: &mut Value, key: &str, n: usize) {
    if let Some(a) = v.get_mut(key).and_then(Value::as_array_mut) {
        a.truncate(n);
    }
}

impl Bridge {
    fn docs_store(&self) -> DocsStore {
        DocsStore::new(self.deps.develop_dir.clone())
    }

    /// The attached folder and the project's settings named in a payload.
    fn docs_target(&self, p: &Value) -> Result<(Project, Option<String>, DocsSettings), Value> {
        let w = self.workspace_of(p)?;
        let project = match field(p, "projectId") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if crate::develop::is_id(s) => Some(s.clone()),
            Some(_) => return Err(bad("Unknown project.")),
        };
        let settings = match &project {
            Some(id) => self.docs_store().get(id).map_err(bad)?,
            None => DocsSettings::default(),
        };
        let proj =
            Project::open(&w.root, &settings.docs_dir, &settings.history_dir).map_err(bad)?;
        Ok((proj, project, settings))
    }

    /// `docs.get {id, projectId?}`.
    pub(super) async fn docs_get(&self, p: &Value) -> Result<Value, BridgeError> {
        let (proj, _project, settings) = match self.docs_target(p) {
            Ok(t) => t,
            Err(v) => return Ok(v),
        };
        let days = settings.summary_days;
        blocking(move || {
            let summary = docs_kit::project_summary(&proj, days);
            let findings = docs_kit::check(&proj);
            let mut roadmap = docs_kit::roadmap_census(&proj);
            cap(&mut roadmap, "ids", 400);
            cap(&mut roadmap, "goals", 100);
            cap(&mut roadmap, "sources", 200);
            let runs = docs_kit::runs_digest(&proj, None);
            Ok(json!({
                "ok": true,
                "summary": summary,
                "summaryMarkdown": docs_kit::summary_markdown(&summary),
                // DOC-12: prompt for an optional model-written overview; the UI sends it only when the person asks.
                "modelPrompt": docs_kit::model_summary_prompt(&docs_kit::summary_markdown(&summary)),
                "findings": findings.iter().take(300).collect::<Vec<_>>(),
                "findingCount": findings.len(),
                "roadmap": roadmap,
                "runs": runs,
                "settings": docs_kit::portable_settings(&settings),
            }))
        })
        .await
    }

    /// `docs.act {id, projectId, action, payload}` as the person.
    pub(super) async fn docs_act(&self, p: &Value) -> Result<Value, BridgeError> {
        let (proj, project, settings) = match self.docs_target(p) {
            Ok(t) => t,
            Err(v) => return Ok(v),
        };
        let Some(project) = project else {
            return Ok(bad("Pick a project first."));
        };
        let action = field(p, "action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let payload = field(p, "payload").cloned().unwrap_or(Value::Null);
        let store = self.docs_store();
        // SECURITY: every write needs the documenter switched on for this project (opt-in, NIST CM-7);
        // settingsSet is how the person switches it on.
        let writes = matches!(action.as_str(), "scaffold" | "index" | "changesWrite");
        if writes && !settings.enabled {
            return Ok(bad("Turn the documenter on for this project first."));
        }
        blocking(move || {
            let r: Result<Value, String> = match action.as_str() {
                "settingsSet" => docs_kit::settings_from_portable(&payload)
                    .and_then(|s| store.set_as_person(&project, s))
                    .map(|()| json!({ "saved": true })),
                "scaffold" => {
                    let name = payload
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    docs_kit::scaffold(&proj, &name, true)
                        .map(|(made, kept)| json!({ "created": made, "kept": kept }))
                }
                "index" => docs_kit::index_write(&proj).map(|n| json!({ "listed": n })),
                "changesPreview" | "changesWrite" => {
                    let base = payload.get("base").and_then(Value::as_str).unwrap_or("");
                    docs_kit::changes(&proj, base).and_then(|d| {
                        if action == "changesWrite" {
                            docs_kit::changes_write(&proj, &d).map(|t| json!({ "wrote": t }))
                        } else {
                            Ok(json!({ "drafts": d }))
                        }
                    })
                }
                "memoryVerify" => {
                    let rel = format!("{}/project-memory", proj.docs);
                    match docs_kit::confined(&proj.root, &rel) {
                        // DEV-11 PC pass: a project without the folder gets a plain answer instead of the
                        // verifier's path-rule message. A link still goes to the verifier, which refuses it (CWE-59).
                        Some(dir) if std::fs::symlink_metadata(&dir).is_err() => Ok(json!({
                            "ok": false,
                            "missing": true,
                            "problems": [format!("This project has no {rel} folder yet, so there is nothing to verify. Create it with the project-memory sync tool or copy one in.")],
                        })),
                        Some(dir) => Ok(docs_kit::verify_memory_folder(&dir)),
                        None => Err("No project-memory folder.".into()),
                    }
                }
                _ => Err("Unknown documenter action.".into()),
            };
            Ok(match r {
                Ok(value) => json!({ "ok": true, "value": value }),
                Err(e) => bad(e),
            })
        })
        .await
    }
}
