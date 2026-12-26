//! File: claude-rust/core/src/terminal_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: what the desktop shows of the terminal program `nexus` (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), reached
//! through `develop.act`:
//! - SHP-8 `railGet {id?}`: the last test rails and one of them with its tests, for the "Test rail" side panel.
//!
//! Inputs: window payloads (untrusted) and the state files in the NEXUS data folder (written by `nexus`, read again as
//! untrusted: size-capped and shape-checked by crate::rail). Outputs: `{ok, value}` envelopes.
//!
//! Security controls:
//! - Person only; a model that acts through the window is refused (NIST AC-3, AC-6): test output is not for it unless
//!   the person hands it over.
//! - Fixed folder, ids checked before they become a file name (CWE-22); read-only; fixed error texts (CWE-209).
//! - At most [`MAX_ROWS`] tests per answer (CWE-400).
//! - There is no way to start a rail from here: a test command is started in the person's own terminal.
//!
//! Dependencies: crate::rail.

use super::*;
use crate::develop::Actor;
use crate::rail::RailStore;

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
        let action = action.to_string();
        let r = blocking(move || {
            Ok(match action.as_str() {
                "railGet" => rail_get(&RailStore::new(&data), id.as_deref()),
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
