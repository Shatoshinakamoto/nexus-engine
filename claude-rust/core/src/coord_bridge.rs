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
//!
//! Dependencies: crate::coord.

use super::*;
use crate::coord::{self, CoordStore, Who};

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
}
