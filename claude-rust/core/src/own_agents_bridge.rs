//! File: claude-rust/core/src/own_agents_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the "My agents" screen of NEXUS Desktop (roadmap UIX-18, PAR-D4) on crate::own_agents:
//! `ownAgents.list {}`, `ownAgents.save {slug?, name, description, instructions, model, mode, maxSteps, folder}` and
//! `ownAgents.remove {slug}`.
//! Inputs: window payloads (untrusted). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - Saving runs nothing and grants nothing, so there is no dialog here; a task that uses an agent is shown with all its
//!   instructions in the dialog of `schedules.add`, and keeps that copy (CWE-862, CWE-367, NIST AC-3).
//! - Every field is checked by crate::own_agents::check (CWE-20); the window cannot name a path (CWE-73).
//! - Saving and removing are written to the activity log with the id, never the text (NIST AU-2, CWE-532).
//! Dependencies: crate::own_agents.

use super::*;
use crate::own_agents::{self, OwnAgent, OwnAgents};

fn refuse(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_BAD_REQUEST" })
}

impl Bridge {
    /// The store in the data folder (the develop folder's parent).
    pub(super) fn own_agents(&self) -> OwnAgents {
        OwnAgents::new(self.deps.develop_dir.parent().unwrap_or(std::path::Path::new("")))
    }

    async fn own_agents_note(&self, action: &str, slug: String) {
        self.audit(NewAuditEntry {
            action: action.into(),
            target: slug,
            decision: "auto".into(),
            detail: "The person changed their agents".into(),
            digest: NO_DIGEST.into(),
        })
        .await;
    }

    /// `ownAgents.list`.
    pub(super) async fn own_agents_list(&self) -> Result<Value, BridgeError> {
        let store = self.own_agents();
        blocking(move || {
            Ok(match store.load() {
                Ok(all) => json!({ "ok": true, "agents": all.iter().map(OwnAgent::to_json).collect::<Vec<_>>() }),
                Err(e) => json!({ "ok": false, "error": e, "code": "E_UNAVAILABLE" }),
            })
        })
        .await
    }

    /// `ownAgents.save`.
    pub(super) async fn own_agents_save(&self, p: &Value) -> Result<Value, BridgeError> {
        let a = match own_agents::check(p) {
            Ok(a) => a,
            Err(e) => return Ok(refuse(&e)),
        };
        let store = self.own_agents();
        match blocking(move || Ok(store.save(a))).await? {
            Ok(slug) => {
                self.own_agents_note("ownAgents.save", slug.clone()).await;
                Ok(json!({ "ok": true, "slug": slug }))
            }
            Err(e) => Ok(refuse(&e)),
        }
    }

    /// `ownAgents.remove {slug}`.
    pub(super) async fn own_agents_remove(&self, p: &Value) -> Result<Value, BridgeError> {
        let slug = field(p, "slug").and_then(Value::as_str).unwrap_or("").to_string();
        if !own_agents::is_own_slug(&slug) {
            return Ok(refuse("That is not one of your agents."));
        }
        let (store, s) = (self.own_agents(), slug.clone());
        match blocking(move || Ok(store.remove(&s))).await? {
            Ok(()) => {
                self.own_agents_note("ownAgents.remove", slug).await;
                Ok(json!({ "ok": true }))
            }
            Err(e) => Ok(refuse(&e)),
        }
    }
}
