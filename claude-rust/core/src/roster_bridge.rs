//! File: claude-rust/core/src/roster_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-56 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md section 5.8): the bridge handler of the desktop
//! Agents library. `roster.get {}` returns the imported agent roster (`<data dir>/roles/roster.json`, written by
//! `nexus-catdb roles import --out`) as division groups and profile summaries; `roster.get {slug}` returns one
//! profile with its persona wrapped exactly as `nexus --agent SLUG` sends it (crate::roster::persona_prefix).
//! Inputs: window payloads (untrusted); the roster file (untrusted third-party text). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - Read-only and data-only (OWASP LLM01/LLM06, NIST AC-6): this method reads one fixed file and returns text. It
//!   has no way to change tools, approvals, the sandbox, connectors or settings; `tools_requested` is returned for
//!   display only.
//! - Fixed path: always `<data dir>/roles/roster.json`; the window cannot name a path (CWE-22, CWE-73); links are
//!   refused and the file is size-capped by crate::roster::load (CWE-59, CWE-400).
//! - The slug is allow-listed before lookup (crate::roster::is_slug, CWE-20); every shown field is cleaned of
//!   control characters (CWE-150) and capped.
//! - Fixed error texts; no file contents echoed in errors (CWE-209).
//!
//! Dependencies: crate::roster.

use super::*;
use crate::roster;

impl Bridge {
    /// `<data dir>/roles/roster.json` (the develop folder's parent is the data folder).
    fn roster_path(&self) -> std::path::PathBuf {
        let data = self
            .deps
            .develop_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        roster::default_path(&data)
    }

    /// `roster.get {slug?}`.
    pub(super) async fn roster_get(&self, p: &Value) -> Result<Value, BridgeError> {
        let slug = match field(p, "slug") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if roster::is_slug(s) => Some(s.clone()),
            Some(_) => return Ok(json!({ "ok": false, "error": "Unknown agent.", "code": "E_BAD_REQUEST" })),
        };
        let path = self.roster_path();
        let r = blocking(move || Ok(roster::load(&path))).await?;
        let r = match r {
            Ok(r) => r,
            Err(_) => {
                return Ok(json!({ "ok": false, "code": "E_NOT_FOUND",
                    "error": "No agent roster yet. Import one with: nexus-catdb roles import --from third_party/agency-agents --out <data folder>/roles/roster.json" }))
            }
        };
        let c = |s: &str, n: usize| roster::clean(s, n);
        if let Some(slug) = slug {
            let Some(pr) = r.get(&slug) else {
                return Ok(json!({ "ok": false, "error": "Unknown agent.", "code": "E_BAD_REQUEST" }));
            };
            return Ok(json!({ "ok": true, "profile": {
                "slug": pr.slug, "division": pr.division, "group": c(&pr.group, 96), "name": c(&pr.name, 200),
                "description": c(&pr.description, 4_000), "vibe": c(&pr.vibe, 1_000), "emoji": c(&pr.emoji, 16),
                "source": c(&pr.source, 300), "sha256": c(&pr.sha256, 64), "flags": pr.flags.iter().map(|f| c(f, 64)).collect::<Vec<_>>(),
                "toolsRequested": pr.tools_requested.iter().map(|t| c(t, 64)).collect::<Vec<_>>(), "adviceNote": pr.advice_note,
                "persona": c(&pr.persona, roster::MAX_PERSONA_CHARS),
                "wrapped": roster::persona_prefix(pr),
                "command": format!("nexus --agent {}", pr.slug),
            }}));
        }
        let divisions: serde_json::Map<String, Value> = r
            .divisions
            .iter()
            .filter(|(k, _)| roster::is_slug(k))
            .map(|(k, d)| (k.clone(), json!({ "label": c(&d.label, 64), "icon": c(&d.icon, 48), "color": c(&d.color, 16), "count": d.count })))
            .collect();
        let agents: Vec<Value> = r
            .profiles
            .iter()
            .map(|pr| {
                json!({ "slug": pr.slug, "division": c(&pr.division, 96), "name": c(&pr.name, 200),
                "description": c(&pr.description, 600), "emoji": c(&pr.emoji, 16), "flagged": !pr.flags.is_empty() })
            })
            .collect();
        Ok(json!({ "ok": true, "upstream": c(&r.upstream, 200), "divisions": divisions, "agents": agents }))
    }
}
