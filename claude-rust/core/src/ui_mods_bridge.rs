//! File: claude-rust/core/src/ui_mods_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: the desktop side of SHP-21 (crate::ui_mods), through `develop.act`: `uiModsList {}` and
//! `uiModsSet {name, on, sha256?}`.
//! Inputs: window payloads (untrusted). Outputs: `{ok, value}` with the list of mods.
//!
//! Security controls: a model is refused (NIST AC-6). Switching a mod on asks in the native dialog, which names the real
//! command behind each label; the answer counts for that hash only (CWE-451, CWE-367). Fixed error texts (CWE-209).
//!
//! Dependencies: crate::ui_mods, crate::describe (dialog).

use super::*;
use crate::describe::ApprovalRequest;
use crate::develop::Actor;
use crate::ui_mods;

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

impl Bridge {
    /// Routes the two actions (module header).
    pub(super) async fn develop_ui_mods(
        &self,
        action: &str,
        actor: Actor,
        p: &Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: deny a model before anything is read (NIST AC-6).
        if actor == Actor::Model {
            return Ok(bad("Only the person can do that."));
        }
        let data = self
            .deps
            .develop_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        if action == "uiModsList" {
            let v = blocking(move || Ok(ui_mods::list(&data))).await?;
            return Ok(json!({ "ok": true, "value": v }));
        }
        let Some(name) = field(p, "name")
            .and_then(Value::as_str)
            .filter(|n| ui_mods::is_name(n))
            .map(str::to_string)
        else {
            return Ok(bad("Unknown mod."));
        };
        let mut sha = None;
        if field(p, "on").and_then(Value::as_bool) == Some(true) {
            let (d, n) = (data.clone(), name.clone());
            let (m, now) = match blocking(move || Ok(ui_mods::get(&d, &n))).await? {
                Ok(x) => x,
                Err(e) => return Ok(bad(e)),
            };
            if field(p, "sha256").and_then(Value::as_str) != Some(now.as_str()) {
                return Ok(bad("The mod changed meanwhile. Look at it again."));
            }
            let mut detail = m.describe();
            detail.push(format!("SHA-256: {now}"));
            detail.push("It holds text and names of commands, no program.".into());
            let answer = self
                .deps
                .approvals
                .request(&ApprovalRequest {
                    action: "develop.uiModsSet".into(),
                    target: name.clone(),
                    title: format!(
                        "Switch on the mod {}?",
                        crate::describe::quote(&m.title, 80)
                    ),
                    detail,
                    body: json!({ "name": name, "sha256": now }),
                    allow_label: Some("Switch on".into()),
                })
                .await?;
            // SECURITY: deny by default (CWE-862, NIST AC-3).
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "The mod stays off."));
            }
            sha = Some(now);
        }
        let r = blocking(move || {
            Ok(ui_mods::set(&data, &name, sha.as_deref()).map(|()| ui_mods::list(&data)))
        })
        .await?;
        Ok(match r {
            Ok(v) => json!({ "ok": true, "value": v }),
            Err(e) => bad(e),
        })
    }
}
