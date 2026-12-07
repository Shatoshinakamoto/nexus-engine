//! File: claude-rust/core/src/audit_bridge.rs
//!
//! Purpose: bridge method `quality.plan {id}` (plan QAH-4, docs/roadmap/QUALITY-HUB-PLAN.md): the security,
//! optimization and latency plan of one attached project folder (`id` = workspace id) for Develop › Quality.
//! Inputs: a workspace id from the window. Outputs: the JSON plan of crate::audit_kit::plan.
//! Security:
//!  - Only folders the person attached through the native dialog are read (CWE-862, NIST AC-3); a raw path is
//!    never accepted.
//!  - Read-only: the plan lists the folder and PATH; nothing runs. Tool steps reach the machine only as Develop
//!    checks, which need the person's approval of the exact command (crate::develop, NIST CM-7, AC-6).
//! Dependencies: crate::audit_kit, crate::workspace.

use super::*;

impl Bridge {
    /// `quality.plan {id}`.
    pub(super) async fn audit_plan(&self, p: &Value) -> Result<Value, BridgeError> {
        let w = match self.workspace_of(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let root = w.root.clone();
        let folder = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        blocking(move || {
            let mut plan = crate::audit_kit::plan(&root, &folder, &crate::audit_kit::on_path);
            if let Some(o) = plan.as_object_mut() {
                o.insert("ok".into(), Value::Bool(true));
            }
            Ok(plan)
        })
        .await
    }
}
