//! File: claude-rust/core/src/audit_bridge.rs
//!
//! Purpose: bridge methods `quality.plan`, `quality.findings`, `quality.head` and `quality.gitignore` (`{id}`). Originally `quality.plan {id}` (plan QAH-4, docs/roadmap/QUALITY-HUB-PLAN.md): the security,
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
        let own_audit = super::fast_bridge::find_program("nexus-audit", self.bundled_bin());
        let folder = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        blocking(move || {
            let mut plan = crate::audit_kit::plan(&root, &folder, &|program| {
                // AUDIT-SEC-09: the audit program ships with the app; every other tool is looked up on PATH.
                crate::audit_kit::on_path(program) || (program == "nexus-audit" && own_audit.is_some())
            });
            if let Some(o) = plan.as_object_mut() {
                o.insert("ok".into(), Value::Bool(true));
            }
            Ok(plan)
        })
        .await
    }

    /// `quality.findings {id}` (plan QAH-9): the SARIF reports the catalog tools wrote in the attached folder, as
    /// findings. Read-only; only the catalog's fixed report names under planned work folders are read.
    pub(super) async fn audit_findings(&self, p: &Value) -> Result<Value, BridgeError> {
        let w = match self.workspace_of(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let root = w.root.clone();
        blocking(move || {
            let mut f = crate::audit_kit::findings(&root);
            if let Some(o) = f.as_object_mut() {
                o.insert("ok".into(), Value::Bool(true));
            }
            Ok(f)
        })
        .await
    }

    /// `quality.head {id}` (plan QAH-15): the current commit of the attached folder (`head`, or null when it is
    /// not a plain git checkout), the branch name (`branch`, NTI-38, null when detached) and whether `.gitignore`
    /// already ignores the audit reports (`gitignored`, QAH-16).
    /// Read-only: `.git` files are read without running git; links are refused (crate::audit_kit::git_head,
    /// crate::audit_kit::git_branch).
    pub(super) async fn audit_head(&self, p: &Value) -> Result<Value, BridgeError> {
        let w = match self.workspace_of(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let root = w.root.clone();
        blocking(move || {
            Ok(json!({
                "ok": true,
                "head": crate::audit_kit::git_head(&root),
                // NTI-38: the branch name for the Develop chat footer (None when detached or not a checkout).
                "branch": crate::audit_kit::git_branch(&root),
                "gitignored": crate::audit_kit::gitignore_covers_reports(&root),
            }))
        })
        .await
    }

    /// `quality.gitignore {id}` (plan QAH-16): appends `nexus-audit-*.sarif` to the attached folder's `.gitignore`.
    /// Person-only: the window is the person; models reach Develop only through board actions, which have no
    /// file-write path (NIST AC-6). Only appends a constant line; links are refused (CWE-59).
    pub(super) async fn audit_gitignore(&self, p: &Value) -> Result<Value, BridgeError> {
        let w = match self.workspace_of(p) {
            Ok(w) => w,
            Err(v) => return Ok(v),
        };
        let root = w.root.clone();
        blocking(move || {
            Ok(match crate::audit_kit::gitignore_add_reports(&root) {
                Ok(added) => json!({ "ok": true, "added": added }),
                Err(e) => json!({ "ok": false, "error": e }),
            })
        })
        .await
    }
}
