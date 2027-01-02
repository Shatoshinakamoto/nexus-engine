//! File: crates/nexus-audit/src/approval.rs
//!
//! Purpose: a person's approval of steps that run the project's own code (build scripts, the patched kernel).
//! Inputs: the plan, the step ids, the output folder. Outputs: one small JSON file per approved step.
//! Security: an approval names the plan's digest and one step, ends after an hour and works once: using it renames the
//! file, and only the process that wins the rename may go on (NIST AC-3, AU-10; CWE-367). The command line asks for it
//! on a real terminal, so a program that only pipes text cannot answer. Honest limit: someone who can already write to
//! the person's own folders can forge the file; this is a guard against accidents and unattended agents, not a lock.
//! Dependencies: serde, serde_json.

use crate::plan::Plan;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// How long an approval stays valid.
pub const VALID_S: u64 = 3600;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub plan_sha256: String,
    pub step: String,
    pub approved_unix: u64,
    pub expires_unix: u64,
}

fn file(out: &Path, step: &str) -> PathBuf {
    out.join("approvals").join(format!("{step}.json"))
}

/// Records the approval of `step`. The caller has already asked the person.
pub fn grant(out: &Path, plan: &Plan, step: &str) -> Result<(), String> {
    let s = plan.step(step).ok_or("the plan has no such step")?;
    if !s.needs_approval || s.state != "ready" {
        return Err(format!("step {step} does not wait for an approval"));
    }
    let now = crate::unix_now();
    let a = Approval {
        plan_sha256: plan.digest(),
        step: step.into(),
        approved_unix: now,
        expires_unix: now + VALID_S,
    };
    fs::create_dir_all(out.join("approvals")).map_err(|e| e.to_string())?;
    let text = serde_json::to_vec_pretty(&a).map_err(|e| e.to_string())?;
    fs::write(file(out, step), text).map_err(|e| e.to_string())
}

/// Uses up the approval of `step`. `Err` says why there is none.
pub fn consume(out: &Path, plan_sha256: &str, step: &str) -> Result<Approval, String> {
    let from = file(out, step);
    let used = out
        .join("approvals")
        .join(format!("{step}.used-{}", crate::unix_now()));
    // SECURITY: rename first, read afterwards: two runs can never use the same approval.
    fs::rename(&from, &used).map_err(|_| "waits for your approval".to_string())?;
    let a: Approval = fs::read(&used)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("the approval file is damaged")?;
    if a.plan_sha256 != plan_sha256 || a.step != step {
        return Err("the approval belongs to another plan".into());
    }
    if crate::unix_now() > a.expires_unix
        || a.expires_unix > a.approved_unix.saturating_add(VALID_S)
    {
        return Err("the approval has ended".into());
    }
    Ok(a)
}
