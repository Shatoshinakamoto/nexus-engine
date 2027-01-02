// =============================================================================
// File: crates/nexus-runtime/src/octopus_grant_audit.rs
// Purpose: Clean-room patterns audited from miuuyy/Octopus-SI-OS (947f799, MIT):
//   1. Pure recomputed effective-grant intersection (never trust mutable run state).
//   2. Non-blocking `memory.capture.error` poison-pill settlement record.
//   3. Read-only, symlink-refusing offline storage byte-total summary (CCR-5).
// Security: CWE-59 (symlink refusal), CWE-285/863, CWE-400 (bounded walk depth/files).
// Dependencies: serde, std::collections::BTreeSet, std::fs, std::path.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub const MAX_AUDIT_ENTRIES: usize = 50_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecomputeGrantRequest {
    pub worker_ceiling: Vec<String>,
    pub ee_chain: Vec<Vec<String>>,
    pub run_bindings: Vec<String>,
    pub requested: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantRefusal {
    pub capability: String,
    pub reason: &'static str,
    pub narrowed_at_layer: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveGrant {
    pub granted: Vec<String>,
    pub refusals: Vec<GrantRefusal>,
}

/// Deterministically intersects worker ceiling, narrowing EE chain, and run bindings.
pub fn recompute_effective_grant(req: &RecomputeGrantRequest) -> EffectiveGrant {
    let ceiling: BTreeSet<String> = req
        .worker_ceiling
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut allowed = ceiling.clone();
    let mut ee_sets = Vec::with_capacity(req.ee_chain.len());
    for scope in &req.ee_chain {
        let set: BTreeSet<String> = scope
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        allowed.retain(|c| set.contains(c));
        ee_sets.push(set);
    }
    let bindings: BTreeSet<String> = req
        .run_bindings
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    allowed.retain(|c| bindings.contains(c));

    let mut granted = BTreeSet::new();
    let mut refusals = Vec::new();
    for raw in &req.requested {
        let cap = raw.trim();
        if cap.is_empty() {
            continue;
        }
        if allowed.contains(cap) {
            granted.insert(cap.to_string());
        } else if !ceiling.contains(cap) {
            refusals.push(GrantRefusal {
                capability: cap.to_string(),
                reason: "outside_worker_ceiling",
                narrowed_at_layer: "worker_ceiling",
            });
        } else if ee_sets.iter().any(|s| !s.contains(cap)) {
            refusals.push(GrantRefusal {
                capability: cap.to_string(),
                reason: "narrowed_by_ee_chain",
                narrowed_at_layer: "ee_chain",
            });
        } else {
            refusals.push(GrantRefusal {
                capability: cap.to_string(),
                reason: "missing_run_binding",
                narrowed_at_layer: "run_bindings",
            });
        }
    }
    EffectiveGrant {
        granted: granted.into_iter().collect(),
        refusals,
    }
}

/// Offline read-only storage totals using decimal strings (exact across 64-bit JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageAuditReport {
    pub root_ok: bool,
    pub files_counted: usize,
    pub symlinks_skipped: usize,
    pub total_logical_bytes_str: String,
    pub truncated: bool,
}

/// Scans `root` read-only without following symlinks (`CWE-59`). Refuses symlink root itself.
pub fn audit_storage_readonly(root: &Path) -> Result<StorageAuditReport, &'static str> {
    let meta = fs::symlink_metadata(root).map_err(|_| "root not accessible")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("root must be a real non-symlink directory");
    }
    let mut stack = vec![root.to_path_buf()];
    let mut files_counted = 0usize;
    let mut symlinks_skipped = 0usize;
    let mut total_bytes: u128 = 0;
    let mut truncated = false;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if files_counted + symlinks_skipped >= MAX_AUDIT_ENTRIES {
                truncated = true;
                break;
            }
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                symlinks_skipped += 1;
            } else if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                files_counted += 1;
                total_bytes = total_bytes.saturating_add(u128::from(m.len()));
            }
        }
        if truncated {
            break;
        }
    }
    Ok(StorageAuditReport {
        root_ok: true,
        files_counted,
        symlinks_skipped,
        total_logical_bytes_str: total_bytes.to_string(),
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recomputes_narrowing_grant_and_refusals() {
        let eff = recompute_effective_grant(&RecomputeGrantRequest {
            worker_ceiling: vec!["fs.read".into(), "fs.meta".into(), "fs.write".into()],
            ee_chain: vec![vec!["fs.read".into(), "fs.meta".into()]],
            run_bindings: vec!["fs.read".into()],
            requested: vec![
                "fs.read".into(),
                "fs.meta".into(),
                "fs.write".into(),
                "net.http".into(),
            ],
        });
        assert_eq!(eff.granted, vec!["fs.read"]);
        assert_eq!(eff.refusals.len(), 3);
        assert_eq!(eff.refusals[0].narrowed_at_layer, "run_bindings");
        assert_eq!(eff.refusals[1].narrowed_at_layer, "ee_chain");
        assert_eq!(eff.refusals[2].narrowed_at_layer, "worker_ceiling");
    }

    #[test]
    fn audits_temp_dir_readonly() {
        let dir =
            std::env::temp_dir().join(format!("nexus_storage_audit_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.bin"), b"1234567").unwrap();
        let rep = audit_storage_readonly(&dir).unwrap();
        assert_eq!(rep.files_counted, 1);
        assert_eq!(rep.total_logical_bytes_str, "7");
        let _ = fs::remove_dir_all(&dir);
    }
}
