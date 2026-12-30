// =============================================================================
// File: crates/nexus-runtime/src/spec_to_project.rs
// Purpose: Markdown-only to acyclic task DAG planner and file-ownership
//          verifier (`U42`, `PACK-04`, `SPEC2PROJ`).
// Inputs / trust boundaries: Markdown spec lines and claimed relative paths are
//          UNTRUSTED input validated before planning or worktree dispatch.
// Security controls:
//   - CWE-22 (path traversal): rejects absolute paths, drive prefixes, NUL
//     bytes, backslash escapes, and `..` segments.
//   - CWE-400 (resource exhaustion): caps task count (`MAX_SPEC_TASKS = 256`)
//     and owned files per task (`MAX_FILES_PER_TASK = 64`).
//   - NIST SP 800-53 SI-10; OWASP ASVS L2 V5.1 / V12.3.
// Dependencies: `std`, `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Deterministic `SPEC2PROJ` Markdown-to-DAG validator (`U42`, `PACK-04`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum tasks permitted in one `SPEC2PROJ` DAG (`CWE-400`).
pub const MAX_SPEC_TASKS: usize = 256;
/// Maximum file ownership claims per task (`CWE-400`).
pub const MAX_FILES_PER_TASK: usize = 64;

/// Errors returned by `SPEC2PROJ` parsing and validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SpecDagError {
    #[error("invalid task count (must be 1..={MAX_SPEC_TASKS})")]
    InvalidTaskCount,
    #[error("empty task id")]
    EmptyTaskId,
    #[error("duplicate task id: {0}")]
    DuplicateTask(String),
    #[error("too many owned files for task: {0}")]
    TooManyFiles(String),
    #[error("unsafe relative path rejected")]
    UnsafePath,
    #[error("task {task} depends on unknown task {dep}")]
    UnknownDependency { task: String, dep: String },
    #[error("self-dependency on task {0}")]
    SelfDependency(String),
    #[error("dependency cycle detected")]
    CycleDetected,
    #[error("concurrent tasks {a} and {b} both claim {path}")]
    OverlappingOwnership { a: String, b: String, path: String },
}

/// One planned task inside a `SPEC2PROJ` DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecTask {
    pub id: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub owned_files: Vec<String>,
}

/// Parses structured Markdown task lines of the form:
/// `- [ ] task-id | deps: a, b | files: src/a.rs, src/b.rs`
#[must_use]
pub fn extract_markdown_spec_tasks(markdown: &str) -> Vec<SpecTask> {
    let mut out = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        let Some(body) = trimmed
            .strip_prefix("- [ ] ")
            .or_else(|| trimmed.strip_prefix("* [ ] "))
        else {
            continue;
        };
        let mut parts = body.split('|').map(str::trim);
        let Some(id) = parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let mut depends_on = Vec::new();
        let mut owned_files = Vec::new();
        for seg in parts {
            if let Some(rest) = seg.strip_prefix("deps:") {
                depends_on.extend(
                    rest.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(str::to_string),
                );
            } else if let Some(rest) = seg.strip_prefix("files:") {
                owned_files.extend(
                    rest.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(str::to_string),
                );
            }
        }
        out.push(SpecTask {
            id: id.to_string(),
            depends_on,
            owned_files,
        });
    }
    out
}

fn normalize_safe_rel_path(raw: &str) -> Result<String, SpecDagError> {
    // SECURITY: reject NUL bytes, drive prefixes, absolute roots, and `..` segments (CWE-22).
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains(':')
        || raw.starts_with('/')
        || raw.starts_with('\\')
    {
        return Err(SpecDagError::UnsafePath);
    }
    let slash = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in slash.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(SpecDagError::UnsafePath),
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return Err(SpecDagError::UnsafePath);
    }
    Ok(parts.join("/"))
}

/// Validates acyclicity, valid dependencies, safe relative paths, and zero
/// overlapping file ownership between tasks that can run concurrently.
/// Returns the topological task order on success.
pub fn validate_spec_dag(tasks: &[SpecTask]) -> Result<Vec<String>, SpecDagError> {
    if tasks.is_empty() || tasks.len() > MAX_SPEC_TASKS {
        return Err(SpecDagError::InvalidTaskCount);
    }
    let mut idx_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut norm_files: Vec<Vec<String>> = Vec::with_capacity(tasks.len());

    for (i, task) in tasks.iter().enumerate() {
        if task.id.trim().is_empty() {
            return Err(SpecDagError::EmptyTaskId);
        }
        if idx_by_id.insert(task.id.as_str(), i).is_some() {
            return Err(SpecDagError::DuplicateTask(task.id.clone()));
        }
        if task.owned_files.len() > MAX_FILES_PER_TASK {
            return Err(SpecDagError::TooManyFiles(task.id.clone()));
        }
        let mut seen = BTreeSet::new();
        for f in &task.owned_files {
            seen.insert(normalize_safe_rel_path(f)?);
        }
        norm_files.push(seen.into_iter().collect());
    }

    let mut in_degree = vec![0usize; tasks.len()];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); tasks.len()];
    for (i, task) in tasks.iter().enumerate() {
        let mut seen_dep = BTreeSet::new();
        for dep in &task.depends_on {
            let Some(&j) = idx_by_id.get(dep.as_str()) else {
                return Err(SpecDagError::UnknownDependency {
                    task: task.id.clone(),
                    dep: dep.clone(),
                });
            };
            if j == i {
                return Err(SpecDagError::SelfDependency(task.id.clone()));
            }
            if seen_dep.insert(j) {
                adj[j].push(i);
                in_degree[i] += 1;
            }
        }
    }

    let mut queue: VecDeque<usize> = in_degree
        .iter()
        .enumerate()
        .filter_map(|(i, &d)| (d == 0).then_some(i))
        .collect();
    let mut ancestors: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); tasks.len()];
    let mut order = Vec::with_capacity(tasks.len());

    while let Some(u) = queue.pop_front() {
        order.push(tasks[u].id.clone());
        for &v in &adj[u] {
            ancestors[v].insert(u);
            let ua: Vec<usize> = ancestors[u].iter().copied().collect();
            ancestors[v].extend(ua);
            in_degree[v] -= 1;
            if in_degree[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    if order.len() != tasks.len() {
        return Err(SpecDagError::CycleDetected);
    }

    let mut owners: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, files) in norm_files.iter().enumerate() {
        for f in files {
            let list = owners.entry(f.as_str()).or_default();
            for &other in list.iter() {
                if !ancestors[i].contains(&other) && !ancestors[other].contains(&i) {
                    return Err(SpecDagError::OverlappingOwnership {
                        a: tasks[other].id.clone(),
                        b: tasks[i].id.clone(),
                        path: f.clone(),
                    });
                }
            }
            list.push(i);
        }
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_markdown_only_spec_and_validates_dag() {
        let md = r#"
# Demo App Spec
- [ ] schema | deps: none | files: src/types.rs
- [ ] api | deps: schema | files: src/api.rs
- [ ] ui | deps: schema | files: src/ui.rs
- [ ] wire | deps: api, ui | files: ./src/types.rs
"#;
        let tasks = extract_markdown_spec_tasks(md);
        assert_eq!(tasks.len(), 4);
        let order = validate_spec_dag(&tasks).unwrap();
        assert_eq!(order[0], "schema");
        assert_eq!(order[3], "wire");
    }

    #[test]
    fn rejects_cycles_concurrent_overlap_and_traversal() {
        let cyc = vec![
            SpecTask {
                id: "a".into(),
                depends_on: vec!["b".into()],
                owned_files: vec![],
            },
            SpecTask {
                id: "b".into(),
                depends_on: vec!["a".into()],
                owned_files: vec![],
            },
        ];
        assert_eq!(validate_spec_dag(&cyc), Err(SpecDagError::CycleDetected));

        let ov = vec![
            SpecTask {
                id: "a".into(),
                depends_on: vec![],
                owned_files: vec!["src/shared.rs".into()],
            },
            SpecTask {
                id: "b".into(),
                depends_on: vec![],
                owned_files: vec!["./src/shared.rs".into()],
            },
        ];
        assert!(matches!(
            validate_spec_dag(&ov),
            Err(SpecDagError::OverlappingOwnership { .. })
        ));

        for bad in ["../secret", "/etc/passwd", r"C:\win\file.rs", "a\0b"] {
            let t = vec![SpecTask {
                id: "a".into(),
                depends_on: vec![],
                owned_files: vec![bad.into()],
            }];
            assert_eq!(validate_spec_dag(&t), Err(SpecDagError::UnsafePath));
        }
    }
}
