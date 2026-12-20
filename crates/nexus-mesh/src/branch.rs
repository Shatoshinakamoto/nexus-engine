// =============================================================================
// File: crates/nexus-mesh/src/branch.rs
// Purpose: Git-branch-bound knowledge namespaces (encyclopedia CAP-234). Claims added while a
//          branch is checked out go to that branch's overlay; the knowledge view of a namespace is
//          the shared base plus the overlay of the branch that is checked out right now (read
//          from `.git/HEAD` on every call, so `git checkout` switches the view automatically),
//          plus the overlays of every branch merged into it. Recording a merge (from the
//          `post-merge` hook or the CLI) makes the merged branch's assumptions part of the target
//          branch's view; nothing is copied or deleted, so merges are always clean.
// Inputs:  a repository folder (reads only `.git/HEAD` or the `.git` file of a worktree);
//          claims from the local user.
// Outputs: branch-scoped claim views.
// Security controls: `.git/HEAD` read with a 4 KiB cap; branch names validated against git's
//          ref-name rules subset (no `..`, no control characters, <= 200 bytes, CWE-20 / CWE-22);
//          no git process is spawned (no command injection surface, CWE-78); parameterised SQL.
// Dependencies: rusqlite via store.rs.
// =============================================================================

use std::path::Path;

use rusqlite::params;

use crate::store::{Claim, Store};
use crate::{MeshError, Result};

/// What HEAD points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Head {
    /// A branch (`refs/heads/<name>`).
    Branch(String),
    /// A detached commit.
    Detached(String),
}

fn valid_branch(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 200
        && !b.contains("..")
        && !b.starts_with('/')
        && !b.ends_with('/')
        && !b.ends_with(".lock")
        && b.chars()
            .all(|c| !c.is_control() && !" ~^:?*[\\".contains(c))
}

/// Reads the current HEAD of `repo` without running git.
/// Errors: `not_a_repo`, `bad_head`.
pub fn head(repo: &Path) -> Result<Head> {
    let dotgit = repo.join(".git");
    let gitdir = if dotgit.is_file() {
        // Worktree / submodule: `.git` is a file `gitdir: <path>`.
        let t = std::fs::read_to_string(&dotgit).map_err(|_| MeshError("not_a_repo"))?;
        let p = t
            .trim()
            .strip_prefix("gitdir:")
            .ok_or(MeshError("not_a_repo"))?
            .trim()
            .to_string();
        let p = Path::new(&p);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo.join(p)
        }
    } else {
        dotgit
    };
    let md = std::fs::metadata(gitdir.join("HEAD")).map_err(|_| MeshError("not_a_repo"))?;
    if md.len() > 4096 {
        return Err(MeshError("bad_head"));
    }
    let t = std::fs::read_to_string(gitdir.join("HEAD")).map_err(|_| MeshError("not_a_repo"))?;
    let t = t.trim();
    if let Some(r) = t.strip_prefix("ref: refs/heads/") {
        if !valid_branch(r) {
            return Err(MeshError("bad_head"));
        }
        return Ok(Head::Branch(r.to_string()));
    }
    if (t.len() == 40 || t.len() == 64) && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(Head::Detached(t.to_string()));
    }
    Err(MeshError("bad_head"))
}

const TABLES: &str = "CREATE TABLE IF NOT EXISTS branch_overlay(namespace TEXT NOT NULL, branch TEXT NOT NULL, item TEXT NOT NULL,
  PRIMARY KEY(namespace, branch, item));
CREATE TABLE IF NOT EXISTS branch_merges(namespace TEXT NOT NULL, from_branch TEXT NOT NULL, into_branch TEXT NOT NULL,
  PRIMARY KEY(namespace, from_branch, into_branch));";

fn branch_of(h: &Head) -> String {
    match h {
        Head::Branch(b) => b.clone(),
        Head::Detached(c) => format!("detached:{c}"),
    }
}

impl Store {
    /// Adds a claim on the branch checked out in `repo` (its overlay). Returns the claim id.
    pub fn add_branch_claim(&mut self, ns: &str, repo: &Path, c: &Claim) -> Result<String> {
        let b = branch_of(&head(repo)?);
        let (id, _) = self.add_claim(ns, c, None)?;
        let conn = self.conn_mut();
        conn.execute_batch(TABLES).map_err(|_| MeshError("db"))?;
        conn.execute(
            "INSERT OR IGNORE INTO branch_overlay(namespace, branch, item) VALUES(?1,?2,?3)",
            params![ns, b, id],
        )
        .map_err(|_| MeshError("db"))?;
        Ok(id)
    }

    /// Records that `from` was merged into `into` (call from the `post-merge` hook).
    pub fn record_branch_merge(&mut self, ns: &str, from: &str, into: &str) -> Result<()> {
        if !valid_branch(from) || !valid_branch(into) || from == into {
            return Err(MeshError("bad_branch"));
        }
        let conn = self.conn_mut();
        conn.execute_batch(TABLES).map_err(|_| MeshError("db"))?;
        conn.execute("INSERT OR IGNORE INTO branch_merges(namespace, from_branch, into_branch) VALUES(?1,?2,?3)", params![ns, from, into]).map_err(|_| MeshError("db"))?;
        self.audit(
            "branch_merge",
            "",
            ns,
            serde_json::json!({"from": from, "into": into}),
        )?;
        Ok(())
    }

    /// The knowledge view for whatever branch `repo` has checked out now: base claims (in no
    /// overlay) + this branch's overlay + overlays of branches merged into it (transitively).
    pub fn branch_view(&self, ns: &str, repo: &Path) -> Result<Vec<(String, Claim)>> {
        let b = branch_of(&head(repo)?);
        let conn = self.conn();
        conn.execute_batch(TABLES).map_err(|_| MeshError("db"))?;
        // Transitive closure of merged branches.
        let mut visible = vec![b.clone()];
        let mut i = 0;
        while i < visible.len() && visible.len() < 1024 {
            let mut st = conn.prepare("SELECT from_branch FROM branch_merges WHERE namespace = ?1 AND into_branch = ?2").map_err(|_| MeshError("db"))?;
            let rows: Vec<String> = st
                .query_map(params![ns, visible[i]], |r| r.get(0))
                .map_err(|_| MeshError("db"))?
                .filter_map(|r| r.ok())
                .collect();
            for f in rows {
                if !visible.contains(&f) {
                    visible.push(f);
                }
            }
            i += 1;
        }
        let mut st = conn
            .prepare("SELECT item, branch FROM branch_overlay WHERE namespace = ?1")
            .map_err(|_| MeshError("db"))?;
        let overlay: Vec<(String, String)> = st
            .query_map(params![ns], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|_| MeshError("db"))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(self
            .claims(ns)?
            .into_iter()
            .filter(|(id, _)| {
                let homes: Vec<&String> = overlay
                    .iter()
                    .filter(|(i, _)| i == id)
                    .map(|(_, br)| br)
                    .collect();
                homes.is_empty() || homes.iter().any(|h| visible.contains(h))
            })
            .collect())
    }
}
