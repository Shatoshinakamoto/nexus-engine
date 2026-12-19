// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/gitidx.rs
// Purpose: Git blame, commit history & regression-test context in the project twin (fourth
//          mode CAP-274). So a model does not re-introduce a bug that was fixed three commits
//          ago, the twin indexes recent commits (hash, time, subject, files touched) and marks
//          fixes / reverts and the test files each commit touched ("regression test links").
//          `twin_history(symbol)` resolves a symbol through the twin to its file and line range,
//          runs `git blame` on exactly those lines, and returns the commits that touched the
//          symbol (blame) or its file (log), fixes first, each with its regression tests.
// Inputs:  a repository directory chosen by the operator; symbol names; tenant.
// Outputs: `HistoryHit` lists.
// Security controls:
//   - CWE-78: git is run directly (no shell) with fixed argument lists; paths come after `--`;
//     file paths pass the twin's path allow-list (validate_twin_path, CWE-22).
//   - Privacy (CWE-359): author names/e-mails are NOT stored; only hash, time, subject, files.
//   - CWE-400: commit count capped (2,000), subject/path lengths capped, git output capped.
//   - Hardened git environment: no system config, no terminal prompts, no pager.
// Dependencies: the `git` binary on PATH (documented), rusqlite.
// =============================================================================

use super::twin::validate_twin_path;
use super::{validate_tenant, SqliteNx};
use crate::StoreError;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_git_commits (
    tenant TEXT NOT NULL,
    sha TEXT NOT NULL,
    ts INTEGER NOT NULL,
    subject TEXT NOT NULL,
    is_fix INTEGER NOT NULL,
    is_revert INTEGER NOT NULL,
    PRIMARY KEY (tenant, sha)
);
CREATE TABLE IF NOT EXISTS nx_git_files (
    tenant TEXT NOT NULL,
    sha TEXT NOT NULL,
    path TEXT NOT NULL,
    is_test INTEGER NOT NULL,
    PRIMARY KEY (tenant, sha, path)
);
CREATE INDEX IF NOT EXISTS nx_git_files_path ON nx_git_files(tenant, path);
"#;

pub const MAX_COMMITS: usize = 2_000;
const MAX_OUT: usize = 64 << 20;

/// A commit that touched a symbol or its file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryHit {
    pub sha: String,
    pub ts: i64,
    pub subject: String,
    pub is_fix: bool,
    pub is_revert: bool,
    /// True when `git blame` attributes one of the symbol's current lines to this commit.
    pub via_blame: bool,
    /// Test files the commit touched.
    pub regression_tests: Vec<String>,
}

fn git(repo: &Path, args: &[&str]) -> Result<String, StoreError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.quotepath=off", "--no-pager"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| StoreError::Validation(format!("git not runnable: {}", e.kind())))?;
    if !out.status.success() {
        return Err(StoreError::Validation("git command failed".into()));
    }
    if out.stdout.len() > MAX_OUT {
        return Err(StoreError::Validation("git output too large".into()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn classify(subject: &str) -> (bool, bool) {
    let s = subject.to_lowercase();
    let revert = s.starts_with("revert") || s.contains("this reverts commit");
    let fix = ["fix", "bug", "regression", "hotfix", "patch", "crash"]
        .iter()
        .any(|k| s.contains(k));
    (fix, revert)
}

fn is_test_path(p: &str) -> bool {
    p.starts_with("tests/")
        || p.contains("/tests/")
        || p.ends_with("_test.rs")
        || p.ends_with("_tests.rs")
        || p.contains("test_")
}

impl SqliteNx {
    /// Indexes the last `max_commits` commits of `repo`. Returns commits indexed.
    pub fn git_index(
        &self,
        tenant: &str,
        repo: &Path,
        max_commits: usize,
    ) -> Result<usize, StoreError> {
        validate_tenant(tenant)?;
        if !repo.is_dir() {
            return Err(StoreError::Validation(
                "repository directory not found".into(),
            ));
        }
        let n = max_commits.clamp(1, MAX_COMMITS).to_string();
        let log = git(
            repo,
            &[
                "log",
                "--no-color",
                "--no-renames",
                "-n",
                &n,
                "--pretty=format:%x1e%H%x1f%ct%x1f%s",
                "--name-only",
            ],
        )?;
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, rusqlite::TransactionBehavior::Deferred)?;
        let mut count = 0;
        for rec in log.split('\u{1e}').filter(|r| !r.trim().is_empty()) {
            let mut lines = rec.lines();
            let head = lines.next().unwrap_or("");
            let f: Vec<&str> = head.split('\u{1f}').collect();
            if f.len() != 3 || f[0].len() != 40 || !f[0].bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let ts: i64 = f[1].parse().unwrap_or(0);
            let subject: String = f[2].chars().take(300).collect();
            let (fix, revert) = classify(&subject);
            tx.execute(
                "INSERT OR REPLACE INTO nx_git_commits(tenant, sha, ts, subject, is_fix, is_revert) VALUES (?1,?2,?3,?4,?5,?6)",
                params![tenant, f[0], ts, subject, fix, revert],
            )?;
            for p in lines
                .map(str::trim)
                .filter(|p| !p.is_empty() && p.len() <= 512)
            {
                tx.execute(
                    "INSERT OR IGNORE INTO nx_git_files(tenant, sha, path, is_test) VALUES (?1,?2,?3,?4)",
                    params![tenant, f[0], p, is_test_path(p)],
                )?;
            }
            count += 1;
        }
        tx.commit()?;
        Ok(count)
    }

    /// Commits that touched `symbol` (via blame of its current line range) or its file, fixes
    /// first, newest first.
    pub fn twin_history(
        &self,
        tenant: &str,
        repo: &Path,
        symbol: &str,
    ) -> Result<Vec<HistoryHit>, StoreError> {
        validate_tenant(tenant)?;
        let info = self.twin_query(tenant, symbol)?;
        let def = info
            .definitions
            .first()
            .ok_or_else(|| StoreError::NotFound(format!("symbol {symbol}")))?;
        validate_twin_path(&def.path)?;
        // Line range of the definition: the AST node that starts on the symbol's line.
        let end: i64 = {
            let conn = self.lock();
            conn.query_row(
                "SELECT COALESCE(MAX(line_end), ?3) FROM nx_twin_ast WHERE tenant = ?1 AND path = ?2 AND line_start = ?3",
                params![tenant, def.path, def.line as i64],
                |r| r.get(0),
            )?
        };
        let range = format!("{},{}", def.line, end.max(def.line as i64));
        let blame = git(
            repo,
            &["blame", "--porcelain", "-L", &range, "--", &def.path],
        )?;
        let mut blamed = BTreeSet::new();
        for l in blame.lines() {
            let h = l.split(' ').next().unwrap_or("");
            if h.len() == 40
                && h.bytes().all(|b| b.is_ascii_hexdigit())
                && l.split(' ').count() >= 3
            {
                blamed.insert(h.to_string());
            }
        }
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT c.sha, c.ts, c.subject, c.is_fix, c.is_revert FROM nx_git_commits c
             WHERE c.tenant = ?1 AND c.sha IN (SELECT sha FROM nx_git_files WHERE tenant = ?1 AND path = ?2)",
        )?;
        let mut hits: BTreeMap<String, HistoryHit> = BTreeMap::new();
        let rows = st.query_map(params![tenant, def.path], |r| {
            Ok(HistoryHit {
                sha: r.get(0)?,
                ts: r.get(1)?,
                subject: r.get(2)?,
                is_fix: r.get(3)?,
                is_revert: r.get(4)?,
                via_blame: false,
                regression_tests: Vec::new(),
            })
        })?;
        for h in rows {
            let h = h?;
            hits.insert(h.sha.clone(), h);
        }
        let mut tst = conn.prepare("SELECT path FROM nx_git_files WHERE tenant = ?1 AND sha = ?2 AND is_test = 1 ORDER BY path")?;
        for (sha, h) in hits.iter_mut() {
            h.via_blame = blamed.contains(sha);
            h.regression_tests = tst
                .query_map(params![tenant, sha], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
        }
        let mut v: Vec<HistoryHit> = hits.into_values().collect();
        v.sort_by(|a, b| {
            (b.is_fix || b.is_revert)
                .cmp(&(a.is_fix || a.is_revert))
                .then(b.ts.cmp(&a.ts))
                .then(a.sha.cmp(&b.sha))
        });
        Ok(v)
    }
}
