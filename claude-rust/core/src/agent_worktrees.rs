//! File: claude-rust/core/src/agent_worktrees.rs
//!
//! Purpose: SHP-3, engine half (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): an agent gets a checkout of its own. A worktree
//! is a normal linked git worktree on a branch of its own (`agent/<name>`), kept in the NEXUS data folder and never
//! inside the repository. A Develop thread can own one; its path locks and merge queue offers then use that folder.
//! Used by `nexus worktree` and `nexus --worktree` (crate::trees_cli), the Develop card (crate::trees_bridge) and
//! crate::rewind_fork.
//!
//! Layout: `<develop>/agent-worktrees/<key>/<id>/` is the checkout and `<id>.json` beside it NEXUS's record. `key` is 16
//! hex of the SHA-256 of the repository's shared git folder; `id` is a slug of the name and 8 random hex digits.
//!
//! Inputs and trust boundaries: names and ids from the person or the window; records, the checkout and its git folder may
//! have been changed by an agent: untrusted. The caller has the person's yes before [`AgentWorktrees::remove`].
//!
//! Security controls:
//! - The folder is computed from a checked id, never read from a record, must not be a link, and must still be a worktree
//!   of the same repository in both directions (CWE-22, CWE-59, CWE-73; crate::git_run::Repo).
//! - Removal needs the token of a report. The token covers everything the report counted, so work that came after it
//!   stops the removal (CWE-367, NIST CP-9). The branch and its commits stay unless asked otherwise.
//! - Git runs without hooks, filters and network (crate::git_run); names follow an allow-list and cannot be options
//!   (CWE-88, CWE-829).
//! - 32 worktrees for each repository; lists and records are capped (CWE-400).
//!
//! Dependencies: crate::{git_run, path_locks, fsutil, rng, audit}, serde; no new crates.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::checkpoints::Names;
use crate::develop::{exclusive_lock, is_id, now_ms};
use crate::docs_kit::clean_max;
use crate::fsutil::{ensure_private_dir, read_text_capped, remove_file_force, write_file_atomic};
use crate::git_run::{is_branch, person_setting, plain_path, Git, Repo};
use crate::path_locks::{Claim, ClaimReq, PathLocks, Who};
use crate::rng::random_hex;

type R<T> = Result<T, String>;

/// Worktrees for one repository.
pub const MAX_WORKTREES: usize = 32;
/// Longest checkout of a new worktree.
const ADD_LIMIT: Duration = Duration::from_secs(600);
const MAX_RECORD: usize = 8 << 10;
const GONE: &str = "There is no such agent worktree (see: nexus worktree list).";

/// NEXUS's own note of a worktree.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    v: u32,
    id: String,
    agent: String,
    branch: String,
    /// The commit it started from.
    base: String,
    created_ms: f64,
    /// The Develop thread that owns it, or "".
    #[serde(default)]
    thread: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ready,
    /// The folder is gone, or is being made at this moment.
    Missing,
    /// The folder is something else now; NEXUS does not touch it.
    Damaged,
    /// What a removal that could not finish left behind: a real folder without a `.git` entry.
    Leftover,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Worktree {
    pub id: String,
    pub agent: String,
    pub branch: String,
    pub base: String,
    pub created_ms: f64,
    pub thread: String,
    pub folder: PathBuf,
    pub state: State,
}

/// What removing a worktree would delete.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub worktree: Worktree,
    /// Changed and new files that are in no commit.
    pub uncommitted: Names,
    /// Files and folders that git ignores (such as `.env` or build output).
    pub ignored: Names,
    /// Commits on no other branch: lost only when the branch is deleted too.
    pub only_here: Names,
    /// Commits on no branch at all: lost with the folder.
    pub detached: Names,
    /// Stands for exactly this report; [`AgentWorktrees::remove`] wants it back.
    pub token: String,
}

impl Report {
    /// True when nothing but the folder itself would go.
    pub fn is_clean(&self) -> bool {
        self.uncommitted.count + self.ignored.count + self.detached.count == 0
    }
}

/// The agent worktrees of one repository.
#[derive(Clone, Debug)]
pub struct AgentWorktrees {
    repo: Repo,
    develop_dir: PathBuf,
    dir: PathBuf,
}

/// True for `<slug>-<8 hex>` as [`AgentWorktrees::create`] makes them.
pub fn is_worktree_id(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let Some((slug, hex)) = s.rsplit_once('-') else {
        return false;
    };
    (1..=32).contains(&slug.len())
        && slug.bytes().all(|b| ok(b) || b == b'-')
        && !slug.starts_with('-')
        && hex.len() == 8
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_thread(s: &str) -> bool {
    s.starts_with("th_") && is_id(s)
}

/// Lower-case letters, digits and single dashes, at most 32; "agent" when nothing is left.
fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() == 32 {
            break;
        }
    }
    let out = out.trim_matches('-');
    // Names Windows keeps for devices only matter alone; the random part follows, so none of them can appear.
    if out.is_empty() {
        "agent".into()
    } else {
        out.into()
    }
}

impl AgentWorktrees {
    /// The worktrees of the repository that holds `folder` (its main checkout or any linked one).
    pub fn open(develop_dir: &Path, folder: &Path) -> R<AgentWorktrees> {
        let repo = Repo::find(folder)?;
        let dir = develop_dir
            .join("agent-worktrees")
            .join(crate::merge_queue::key_of(&repo));
        Ok(AgentWorktrees {
            repo,
            develop_dir: develop_dir.to_path_buf(),
            dir,
        })
    }

    /// Git for the repository as a whole, with the person's line-ending settings for files it writes.
    fn git(&self) -> Git {
        let mut g = Git::at(&plain_path(&self.repo.common)).limit(ADD_LIMIT);
        for (k, allowed) in [
            ("core.autocrlf", &["true", "input"][..]),
            ("core.eol", &["crlf", "lf"][..]),
        ] {
            if let Some(kv) = person_setting(&self.repo, k, allowed) {
                g = g.setting(kv);
            }
        }
        g
    }

    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn record(&self, id: &str) -> R<Record> {
        // SECURITY: a closed format before the id becomes part of a path (CWE-22).
        if !is_worktree_id(id) {
            return Err(GONE.into());
        }
        read_text_capped(&self.file(id), MAX_RECORD)
            .ok()
            .flatten()
            .and_then(|t| serde_json::from_str::<Record>(&t).ok())
            .filter(|r| {
                r.id == id
                    && is_branch(&r.branch)
                    && crate::git_run::is_oid(&r.base)
                    && (r.thread.is_empty() || is_thread(&r.thread))
            })
            .ok_or_else(|| GONE.into())
    }

    fn see(&self, r: Record) -> Worktree {
        let folder = self.dir.join(&r.id);
        let state = match std::fs::symlink_metadata(&folder) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::Missing,
            Ok(m) if m.is_dir() => {
                if std::fs::symlink_metadata(folder.join(".git")).is_err() {
                    State::Leftover
                } else if self.checkout(&folder).is_some() {
                    State::Ready
                } else {
                    State::Damaged
                }
            }
            // SECURITY: a link or file in its place is never followed or deleted (CWE-59).
            _ => State::Damaged,
        };
        Worktree {
            agent: clean_max(&r.agent, 80),
            id: r.id,
            branch: r.branch,
            base: r.base,
            created_ms: r.created_ms,
            thread: r.thread,
            folder: plain_path(&folder),
            state,
        }
    }

    /// The checkout at `folder` when it is a linked worktree of this very repository.
    fn checkout(&self, folder: &Path) -> Option<Repo> {
        let real = std::fs::canonicalize(folder).ok()?;
        Repo::find(&real)
            .ok()
            .filter(|r| r.common == self.repo.common && plain_path(&r.root) == plain_path(&real))
    }

    /// All worktrees, newest first.
    pub fn list(&self) -> Vec<Worktree> {
        let mut v: Vec<Worktree> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(4096)
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                self.record(name.strip_suffix(".json")?).ok()
            })
            .map(|r| self.see(r))
            .collect();
        v.sort_by(|a, b| b.created_ms.total_cmp(&a.created_ms).then(a.id.cmp(&b.id)));
        v
    }

    pub fn get(&self, id: &str) -> R<Worktree> {
        Ok(self.see(self.record(id)?))
    }

    /// The folder of a worktree that can be worked in, by its id or the thread that owns it.
    pub fn folder_of(&self, id: &str) -> R<PathBuf> {
        let w = if is_thread(id) {
            self.list()
                .into_iter()
                .find(|w| w.thread == id)
                .ok_or("That thread owns no worktree of this repository.")?
        } else {
            self.get(id)?
        };
        match w.state {
            State::Ready => Ok(w.folder),
            _ => Err("That worktree's folder is not usable (see: nexus worktree list).".into()),
        }
    }

    /// Makes a worktree on a new branch. `branch`: default `agent/<slug>`. `from`: default the commit checked out in the
    /// folder this was opened with. `thread`: the Develop thread that owns it; one for each thread and repository.
    ///
    /// Changes that are in no commit are not carried over.
    pub fn create(
        &self,
        agent: &str,
        branch: Option<&str>,
        from: Option<&str>,
        thread: Option<&str>,
    ) -> R<Worktree> {
        let agent = clean_max(agent, 80);
        if agent.trim().is_empty() {
            return Err("Give the worktree a name, for example the agent's.".into());
        }
        let slug = slug(&agent);
        let branch = branch.map_or_else(|| format!("agent/{slug}"), str::to_string);
        // SECURITY: allow-listed names only; none can be read as an option (CWE-88).
        if !is_branch(&branch) {
            return Err("That branch name cannot be used.".into());
        }
        if thread.is_some_and(|t| !is_thread(t)) {
            return Err("That is not a thread id.".into());
        }
        let from = from.unwrap_or("HEAD");
        if from != "HEAD" && !is_branch(from) && !crate::git_run::is_oid(from) {
            return Err("Start from a branch name or a full commit id.".into());
        }
        // HEAD of the opened checkout, which may be a linked one.
        let base = self
            .repo
            .git()
            .commit_of(from)?
            .ok_or("There is no such commit to start from.")?;
        let g = self.git();
        if g.commit_of(&format!("refs/heads/{branch}"))?.is_some() {
            return Err(format!(
                "The branch {branch} exists already. Choose another name or --branch."
            ));
        }
        let r = Record {
            v: 1,
            id: format!("{slug}-{}", random_hex(4).map_err(str::to_string)?),
            agent,
            branch: branch.clone(),
            base: base.clone(),
            created_ms: now_ms(),
            thread: thread.unwrap_or("").into(),
        };
        let made = |_| "The worktree folder could not be made.".to_string();
        ensure_private_dir(&self.develop_dir).map_err(made)?;
        ensure_private_dir(&self.develop_dir.join("agent-worktrees")).map_err(made)?;
        {
            // The record is written first, under a lock, so that the limits hold for several programs (CWE-362).
            let _one = exclusive_lock(
                &self.dir,
                "worktrees.lock",
                "Another program is making a worktree. Try again.",
            )?;
            let all = self.list();
            if all.len() >= MAX_WORKTREES {
                return Err(format!(
                    "This repository has {MAX_WORKTREES} agent worktrees. Finish one first."
                ));
            }
            if let Some(w) = all
                .iter()
                .find(|w| !w.thread.is_empty() && w.thread == r.thread)
            {
                return Err(format!("That thread owns the worktree {} already.", w.id));
            }
            let text = serde_json::to_string_pretty(&r).unwrap_or_default();
            write_file_atomic(&self.file(&r.id), text.as_bytes()).map_err(made)?;
        }
        let folder = plain_path(&self.dir.join(&r.id));
        let at = folder.to_string_lossy().into_owned();
        let done = g.bytes(
            &[
                "worktree",
                "add",
                "--quiet",
                "--no-track",
                "-b",
                &branch,
                &at,
                &base,
            ],
            None,
        );
        if done.is_ok() && self.checkout(&folder).is_some() {
            return Ok(self.see(r));
        }
        // Clean up what this call made, and only that: the branch did not exist before and still is at `base`.
        let _ = g.run(&["worktree", "remove", "--force", &at], None);
        let _ = std::fs::remove_dir_all(&folder);
        let _ = g.run(&["worktree", "remove", "--force", &at], None);
        if done.is_ok() {
            let _ = g.run(
                &["update-ref", "-d", &format!("refs/heads/{branch}"), &base],
                None,
            );
        }
        let _ = remove_file_force(&self.file(&r.id));
        Err("git could not make the worktree. Is another program using the same branch name, or is the disk full?".into())
    }

    /// What removing the worktree would delete. Reads only.
    pub fn report(&self, id: &str) -> R<Report> {
        let w = self.get(id)?;
        let mut seen = vec![w.id.clone(), format!("{:?}", w.state)];
        let (mut files, mut ignored, mut here, mut lost) = (vec![], vec![], vec![], vec![]);
        // Name, size and time of each file: a later change makes another token.
        let mark = |n: &str| {
            let m = std::fs::symlink_metadata(w.folder.join(n)).ok();
            let t = m.as_ref().and_then(|m| m.modified().ok());
            format!("{n}\0{:?}\0{t:?}", m.map(|m| m.len()))
        };
        match w.state {
            State::Damaged => {
                return Err("That folder is no longer the worktree NEXUS made, so NEXUS does not touch it. Look at it, then remove it with your own git.".into())
            }
            State::Missing => {}
            State::Leftover => files = all_files(&w.folder)?,
            State::Ready => {
                let repo = self.checkout(&w.folder).ok_or(GONE)?;
                if repo.git_dir.join("modules").is_dir() {
                    return Err("That worktree has submodules of its own. Remove it with your own git.".into());
                }
                let mut g = repo.git();
                if let Some(kv) = person_setting(&repo, "core.autocrlf", &["true", "input"]) {
                    g = g.setting(kv);
                }
                let raw = g.bytes(
                    &["status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all", "--ignore-submodules=all"],
                    None,
                )?;
                files = names(&raw).into_iter().map(|l| l.get(3..).unwrap_or("").to_string()).collect();
                let raw = g.bytes(&["ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"], None)?;
                ignored = names(&raw);
                let head = g.commit_of("HEAD")?.unwrap_or_default();
                seen.push(head.clone());
                if !head.is_empty() {
                    lost = self.commits(&[&head], None)?;
                }
            }
        }
        let g = self.git();
        let tip = g.commit_of(&format!("refs/heads/{}", w.branch))?;
        if let Some(t) = &tip {
            here = self.commits(&[t], Some(&w.branch))?;
            seen.push(t.clone());
        }
        seen.extend(files.iter().chain(&ignored).map(|n| mark(n)));
        seen.extend(here.iter().chain(&lost).cloned());
        Ok(Report {
            uncommitted: Names::of(&files),
            ignored: Names::of(&ignored),
            only_here: Names::of(&here),
            detached: Names::of(&lost),
            token: crate::audit::sha256_hex(&seen.join("\u{1}")),
            worktree: w,
        })
    }

    /// `abc1234567 subject` of the commits that `tips` reach and no branch, remote branch or tag does; `but` leaves out
    /// one branch from "no branch".
    fn commits(&self, tips: &[&str], but: Option<&str>) -> R<Vec<String>> {
        let mut args = vec![
            "log",
            "--format=%h %s",
            "-z",
            "--max-count=10000",
            "--no-show-signature",
        ];
        args.extend(tips);
        args.push("--not");
        let ex = but.map(|b| format!("--exclude={b}"));
        args.extend(ex.as_deref());
        args.extend(["--branches", "--remotes", "--tags"]);
        let raw = self.git().bytes(&args, None)?;
        Ok(names(&raw)
            .into_iter()
            .map(|s| clean_max(&s, 120))
            .collect())
    }

    /// Removes the worktree. `token` is from the [`Report`] the person said yes to. Returns true when the branch was
    /// deleted as well.
    pub fn remove(&self, id: &str, token: &str, delete_branch: bool) -> R<bool> {
        let w = self.get(id)?;
        // SHP-1: no agent writes there meanwhile, and one that holds a path stops the removal.
        let _held = match w.state {
            State::Ready => Some(self.hold(&w.folder)?),
            _ => None,
        };
        let r = self.report(id)?;
        if r.token != token {
            return Err(
                "Something changed there since you looked. Read the new report first.".into(),
            );
        }
        let g = self.git();
        let at = w.folder.to_string_lossy().into_owned();
        if matches!(w.state, State::Ready | State::Leftover) {
            // On Windows this fails while a program has a file in it open: found out before anything is deleted.
            let aside = plain_path(&self.dir.join(format!("{}.leaving", w.id)));
            let busy = "A file in that worktree is open in another program. Close it and try again; nothing was changed.";
            std::fs::rename(&w.folder, &aside).map_err(|_| busy)?;
            std::fs::rename(&aside, &w.folder).map_err(|_| {
                format!(
                    "The folder could not be moved back. It is now at {}.",
                    aside.display()
                )
            })?;
        }
        if w.state == State::Leftover {
            std::fs::remove_dir_all(&w.folder).map_err(|_| {
                "Some files could not be deleted. Close programs that use them and try again."
            })?;
        }
        let (code, _) = g.run(&["worktree", "remove", "--force", &at], None)?;
        if w.folder.exists() {
            return Err(if code == 0 {
                "The folder is still there. Close programs that use it and finish it again.".into()
            } else {
                "git could not remove the worktree. It may be locked (git worktree lock)."
                    .to_string()
            });
        }
        let mut gone = false;
        if delete_branch {
            // Only as the report saw it; git itself refuses a branch that is checked out somewhere else.
            gone = g
                .run(&["branch", "--quiet", "-D", "--", &w.branch], None)?
                .0
                == 0;
        }
        remove_file_force(&self.file(&w.id))
            .map_err(|_| "The worktree is gone, but its record could not be deleted.")?;
        Ok(gone)
    }

    /// The whole folder as the person's lock, given back when dropped.
    fn hold(&self, folder: &Path) -> R<Held> {
        let locks = PathLocks::open(&self.develop_dir, folder)?;
        let turn = format!("remove-{}", random_hex(4).map_err(str::to_string)?);
        let ask = ClaimReq {
            paths: vec![".".into()],
            turn: turn.clone(),
            note: "removing this worktree".into(),
            ..Default::default()
        };
        match locks.claim(&Who::Person, &ask)?.0 {
            Claim::Refused { why } => Err(format!("An agent is working there: {why}.")),
            _ => Ok(Held(locks, turn)),
        }
    }
}

struct Held(PathLocks, String);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.release(&Who::Person, Some(&self.1), &[]);
    }
}

/// The usable worktrees a thread owns, of the repositories in `folders` (its project's folders).
///
/// Security: only repositories the person attached to the project are looked at (CWE-639).
pub fn folders_of(develop_dir: &Path, folders: &[String], thread: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in folders {
        let own = AgentWorktrees::open(develop_dir, Path::new(f)).and_then(|w| w.folder_of(thread));
        if let Ok(p) = own {
            let p = p.to_string_lossy().into_owned();
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// git's NUL-separated texts, readable even when a name is not UTF-8 (they are only shown).
fn names(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect()
}

/// Every file below `dir`, links not followed; Err when there are too many to show the person honestly.
fn all_files(dir: &Path) -> R<Vec<String>> {
    let (mut out, mut open) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(d) = open.pop() {
        for e in std::fs::read_dir(&d)
            .map_err(|_| "That folder could not be read.")?
            .flatten()
        {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                open.push(e.path());
            } else if let Ok(rel) = e.path().strip_prefix(dir) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
            if out.len() + open.len() > 200_000 {
                return Err("That folder holds too many files to list. Delete it by hand.".into());
            }
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
#[path = "agent_worktrees_tests.rs"]
mod tests;
